//! Expanded AArch64 -> x86-64 dynamic binary translator (Win64) with:
//! - Extended integer/bitwise/shift/move/flags/memory/branch decoding
//! - Pooled W^X RX slab allocation (strict RW <-> RX, never RWX)
//! - `(pc, code_gen)` block caching with automatic invalidation on executable map/unmap
//! - Direct intra-slab block chaining with exact fuel accounting at every block entry
//! - Single-entry READ_WRITE memory TLB fast path with bounds-checked Rust fallback
//! - Reference interpreter `step_dbt` for differential testing of all supported opcodes

use crate::guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width, add_flags, sub_flags};
use crate::guest_decode::{self, DecodeError, Instruction};
use crate::guest_machine::{self, MachineError, StepOutcome};
use crate::guest_mem::{GuestMemory, MemError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftKind {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicOp {
    And,
    Orr,
    Eor,
    Ands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairMode {
    SignedOffset,
    PreIndex,
    PostIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondSelectOp {
    Sel,
    Inc,
    Inv,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOp {
    Rbit,
    Rev16,
    Rev32,
    Rev,
    Clz,
    Cls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexExtend {
    Uxtw,
    Lsl,
    Sxtw,
    Sxtx,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExclusiveMonitor {
    pub valid: bool,
    pub addr: u64,
    pub size: u8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FpRegs {
    pub v: [u64; 32],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VecRegs {
    pub lo: [u64; 32],
    pub hi: [u64; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecLogicOp {
    And,
    Orr,
    Eor,
    Bic,
    Bsl,
    Bit,
    Bif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecCmpOp {
    Eq,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecElemSize {
    B8,
    H16,
    S32,
    D64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecShiftOp {
    Shl,
    Ushr,
    Sshr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecPostIndex {
    None,
    Imm,
    Reg(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecPermuteOp {
    Zip1,
    Zip2,
    Uzp1,
    Uzp2,
    Trn1,
    Trn2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecReduceOp {
    Addv,
    Smaxv,
    Umaxv,
    Sminv,
    Uminv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpArithOp {
    Add,
    Sub,
    Mul,
    Div,
    Max,
    Min,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpUnaryOp {
    Abs,
    Neg,
    Sqrt,
    CvtPrecision,
    RintN,
    RintP,
    RintM,
    RintZ,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpCvtKind {
    Scvtf,
    Ucvtf,
    Fcvtzs,
    Fcvtzu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysRegKind {
    CntfrqEl0,
    CntvctEl0,
    CtrEl0,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbtOp {
    Base(Instruction),
    MovN {
        width: Width,
        rd: u8,
        imm16: u16,
        hw: u8,
    },
    MovK {
        width: Width,
        rd: u8,
        imm16: u16,
        hw: u8,
    },
    AddSubReg {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: ShiftKind,
        amount: u8,
        sub: bool,
        set_flags: bool,
    },
    AddUxtwX {
        rd: u8,
        rn: u8,
        rm: u8,
        amount: u8,
    },
    AddSxtwX {
        rd: u8,
        rn: u8,
        rm: u8,
        amount: u8,
    },
    AddSubExt {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        option: u8,
        amount: u8,
        sub: bool,
        set_flags: bool,
    },
    LogicalReg {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: ShiftKind,
        amount: u8,
        op: LogicOp,
        invert_m: bool,
    },
    LogicalImm {
        width: Width,
        rd: u8,
        rn: u8,
        imm: u64,
        op: LogicOp,
        set_flags: bool,
    },
    FpLoadStorePair {
        elem_size: u8,
        mode: PairMode,
        rt: u8,
        rt2: u8,
        rn: u8,
        offset: i64,
        load: bool,
    },
    LoadStoreByteUimm {
        rt: u8,
        rn: u8,
        offset: u64,
        load: bool,
    },
    LoadStoreHalfUimm {
        rt: u8,
        rn: u8,
        offset: u64,
        load: bool,
    },
    LoadSignedWordUimm {
        rt: u8,
        rn: u8,
        offset: u64,
    },
    LoadStorePair {
        width: Width,
        mode: PairMode,
        rt: u8,
        rt2: u8,
        rn: u8,
        offset: i64,
        load: bool,
    },
    MaddSub {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        ra: u8,
        sub: bool,
    },
    Div {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        signed: bool,
    },
    Adr {
        rd: u8,
        offset: i64,
    },
    BitfieldMove {
        width: Width,
        rd: u8,
        rn: u8,
        immr: u8,
        imms: u8,
        signed: bool,
    },
    BitfieldInsert {
        width: Width,
        rd: u8,
        rn: u8,
        immr: u8,
        imms: u8,
    },
    CondSelect {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        cond: u8,
        op: CondSelectOp,
    },
    ShiftVar {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: ShiftKind,
    },
    Extr {
        width: Width,
        rd: u8,
        rn: u8,
        rm: u8,
        lsb: u8,
    },
    BitUnary {
        width: Width,
        rd: u8,
        rn: u8,
        op: BitOp,
    },
    CondCmp {
        width: Width,
        rn: u8,
        rm_or_imm: u8,
        cond: u8,
        nzcv: u8,
        sub: bool,
        is_imm: bool,
    },
    LoadStoreUnscaled {
        rt: u8,
        rn: u8,
        offset: i64,
        size: u8,
        load: bool,
        sign_extend: bool,
        dst_w64: bool,
    },
    LoadStoreIdx {
        rt: u8,
        rn: u8,
        offset: i64,
        size: u8,
        load: bool,
        sign_extend: bool,
        dst_w64: bool,
        pre_index: bool,
    },
    VecLoadStoreIdx {
        rt: u8,
        rn: u8,
        offset: i64,
        elem_size: u8,
        load: bool,
        pre_index: bool,
    },
    VecLoadStoreRegOffset {
        rt: u8,
        rn: u8,
        rm: u8,
        extend: IndexExtend,
        shift: u8,
        elem_size: u8,
        load: bool,
    },
    LoadStoreRegOffset {
        rt: u8,
        rn: u8,
        rm: u8,
        extend: IndexExtend,
        shift: u8,
        size: u8,
        load: bool,
        sign_extend: bool,
        dst_w64: bool,
    },
    MaddLong {
        rd: u8,
        rn: u8,
        rm: u8,
        ra: u8,
        signed: bool,
        sub: bool,
    },
    LoadExclusive {
        rt: u8,
        rn: u8,
        size: u8,
    },
    StoreExclusive {
        rs: u8,
        rt: u8,
        rn: u8,
        size: u8,
    },
    Clrex,
    Barrier,
    ReadSysReg {
        rt: u8,
        kind: SysRegKind,
    },
    FpMovReg {
        double: bool,
        rd: u8,
        rn: u8,
    },
    FpUnary {
        double: bool,
        op: FpUnaryOp,
        rd: u8,
        rn: u8,
    },
    FpMovGpr {
        double: bool,
        rd: u8,
        rn: u8,
        to_gpr: bool,
    },
    FpMovImm {
        double: bool,
        rd: u8,
        bits: u64,
    },
    FpArith {
        double: bool,
        op: FpArithOp,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    FpCSelect {
        double: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        cond: u8,
    },
    FpFma {
        double: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        ra: u8,
        neg_prod: bool,
        neg_acc: bool,
    },
    FpCmp {
        double: bool,
        rn: u8,
        rm: u8,
        zero: bool,
    },
    FpCvt {
        int_w64: bool,
        double: bool,
        kind: FpCvtKind,
        rd: u8,
        rn: u8,
    },
    FpLoadStoreUimm {
        double: bool,
        rt: u8,
        rn: u8,
        offset: u64,
        load: bool,
    },
    VecLoadStoreUimm {
        rt: u8,
        rn: u8,
        offset: i64,
        load: bool,
    },
    VecExt {
        q: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        index: u8,
    },
    VecIntCmp {
        q: bool,
        elem: VecElemSize,
        op: VecCmpOp,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecFpSign {
        q: bool,
        double: bool,
        neg: bool,
        rd: u8,
        rn: u8,
    },
    VecMovi {
        rd: u8,
        lo: u64,
        hi: u64,
    },
    VecDupGpr {
        q: bool,
        elem: VecElemSize,
        rd: u8,
        rn: u8,
    },
    VecLogic {
        q: bool,
        op: VecLogicOp,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecIntAddSub {
        q: bool,
        elem: VecElemSize,
        sub: bool,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecFpArith {
        q: bool,
        double: bool,
        op: FpArithOp,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecShiftImm {
        q: bool,
        elem: VecElemSize,
        op: VecShiftOp,
        shift: u8,
        rd: u8,
        rn: u8,
    },
    VecIntMul {
        q: bool,
        elem: VecElemSize,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecDupElem {
        q: bool,
        elem: VecElemSize,
        index: u8,
        rd: u8,
        rn: u8,
    },
    VecUmov {
        elem: VecElemSize,
        index: u8,
        rd: u8,
        rn: u8,
    },
    VecInsGpr {
        elem: VecElemSize,
        index: u8,
        rd: u8,
        rn: u8,
    },
    VecLd1St1 {
        q: bool,
        load: bool,
        rt: u8,
        rn: u8,
        post: VecPostIndex,
    },
    VecPermute {
        q: bool,
        elem: VecElemSize,
        op: VecPermuteOp,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecFpFma {
        q: bool,
        double: bool,
        sub: bool,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecFpCvt {
        q: bool,
        double: bool,
        kind: FpCvtKind,
        rd: u8,
        rn: u8,
    },
    ScalarSimdFpCvt {
        double: bool,
        kind: FpCvtKind,
        rd: u8,
        rn: u8,
    },
    VecReduce {
        q: bool,
        elem: VecElemSize,
        op: VecReduceOp,
        rd: u8,
        rn: u8,
    },
    VecFpCmp {
        q: bool,
        double: bool,
        op: VecCmpOp,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecIntAddp {
        q: bool,
        elem: VecElemSize,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecCnt {
        q: bool,
        rd: u8,
        rn: u8,
    },
    VecLd1r {
        q: bool,
        elem: VecElemSize,
        rt: u8,
        rn: u8,
        post: VecPostIndex,
    },
    FpLoadStoreUnscaled {
        double: bool,
        rt: u8,
        rn: u8,
        offset: i64,
        load: bool,
    },
    FpCvtRound {
        int_w64: bool,
        double: bool,
        unsigned: bool,
        rmode: u8,
        rd: u8,
        rn: u8,
    },
    VecAddlv {
        q: bool,
        elem: VecElemSize,
        unsigned: bool,
        rd: u8,
        rn: u8,
    },
    VecFmulElem {
        q: bool,
        double: bool,
        index: u8,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecRev64 {
        q: bool,
        elem: VecElemSize,
        rd: u8,
        rn: u8,
    },
    VecFaddp {
        q: bool,
        double: bool,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    VecInsElem {
        elem: VecElemSize,
        dst_idx: u8,
        src_idx: u8,
        rd: u8,
        rn: u8,
    },
    VecLd1Single {
        elem: VecElemSize,
        index: u8,
        rt: u8,
        rn: u8,
    },
    VecIntCmpU {
        q: bool,
        elem: VecElemSize,
        ge: bool,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    MulHigh {
        rd: u8,
        rn: u8,
        rm: u8,
        signed: bool,
    },
    VecShiftReg {
        q: bool,
        elem: VecElemSize,
        unsigned: bool,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    ExtSimdFp(ExtSimdFpOp),
    ExtSimdMem(ExtSimdMemOp),
    B {
        offset: i64,
    },
    BCond {
        cond: u8,
        offset: i64,
    },
    Tbz {
        rt: u8,
        bit: u8,
        offset: i64,
        nonzero: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DbtReport {
    pub instructions: u64,
    pub x0: u64,
    pub compiled_blocks: u64,
    pub native_entries: u64,
    pub chained_links: u64,
    pub interpreter_steps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtSimdFpOp {
    Sra {
        q: bool,
        elem: VecElemSize,
        unsigned: bool,
        shift: u8,
        rd: u8,
        rn: u8,
    },
    Shll {
        q: bool,
        elem: VecElemSize,
        unsigned: bool,
        shift: u8,
        rd: u8,
        rn: u8,
    },
    Xtn {
        q: bool,
        elem: VecElemSize,
        rd: u8,
        rn: u8,
    },
    Fcvtn {
        q: bool,
        half: bool,
        rd: u8,
        rn: u8,
    },
    Fcvtl {
        q: bool,
        half: bool,
        rd: u8,
        rn: u8,
    },
    ScalarDupElem {
        elem: VecElemSize,
        index: u8,
        rd: u8,
        rn: u8,
    },
    FpByElem {
        scalar: bool,
        q: bool,
        double: bool,
        kind: u8,
        index: u8,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    ScalarFp1 {
        kind: u8,
        rd: u8,
        rn: u8,
    },
    ScalarFp2 {
        double: bool,
        kind: u8,
        rd: u8,
        rn: u8,
        rm: u8,
    },
    FpCCmp {
        double: bool,
        cond: u8,
        nzcv_imm: u8,
        rn: u8,
        rm: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtSimdMemOp {
    MultiStruct {
        q: bool,
        load: bool,
        rpt: u8,
        selem: u8,
        elem: VecElemSize,
        rt: u8,
        rn: u8,
        post: VecPostIndex,
    },
    SingleLane {
        load: bool,
        selem: u8,
        elem: VecElemSize,
        index: u8,
        rt: u8,
        rn: u8,
        post: VecPostIndex,
    },
    ScalarBh {
        size: u8,
        load: bool,
        mode: u8,
        offset: i16,
        rt: u8,
        rn: u8,
    },
    SingleReplicate {
        q: bool,
        selem: u8,
        elem: VecElemSize,
        rt: u8,
        rn: u8,
        post: VecPostIndex,
    },
}

#[inline]
const fn elem_to_u32(e: VecElemSize) -> u32 {
    match e {
        VecElemSize::B8 => 0,
        VecElemSize::H16 => 1,
        VecElemSize::S32 => 2,
        VecElemSize::D64 => 3,
    }
}

#[inline]
const fn elem_from_u32(v: u32) -> VecElemSize {
    match v & 3 {
        0 => VecElemSize::B8,
        1 => VecElemSize::H16,
        2 => VecElemSize::S32,
        _ => VecElemSize::D64,
    }
}

#[inline]
const fn post_to_u32(p: VecPostIndex) -> u32 {
    match p {
        VecPostIndex::None => 0,
        VecPostIndex::Imm => 1,
        VecPostIndex::Reg(r) => 2 | ((r as u32 & 31) << 2),
    }
}

#[inline]
const fn post_from_u32(v: u32) -> VecPostIndex {
    match v & 3 {
        0 => VecPostIndex::None,
        1 => VecPostIndex::Imm,
        _ => VecPostIndex::Reg(((v >> 2) & 31) as u8),
    }
}

impl ExtSimdFpOp {
    const fn to_raw(self) -> (u32, u32) {
        match self {
            Self::Sra {
                q,
                elem,
                unsigned,
                shift,
                rd,
                rn,
            } => (
                ((q as u32) << 4)
                    | ((unsigned as u32) << 5)
                    | (elem_to_u32(elem) << 6)
                    | ((shift as u32) << 8),
                (rd as u32) | ((rn as u32) << 8),
            ),
            Self::Shll {
                q,
                elem,
                unsigned,
                shift,
                rd,
                rn,
            } => (
                1 | ((q as u32) << 4)
                    | ((unsigned as u32) << 5)
                    | (elem_to_u32(elem) << 6)
                    | ((shift as u32) << 8),
                (rd as u32) | ((rn as u32) << 8),
            ),
            Self::Xtn { q, elem, rd, rn } => (
                2 | ((q as u32) << 4) | (elem_to_u32(elem) << 6),
                (rd as u32) | ((rn as u32) << 8),
            ),
            Self::Fcvtn { q, half, rd, rn } => (
                3 | ((q as u32) << 4) | ((half as u32) << 5),
                (rd as u32) | ((rn as u32) << 8),
            ),
            Self::Fcvtl { q, half, rd, rn } => (
                4 | ((q as u32) << 4) | ((half as u32) << 5),
                (rd as u32) | ((rn as u32) << 8),
            ),
            Self::ScalarDupElem {
                elem,
                index,
                rd,
                rn,
            } => (
                5 | (elem_to_u32(elem) << 6) | ((index as u32) << 8),
                (rd as u32) | ((rn as u32) << 8),
            ),
            Self::FpByElem {
                scalar,
                q,
                double,
                kind,
                index,
                rd,
                rn,
                rm,
            } => (
                6 | ((scalar as u32) << 4)
                    | ((q as u32) << 5)
                    | ((double as u32) << 6)
                    | ((kind as u32) << 8)
                    | ((index as u32) << 12),
                (rd as u32) | ((rn as u32) << 8) | ((rm as u32) << 16),
            ),
            Self::ScalarFp1 { kind, rd, rn } => {
                (7 | ((kind as u32) << 8), (rd as u32) | ((rn as u32) << 8))
            }
            Self::ScalarFp2 {
                double,
                kind,
                rd,
                rn,
                rm,
            } => (
                8 | ((double as u32) << 4) | ((kind as u32) << 8),
                (rd as u32) | ((rn as u32) << 8) | ((rm as u32) << 16),
            ),
            Self::FpCCmp {
                double,
                cond,
                nzcv_imm,
                rn,
                rm,
            } => (
                9 | ((double as u32) << 4) | ((cond as u32) << 8) | ((nzcv_imm as u32) << 12),
                ((rn as u32) << 8) | ((rm as u32) << 16),
            ),
        }
    }

    const fn from_raw(a: u32, b: u32) -> Self {
        let rd = (b & 31) as u8;
        let rn = ((b >> 8) & 31) as u8;
        let rm = ((b >> 16) & 31) as u8;
        match a & 0xf {
            0 => Self::Sra {
                q: (a >> 4) & 1 != 0,
                unsigned: (a >> 5) & 1 != 0,
                elem: elem_from_u32(a >> 6),
                shift: ((a >> 8) & 0xff) as u8,
                rd,
                rn,
            },
            1 => Self::Shll {
                q: (a >> 4) & 1 != 0,
                unsigned: (a >> 5) & 1 != 0,
                elem: elem_from_u32(a >> 6),
                shift: ((a >> 8) & 0xff) as u8,
                rd,
                rn,
            },
            2 => Self::Xtn {
                q: (a >> 4) & 1 != 0,
                elem: elem_from_u32(a >> 6),
                rd,
                rn,
            },
            3 => Self::Fcvtn {
                q: (a >> 4) & 1 != 0,
                half: (a >> 5) & 1 != 0,
                rd,
                rn,
            },
            4 => Self::Fcvtl {
                q: (a >> 4) & 1 != 0,
                half: (a >> 5) & 1 != 0,
                rd,
                rn,
            },
            5 => Self::ScalarDupElem {
                elem: elem_from_u32(a >> 6),
                index: ((a >> 8) & 0x1f) as u8,
                rd,
                rn,
            },
            6 => Self::FpByElem {
                scalar: (a >> 4) & 1 != 0,
                q: (a >> 5) & 1 != 0,
                double: (a >> 6) & 1 != 0,
                kind: ((a >> 8) & 0xf) as u8,
                index: ((a >> 12) & 0xf) as u8,
                rd,
                rn,
                rm,
            },
            7 => Self::ScalarFp1 {
                kind: ((a >> 8) & 0xf) as u8,
                rd,
                rn,
            },
            8 => Self::ScalarFp2 {
                double: (a >> 4) & 1 != 0,
                kind: ((a >> 8) & 0xf) as u8,
                rd,
                rn,
                rm,
            },
            _ => Self::FpCCmp {
                double: (a >> 4) & 1 != 0,
                cond: ((a >> 8) & 0xf) as u8,
                nzcv_imm: ((a >> 12) & 0xf) as u8,
                rn,
                rm,
            },
        }
    }
}

impl ExtSimdMemOp {
    const fn to_raw(self) -> (u32, u32) {
        match self {
            Self::MultiStruct {
                q,
                load,
                rpt,
                selem,
                elem,
                rt,
                rn,
                post,
            } => (
                ((q as u32) << 2)
                    | ((load as u32) << 3)
                    | ((rpt as u32) << 4)
                    | ((selem as u32) << 8)
                    | (elem_to_u32(elem) << 12)
                    | (post_to_u32(post) << 16),
                (rt as u32) | ((rn as u32) << 8),
            ),
            Self::SingleLane {
                load,
                selem,
                elem,
                index,
                rt,
                rn,
                post,
            } => (
                1 | ((load as u32) << 3)
                    | ((selem as u32) << 4)
                    | ((index as u32) << 8)
                    | (elem_to_u32(elem) << 12)
                    | (post_to_u32(post) << 16),
                (rt as u32) | ((rn as u32) << 8),
            ),
            Self::ScalarBh {
                size,
                load,
                mode,
                offset,
                rt,
                rn,
            } => (
                2 | ((load as u32) << 3)
                    | ((size as u32) << 4)
                    | ((mode as u32) << 8)
                    | (((offset as u16) as u32) << 16),
                (rt as u32) | ((rn as u32) << 8),
            ),
            Self::SingleReplicate {
                q,
                selem,
                elem,
                rt,
                rn,
                post,
            } => (
                3 | ((q as u32) << 2)
                    | ((selem as u32) << 4)
                    | (elem_to_u32(elem) << 12)
                    | (post_to_u32(post) << 16),
                (rt as u32) | ((rn as u32) << 8),
            ),
        }
    }

    const fn from_raw(a: u32, b: u32) -> Self {
        let rt = (b & 31) as u8;
        let rn = ((b >> 8) & 31) as u8;
        match a & 3 {
            0 => Self::MultiStruct {
                q: (a >> 2) & 1 != 0,
                load: (a >> 3) & 1 != 0,
                rpt: ((a >> 4) & 0xf) as u8,
                selem: ((a >> 8) & 0xf) as u8,
                elem: elem_from_u32(a >> 12),
                post: post_from_u32(a >> 16),
                rt,
                rn,
            },
            1 => Self::SingleLane {
                load: (a >> 3) & 1 != 0,
                selem: ((a >> 4) & 0xf) as u8,
                index: ((a >> 8) & 0xf) as u8,
                elem: elem_from_u32(a >> 12),
                post: post_from_u32(a >> 16),
                rt,
                rn,
            },
            2 => Self::ScalarBh {
                load: (a >> 3) & 1 != 0,
                size: ((a >> 4) & 0xf) as u8,
                mode: ((a >> 8) & 0xf) as u8,
                offset: ((a >> 16) as u16) as i16,
                rt,
                rn,
            },
            _ => Self::SingleReplicate {
                q: (a >> 2) & 1 != 0,
                selem: ((a >> 4) & 0xf) as u8,
                elem: elem_from_u32(a >> 12),
                post: post_from_u32(a >> 16),
                rt,
                rn,
            },
        }
    }
}

#[inline]
fn f16_to_f32_bits(h: u16) -> u32 {
    let sign = u32::from((h >> 15) & 1) << 31;
    let exp = i32::from((h >> 10) & 0x1f);
    let frac = u32::from(h & 0x3ff);
    if exp == 0 {
        if frac == 0 {
            return sign;
        }
        let mut f = frac;
        let mut e = 127 - 14;
        while (f & 0x400) == 0 {
            f <<= 1;
            e -= 1;
        }
        sign | ((e as u32) << 23) | ((f & 0x3ff) << 13)
    } else if exp == 31 {
        if frac == 0 {
            sign | 0x7f80_0000
        } else {
            sign | 0x7fc0_0000 | (frac << 13)
        }
    } else {
        sign | (((exp - 15 + 127) as u32) << 23) | (frac << 13)
    }
}

#[inline]
fn f32_to_f16_bits(s: u32) -> u16 {
    let sign = ((s >> 16) & 0x8000) as u16;
    let exp = ((s >> 23) & 0xff) as i32;
    let frac = s & 0x7f_ffff;
    if exp == 255 {
        return if frac == 0 {
            sign | 0x7c00
        } else {
            sign | 0x7e00 | ((frac >> 13) as u16 & 0x1ff)
        };
    }
    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7c00;
    }
    if unbiased >= -14 {
        let exp16 = (unbiased + 15) as u16;
        let q = (frac >> 13) as u16;
        let rem = frac & 0x1fff;
        let round_up = rem > 0x1000 || (rem == 0x1000 && (q & 1) != 0);
        sign | ((exp16 << 10) + q + u16::from(round_up))
    } else if unbiased >= -25 {
        let mant24 = frac | 0x80_0000;
        let shift = ((-14 - unbiased) + 13) as u32;
        let q = if shift >= 24 {
            0u16
        } else {
            (mant24 >> shift) as u16
        };
        let half = 1u32 << (shift - 1);
        let rem = mant24 & ((1u32 << shift) - 1);
        let round_up = rem > half || (rem == half && (q & 1) != 0);
        sign | (q + u16::from(round_up))
    } else {
        sign
    }
}

#[inline]
fn f64_to_f16_bits(d: u64) -> u16 {
    let sign = ((d >> 48) & 0x8000) as u16;
    let exp = ((d >> 52) & 0x7ff) as i32;
    let frac = d & 0x000f_ffff_ffff_ffff;
    if exp == 2047 {
        return if frac == 0 {
            sign | 0x7c00
        } else {
            sign | 0x7e00 | ((frac >> 42) as u16 & 0x1ff)
        };
    }
    let mut f32_bits = (f64::from_bits(d) as f32).to_bits();
    let back = (f32::from_bits(f32_bits) as f64).to_bits();
    if back != d && (f32_bits & 0x7f80_0000) != 0x7f80_0000 && (f32_bits & 1) == 0 {
        let abs_d = d & 0x7fff_ffff_ffff_ffff;
        let abs_back = back & 0x7fff_ffff_ffff_ffff;
        if abs_back > abs_d && f32_bits & 0x7fff_ffff != 0 {
            f32_bits -= 1;
        }
        f32_bits |= 1;
    }
    f32_to_f16_bits(f32_bits)
}

fn eval_fp_minmax_nm(a_bits: u64, b_bits: u64, double: bool, is_min: bool) -> u64 {
    if double {
        let qbit = 1u64 << 51;
        let a = f64::from_bits(a_bits);
        let b = f64::from_bits(b_bits);
        let a_snan = a.is_nan() && (a_bits & qbit) == 0;
        let b_snan = b.is_nan() && (b_bits & qbit) == 0;
        if a_snan {
            a_bits | qbit
        } else if b_snan {
            b_bits | qbit
        } else if a.is_nan() && b.is_nan() {
            a_bits | qbit
        } else if a.is_nan() {
            b_bits
        } else if b.is_nan() {
            a_bits
        } else if is_min {
            eval_fp_aux(a_bits, b_bits, true, 1)
        } else {
            eval_fp_aux(a_bits, b_bits, true, 0)
        }
    } else {
        let qbit = 1u32 << 22;
        let ab = a_bits as u32;
        let bb = b_bits as u32;
        let a = f32::from_bits(ab);
        let b = f32::from_bits(bb);
        let a_snan = a.is_nan() && (ab & qbit) == 0;
        let b_snan = b.is_nan() && (bb & qbit) == 0;
        let out = if a_snan {
            ab | qbit
        } else if b_snan {
            bb | qbit
        } else if a.is_nan() && b.is_nan() {
            ab | qbit
        } else if a.is_nan() {
            bb
        } else if b.is_nan() {
            ab
        } else if is_min {
            eval_fp_aux(a_bits, b_bits, false, 1) as u32
        } else {
            eval_fp_aux(a_bits, b_bits, false, 0) as u32
        };
        u64::from(out)
    }
}

fn exec_ext_simd_fp(op: ExtSimdFpOp, fp_regs: &mut [[u64; 2]; 32], nzcv: &mut Nzcv) {
    match op {
        ExtSimdFpOp::Sra {
            q,
            elem,
            unsigned,
            shift,
            rd,
            rn,
        } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[0..8].copy_from_slice(&fp_regs[ni][0].to_le_bytes());
            src[8..16].copy_from_slice(&fp_regs[ni][1].to_le_bytes());
            dst[0..8].copy_from_slice(&fp_regs[di][0].to_le_bytes());
            dst[8..16].copy_from_slice(&fp_regs[di][1].to_le_bytes());
            let total = if q { 16usize } else { 8usize };
            match elem {
                VecElemSize::B8 => {
                    for i in 0..total {
                        let add = if unsigned {
                            if shift >= 8 { 0 } else { src[i] >> shift }
                        } else if shift >= 8 {
                            ((src[i] as i8) >> 7) as u8
                        } else {
                            ((src[i] as i8) >> shift) as u8
                        };
                        dst[i] = dst[i].wrapping_add(add);
                    }
                }
                VecElemSize::H16 => {
                    for i in (0..total).step_by(2) {
                        let v = u16::from_le_bytes([src[i], src[i + 1]]);
                        let acc = u16::from_le_bytes([dst[i], dst[i + 1]]);
                        let add = if unsigned {
                            if shift >= 16 { 0 } else { v >> shift }
                        } else if shift >= 16 {
                            ((v as i16) >> 15) as u16
                        } else {
                            ((v as i16) >> shift) as u16
                        };
                        dst[i..i + 2].copy_from_slice(&acc.wrapping_add(add).to_le_bytes());
                    }
                }
                VecElemSize::S32 => {
                    for i in (0..total).step_by(4) {
                        let v = u32::from_le_bytes(src[i..i + 4].try_into().unwrap());
                        let acc = u32::from_le_bytes(dst[i..i + 4].try_into().unwrap());
                        let add = if unsigned {
                            if shift >= 32 { 0 } else { v >> shift }
                        } else if shift >= 32 {
                            ((v as i32) >> 31) as u32
                        } else {
                            ((v as i32) >> shift) as u32
                        };
                        dst[i..i + 4].copy_from_slice(&acc.wrapping_add(add).to_le_bytes());
                    }
                }
                VecElemSize::D64 => {
                    for i in (0..total).step_by(8) {
                        let v = u64::from_le_bytes(src[i..i + 8].try_into().unwrap());
                        let acc = u64::from_le_bytes(dst[i..i + 8].try_into().unwrap());
                        let add = if unsigned {
                            if shift >= 64 { 0 } else { v >> shift }
                        } else if shift >= 64 {
                            ((v as i64) >> 63) as u64
                        } else {
                            ((v as i64) >> shift) as u64
                        };
                        dst[i..i + 8].copy_from_slice(&acc.wrapping_add(add).to_le_bytes());
                    }
                }
            }
            fp_regs[di][0] = u64::from_le_bytes(dst[0..8].try_into().unwrap());
            fp_regs[di][1] = if q {
                u64::from_le_bytes(dst[8..16].try_into().unwrap())
            } else {
                0
            };
        }
        ExtSimdFpOp::Shll {
            q,
            elem,
            unsigned,
            shift,
            rd,
            rn,
        } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let half64 = if q { fp_regs[ni][1] } else { fp_regs[ni][0] };
            let src = half64.to_le_bytes();
            let mut out = [0u8; 16];
            match elem {
                VecElemSize::B8 => {
                    for i in 0..8 {
                        let w = if unsigned {
                            u16::from(src[i]) << shift
                        } else {
                            ((src[i] as i8 as i16) << shift) as u16
                        };
                        out[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
                    }
                }
                VecElemSize::H16 => {
                    for i in 0..4 {
                        let h = u16::from_le_bytes([src[i * 2], src[i * 2 + 1]]);
                        let w = if unsigned {
                            u32::from(h) << shift
                        } else {
                            ((h as i16 as i32) << shift) as u32
                        };
                        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                    }
                }
                VecElemSize::S32 => {
                    for i in 0..2 {
                        let s = u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap());
                        let w = if unsigned {
                            u64::from(s) << shift
                        } else {
                            ((s as i32 as i64) << shift) as u64
                        };
                        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
                    }
                }
                VecElemSize::D64 => unreachable!(),
            }
            fp_regs[di][0] = u64::from_le_bytes(out[0..8].try_into().unwrap());
            fp_regs[di][1] = u64::from_le_bytes(out[8..16].try_into().unwrap());
        }
        ExtSimdFpOp::Xtn { q, elem, rd, rn } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let mut src = [0u8; 16];
            src[0..8].copy_from_slice(&fp_regs[ni][0].to_le_bytes());
            src[8..16].copy_from_slice(&fp_regs[ni][1].to_le_bytes());
            let mut half_out = [0u8; 8];
            match elem {
                VecElemSize::B8 => {
                    for i in 0..8 {
                        half_out[i] = src[i * 2];
                    }
                }
                VecElemSize::H16 => {
                    for i in 0..4 {
                        half_out[i * 2..i * 2 + 2].copy_from_slice(&src[i * 4..i * 4 + 2]);
                    }
                }
                VecElemSize::S32 => {
                    half_out[0..4].copy_from_slice(&src[0..4]);
                    half_out[4..8].copy_from_slice(&src[8..12]);
                }
                VecElemSize::D64 => unreachable!(),
            }
            let packed = u64::from_le_bytes(half_out);
            if q {
                fp_regs[di][1] = packed;
            } else {
                fp_regs[di][0] = packed;
                fp_regs[di][1] = 0;
            }
        }
        ExtSimdFpOp::Fcvtn { q, half, rd, rn } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let mut src = [0u8; 16];
            src[0..8].copy_from_slice(&fp_regs[ni][0].to_le_bytes());
            src[8..16].copy_from_slice(&fp_regs[ni][1].to_le_bytes());
            let mut half_out = [0u8; 8];
            if half {
                for i in 0..4 {
                    let s = u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap());
                    half_out[i * 2..i * 2 + 2].copy_from_slice(&f32_to_f16_bits(s).to_le_bytes());
                }
            } else {
                for i in 0..2 {
                    let d = u64::from_le_bytes(src[i * 8..i * 8 + 8].try_into().unwrap());
                    let s = (f64::from_bits(d) as f32).to_bits();
                    half_out[i * 4..i * 4 + 4].copy_from_slice(&s.to_le_bytes());
                }
            }
            let packed = u64::from_le_bytes(half_out);
            if q {
                fp_regs[di][1] = packed;
            } else {
                fp_regs[di][0] = packed;
                fp_regs[di][1] = 0;
            }
        }
        ExtSimdFpOp::Fcvtl { q, half, rd, rn } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let src = if q { fp_regs[ni][1] } else { fp_regs[ni][0] }.to_le_bytes();
            let mut out = [0u8; 16];
            if half {
                for i in 0..4 {
                    let h = u16::from_le_bytes([src[i * 2], src[i * 2 + 1]]);
                    out[i * 4..i * 4 + 4].copy_from_slice(&f16_to_f32_bits(h).to_le_bytes());
                }
            } else {
                for i in 0..2 {
                    let s = u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap());
                    let d = (f32::from_bits(s) as f64).to_bits();
                    out[i * 8..i * 8 + 8].copy_from_slice(&d.to_le_bytes());
                }
            }
            fp_regs[di][0] = u64::from_le_bytes(out[0..8].try_into().unwrap());
            fp_regs[di][1] = u64::from_le_bytes(out[8..16].try_into().unwrap());
        }
        ExtSimdFpOp::ScalarDupElem {
            elem,
            index,
            rd,
            rn,
        } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let mut src = [0u8; 16];
            src[0..8].copy_from_slice(&fp_regs[ni][0].to_le_bytes());
            src[8..16].copy_from_slice(&fp_regs[ni][1].to_le_bytes());
            let idx = usize::from(index);
            let val = match elem {
                VecElemSize::B8 => u64::from(src[idx & 15]),
                VecElemSize::H16 => {
                    let o = (idx & 7) * 2;
                    u64::from(u16::from_le_bytes([src[o], src[o + 1]]))
                }
                VecElemSize::S32 => {
                    let o = (idx & 3) * 4;
                    u64::from(u32::from_le_bytes(src[o..o + 4].try_into().unwrap()))
                }
                VecElemSize::D64 => {
                    let o = (idx & 1) * 8;
                    u64::from_le_bytes(src[o..o + 8].try_into().unwrap())
                }
            };
            fp_regs[di] = [val, 0];
        }
        ExtSimdFpOp::FpByElem {
            scalar,
            q,
            double,
            kind,
            index,
            rd,
            rn,
            rm,
        } => {
            let ni = usize::from(rn & 31);
            let mi = usize::from(rm & 31);
            let di = usize::from(rd & 31);
            let mut m_bytes = [0u8; 16];
            m_bytes[0..8].copy_from_slice(&fp_regs[mi][0].to_le_bytes());
            m_bytes[8..16].copy_from_slice(&fp_regs[mi][1].to_le_bytes());
            if double {
                let b_bits = fp_regs[mi][usize::from(index & 1)];
                let lanes = if scalar { 1usize } else { 2usize };
                let mut res = [0u64; 2];
                for lane in 0..lanes {
                    let a_bits = fp_regs[ni][lane];
                    res[lane] = match kind {
                        0 => (f64::from_bits(a_bits) * f64::from_bits(b_bits)).to_bits(),
                        1 => eval_fp_fma(a_bits, b_bits, fp_regs[di][lane], true, false, false),
                        _ => eval_fp_fma(a_bits, b_bits, fp_regs[di][lane], true, true, false),
                    };
                }
                fp_regs[di] = [res[0], if scalar { 0 } else { res[1] }];
            } else {
                let o = usize::from(index & 3) * 4;
                let b_bits = u64::from(u32::from_le_bytes(m_bytes[o..o + 4].try_into().unwrap()));
                let lanes = if scalar {
                    1usize
                } else if q {
                    4usize
                } else {
                    2usize
                };
                let mut n_bytes = [0u8; 16];
                let mut d_bytes = [0u8; 16];
                n_bytes[0..8].copy_from_slice(&fp_regs[ni][0].to_le_bytes());
                n_bytes[8..16].copy_from_slice(&fp_regs[ni][1].to_le_bytes());
                d_bytes[0..8].copy_from_slice(&fp_regs[di][0].to_le_bytes());
                d_bytes[8..16].copy_from_slice(&fp_regs[di][1].to_le_bytes());
                let mut out = [0u8; 16];
                for lane in 0..lanes {
                    let lo = lane * 4;
                    let a_bits =
                        u64::from(u32::from_le_bytes(n_bytes[lo..lo + 4].try_into().unwrap()));
                    let c_bits =
                        u64::from(u32::from_le_bytes(d_bytes[lo..lo + 4].try_into().unwrap()));
                    let r = match kind {
                        0 => (f32::from_bits(a_bits as u32) * f32::from_bits(b_bits as u32))
                            .to_bits(),
                        1 => eval_fp_fma(a_bits, b_bits, c_bits, false, false, false) as u32,
                        _ => eval_fp_fma(a_bits, b_bits, c_bits, false, true, false) as u32,
                    };
                    out[lo..lo + 4].copy_from_slice(&r.to_le_bytes());
                }
                fp_regs[di][0] = u64::from_le_bytes(out[0..8].try_into().unwrap());
                fp_regs[di][1] = if !scalar && q {
                    u64::from_le_bytes(out[8..16].try_into().unwrap())
                } else {
                    0
                };
            }
        }
        ExtSimdFpOp::ScalarFp1 { kind, rd, rn } => {
            let ni = usize::from(rn & 31);
            let di = usize::from(rd & 31);
            let v = fp_regs[ni][0];
            let res = match kind {
                0 => u64::from(f32::from_bits(v as u32).round().to_bits()),
                1 => f64::from_bits(v).round().to_bits(),
                2 => u64::from(f32::from_bits(v as u32).round_ties_even().to_bits()),
                3 => f64::from_bits(v).round_ties_even().to_bits(),
                4 => u64::from(f32_to_f16_bits(v as u32)),
                5 => u64::from(f64_to_f16_bits(v)),
                6 => u64::from(f16_to_f32_bits(v as u16)),
                _ => (f32::from_bits(f16_to_f32_bits(v as u16)) as f64).to_bits(),
            };
            fp_regs[di] = [res, 0];
        }
        ExtSimdFpOp::ScalarFp2 {
            double,
            kind,
            rd,
            rn,
            rm,
        } => {
            let ni = usize::from(rn & 31);
            let mi = usize::from(rm & 31);
            let di = usize::from(rd & 31);
            let a = fp_regs[ni][0];
            let b = fp_regs[mi][0];
            let res = match kind {
                0 => eval_fp_minmax_nm(a, b, double, false),
                1 => eval_fp_minmax_nm(a, b, double, true),
                _ => {
                    if double {
                        (-(f64::from_bits(a) * f64::from_bits(b))).to_bits()
                    } else {
                        u64::from(
                            (-(f32::from_bits(a as u32) * f32::from_bits(b as u32))).to_bits(),
                        )
                    }
                }
            };
            fp_regs[di] = [res, 0];
        }
        ExtSimdFpOp::FpCCmp {
            double,
            cond,
            nzcv_imm,
            rn,
            rm,
        } => {
            if cond_holds(cond, *nzcv) {
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                *nzcv = eval_fp_cmp(fp_regs[ni][0], fp_regs[mi][0], double);
            } else {
                *nzcv = Nzcv {
                    n: nzcv_imm & 8 != 0,
                    z: nzcv_imm & 4 != 0,
                    c: nzcv_imm & 2 != 0,
                    v: nzcv_imm & 1 != 0,
                };
            }
        }
    }
}

fn exec_ext_simd_mem(
    op: ExtSimdMemOp,
    regs: &mut [u64; 31],
    sp: &mut u64,
    fp_regs: &mut [[u64; 2]; 32],
    excl_valid: &mut bool,
    mem: &mut GuestMemory,
) -> Result<(), MemError> {
    let read_base = |r: u8, regs: &[u64; 31], sp: u64| -> u64 {
        if (r & 31) == 31 {
            sp
        } else {
            regs[usize::from(r & 31)]
        }
    };
    let write_base = |r: u8, val: u64, regs: &mut [u64; 31], sp: &mut u64| {
        if (r & 31) == 31 {
            *sp = val;
        } else {
            regs[usize::from(r & 31)] = val;
        }
    };
    match op {
        ExtSimdMemOp::MultiStruct {
            q,
            load,
            rpt,
            selem,
            elem,
            rt,
            rn,
            post,
        } => {
            let datasize = if q { 16usize } else { 8usize };
            let eb = match elem {
                VecElemSize::B8 => 1usize,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let elements = datasize / eb;
            let rpt_u = usize::from(rpt);
            let selem_u = usize::from(selem);
            let total_bytes = rpt_u * selem_u * datasize;
            let addr = read_base(rn, regs, *sp);
            let mut mem_buf = [0u8; 64];
            if load {
                mem.read(addr, &mut mem_buf[..total_bytes])?;
                if selem_u == 1 {
                    for r in 0..rpt_u {
                        let ri = (usize::from(rt) + r) & 31;
                        let base = r * datasize;
                        fp_regs[ri][0] =
                            u64::from_le_bytes(mem_buf[base..base + 8].try_into().unwrap());
                        fp_regs[ri][1] = if q {
                            u64::from_le_bytes(mem_buf[base + 8..base + 16].try_into().unwrap())
                        } else {
                            0
                        };
                    }
                } else {
                    let mut reg_bufs = [[0u8; 16]; 4];
                    for e in 0..elements {
                        for s in 0..selem_u {
                            let off = (e * selem_u + s) * eb;
                            reg_bufs[s][e * eb..(e + 1) * eb]
                                .copy_from_slice(&mem_buf[off..off + eb]);
                        }
                    }
                    for (s, rb) in reg_bufs.iter().enumerate().take(selem_u) {
                        let ri = (usize::from(rt) + s) & 31;
                        fp_regs[ri][0] = u64::from_le_bytes(rb[0..8].try_into().unwrap());
                        fp_regs[ri][1] = if q {
                            u64::from_le_bytes(rb[8..16].try_into().unwrap())
                        } else {
                            0
                        };
                    }
                }
            } else {
                if selem_u == 1 {
                    for r in 0..rpt_u {
                        let ri = (usize::from(rt) + r) & 31;
                        let base = r * datasize;
                        mem_buf[base..base + 8].copy_from_slice(&fp_regs[ri][0].to_le_bytes());
                        if q {
                            mem_buf[base + 8..base + 16]
                                .copy_from_slice(&fp_regs[ri][1].to_le_bytes());
                        }
                    }
                } else {
                    let mut reg_bufs = [[0u8; 16]; 4];
                    for (s, rb) in reg_bufs.iter_mut().enumerate().take(selem_u) {
                        let ri = (usize::from(rt) + s) & 31;
                        rb[0..8].copy_from_slice(&fp_regs[ri][0].to_le_bytes());
                        rb[8..16].copy_from_slice(&fp_regs[ri][1].to_le_bytes());
                    }
                    for e in 0..elements {
                        for (s, rb) in reg_bufs.iter().enumerate().take(selem_u) {
                            let off = (e * selem_u + s) * eb;
                            mem_buf[off..off + eb].copy_from_slice(&rb[e * eb..(e + 1) * eb]);
                        }
                    }
                }
                mem.write(addr, &mem_buf[..total_bytes])?;
                *excl_valid = false;
            }
            match post {
                VecPostIndex::None => {}
                VecPostIndex::Imm => {
                    write_base(rn, addr.wrapping_add(total_bytes as u64), regs, sp)
                }
                VecPostIndex::Reg(rm) => {
                    let inc = if (rm & 31) == 31 {
                        0
                    } else {
                        regs[usize::from(rm & 31)]
                    };
                    write_base(rn, addr.wrapping_add(inc), regs, sp);
                }
            }
            Ok(())
        }
        ExtSimdMemOp::SingleLane {
            load,
            selem,
            elem,
            index,
            rt,
            rn,
            post,
        } => {
            let eb = match elem {
                VecElemSize::B8 => 1usize,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let selem_u = usize::from(selem);
            let total_bytes = selem_u * eb;
            let lane_off = usize::from(index) * eb;
            let addr = read_base(rn, regs, *sp);
            let mut mem_buf = [0u8; 32];
            if load {
                mem.read(addr, &mut mem_buf[..total_bytes])?;
                for s in 0..selem_u {
                    let ri = (usize::from(rt) + s) & 31;
                    let mut rb = [0u8; 16];
                    rb[0..8].copy_from_slice(&fp_regs[ri][0].to_le_bytes());
                    rb[8..16].copy_from_slice(&fp_regs[ri][1].to_le_bytes());
                    rb[lane_off..lane_off + eb].copy_from_slice(&mem_buf[s * eb..(s + 1) * eb]);
                    fp_regs[ri][0] = u64::from_le_bytes(rb[0..8].try_into().unwrap());
                    fp_regs[ri][1] = u64::from_le_bytes(rb[8..16].try_into().unwrap());
                }
            } else {
                for s in 0..selem_u {
                    let ri = (usize::from(rt) + s) & 31;
                    let mut rb = [0u8; 16];
                    rb[0..8].copy_from_slice(&fp_regs[ri][0].to_le_bytes());
                    rb[8..16].copy_from_slice(&fp_regs[ri][1].to_le_bytes());
                    mem_buf[s * eb..(s + 1) * eb].copy_from_slice(&rb[lane_off..lane_off + eb]);
                }
                mem.write(addr, &mem_buf[..total_bytes])?;
                *excl_valid = false;
            }
            match post {
                VecPostIndex::None => {}
                VecPostIndex::Imm => {
                    write_base(rn, addr.wrapping_add(total_bytes as u64), regs, sp)
                }
                VecPostIndex::Reg(rm) => {
                    let inc = if (rm & 31) == 31 {
                        0
                    } else {
                        regs[usize::from(rm & 31)]
                    };
                    write_base(rn, addr.wrapping_add(inc), regs, sp);
                }
            }
            Ok(())
        }
        ExtSimdMemOp::ScalarBh {
            size,
            load,
            mode,
            offset,
            rt,
            rn,
        } => {
            let base = read_base(rn, regs, *sp);
            let wb_addr = base.wrapping_add(offset as i64 as u64);
            let addr = if mode == 1 { base } else { wb_addr };
            let sz = usize::from(size);
            let ri = usize::from(rt & 31);
            if load {
                let mut buf = [0u8; 2];
                mem.read(addr, &mut buf[..sz])?;
                let val = if sz == 1 {
                    u64::from(buf[0])
                } else {
                    u64::from(u16::from_le_bytes(buf))
                };
                fp_regs[ri] = [val, 0];
            } else {
                let bytes = fp_regs[ri][0].to_le_bytes();
                mem.write(addr, &bytes[..sz])?;
                *excl_valid = false;
            }
            if mode == 1 || mode == 2 {
                write_base(rn, wb_addr, regs, sp);
            }
            Ok(())
        }
        ExtSimdMemOp::SingleReplicate {
            q,
            selem,
            elem,
            rt,
            rn,
            post,
        } => {
            let eb = match elem {
                VecElemSize::B8 => 1usize,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let selem_u = usize::from(selem);
            let total_bytes = selem_u * eb;
            let addr = read_base(rn, regs, *sp);
            let mut mem_buf = [0u8; 32];
            mem.read(addr, &mut mem_buf[..total_bytes])?;
            for s in 0..selem_u {
                let ri = (usize::from(rt) + s) & 31;
                let mut lane64 = [0u8; 8];
                for chunk in lane64.chunks_exact_mut(eb) {
                    chunk.copy_from_slice(&mem_buf[s * eb..(s + 1) * eb]);
                }
                let v64 = u64::from_le_bytes(lane64);
                fp_regs[ri] = [v64, if q { v64 } else { 0 }];
            }
            match post {
                VecPostIndex::None => {}
                VecPostIndex::Imm => {
                    write_base(rn, addr.wrapping_add(total_bytes as u64), regs, sp)
                }
                VecPostIndex::Reg(rm) => {
                    let inc = if (rm & 31) == 31 {
                        0
                    } else {
                        regs[usize::from(rm & 31)]
                    };
                    write_base(rn, addr.wrapping_add(inc), regs, sp);
                }
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbtStop {
    Returned(DbtReport),
    Trap {
        imm: u16,
        pc: u64,
        report: DbtReport,
    },
}

#[inline]
fn width_from_bit(bit: bool) -> Width {
    if bit { Width::X64 } else { Width::W32 }
}

#[inline]
fn width_mask(w: Width) -> u64 {
    match w {
        Width::W32 => u32::MAX as u64,
        Width::X64 => u64::MAX,
    }
}

#[inline]
pub fn cond_holds(cond: u8, nzcv: Nzcv) -> bool {
    match cond & 0xf {
        0 => nzcv.z,
        1 => !nzcv.z,
        2 => nzcv.c,
        3 => !nzcv.c,
        4 => nzcv.n,
        5 => !nzcv.n,
        6 => nzcv.v,
        7 => !nzcv.v,
        8 => nzcv.c && !nzcv.z,
        9 => !nzcv.c || nzcv.z,
        10 => nzcv.n == nzcv.v,
        11 => nzcv.n != nzcv.v,
        12 => !nzcv.z && (nzcv.n == nzcv.v),
        13 => nzcv.z || (nzcv.n != nzcv.v),
        _ => true,
    }
}

#[inline]
fn apply_shift(width: Width, value: u64, shift: ShiftKind, amount: u8) -> u64 {
    let m = width_mask(width);
    let v = value & m;
    match (width, shift) {
        (_, ShiftKind::Lsl) => v.wrapping_shl(u32::from(amount)) & m,
        (_, ShiftKind::Lsr) => v.wrapping_shr(u32::from(amount)),
        (Width::W32, ShiftKind::Asr) => {
            ((v as u32 as i32).wrapping_shr(u32::from(amount))) as u32 as u64
        }
        (Width::X64, ShiftKind::Asr) => ((v as i64).wrapping_shr(u32::from(amount))) as u64,
        (Width::W32, ShiftKind::Ror) => u64::from((v as u32).rotate_right(u32::from(amount))),
        (Width::X64, ShiftKind::Ror) => v.rotate_right(u32::from(amount)),
    }
}

#[inline]
fn eval_bitfield_move(width: Width, src: u64, immr: u8, imms: u8, signed: bool) -> u64 {
    let bits = if width == Width::X64 { 64u32 } else { 32u32 };
    let r = u32::from(immr);
    let s = u32::from(imms);
    let v = src & width_mask(width);
    if s >= r {
        let left = bits - 1 - s;
        let right = left + r;
        match (width, signed) {
            (Width::W32, false) => u64::from(((v as u32) << left) >> right),
            (Width::W32, true) => (((v as u32) << left) as i32 >> right) as u32 as u64,
            (Width::X64, false) => (v << left) >> right,
            (Width::X64, true) => ((v << left) as i64 >> right) as u64,
        }
    } else {
        let low = bits - 1 - s;
        let dst_shift = bits - r;
        match (width, signed) {
            (Width::W32, false) => u64::from((((v as u32) << low) >> low) << dst_shift),
            (Width::W32, true) => ((((v as u32) << low) as i32 >> low) << dst_shift) as u32 as u64,
            (Width::X64, false) => ((v << low) >> low) << dst_shift,
            (Width::X64, true) => (((v << low) as i64 >> low) << dst_shift) as u64,
        }
    }
}

#[inline]
fn eval_bitfield_insert(width: Width, dst: u64, src: u64, immr: u8, imms: u8) -> u64 {
    let bits = if width == Width::X64 { 64u32 } else { 32u32 };
    let wmask_all = width_mask(width);
    let d = dst & wmask_all;
    let v = src & wmask_all;
    let r = u32::from(immr);
    let s = u32::from(imms);
    if s >= r {
        let w = s - r + 1;
        let fmask = if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
        (d & !fmask) | ((v >> r) & fmask)
    } else {
        let w = s + 1;
        let lsb = bits - r;
        let smask = (1u64 << w) - 1;
        let dmask = smask << lsb;
        (d & !dmask) | ((v & smask) << lsb)
    }
}

#[inline]
fn expand_fp_imm(double: bool, imm8: u8) -> u64 {
    let sign = u64::from((imm8 >> 7) & 1);
    let b = (imm8 >> 6) & 1;
    let cd = u64::from((imm8 >> 4) & 3);
    let efgh = u64::from(imm8 & 0x0f);
    if double {
        let exp = (u64::from(b ^ 1) << 10) | (if b != 0 { 0xffu64 } else { 0 } << 2) | cd;
        (sign << 63) | (exp << 52) | (efgh << 48)
    } else {
        let exp = (u64::from(b ^ 1) << 7) | (if b != 0 { 0x1fu64 } else { 0 } << 2) | cd;
        (sign << 31) | (exp << 23) | (efgh << 19)
    }
}

#[inline]
fn eval_fp_cvt(bits: u64, int_w64: bool, double: bool, kind: FpCvtKind) -> u64 {
    match (kind, int_w64, double) {
        (FpCvtKind::Scvtf, false, false) => u64::from((bits as u32 as i32 as f32).to_bits()),
        (FpCvtKind::Scvtf, false, true) => (bits as u32 as i32 as f64).to_bits(),
        (FpCvtKind::Scvtf, true, false) => u64::from((bits as i64 as f32).to_bits()),
        (FpCvtKind::Scvtf, true, true) => (bits as i64 as f64).to_bits(),
        (FpCvtKind::Ucvtf, false, false) => u64::from((bits as u32 as f32).to_bits()),
        (FpCvtKind::Ucvtf, false, true) => (bits as u32 as f64).to_bits(),
        (FpCvtKind::Ucvtf, true, false) => u64::from((bits as f32).to_bits()),
        (FpCvtKind::Ucvtf, true, true) => (bits as f64).to_bits(),
        (FpCvtKind::Fcvtzs, false, false) => (f32::from_bits(bits as u32) as i32) as u32 as u64,
        (FpCvtKind::Fcvtzs, false, true) => (f64::from_bits(bits) as i32) as u32 as u64,
        (FpCvtKind::Fcvtzs, true, false) => (f32::from_bits(bits as u32) as i64) as u64,
        (FpCvtKind::Fcvtzs, true, true) => (f64::from_bits(bits) as i64) as u64,
        (FpCvtKind::Fcvtzu, false, false) => u64::from(f32::from_bits(bits as u32) as u32),
        (FpCvtKind::Fcvtzu, false, true) => u64::from(f64::from_bits(bits) as u32),
        (FpCvtKind::Fcvtzu, true, false) => f32::from_bits(bits as u32) as u64,
        (FpCvtKind::Fcvtzu, true, true) => f64::from_bits(bits) as u64,
    }
}

#[inline]
fn eval_vec_shift_lane(val: u64, shift_byte: i8, width_bits: u32, unsigned: bool) -> u64 {
    let mask = if width_bits == 64 {
        u64::MAX
    } else {
        (1u64 << width_bits) - 1
    };
    let v = val & mask;
    if shift_byte >= 0 {
        let s = shift_byte as u32;
        if s >= width_bits { 0 } else { (v << s) & mask }
    } else {
        let s = shift_byte.unsigned_abs() as u32;
        if unsigned {
            if s >= width_bits { 0 } else { v >> s }
        } else {
            let sign_shift = 64 - width_bits;
            let sv = ((v << sign_shift) as i64) >> sign_shift;
            ((sv >> s.min(63)) as u64) & mask
        }
    }
}

#[inline]
fn eval_fp_cvt_round(bits: u64, int_w64: bool, double: bool, unsigned: bool, rmode: u8) -> u64 {
    let rounded = if double {
        let x = f64::from_bits(bits);
        match rmode & 3 {
            0 => x.round_ties_even(),
            1 => x.ceil(),
            2 => x.floor(),
            _ => x.round(),
        }
        .to_bits()
    } else {
        let x = f32::from_bits(bits as u32);
        u64::from(
            match rmode & 3 {
                0 => x.round_ties_even(),
                1 => x.ceil(),
                2 => x.floor(),
                _ => x.round(),
            }
            .to_bits(),
        )
    };
    eval_fp_cvt(
        rounded,
        int_w64,
        double,
        if unsigned {
            FpCvtKind::Fcvtzu
        } else {
            FpCvtKind::Fcvtzs
        },
    )
}

#[inline]
fn eval_fp_aux(a_bits: u64, b_bits: u64, double: bool, op_id: u32) -> u64 {
    if double {
        let a = f64::from_bits(a_bits);
        let b = f64::from_bits(b_bits);
        match op_id {
            0 => {
                // FMAX (IEEE NaN propagation + +0.0 > -0.0 per ARMv8)
                if a.is_nan() {
                    a_bits | (1u64 << 51)
                } else if b.is_nan() {
                    b_bits | (1u64 << 51)
                } else if a == 0.0 && b == 0.0 {
                    if a_bits == 0 || b_bits == 0 {
                        0
                    } else {
                        0x8000_0000_0000_0000
                    }
                } else if a > b {
                    a_bits
                } else {
                    b_bits
                }
            }
            1 => {
                // FMIN (IEEE NaN propagation + -0.0 < +0.0 per ARMv8)
                if a.is_nan() {
                    a_bits | (1u64 << 51)
                } else if b.is_nan() {
                    b_bits | (1u64 << 51)
                } else if a == 0.0 && b == 0.0 {
                    if a_bits != 0 || b_bits != 0 {
                        0x8000_0000_0000_0000
                    } else {
                        0
                    }
                } else if a < b {
                    a_bits
                } else {
                    b_bits
                }
            }
            2 => a.round_ties_even().to_bits(),
            3 => a.ceil().to_bits(),
            4 => a.floor().to_bits(),
            _ => a.trunc().to_bits(),
        }
    } else {
        let ab = a_bits as u32;
        let bb = b_bits as u32;
        let a = f32::from_bits(ab);
        let b = f32::from_bits(bb);
        let out = match op_id {
            0 => {
                if a.is_nan() {
                    ab | (1u32 << 22)
                } else if b.is_nan() {
                    bb | (1u32 << 22)
                } else if a == 0.0 && b == 0.0 {
                    if ab == 0 || bb == 0 { 0 } else { 0x8000_0000 }
                } else if a > b {
                    ab
                } else {
                    bb
                }
            }
            1 => {
                if a.is_nan() {
                    ab | (1u32 << 22)
                } else if b.is_nan() {
                    bb | (1u32 << 22)
                } else if a == 0.0 && b == 0.0 {
                    if ab != 0 || bb != 0 { 0x8000_0000 } else { 0 }
                } else if a < b {
                    ab
                } else {
                    bb
                }
            }
            2 => a.round_ties_even().to_bits(),
            3 => a.ceil().to_bits(),
            4 => a.floor().to_bits(),
            _ => a.trunc().to_bits(),
        };
        u64::from(out)
    }
}

#[inline]
fn eval_fp_fma(
    a_bits: u64,
    b_bits: u64,
    c_bits: u64,
    double: bool,
    neg_prod: bool,
    neg_acc: bool,
) -> u64 {
    if double {
        let mut a = f64::from_bits(a_bits);
        let b = f64::from_bits(b_bits);
        let mut c = f64::from_bits(c_bits);
        if neg_prod {
            a = -a;
        }
        if neg_acc {
            c = -c;
        }
        a.mul_add(b, c).to_bits()
    } else {
        let mut a = f32::from_bits(a_bits as u32);
        let b = f32::from_bits(b_bits as u32);
        let mut c = f32::from_bits(c_bits as u32);
        if neg_prod {
            a = -a;
        }
        if neg_acc {
            c = -c;
        }
        u64::from(a.mul_add(b, c).to_bits())
    }
}

#[inline]
fn eval_fp_cmp(a_bits: u64, b_bits: u64, double: bool) -> Nzcv {
    let ord = if double {
        f64::from_bits(a_bits).partial_cmp(&f64::from_bits(b_bits))
    } else {
        f32::from_bits(a_bits as u32).partial_cmp(&f32::from_bits(b_bits as u32))
    };
    match ord {
        None => Nzcv {
            n: false,
            z: false,
            c: true,
            v: true,
        },
        Some(std::cmp::Ordering::Equal) => Nzcv {
            n: false,
            z: true,
            c: true,
            v: false,
        },
        Some(std::cmp::Ordering::Less) => Nzcv {
            n: true,
            z: false,
            c: false,
            v: false,
        },
        Some(std::cmp::Ordering::Greater) => Nzcv {
            n: false,
            z: false,
            c: true,
            v: false,
        },
    }
}

fn decode_bitmasks(n: u32, imms: u32, immr: u32, is_64: bool) -> Option<u64> {
    if !is_64 && n != 0 {
        return None;
    }
    let combined = (n << 6) | (!imms & 0x3f);
    let len = 31i32 - combined.leading_zeros() as i32;
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    if s == levels {
        return None;
    }
    let r = immr & levels;
    let esize = 1u32 << len;
    let welem = if s == 63 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let rotated = if r == 0 {
        welem
    } else if esize == 64 {
        welem.rotate_right(r)
    } else {
        ((welem >> r) | (welem << (esize - r))) & ((1u64 << esize) - 1)
    };
    let mut out = 0u64;
    let mut shift = 0u32;
    let total = if is_64 { 64 } else { 32 };
    while shift < total {
        out |= rotated << shift;
        shift += esize;
    }
    Some(out)
}

pub fn decode_dbt(word: u32) -> Result<DbtOp, DecodeError> {
    decode_dbt_inner(word, false)
}

pub fn decode_dbt_ext(word: u32) -> Result<DbtOp, DecodeError> {
    decode_dbt_inner(word, true)
}

fn decode_dbt_inner(word: u32, extended_isa: bool) -> Result<DbtOp, DecodeError> {
    if let Ok(base) = guest_decode::decode(word) {
        return Ok(DbtOp::Base(base));
    }
    let width = width_from_bit(word & (1 << 31) != 0);
    let rd = (word & 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let rm = ((word >> 16) & 31) as u8;
    let imm16 = ((word >> 5) & 0xffff) as u16;
    let hw = ((word >> 21) & 3) as u8;

    // MOVN (0x1280_0000) / MOVK (0x7280_0000)
    if word & 0x7f80_0000 == 0x1280_0000 {
        if width == Width::W32 && hw >= 2 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::MovN {
            width,
            rd,
            imm16,
            hw,
        });
    }
    if word & 0x7f80_0000 == 0x7280_0000 {
        if width == Width::W32 && hw >= 2 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::MovK {
            width,
            rd,
            imm16,
            hw,
        });
    }

    // ADD/ADDS/SUB/SUBS (shifted register): sf op S 01011 shift(2) 0 Rm imm6 Rn Rd
    if word & 0x1f20_0000 == 0x0b00_0000 {
        let shift_bits = (word >> 22) & 3;
        let amount = ((word >> 10) & 0x3f) as u8;
        let shift = match shift_bits {
            0 => ShiftKind::Lsl,
            1 => ShiftKind::Lsr,
            2 => ShiftKind::Asr,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        if width == Width::W32 && amount >= 32 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::AddSubReg {
            width,
            rd,
            rn,
            rm,
            shift,
            amount,
            sub: word & (1 << 30) != 0,
            set_flags: word & (1 << 29) != 0,
        });
    }

    // Non-flag-setting 64-bit ADD (extended register), UXTW (010) or SXTW (110).
    // This form uses SP for register 31 at Rn/Rd, but WZR at Rm.
    if word & 0xffe0_6000 == 0x8b20_4000 {
        let amount = ((word >> 10) & 7) as u8;
        if amount > 4 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(if word & (1 << 15) != 0 {
            DbtOp::AddSxtwX { rd, rn, rm, amount }
        } else {
            DbtOp::AddUxtwX { rd, rn, rm, amount }
        });
    }

    // General ADD/ADDS/SUB/SUBS (extended register):
    // sf op S 01011 opt(2) 1 Rm(5) option(3) imm3(3) Rn(5) Rd(5)
    if extended_isa && (word & 0x1f20_0000 == 0x0b20_0000) {
        if (word >> 22) & 3 != 0 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        let amount = ((word >> 10) & 7) as u8;
        if amount > 4 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::AddSubExt {
            width,
            rd,
            rn,
            rm,
            option: ((word >> 13) & 7) as u8,
            amount,
            sub: word & (1 << 30) != 0,
            set_flags: word & (1 << 29) != 0,
        });
    }

    // Logical (shifted register): sf opc(2) 01010 shift(2) N Rm imm6 Rn Rd
    if word & 0x1f00_0000 == 0x0a00_0000 {
        let shift_bits = (word >> 22) & 3;
        let amount = ((word >> 10) & 0x3f) as u8;
        let shift = match shift_bits {
            0 => ShiftKind::Lsl,
            1 => ShiftKind::Lsr,
            2 => ShiftKind::Asr,
            _ => ShiftKind::Ror,
        };
        if width == Width::W32 && amount >= 32 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        let op = match (word >> 29) & 3 {
            0 => LogicOp::And,
            1 => LogicOp::Orr,
            2 => LogicOp::Eor,
            _ => LogicOp::Ands,
        };
        return Ok(DbtOp::LogicalReg {
            width,
            rd,
            rn,
            rm,
            shift,
            amount,
            op,
            invert_m: word & (1 << 21) != 0,
        });
    }

    // LDRB/STRB unsigned immediate: 0011 1001 0L imm12 Rn Rt (size=00, V=0, opc=00/01)
    if word & 0xff80_0000 == 0x3900_0000 {
        let offset = u64::from((word >> 10) & 0xfff);
        return Ok(DbtOp::LoadStoreByteUimm {
            rt: rd,
            rn,
            offset,
            load: word & (1 << 22) != 0,
        });
    }

    // LDRH/STRH unsigned immediate: 0111 1001 0L imm12 Rn Rt (size=01, V=0, opc=00/01)
    if word & 0xff80_0000 == 0x7900_0000 {
        let offset = u64::from((word >> 10) & 0xfff) << 1;
        return Ok(DbtOp::LoadStoreHalfUimm {
            rt: rd,
            rn,
            offset,
            load: word & (1 << 22) != 0,
        });
    }

    // LDRSB/LDRSH unsigned immediate: 0(size_lo)11 1001 1(dst32) imm12 Rn Rt
    if word & 0xbf80_0000 == 0x3980_0000 {
        let half = word & (1 << 30) != 0;
        let offset = u64::from((word >> 10) & 0xfff) << u32::from(half);
        return Ok(DbtOp::LoadStoreUnscaled {
            rt: rd,
            rn,
            offset: offset as i64,
            size: if half { 2 } else { 1 },
            load: true,
            sign_extend: true,
            dst_w64: word & (1 << 22) == 0,
        });
    }

    // LDRSW unsigned immediate: 1011 1001 10 imm12 Rn Rt (size=10, V=0, opc=10)
    if word & 0xffc0_0000 == 0xb980_0000 {
        let offset = u64::from((word >> 10) & 0xfff) << 2;
        return Ok(DbtOp::LoadSignedWordUimm { rt: rd, rn, offset });
    }

    // STP/LDP (V=0): opc[1:0] 101 0 mode[2:0] L imm7 Rt2 Rn Rt
    if word & 0x3c00_0000 == 0x2800_0000 {
        let pair_width = match (word >> 30) & 3 {
            0b00 => Width::W32,
            0b10 => Width::X64,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let mode = match (word >> 23) & 7 {
            0b001 => PairMode::PostIndex,
            0b010 => PairMode::SignedOffset,
            0b011 => PairMode::PreIndex,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let load = word & (1 << 22) != 0;
        let rt2 = ((word >> 10) & 31) as u8;
        if load && rd == rt2 {
            return Err(DecodeError::Unsupported(word));
        }
        if mode != PairMode::SignedOffset && rn != 31 && (rd == rn || rt2 == rn) {
            return Err(DecodeError::Unsupported(word));
        }
        let imm7_raw = i64::from((word >> 15) & 0x7f);
        let imm7 = if imm7_raw & 0x40 != 0 {
            imm7_raw - 0x80
        } else {
            imm7_raw
        };
        let scale = if pair_width == Width::X64 { 8 } else { 4 };
        return Ok(DbtOp::LoadStorePair {
            width: pair_width,
            mode,
            rt: rd,
            rt2,
            rn,
            offset: imm7 * scale,
            load,
        });
    }

    // MADD/MSUB (MUL/MNEG when Ra=31): sf 00 11011 000 Rm o0 Ra Rn Rd
    if word & 0x7fe0_0000 == 0x1b00_0000 {
        let ra = ((word >> 10) & 31) as u8;
        let sub = word & (1 << 15) != 0;
        return Ok(DbtOp::MaddSub {
            width,
            rd,
            rn,
            rm,
            ra,
            sub,
        });
    }

    // SMADDL/SMSUBL/UMADDL/UMSUBL (SMULL/UMULL when Ra=31): 1 00 11011 U 01 Rm o0 Ra Rn Rd
    if word & 0xff60_0000 == 0x9b20_0000 {
        let ra = ((word >> 10) & 31) as u8;
        return Ok(DbtOp::MaddLong {
            rd,
            rn,
            rm,
            ra,
            signed: word & (1 << 23) == 0,
            sub: word & (1 << 15) != 0,
        });
    }

    // UDIV/SDIV: sf 0 0 11010110 Rm 00001 o1 Rn Rd
    if word & 0x7fe0_f800 == 0x1ac0_0800 {
        return Ok(DbtOp::Div {
            width,
            rd,
            rn,
            rm,
            signed: word & (1 << 10) != 0,
        });
    }

    // LSLV/LSRV/ASRV/RORV: sf 0 0 11010110 Rm 0010 op2(2) Rn Rd
    if word & 0x7fe0_f000 == 0x1ac0_2000 {
        let shift = match (word >> 10) & 3 {
            0 => ShiftKind::Lsl,
            1 => ShiftKind::Lsr,
            2 => ShiftKind::Asr,
            _ => ShiftKind::Ror,
        };
        return Ok(DbtOp::ShiftVar {
            width,
            rd,
            rn,
            rm,
            shift,
        });
    }

    // EXTR (ROR immediate alias): sf 00 100111 N 0 Rm imms(6) Rn Rd
    if word & 0x7fa0_0000 == 0x1380_0000 {
        let n_bit = word & (1 << 22) != 0;
        let lsb = ((word >> 10) & 0x3f) as u8;
        match width {
            Width::W32 if n_bit || lsb >= 32 => {
                return Err(DecodeError::ReservedEncoding(word));
            }
            Width::X64 if !n_bit => {
                return Err(DecodeError::ReservedEncoding(word));
            }
            _ => {}
        }
        return Ok(DbtOp::Extr {
            width,
            rd,
            rn,
            rm,
            lsb,
        });
    }

    // Data-processing (1 source): sf 1 0 11010110 00000 opcode(6) Rn Rd
    // Covers RBIT, REV16, REV32 (X64), REV (W32/X64), CLZ.
    if word & 0x7fff_0000 == 0x5ac0_0000 {
        let opc = (word >> 10) & 0x3f;
        let op = match (width, opc) {
            (_, 0) => BitOp::Rbit,
            (_, 1) => BitOp::Rev16,
            (Width::W32, 2) => BitOp::Rev,
            (Width::X64, 2) => BitOp::Rev32,
            (Width::X64, 3) => BitOp::Rev,
            (_, 4) => BitOp::Clz,
            (_, 5) => BitOp::Cls,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        return Ok(DbtOp::BitUnary { width, rd, rn, op });
    }

    // CCMP/CCMN (register and immediate): sf op 1 11010010 Rm/imm5 cond(4) is_imm 0 Rn 0 nzcv(4)
    if word & 0x3fe0_0410 == 0x3a40_0000 {
        return Ok(DbtOp::CondCmp {
            width,
            rn,
            rm_or_imm: rm,
            cond: ((word >> 12) & 0xf) as u8,
            nzcv: (word & 0xf) as u8,
            sub: word & (1 << 30) != 0,
            is_imm: word & (1 << 11) != 0,
        });
    }

    // LDUR/STUR/LDURB/STURB/LDURH/STURH/LDURSB/LDURSH/LDURSW (unscaled signed 9-bit offset):
    // size(2) 111 0 00 opc(2) 0 imm9(9) 00 Rn Rt
    if word & 0x3f20_0c00 == 0x3800_0000 {
        let size_code = (word >> 30) & 3;
        let opc = (word >> 22) & 3;
        let (size, load, sign_extend, dst_w64) = match (size_code, opc) {
            (0, 0) => (1u8, false, false, false),
            (0, 1) => (1u8, true, false, false),
            (0, 2) => (1u8, true, true, true),
            (0, 3) => (1u8, true, true, false),
            (1, 0) => (2u8, false, false, false),
            (1, 1) => (2u8, true, false, false),
            (1, 2) => (2u8, true, true, true),
            (1, 3) => (2u8, true, true, false),
            (2, 0) => (4u8, false, false, false),
            (2, 1) => (4u8, true, false, false),
            (2, 2) => (4u8, true, true, true),
            (3, 0) => (8u8, false, false, true),
            (3, 1) => (8u8, true, false, true),
            (3, 2) if extended_isa => return Ok(DbtOp::Barrier), // PRFUM architectural prefetch hint
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let imm9_raw = i64::from((word >> 12) & 0x1ff);
        let offset = if imm9_raw & 0x100 != 0 {
            imm9_raw - 0x200
        } else {
            imm9_raw
        };
        return Ok(DbtOp::LoadStoreUnscaled {
            rt: rd,
            rn,
            offset,
            size,
            load,
            sign_extend,
            dst_w64,
        });
    }

    // GPR load/store immediate pre/post-index: size(2) 111 0 00 opc(2) 0 imm9(9) pre(1) 1 Rn Rt
    if word & 0x3f20_0400 == 0x3800_0400 {
        let size_code = (word >> 30) & 3;
        let opc = (word >> 22) & 3;
        let (size, load, sign_extend, dst_w64) = match (size_code, opc) {
            (0, 0) => (1u8, false, false, false),
            (0, 1) => (1u8, true, false, false),
            (0, 2) => (1u8, true, true, true),
            (0, 3) => (1u8, true, true, false),
            (1, 0) => (2u8, false, false, false),
            (1, 1) => (2u8, true, false, false),
            (1, 2) => (2u8, true, true, true),
            (1, 3) => (2u8, true, true, false),
            (2, 0) => (4u8, false, false, false),
            (2, 1) => (4u8, true, false, false),
            (2, 2) => (4u8, true, true, true),
            (3, 0) => (8u8, false, false, true),
            (3, 1) => (8u8, true, false, true),
            _ => return Err(DecodeError::Unsupported(word)),
        };
        if rn != 31 && rd == rn {
            return Err(DecodeError::Unsupported(word));
        }
        let imm9_raw = i64::from((word >> 12) & 0x1ff);
        let offset = if imm9_raw & 0x100 != 0 {
            imm9_raw - 0x200
        } else {
            imm9_raw
        };
        return Ok(DbtOp::LoadStoreIdx {
            rt: rd,
            rn,
            offset,
            size,
            load,
            sign_extend,
            dst_w64,
            pre_index: word & (1 << 11) != 0,
        });
    }

    // Load/store register (register offset): size(2) 111 0 00 opc(2) 1 Rm option(3) S 10 Rn Rt
    if word & 0x3f20_0c00 == 0x3820_0800 {
        let size_code = (word >> 30) & 3;
        let opc = (word >> 22) & 3;
        let (size, load, sign_extend, dst_w64) = match (size_code, opc) {
            (0, 0) => (1u8, false, false, false),
            (0, 1) => (1u8, true, false, false),
            (0, 2) => (1u8, true, true, true),
            (0, 3) => (1u8, true, true, false),
            (1, 0) => (2u8, false, false, false),
            (1, 1) => (2u8, true, false, false),
            (1, 2) => (2u8, true, true, true),
            (1, 3) => (2u8, true, true, false),
            (2, 0) => (4u8, false, false, false),
            (2, 1) => (4u8, true, false, false),
            (2, 2) => (4u8, true, true, true),
            (3, 0) => (8u8, false, false, true),
            (3, 1) => (8u8, true, false, true),
            (3, 2) => {
                return match (word >> 13) & 7 {
                    0b010 | 0b011 | 0b110 | 0b111 => Ok(DbtOp::Barrier), // PRFM (register)
                    _ => Err(DecodeError::ReservedEncoding(word)),
                };
            }
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let extend = match (word >> 13) & 7 {
            0b010 => IndexExtend::Uxtw,
            0b011 => IndexExtend::Lsl,
            0b110 => IndexExtend::Sxtw,
            0b111 => IndexExtend::Sxtx,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        let shift = if word & (1 << 12) != 0 {
            size_code as u8
        } else {
            0
        };
        return Ok(DbtOp::LoadStoreRegOffset {
            rt: rd,
            rn,
            rm,
            extend,
            shift,
            size,
            load,
            sign_extend,
            dst_w64,
        });
    }

    // LDXR/STXR/LDXRB/STXRB/LDXRH/STXRH & LDAXR/STLXR variants:
    // size(2) 001000 0 L 0 Rs o0 11111 Rn Rt
    if word & 0x3fa0_7c00 == 0x0800_7c00 {
        let size = match (word >> 30) & 3 {
            0 => 1u8,
            1 => 2u8,
            2 => 4u8,
            _ => 8u8,
        };
        let load = word & (1 << 22) != 0;
        let rs = rm;
        if load {
            if rs != 31 {
                return Err(DecodeError::ReservedEncoding(word));
            }
            return Ok(DbtOp::LoadExclusive { rt: rd, rn, size });
        }
        return Ok(DbtOp::StoreExclusive {
            rs,
            rt: rd,
            rn,
            size,
        });
    }

    // LDAR/STLR (non-exclusive acquire/release): size(2) 001000 1 L 0 11111 1 11111 Rn Rt
    if word & 0x3fbf_fc00 == 0x089f_fc00 {
        let size = match (word >> 30) & 3 {
            0 => 1u8,
            1 => 2u8,
            2 => 4u8,
            _ => 8u8,
        };
        return Ok(DbtOp::LoadStoreUnscaled {
            rt: rd,
            rn,
            offset: 0,
            size,
            load: word & (1 << 22) != 0,
            sign_extend: false,
            dst_w64: size == 8,
        });
    }

    // CLREX / DSB / DMB / ISB: 1101 0101 00 0 00 011 0011 CRm op2 11111
    if word & 0xffff_f01f == 0xd503_301f {
        return match (word >> 5) & 7 {
            2 => Ok(DbtOp::Clrex),
            4..=6 => Ok(DbtOp::Barrier),
            _ => Err(DecodeError::Unsupported(word)),
        };
    }

    // HINT family (NOP, YIELD, WFE, WFI, SEV, SEVL, XPACLRI, PACIASP/PACIBSP/AUTIASP/AUTIBSP, BTI):
    // 1101 0101 0000 0011 0010 CRm op2 11111
    if word & 0xffff_f01f == 0xd503_201f {
        return match (word >> 5) & 0x7f {
            0..=5 | 0x07 | 0x19 | 0x1b | 0x1d | 0x1f | 0x20 | 0x22 | 0x24 | 0x26 => {
                Ok(DbtOp::Barrier)
            }
            _ => Err(DecodeError::Unsupported(word)),
        };
    }

    // PRFM (unsigned immediate 0xf980_0000, PC-relative literal 0xd800_0000): prefetch hints.
    if word & 0xffc0_0000 == 0xf980_0000 || word & 0xff00_0000 == 0xd800_0000 {
        return Ok(DbtOp::Barrier);
    }

    // User-space EL0 system register reads: CNTFRQ_EL0, CNTVCT_EL0, CTR_EL0.
    if word & 0xffff_ffe0 == 0xd53b_e000 {
        return Ok(DbtOp::ReadSysReg {
            rt: rd,
            kind: SysRegKind::CntfrqEl0,
        });
    }
    if word & 0xffff_ffe0 == 0xd53b_e040 {
        return Ok(DbtOp::ReadSysReg {
            rt: rd,
            kind: SysRegKind::CntvctEl0,
        });
    }
    if word & 0xffff_ffe0 == 0xd53b_0020 {
        return Ok(DbtOp::ReadSysReg {
            rt: rd,
            kind: SysRegKind::CtrEl0,
        });
    }

    // Logical (immediate): AND/ORR/EOR/ANDS (TST when Rd=31)
    // sf opc(2) 100100 N immr(6) imms(6) Rn Rd
    if word & 0x1f80_0000 == 0x1200_0000 {
        let is_64 = width == Width::X64;
        let n = (word >> 22) & 1;
        let immr = (word >> 16) & 0x3f;
        let imms = (word >> 10) & 0x3f;
        let imm =
            decode_bitmasks(n, imms, immr, is_64).ok_or(DecodeError::ReservedEncoding(word))?;
        let (op, set_flags) = match (word >> 29) & 3 {
            0 => (LogicOp::And, false),
            1 => (LogicOp::Orr, false),
            2 => (LogicOp::Eor, false),
            _ => (LogicOp::And, true),
        };
        return Ok(DbtOp::LogicalImm {
            width,
            rd,
            rn,
            imm,
            op,
            set_flags,
        });
    }

    // FP/SIMD STP/LDP (S/D/Q): opc(2) 101 1 mode(2) L imm7 Rt2 Rn Rt
    if word & 0x3e00_0000 == 0x2c00_0000 {
        let mode = match (word >> 23) & 3 {
            1 => PairMode::PostIndex,
            2 => PairMode::SignedOffset,
            3 => PairMode::PreIndex,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let elem_size = match (word >> 30) & 3 {
            0 => 4u8,
            1 => 8u8,
            2 => 16u8,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        let load = word & (1 << 22) != 0;
        let rt2 = ((word >> 10) & 31) as u8;
        if load && rd == rt2 {
            return Err(DecodeError::Unsupported(word));
        }
        let imm7_raw = i64::from((word >> 15) & 0x7f);
        let imm7 = if imm7_raw & 0x40 != 0 {
            imm7_raw - 0x80
        } else {
            imm7_raw
        };
        return Ok(DbtOp::FpLoadStorePair {
            elem_size,
            mode,
            rt: rd,
            rt2,
            rn,
            offset: imm7 * i64::from(elem_size),
            load,
        });
    }

    // Scalar FP LDR/STR unsigned immediate (S/D only): 1(double)11 1101 0L imm12 Rn Rt
    if word & 0xbf80_0000 == 0xbd00_0000 {
        let double = word & (1 << 30) != 0;
        let offset = u64::from((word >> 10) & 0xfff) << (if double { 3 } else { 2 });
        return Ok(DbtOp::FpLoadStoreUimm {
            double,
            rt: rd,
            rn,
            offset,
            load: word & (1 << 22) != 0,
        });
    }

    // 128-bit NEON LDR Q / STR Q unsigned immediate: 00 111 1 01 1L imm12 Rn Rt
    if word & 0xff80_0000 == 0x3d80_0000 {
        let offset = (u64::from((word >> 10) & 0xfff) << 4) as i64;
        return Ok(DbtOp::VecLoadStoreUimm {
            rt: rd,
            rn,
            offset,
            load: word & (1 << 22) != 0,
        });
    }

    // 128-bit NEON LDUR Q / STUR Q unscaled signed 9-bit: 00 111 1 00 1L 0 imm9 00 Rn Rt
    if word & 0xffa0_0c00 == 0x3c80_0000 {
        let imm9_raw = i64::from((word >> 12) & 0x1ff);
        let offset = if imm9_raw & 0x100 != 0 {
            imm9_raw - 0x200
        } else {
            imm9_raw
        };
        return Ok(DbtOp::VecLoadStoreUimm {
            rt: rd,
            rn,
            offset,
            load: word & (1 << 22) != 0,
        });
    }

    // FP/SIMD LDR/STR immediate pre/post-index (S/D/Q):
    // size(2) 111 1 00 opc(2) 0 imm9(9) pre(1) 1 Rn Rt
    if word & 0x3f20_0400 == 0x3c00_0400 {
        let size_code = (word >> 30) & 3;
        let opc = (word >> 22) & 3;
        let (elem_size, load) = match (size_code, opc) {
            (0, 2) => (16u8, false),
            (0, 3) => (16u8, true),
            (2, 0) => (4u8, false),
            (2, 1) => (4u8, true),
            (3, 0) => (8u8, false),
            (3, 1) => (8u8, true),
            (0 | 1, 0 | 1) if extended_isa => {
                let imm9_raw = ((word >> 12) & 0x1ff) as i16;
                let offset = if imm9_raw & 0x100 != 0 {
                    imm9_raw - 0x200
                } else {
                    imm9_raw
                };
                return Ok(DbtOp::ExtSimdMem(ExtSimdMemOp::ScalarBh {
                    size: if size_code == 0 { 1 } else { 2 },
                    load: opc == 1,
                    mode: if word & (1 << 11) != 0 { 2 } else { 1 },
                    offset,
                    rt: rd,
                    rn,
                }));
            }
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let imm9_raw = i64::from((word >> 12) & 0x1ff);
        let offset = if imm9_raw & 0x100 != 0 {
            imm9_raw - 0x200
        } else {
            imm9_raw
        };
        return Ok(DbtOp::VecLoadStoreIdx {
            rt: rd,
            rn,
            offset,
            elem_size,
            load,
            pre_index: word & (1 << 11) != 0,
        });
    }

    // FP/SIMD LDR/STR register offset (B/H/S/D/Q):
    // size(2) 111 1 00 opc(2) 1 Rm(5) option(3) S(1) 10 Rn(5) Rt(5)
    if word & 0x3f20_0c00 == 0x3c20_0800 {
        let size_code = (word >> 30) & 3;
        let opc = (word >> 22) & 3;
        let (scale, load) = match (size_code, opc) {
            (0, 0) => (0u8, false),
            (0, 1) => (0u8, true),
            (0, 2) => (4u8, false),
            (0, 3) => (4u8, true),
            (1, 0) => (1u8, false),
            (1, 1) => (1u8, true),
            (2, 0) => (2u8, false),
            (2, 1) => (2u8, true),
            (3, 0) => (3u8, false),
            (3, 1) => (3u8, true),
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        let extend = match (word >> 13) & 7 {
            0b010 => IndexExtend::Uxtw,
            0b011 => IndexExtend::Lsl,
            0b110 => IndexExtend::Sxtw,
            0b111 => IndexExtend::Sxtx,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        let shift = if word & (1 << 12) != 0 { scale } else { 0 };
        return Ok(DbtOp::VecLoadStoreRegOffset {
            rt: rd,
            rn,
            rm,
            extend,
            shift,
            elem_size: 1u8 << scale,
            load,
        });
    }

    // NEON EXT (8B/16B): 0 Q 1 01110 00 0 Rm 0 imm4(4) 0 Rn Rd
    if word & 0xbfe0_8400 == 0x2e00_0000 {
        let q = word & (1 << 30) != 0;
        let index = ((word >> 11) & 0xf) as u8;
        if !q && index >= 8 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecExt {
            q,
            rd,
            rn,
            rm,
            index,
        });
    }

    // NEON MOVI (byte/word/dword immediate): 0 Q op 0111100000 abc cmode(4) 01 defgh Rd
    if word & 0x9ff8_0c00 == 0x0f00_0400 {
        let q = word & (1 << 30) != 0;
        let op = word & (1 << 29) != 0;
        let cmode = (word >> 12) & 0xf;
        let abc = (word >> 16) & 7;
        let defgh = (word >> 5) & 0x1f;
        let imm8 = ((abc << 5) | defgh) as u8;
        let lane64 = if !op && cmode == 0b1110 {
            u64::from_ne_bytes([imm8; 8])
        } else if !op && matches!(cmode, 0b0000 | 0b0010 | 0b0100 | 0b0110) {
            let shift = (cmode >> 1) * 8;
            let w = u32::from(imm8) << shift;
            u64::from(w) | (u64::from(w) << 32)
        } else if op && matches!(cmode, 0b0000 | 0b0010 | 0b0100 | 0b0110) {
            let shift = (cmode >> 1) * 8;
            let w = !(u32::from(imm8) << shift);
            u64::from(w) | (u64::from(w) << 32)
        } else if op && cmode == 0b1110 {
            let mut v = 0u64;
            for i in 0..8u32 {
                if imm8 & (1 << i) != 0 {
                    v |= 0xffu64 << (i * 8);
                }
            }
            v
        } else if extended_isa && matches!(cmode, 0b1000 | 0b1010) {
            let shift = ((cmode >> 1) & 1) * 8;
            let h = u16::from(imm8) << shift;
            let h = if op { !h } else { h };
            u64::from(h) | (u64::from(h) << 16) | (u64::from(h) << 32) | (u64::from(h) << 48)
        } else if extended_isa && matches!(cmode, 0b1100 | 0b1101) {
            let (shift, ones) = if cmode == 0b1100 {
                (8u32, 0xffu32)
            } else {
                (16u32, 0xffffu32)
            };
            let w = (u32::from(imm8) << shift) | ones;
            let w = if op { !w } else { w };
            u64::from(w) | (u64::from(w) << 32)
        } else if extended_isa && !op && cmode == 0b1111 {
            let s = expand_fp_imm(false, imm8) as u32;
            u64::from(s) | (u64::from(s) << 32)
        } else if extended_isa && op && cmode == 0b1111 {
            if !q {
                return Err(DecodeError::ReservedEncoding(word));
            }
            expand_fp_imm(true, imm8)
        } else {
            return Err(DecodeError::Unsupported(word));
        };
        return Ok(DbtOp::VecMovi {
            rd,
            lo: lane64,
            hi: if q { lane64 } else { 0 },
        });
    }

    // NEON DUP (general register -> vector): 0 Q 0 01110000 imm5(5) 000011 Rn Rd
    if word & 0xbfe0_fc00 == 0x0e00_0c00 {
        let q = word & (1 << 30) != 0;
        let imm5 = (word >> 16) & 0x1f;
        let elem = if imm5 & 1 != 0 {
            VecElemSize::B8
        } else if imm5 & 2 != 0 {
            VecElemSize::H16
        } else if imm5 & 4 != 0 {
            VecElemSize::S32
        } else if imm5 & 8 != 0 {
            if !q {
                return Err(DecodeError::ReservedEncoding(word));
            }
            VecElemSize::D64
        } else {
            return Err(DecodeError::ReservedEncoding(word));
        };
        return Ok(DbtOp::VecDupGpr { q, elem, rd, rn });
    }

    // NEON DUP (element -> vector): 0 Q 0 01110000 imm5(5) 000001 Rn Rd
    if word & 0xbfe0_fc00 == 0x0e00_0400 {
        let q = word & (1 << 30) != 0;
        let imm5 = ((word >> 16) & 0x1f) as u8;
        let (elem, index) = if imm5 & 1 != 0 {
            (VecElemSize::B8, imm5 >> 1)
        } else if imm5 & 2 != 0 {
            (VecElemSize::H16, imm5 >> 2)
        } else if imm5 & 4 != 0 {
            (VecElemSize::S32, imm5 >> 3)
        } else if imm5 & 8 != 0 {
            if !q {
                return Err(DecodeError::ReservedEncoding(word));
            }
            (VecElemSize::D64, imm5 >> 4)
        } else {
            return Err(DecodeError::ReservedEncoding(word));
        };
        return Ok(DbtOp::VecDupElem {
            q,
            elem,
            index,
            rd,
            rn,
        });
    }

    // NEON UMOV (vector lane -> GPR): 0 Q 0 01110000 imm5(5) 001111 Rn Rd
    if word & 0xbfe0_fc00 == 0x0e00_3c00 {
        let q = word & (1 << 30) != 0;
        let imm5 = ((word >> 16) & 0x1f) as u8;
        let (elem, index) = if !q && imm5 & 1 != 0 {
            (VecElemSize::B8, imm5 >> 1)
        } else if !q && imm5 & 3 == 2 {
            (VecElemSize::H16, imm5 >> 2)
        } else if !q && imm5 & 7 == 4 {
            (VecElemSize::S32, imm5 >> 3)
        } else if q && imm5 & 15 == 8 {
            (VecElemSize::D64, imm5 >> 4)
        } else {
            return Err(DecodeError::ReservedEncoding(word));
        };
        return Ok(DbtOp::VecUmov {
            elem,
            index,
            rd,
            rn,
        });
    }

    // NEON INS (GPR -> vector lane): 0 1 0 01110000 imm5(5) 000111 Rn Rd
    if word & 0xffe0_fc00 == 0x4e00_1c00 {
        let imm5 = ((word >> 16) & 0x1f) as u8;
        let (elem, index) = if imm5 & 1 != 0 {
            (VecElemSize::B8, imm5 >> 1)
        } else if imm5 & 2 != 0 {
            (VecElemSize::H16, imm5 >> 2)
        } else if imm5 & 4 != 0 {
            (VecElemSize::S32, imm5 >> 3)
        } else if imm5 & 8 != 0 {
            (VecElemSize::D64, imm5 >> 4)
        } else {
            return Err(DecodeError::ReservedEncoding(word));
        };
        return Ok(DbtOp::VecInsGpr {
            elem,
            index,
            rd,
            rn,
        });
    }

    // FMOV Xd, Vn.D[1] and FMOV Vd.D[1], Xn (64-bit top-lane transfers)
    if word & 0xffff_fc00 == 0x9eae_0000 {
        return Ok(DbtOp::VecUmov {
            elem: VecElemSize::D64,
            index: 1,
            rd,
            rn,
        });
    }
    if word & 0xffff_fc00 == 0x9eaf_0000 {
        return Ok(DbtOp::VecInsGpr {
            elem: VecElemSize::D64,
            index: 1,
            rd,
            rn,
        });
    }

    // NEON shift by immediate SHL / SSHR / USHR (8B/16B/4H/8H/2S/4S/2D):
    // 0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd (immh != 0)
    if word & 0x9f80_0400 == 0x0f00_0400 {
        let immh = (word >> 19) & 0xf;
        if immh != 0 {
            let q = word & (1 << 30) != 0;
            let u = word & (1 << 29) != 0;
            let opcode = (word >> 11) & 0x1f;
            let op = match (u, opcode) {
                (false, 0b01010) => VecShiftOp::Shl,
                (false, 0b00000) => VecShiftOp::Sshr,
                (true, 0b00000) => VecShiftOp::Ushr,
                (_, 0b00010) if extended_isa => {
                    let immhb = ((word >> 16) & 0x7f) as u8;
                    let (elem, width_bits) = if immh & 8 != 0 {
                        if !q {
                            return Err(DecodeError::ReservedEncoding(word));
                        }
                        (VecElemSize::D64, 64u8)
                    } else if immh & 4 != 0 {
                        (VecElemSize::S32, 32u8)
                    } else if immh & 2 != 0 {
                        (VecElemSize::H16, 16u8)
                    } else {
                        (VecElemSize::B8, 8u8)
                    };
                    return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::Sra {
                        q,
                        elem,
                        unsigned: u,
                        shift: (width_bits << 1) - immhb,
                        rd,
                        rn,
                    }));
                }
                (_, 0b10100) if extended_isa => {
                    let immhb = ((word >> 16) & 0x7f) as u8;
                    let (elem, width_bits) = if immh & 8 != 0 {
                        return Err(DecodeError::ReservedEncoding(word));
                    } else if immh & 4 != 0 {
                        (VecElemSize::S32, 32u8)
                    } else if immh & 2 != 0 {
                        (VecElemSize::H16, 16u8)
                    } else {
                        (VecElemSize::B8, 8u8)
                    };
                    return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::Shll {
                        q,
                        elem,
                        unsigned: u,
                        shift: immhb - width_bits,
                        rd,
                        rn,
                    }));
                }
                _ => return Err(DecodeError::Unsupported(word)),
            };
            let immhb = ((word >> 16) & 0x7f) as u8;
            let (elem, width_bits) = if immh & 8 != 0 {
                if !q {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                (VecElemSize::D64, 64u8)
            } else if immh & 4 != 0 {
                (VecElemSize::S32, 32u8)
            } else if immh & 2 != 0 {
                (VecElemSize::H16, 16u8)
            } else {
                (VecElemSize::B8, 8u8)
            };
            let shift = if op == VecShiftOp::Shl {
                immhb - width_bits
            } else {
                (width_bits << 1) - immhb
            };
            return Ok(DbtOp::VecShiftImm {
                q,
                elem,
                op,
                shift,
                rd,
                rn,
            });
        }
    }

    // NEON vector integer MUL (8B/16B/4H/8H/2S/4S): 0 Q 0 01110 size(2) 1 Rm 100111 Rn Rd
    if word & 0xbf20_fc00 == 0x0e20_9c00 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        return Ok(DbtOp::VecIntMul {
            q,
            elem,
            rd,
            rn,
            rm,
        });
    }

    // NEON LD1 / ST1 single-structure 1-register:
    // non-post-index: 0 Q 001100 0 L 0 00000 0111 size(2) Rn Rt
    // post-index:     0 Q 001100 1 L 0 Rm(5) 0111 size(2) Rn Rt
    if word & 0xbfbf_f000 == 0x0c00_7000 {
        return Ok(DbtOp::VecLd1St1 {
            q: word & (1 << 30) != 0,
            load: word & (1 << 22) != 0,
            rt: rd,
            rn,
            post: VecPostIndex::None,
        });
    }
    if word & 0xbfa0_f000 == 0x0c80_7000 {
        let post = if rm == 31 {
            VecPostIndex::Imm
        } else {
            VecPostIndex::Reg(rm)
        };
        return Ok(DbtOp::VecLd1St1 {
            q: word & (1 << 30) != 0,
            load: word & (1 << 22) != 0,
            rt: rd,
            rn,
            post,
        });
    }

    // NEON vector bitwise AND/BIC/ORR/EOR/BSL/BIT/BIF (8B/16B):
    // 0 Q U 01110 size(2) 1 Rm 000111 Rn Rd
    if word & 0x9f20_fc00 == 0x0e20_1c00 {
        let q = word & (1 << 30) != 0;
        let u = word & (1 << 29) != 0;
        let size = (word >> 22) & 3;
        let op = match (u, size) {
            (false, 0) => VecLogicOp::And,
            (false, 1) => VecLogicOp::Bic,
            (false, 2) => VecLogicOp::Orr,
            (true, 0) => VecLogicOp::Eor,
            (true, 1) => VecLogicOp::Bsl,
            (true, 2) => VecLogicOp::Bit,
            (true, 3) => VecLogicOp::Bif,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        return Ok(DbtOp::VecLogic { q, op, rd, rn, rm });
    }

    // NEON integer compare CMEQ/CMGT/CMGE (16B/8H/4S + 8B/4H/2S):
    // CMEQ: 0 Q 1 01110 size(2) 1 Rm 100011 Rn Rd
    // CMGT: 0 Q 0 01110 size(2) 1 Rm 001101 Rn Rd
    // CMGE: 0 Q 0 01110 size(2) 1 Rm 001111 Rn Rd
    if word & 0xbf20_fc00 == 0x2e20_8c00
        || word & 0xbf20_fc00 == 0x0e20_3400
        || word & 0xbf20_fc00 == 0x0e20_3c00
    {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        let op = if word & (1 << 29) != 0 {
            VecCmpOp::Eq
        } else if word & (1 << 11) != 0 {
            VecCmpOp::Ge
        } else {
            VecCmpOp::Gt
        };
        return Ok(DbtOp::VecIntCmp {
            q,
            elem,
            op,
            rd,
            rn,
            rm,
        });
    }

    // Scalar FP LDUR/STUR (S/D, unscaled signed 9-bit): 1(double)11 1100 0L 0 imm9 00 Rn Rt
    if word & 0xbfa0_0c00 == 0xbc00_0000 {
        let double = word & (1 << 30) != 0;
        let imm9_raw = i64::from((word >> 12) & 0x1ff);
        let offset = if imm9_raw & 0x100 != 0 {
            imm9_raw - 0x200
        } else {
            imm9_raw
        };
        return Ok(DbtOp::FpLoadStoreUnscaled {
            double,
            rt: rd,
            rn,
            offset,
            load: word & (1 << 22) != 0,
        });
    }

    // NEON unsigned compare CMHI / CMHS (8B/16B/4H/8H/2S/4S/2D):
    // CMHI: 0 Q 1 01110 size(2) 1 Rm 001101 Rn Rd
    // CMHS: 0 Q 1 01110 size(2) 1 Rm 001111 Rn Rd
    if word & 0xbf20_fc00 == 0x2e20_3400 || word & 0xbf20_fc00 == 0x2e20_3c00 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => {
                if !q {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                VecElemSize::D64
            }
        };
        return Ok(DbtOp::VecIntCmpU {
            q,
            elem,
            ge: word & (1 << 11) != 0,
            rd,
            rn,
            rm,
        });
    }

    // SMULH / UMULH: 1 00 11011 U 10 Rm 0 11111 Rn Rd
    if word & 0xff60_fc00 == 0x9b40_7c00 {
        return Ok(DbtOp::MulHigh {
            rd,
            rn,
            rm,
            signed: word & (1 << 23) == 0,
        });
    }

    // NEON SSHL / USHL (vector shift by signed byte in register):
    // 0 Q U 01110 size(2) 1 Rm 01000 1 Rn Rd
    if word & 0x9f20_fc00 == 0x0e20_4400 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => {
                if !q {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                VecElemSize::D64
            }
        };
        return Ok(DbtOp::VecShiftReg {
            q,
            elem,
            unsigned: word & (1 << 29) != 0,
            rd,
            rn,
            rm,
        });
    }

    // NEON SADDLV / UADDLV (add across vector long):
    // 0 Q U 01110 size(2) 11000 00011 10 Rn Rd
    if word & 0x9f3f_fc00 == 0x0e30_3800 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 if q => VecElemSize::S32,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        return Ok(DbtOp::VecAddlv {
            q,
            elem,
            unsigned: word & (1 << 29) != 0,
            rd,
            rn,
        });
    }

    // NEON FMUL (by element, 2S/4S/2D): 0 Q 0 01111 1 sz L M Rm(4) 1001 H 0 Rn Rd
    if word & 0xbf80_f400 == 0x0f80_9000 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        let l = ((word >> 21) & 1) as u8;
        let h = ((word >> 11) & 1) as u8;
        if double && (!q || l != 0) {
            return Err(DecodeError::ReservedEncoding(word));
        }
        let rm_full = ((word >> 16) & 0x1f) as u8;
        let index = if double { h } else { (h << 1) | l };
        return Ok(DbtOp::VecFmulElem {
            q,
            double,
            index,
            rd,
            rn,
            rm: rm_full,
        });
    }

    // NEON REV64 (8B/16B/4H/8H/2S/4S): 0 Q 0 01110 size(2) 10000 00000 10 Rn Rd
    if word & 0xbf3f_fc00 == 0x0e20_0800 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        return Ok(DbtOp::VecRev64 { q, elem, rd, rn });
    }

    // NEON FADDP (pairwise FP add, 2S/4S/2D): 0 Q 1 01110 0 sz 1 Rm 110101 Rn Rd
    if word & 0xbfa0_fc00 == 0x2e20_d400 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFaddp {
            q,
            double,
            rd,
            rn,
            rm,
        });
    }

    // NEON INS (element -> element): 0 1 1 01110000 imm5(5) 0 imm4(4) 1 Rn Rd
    if word & 0xffe0_8400 == 0x6e00_0400 {
        let imm5 = ((word >> 16) & 0x1f) as u8;
        let imm4 = ((word >> 11) & 0xf) as u8;
        let (elem, dst_idx, src_idx) = if imm5 & 1 != 0 {
            (VecElemSize::B8, imm5 >> 1, imm4)
        } else if imm5 & 2 != 0 {
            (VecElemSize::H16, imm5 >> 2, imm4 >> 1)
        } else if imm5 & 4 != 0 {
            (VecElemSize::S32, imm5 >> 3, imm4 >> 2)
        } else if imm5 & 8 != 0 {
            (VecElemSize::D64, imm5 >> 4, imm4 >> 3)
        } else {
            return Err(DecodeError::ReservedEncoding(word));
        };
        return Ok(DbtOp::VecInsElem {
            elem,
            dst_idx,
            src_idx,
            rd,
            rn,
        });
    }

    // NEON LD1 (single structure, non-post-index, excluding LD1R opcode=110):
    // 0 Q 001101 0 1 0 00000 opcode(3) S(1) size(2) Rn Rt
    if word & 0xbfff_1000 == 0x0d40_0000 && ((word >> 13) & 7) != 0b110 {
        let q = (word >> 30) & 1 != 0;
        let opcode = (word >> 13) & 7;
        let s = (word >> 12) & 1;
        let size = (word >> 10) & 3;
        let (elem, index) = match (opcode, size) {
            (0b000, _) => (
                VecElemSize::B8,
                (((u32::from(q)) << 3) | (s << 2) | size) as u8,
            ),
            (0b010, 0 | 2) => (
                VecElemSize::H16,
                ((u32::from(q) << 2) | (s << 1) | (size >> 1)) as u8,
            ),
            (0b100, 0) => (VecElemSize::S32, ((u32::from(q) << 1) | s) as u8),
            (0b100, 1) if s == 0 => (VecElemSize::D64, u8::from(q)),
            _ => return Err(DecodeError::Unsupported(word)),
        };
        return Ok(DbtOp::VecLd1Single {
            elem,
            index,
            rt: rd,
            rn,
        });
    }

    // NEON vector integer ADD/SUB (16B/8H/4S/2D + 8B/4H/2S): 0 Q U 01110 size(2) 1 Rm 100001 Rn Rd
    if word & 0x9f20_fc00 == 0x0e20_8400 {
        let q = word & (1 << 30) != 0;
        let sub = word & (1 << 29) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => {
                if !q {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                VecElemSize::D64
            }
        };
        return Ok(DbtOp::VecIntAddSub {
            q,
            elem,
            sub,
            rd,
            rn,
            rm,
        });
    }

    // NEON vector FP FADD/FSUB (4S/2D/2S): 0 Q 0 01110 sz(2) 1 Rm 110101 Rn Rd
    if word & 0xbf20_fc00 == 0x0e20_d400 {
        let q = word & (1 << 30) != 0;
        let sub = word & (1 << 23) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpArith {
            q,
            double,
            op: if sub { FpArithOp::Sub } else { FpArithOp::Add },
            rd,
            rn,
            rm,
        });
    }

    // NEON vector FP FMUL (4S/2D/2S): 0 Q 1 01110 0(double) 1 Rm 110111 Rn Rd
    if word & 0xbfa0_fc00 == 0x2e20_dc00 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpArith {
            q,
            double,
            op: FpArithOp::Mul,
            rd,
            rn,
            rm,
        });
    }

    // NEON vector FP FDIV (4S/2D/2S): 0 Q 1 01110 0(double) 1 Rm 111111 Rn Rd
    if word & 0xbfa0_fc00 == 0x2e20_fc00 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpArith {
            q,
            double,
            op: FpArithOp::Div,
            rd,
            rn,
            rm,
        });
    }

    // NEON vector FP FABS/FNEG (4S/2D/2S): 0 Q U 01110 1(double) 10000 01111 10 Rn Rd
    if word & 0x9fbf_fc00 == 0x0ea0_f800 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpSign {
            q,
            double,
            neg: word & (1 << 29) != 0,
            rd,
            rn,
        });
    }

    // NEON permute ZIP1/ZIP2/UZP1/UZP2/TRN1/TRN2:
    // 0 Q 0 01110 size(2) 0 Rm 0 opcode(3) 10 Rn Rd
    if word & 0xbf20_8c00 == 0x0e00_0800 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => {
                if !q {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                VecElemSize::D64
            }
        };
        let op = match (word >> 12) & 7 {
            1 => VecPermuteOp::Uzp1,
            2 => VecPermuteOp::Trn1,
            3 => VecPermuteOp::Zip1,
            5 => VecPermuteOp::Uzp2,
            6 => VecPermuteOp::Trn2,
            7 => VecPermuteOp::Zip2,
            _ => return Err(DecodeError::Unsupported(word)),
        };
        return Ok(DbtOp::VecPermute {
            q,
            elem,
            op,
            rd,
            rn,
            rm,
        });
    }

    // NEON vector FP FMLA/FMLS (4S/2D/2S): 0 Q 0 01110 sub double 1 Rm 110011 Rn Rd
    if word & 0xbf20_fc00 == 0x0e20_cc00 {
        let q = word & (1 << 30) != 0;
        let sub = word & (1 << 23) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpFma {
            q,
            double,
            sub,
            rd,
            rn,
            rm,
        });
    }

    // AdvSIMD scalar FP<->int SCVTF/UCVTF (Sd,Sn / Dd,Dn): 01 U 11110 0(double) 10000 11101 10 Rn Rd
    if word & 0xdfbf_fc00 == 0x5e21_d800 {
        return Ok(DbtOp::ScalarSimdFpCvt {
            double: word & (1 << 22) != 0,
            kind: if word & (1 << 29) != 0 {
                FpCvtKind::Ucvtf
            } else {
                FpCvtKind::Scvtf
            },
            rd,
            rn,
        });
    }

    // AdvSIMD scalar FP<->int FCVTZS/FCVTZU (Sd,Sn / Dd,Dn): 01 U 11110 1(double) 10000 11011 10 Rn Rd
    if word & 0xdfbf_fc00 == 0x5ea1_b800 {
        return Ok(DbtOp::ScalarSimdFpCvt {
            double: word & (1 << 22) != 0,
            kind: if word & (1 << 29) != 0 {
                FpCvtKind::Fcvtzu
            } else {
                FpCvtKind::Fcvtzs
            },
            rd,
            rn,
        });
    }

    // NEON vector FP<->int SCVTF/UCVTF (4S/2D/2S): 0 Q U 01110 0(double) 10000 11101 10 Rn Rd
    if word & 0x9fbf_fc00 == 0x0e21_d800 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpCvt {
            q,
            double,
            kind: if word & (1 << 29) != 0 {
                FpCvtKind::Ucvtf
            } else {
                FpCvtKind::Scvtf
            },
            rd,
            rn,
        });
    }

    // NEON vector FP<->int FCVTZS/FCVTZU (4S/2D/2S): 0 Q U 01110 1(double) 10000 11011 10 Rn Rd
    if word & 0x9fbf_fc00 == 0x0ea1_b800 {
        let q = word & (1 << 30) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpCvt {
            q,
            double,
            kind: if word & (1 << 29) != 0 {
                FpCvtKind::Fcvtzu
            } else {
                FpCvtKind::Fcvtzs
            },
            rd,
            rn,
        });
    }

    // NEON across-lanes integer reductions ADDV / SMAXV / UMAXV / SMINV / UMINV:
    // ADDV:            0 Q 0 01110 size(2) 11000 11011 10 Rn Rd
    // SMAXV/UMAXV/...: 0 Q U 01110 size(2) 11000 op 1010 10 Rn Rd
    if word & 0xbf3f_fc00 == 0x0e31_b800 || word & 0x9f3e_fc00 == 0x0e30_a800 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 if q => VecElemSize::S32,
            _ => return Err(DecodeError::ReservedEncoding(word)),
        };
        let op = if word & 0xbf3f_fc00 == 0x0e31_b800 {
            VecReduceOp::Addv
        } else {
            let unsigned = word & (1 << 29) != 0;
            let min = word & (1 << 16) != 0;
            match (unsigned, min) {
                (false, false) => VecReduceOp::Smaxv,
                (true, false) => VecReduceOp::Umaxv,
                (false, true) => VecReduceOp::Sminv,
                (true, true) => VecReduceOp::Uminv,
            }
        };
        return Ok(DbtOp::VecReduce {
            q,
            elem,
            op,
            rd,
            rn,
        });
    }

    // NEON vector FP compare FCMEQ/FCMGE/FCMGT (4S/2D/2S):
    // FCMEQ: 0 Q 0 01110 0(double) 1 Rm 111001 Rn Rd
    // FCMGE: 0 Q 1 01110 0(double) 1 Rm 111001 Rn Rd
    // FCMGT: 0 Q 1 01110 1(double) 1 Rm 111001 Rn Rd
    if word & 0x9f20_fc00 == 0x0e20_e400 {
        let q = word & (1 << 30) != 0;
        let u = word & (1 << 29) != 0;
        let b23 = word & (1 << 23) != 0;
        let double = word & (1 << 22) != 0;
        let op = match (u, b23) {
            (false, false) => VecCmpOp::Eq,
            (true, false) => VecCmpOp::Ge,
            (true, true) => VecCmpOp::Gt,
            (false, true) => return Err(DecodeError::Unsupported(word)),
        };
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpCmp {
            q,
            double,
            op,
            rd,
            rn,
            rm,
        });
    }

    // NEON vector FP FMAX/FMIN (4S/2D/2S): 0 Q 0 01110 min(1) double(1) 1 Rm 111101 Rn Rd
    if word & 0xbf20_fc00 == 0x0e20_f400 {
        let q = word & (1 << 30) != 0;
        let is_min = word & (1 << 23) != 0;
        let double = word & (1 << 22) != 0;
        if double && !q {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::VecFpArith {
            q,
            double,
            op: if is_min {
                FpArithOp::Min
            } else {
                FpArithOp::Max
            },
            rd,
            rn,
            rm,
        });
    }

    // NEON pairwise integer add ADDP (16B/8H/4S/2D + 8B/4H/2S):
    // 0 Q 0 01110 size(2) 1 Rm 101111 Rn Rd
    if word & 0xbf20_fc00 == 0x0e20_bc00 {
        let q = word & (1 << 30) != 0;
        let elem = match (word >> 22) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => {
                if !q {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                VecElemSize::D64
            }
        };
        return Ok(DbtOp::VecIntAddp {
            q,
            elem,
            rd,
            rn,
            rm,
        });
    }

    // NEON CNT (population count per byte, 8B/16B): 0 Q 0 01110 00 10000 00101 10 Rn Rd
    if word & 0xbfff_fc00 == 0x0e20_5800 {
        return Ok(DbtOp::VecCnt {
            q: word & (1 << 30) != 0,
            rd,
            rn,
        });
    }

    // NEON LD1R (load & replicate single scalar element):
    // non-post-index: 0 Q 001101 0 1 0 00000 1100 size(2) Rn Rt
    // post-index:     0 Q 001101 1 1 0 Rm(5) 1100 size(2) Rn Rt
    if word & 0xbfff_f000 == 0x0d40_c000 {
        let elem = match (word >> 10) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => VecElemSize::D64,
        };
        return Ok(DbtOp::VecLd1r {
            q: word & (1 << 30) != 0,
            elem,
            rt: rd,
            rn,
            post: VecPostIndex::None,
        });
    }
    if word & 0xbfe0_f000 == 0x0dc0_c000 {
        let elem = match (word >> 10) & 3 {
            0 => VecElemSize::B8,
            1 => VecElemSize::H16,
            2 => VecElemSize::S32,
            _ => VecElemSize::D64,
        };
        let post = if rm == 31 {
            VecPostIndex::Imm
        } else {
            VecPostIndex::Reg(rm)
        };
        return Ok(DbtOp::VecLd1r {
            q: word & (1 << 30) != 0,
            elem,
            rt: rd,
            rn,
            post,
        });
    }

    // Scalar FP data-processing (1 source): 000 11110 0(double)1 opcode(6) 10000 Rn Rd
    // Covers FMOV reg, FABS, FNEG, FSQRT, FCVT (S->D / D->S), FRINTN/P/M/Z.
    if word & 0xffa0_7c00 == 0x1e20_4000 {
        let double = word & (1 << 22) != 0;
        let opcode = (word >> 15) & 0x3f;
        return match (double, opcode) {
            (_, 0) => Ok(DbtOp::FpMovReg { double, rd, rn }),
            (_, 1) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::Abs,
                rd,
                rn,
            }),
            (_, 2) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::Neg,
                rd,
                rn,
            }),
            (_, 3) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::Sqrt,
                rd,
                rn,
            }),
            (false, 5) | (true, 4) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::CvtPrecision,
                rd,
                rn,
            }),
            (_, 8) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::RintN,
                rd,
                rn,
            }),
            (_, 9) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::RintP,
                rd,
                rn,
            }),
            (_, 10) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::RintM,
                rd,
                rn,
            }),
            (_, 11) => Ok(DbtOp::FpUnary {
                double,
                op: FpUnaryOp::RintZ,
                rd,
                rn,
            }),
            (_, 12) if extended_isa => Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::ScalarFp1 {
                kind: u8::from(double),
                rd,
                rn,
            })),
            (_, 14 | 15) if extended_isa => Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::ScalarFp1 {
                kind: 2 + u8::from(double),
                rd,
                rn,
            })),
            (_, 7) if extended_isa => Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::ScalarFp1 {
                kind: 4 + u8::from(double),
                rd,
                rn,
            })),
            _ => Err(DecodeError::Unsupported(word)),
        };
    }

    // Scalar FP16 -> FP32/FP64 FCVT Sd, Hn / FCVT Dd, Hn:
    // 000 11110 11 1 00010(dst_d) 10000 Rn Rd
    if extended_isa && word & 0xffe0_7c00 == 0x1ee0_4000 {
        let opcode = (word >> 15) & 0x3f;
        if opcode == 4 || opcode == 5 {
            return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::ScalarFp1 {
                kind: 6 + (opcode as u8 - 4),
                rd,
                rn,
            }));
        }
    }

    // FMOV scalar immediate (8-bit): 000 11110 0(double)1 imm8 100 00000 Rd
    if word & 0xffa0_1fe0 == 0x1e20_1000 {
        let double = word & (1 << 22) != 0;
        let imm8 = ((word >> 13) & 0xff) as u8;
        return Ok(DbtOp::FpMovImm {
            double,
            rd,
            bits: expand_fp_imm(double, imm8),
        });
    }

    // Scalar FADD/FSUB/FMUL/FDIV/FMAX/FMIN: 000 11110 0(double)1 Rm opcode(4) 10 Rn Rd
    if word & 0xffa0_0c00 == 0x1e20_0800 {
        let op = match (word >> 12) & 0xf {
            0 => FpArithOp::Mul,
            1 => FpArithOp::Div,
            2 => FpArithOp::Add,
            3 => FpArithOp::Sub,
            4 => FpArithOp::Max,
            5 => FpArithOp::Min,
            opc @ (6..=8) if extended_isa => {
                return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::ScalarFp2 {
                    double: word & (1 << 22) != 0,
                    kind: (opc - 6) as u8,
                    rd,
                    rn,
                    rm,
                }));
            }
            9..=15 if extended_isa => return Err(DecodeError::ReservedEncoding(word)),
            _ => return Err(DecodeError::Unsupported(word)),
        };
        return Ok(DbtOp::FpArith {
            double: word & (1 << 22) != 0,
            op,
            rd,
            rn,
            rm,
        });
    }

    // Scalar FCSEL: 000 11110 0(double)1 Rm cond(4) 11 Rn Rd
    if word & 0xffa0_0c00 == 0x1e20_0c00 {
        return Ok(DbtOp::FpCSelect {
            double: word & (1 << 22) != 0,
            rd,
            rn,
            rm,
            cond: ((word >> 12) & 0xf) as u8,
        });
    }

    // Scalar FMADD/FMSUB/FNMADD/FNMSUB: 000 11111 0(double) o1 Rm o0 Ra Rn Rd
    if word & 0xff80_0000 == 0x1f00_0000 {
        let o1 = word & (1 << 21) != 0;
        let o0 = word & (1 << 15) != 0;
        let ra = ((word >> 10) & 31) as u8;
        return Ok(DbtOp::FpFma {
            double: word & (1 << 22) != 0,
            rd,
            rn,
            rm,
            ra,
            neg_prod: o1 ^ o0,
            neg_acc: o1,
        });
    }

    // Scalar FCMP (reg or #0.0): 000 11110 0(double)1 Rm 00 1000 Rn 0(zero)000
    if word & 0xffa0_fc17 == 0x1e20_2000 {
        let zero = word & (1 << 3) != 0;
        if zero && rm != 0 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        return Ok(DbtOp::FpCmp {
            double: word & (1 << 22) != 0,
            rn,
            rm,
            zero,
        });
    }

    // FMOV GPR<->FP & SCVTF/UCVTF/FCVTZS/FCVTZU:
    // sf 00 11110 0(double)1 rmode(2) opcode(3) 000000 Rn Rd
    if word & 0x7fa0_fc00 == 0x1e20_0000 {
        let int_w64 = word & (1 << 31) != 0;
        let double = word & (1 << 22) != 0;
        let rmode = (word >> 19) & 3;
        let opcode = (word >> 16) & 7;
        return match (rmode, opcode) {
            (0b00, 0b110) if int_w64 == double => Ok(DbtOp::FpMovGpr {
                double,
                rd,
                rn,
                to_gpr: true,
            }),
            (0b00, 0b111) if int_w64 == double => Ok(DbtOp::FpMovGpr {
                double,
                rd,
                rn,
                to_gpr: false,
            }),
            (0b00, 0b010) => Ok(DbtOp::FpCvt {
                int_w64,
                double,
                kind: FpCvtKind::Scvtf,
                rd,
                rn,
            }),
            (0b00, 0b011) => Ok(DbtOp::FpCvt {
                int_w64,
                double,
                kind: FpCvtKind::Ucvtf,
                rd,
                rn,
            }),
            (0b11, 0b000) => Ok(DbtOp::FpCvt {
                int_w64,
                double,
                kind: FpCvtKind::Fcvtzs,
                rd,
                rn,
            }),
            (0b11, 0b001) => Ok(DbtOp::FpCvt {
                int_w64,
                double,
                kind: FpCvtKind::Fcvtzu,
                rd,
                rn,
            }),
            (0..=2, 0 | 1) => Ok(DbtOp::FpCvtRound {
                int_w64,
                double,
                unsigned: opcode == 1,
                rmode: rmode as u8,
                rd,
                rn,
            }),
            // FCVTAS / FCVTAU (ties-away-from-zero): rmode=00, opcode=100 (signed) | 101 (unsigned).
            (0b00, 0b100 | 0b101) => Ok(DbtOp::FpCvtRound {
                int_w64,
                double,
                unsigned: opcode == 0b101,
                rmode: 3,
                rd,
                rn,
            }),
            _ => Err(DecodeError::Unsupported(word)),
        };
    }

    // ADR: 0 immlo(2) 10000 immhi(19) Rd
    if word & 0x9f00_0000 == 0x1000_0000 {
        let immediate = i64::from((((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3));
        let offset = if immediate & 0x10_0000 != 0 {
            immediate - 0x20_0000
        } else {
            immediate
        };
        return Ok(DbtOp::Adr { rd, offset });
    }

    // SBFM (0x1300_0000) / BFM (0x3300_0000) / UBFM (0x5300_0000):
    // sf opc(2) 100110 N immr(6) imms(6) Rn Rd
    // Covers LSL/LSR/ASR/UXTB/UXTH/SXTB/SXTH/SXTW/BFI/BFXIL/BFC and general bitfield ops.
    let bf_opc = word & 0x7f80_0000;
    if bf_opc == 0x1300_0000 || bf_opc == 0x3300_0000 || bf_opc == 0x5300_0000 {
        let n_bit = word & (1 << 22) != 0;
        let immr = ((word >> 16) & 0x3f) as u8;
        let imms = ((word >> 10) & 0x3f) as u8;
        match width {
            Width::W32 if n_bit || immr >= 32 || imms >= 32 => {
                return Err(DecodeError::ReservedEncoding(word));
            }
            Width::X64 if !n_bit => {
                return Err(DecodeError::ReservedEncoding(word));
            }
            _ => {}
        }
        if bf_opc == 0x3300_0000 {
            return Ok(DbtOp::BitfieldInsert {
                width,
                rd,
                rn,
                immr,
                imms,
            });
        }
        return Ok(DbtOp::BitfieldMove {
            width,
            rd,
            rn,
            immr,
            imms,
            signed: word & (1 << 30) == 0,
        });
    }

    // CSEL/CSINC/CSINV/CSNEG: sf op 0 11010100 Rm cond(4) 0 o2 Rn Rd
    if word & 0x3fe0_0800 == 0x1a80_0000 {
        let op = match (word & (1 << 30) != 0, word & (1 << 10) != 0) {
            (false, false) => CondSelectOp::Sel,
            (false, true) => CondSelectOp::Inc,
            (true, false) => CondSelectOp::Inv,
            (true, true) => CondSelectOp::Neg,
        };
        return Ok(DbtOp::CondSelect {
            width,
            rd,
            rn,
            rm,
            cond: ((word >> 12) & 0xf) as u8,
            op,
        });
    }

    // TBZ/TBNZ: b5 011011 op b40 imm14 Rt
    if word & 0x7e00_0000 == 0x3600_0000 {
        let b5 = ((word >> 31) & 1) as u8;
        let b40 = ((word >> 19) & 0x1f) as u8;
        let bit = (b5 << 5) | b40;
        let imm14 = i64::from((word >> 5) & 0x3fff);
        let disp = if imm14 & 0x2000 != 0 {
            imm14 - 0x4000
        } else {
            imm14
        };
        return Ok(DbtOp::Tbz {
            rt: rd,
            bit,
            offset: disp * 4,
            nonzero: word & (1 << 24) != 0,
        });
    }

    // Unconditional branch B: 000101 imm26
    if word & 0xfc00_0000 == 0x1400_0000 {
        let imm26 = i64::from(word & 0x03ff_ffff);
        let disp = if imm26 & 0x0200_0000 != 0 {
            imm26 - 0x0400_0000
        } else {
            imm26
        };
        return Ok(DbtOp::B { offset: disp * 4 });
    }

    // Conditional branch B.cond: 01010100 imm19 0 cond
    if word & 0xff00_0010 == 0x5400_0000 {
        let imm19 = i64::from((word >> 5) & 0x7ffff);
        let disp = if imm19 & 0x40000 != 0 {
            imm19 - 0x80000
        } else {
            imm19
        };
        return Ok(DbtOp::BCond {
            cond: (word & 0xf) as u8,
            offset: disp * 4,
        });
    }

    if extended_isa {
        // Scalar FP B/H unsigned immediate LDR/STR: 0(half) 111101 0L imm12 Rn Rt
        if word & 0xbf80_0000 == 0x3d00_0000 {
            let half = word & (1 << 30) != 0;
            let imm12 = ((word >> 10) & 0xfff) as i16;
            let offset = if half { imm12 << 1 } else { imm12 };
            return Ok(DbtOp::ExtSimdMem(ExtSimdMemOp::ScalarBh {
                size: if half { 2 } else { 1 },
                load: word & (1 << 22) != 0,
                mode: 0,
                offset,
                rt: rd,
                rn,
            }));
        }
        // Scalar FP B/H unscaled LDUR/STUR: 0(half) 111100 0L 0 imm9 00 Rn Rt
        if word & 0xbfa0_0c00 == 0x3c00_0000 {
            let half = word & (1 << 30) != 0;
            let imm9_raw = ((word >> 12) & 0x1ff) as i16;
            let offset = if imm9_raw & 0x100 != 0 {
                imm9_raw - 0x200
            } else {
                imm9_raw
            };
            return Ok(DbtOp::ExtSimdMem(ExtSimdMemOp::ScalarBh {
                size: if half { 2 } else { 1 },
                load: word & (1 << 22) != 0,
                mode: 0,
                offset,
                rt: rd,
                rn,
            }));
        }
        // AdvSIMD load/store multiple structures (LD1..4 / ST1..4, non-post & post-index):
        // 0 Q 001100 P L 0 Rm(5) opcode(4) size(2) Rn Rt
        if word & 0xbf20_0000 == 0x0c00_0000 {
            let post_bit = word & (1 << 23) != 0;
            if !post_bit && rm != 0 {
                return Err(DecodeError::ReservedEncoding(word));
            }
            let q = word & (1 << 30) != 0;
            let load = word & (1 << 22) != 0;
            let opcode = (word >> 12) & 0xf;
            let size = (word >> 10) & 3;
            let (rpt, selem) = match opcode {
                0b0000 => (1u8, 4u8),
                0b0010 => (4u8, 1u8),
                0b0100 => (1u8, 3u8),
                0b0110 => (3u8, 1u8),
                0b0111 => (1u8, 1u8),
                0b1000 => (1u8, 2u8),
                0b1010 => (2u8, 1u8),
                _ => return Err(DecodeError::ReservedEncoding(word)),
            };
            if selem > 1 && size == 3 && !q {
                return Err(DecodeError::ReservedEncoding(word));
            }
            let elem = elem_from_u32(size);
            let post = if !post_bit {
                VecPostIndex::None
            } else if rm == 31 {
                VecPostIndex::Imm
            } else {
                VecPostIndex::Reg(rm)
            };
            return Ok(DbtOp::ExtSimdMem(ExtSimdMemOp::MultiStruct {
                q,
                load,
                rpt,
                selem,
                elem,
                rt: rd,
                rn,
                post,
            }));
        }
        // AdvSIMD load/store single structure (LD1..4 / ST1..4 lane & LD1R..LD4R replicate):
        // 0 Q 001101 P L R Rm(5) opcode(3) S(1) size(2) Rn Rt
        if word & 0xbf00_0000 == 0x0d00_0000 {
            let post_bit = word & (1 << 23) != 0;
            if !post_bit && rm != 0 {
                return Err(DecodeError::ReservedEncoding(word));
            }
            let q = (word >> 30) & 1;
            let load = word & (1 << 22) != 0;
            let r_bit = (word >> 21) & 1;
            let opcode = (word >> 13) & 7;
            let s_bit = (word >> 12) & 1;
            let size = (word >> 10) & 3;
            let selem = (((opcode & 1) << 1) | r_bit) as u8 + 1;
            let post = if !post_bit {
                VecPostIndex::None
            } else if rm == 31 {
                VecPostIndex::Imm
            } else {
                VecPostIndex::Reg(rm)
            };
            if opcode >> 1 == 3 {
                if !load || s_bit != 0 {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                return Ok(DbtOp::ExtSimdMem(ExtSimdMemOp::SingleReplicate {
                    q: q != 0,
                    selem,
                    elem: elem_from_u32(size),
                    rt: rd,
                    rn,
                    post,
                }));
            }
            let (elem, index) = match opcode >> 1 {
                0 => (VecElemSize::B8, ((q << 3) | (s_bit << 2) | size) as u8),
                1 if size & 1 == 0 => (
                    VecElemSize::H16,
                    ((q << 2) | (s_bit << 1) | (size >> 1)) as u8,
                ),
                2 if size == 0 => (VecElemSize::S32, ((q << 1) | s_bit) as u8),
                2 if size == 1 && s_bit == 0 => (VecElemSize::D64, q as u8),
                _ => return Err(DecodeError::ReservedEncoding(word)),
            };
            return Ok(DbtOp::ExtSimdMem(ExtSimdMemOp::SingleLane {
                load,
                selem,
                elem,
                index,
                rt: rd,
                rn,
                post,
            }));
        }
        // AdvSIMD scalar DUP (element): 010 11110000 imm5(5) 000001 Rn Rd
        if word & 0xffe0_fc00 == 0x5e00_0400 {
            let imm5 = ((word >> 16) & 0x1f) as u8;
            let (elem, index) = if imm5 & 1 != 0 {
                (VecElemSize::B8, imm5 >> 1)
            } else if imm5 & 2 != 0 {
                (VecElemSize::H16, imm5 >> 2)
            } else if imm5 & 4 != 0 {
                (VecElemSize::S32, imm5 >> 3)
            } else if imm5 & 8 != 0 {
                (VecElemSize::D64, imm5 >> 4)
            } else {
                return Err(DecodeError::ReservedEncoding(word));
            };
            return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::ScalarDupElem {
                elem,
                index,
                rd,
                rn,
            }));
        }
        // Scalar FP data-processing (3 source) unallocated ftype == 10 (000 11111 10 ...):
        // Note: ftype == 11 (0x1fc0_0000) is ARMv8.2-FP16 FMADD/FMSUB and stays Unsupported.
        if word & 0xffc0_0000 == 0x1f80_0000 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        // AdvSIMD vector & scalar FMLA / FMLS / scalar FMUL (by element, S/D):
        // vector: 0 Q 0 01111 1 sz L M Rm(4) opcode(4) H 0 Rn Rd
        // scalar: 0 1 0 11111 1 sz L M Rm(4) opcode(4) H 0 Rn Rd
        if (word & 0xbf80_0400 == 0x0f80_0000) || (word & 0xff80_0400 == 0x5f80_0000) {
            let scalar = word & (1 << 28) != 0;
            let q = word & (1 << 30) != 0;
            let double = word & (1 << 22) != 0;
            let l = ((word >> 21) & 1) as u8;
            let h = ((word >> 11) & 1) as u8;
            let opcode = (word >> 12) & 0xf;
            let kind_opt = match opcode {
                0b1001 => Some(0u8), // FMUL (by element)
                0b0001 => Some(1u8), // FMLA (by element)
                0b0101 => Some(2u8), // FMLS (by element)
                _ => None,
            };
            if let Some(kind) = kind_opt {
                if double && ((!scalar && !q) || l != 0) {
                    return Err(DecodeError::ReservedEncoding(word));
                }
                let index = if double { h } else { (h << 1) | l };
                return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::FpByElem {
                    scalar,
                    q,
                    double,
                    kind,
                    index,
                    rd,
                    rn,
                    rm: ((word >> 16) & 0x1f) as u8,
                }));
            }
        }
        // AdvSIMD XTN/XTN2 (0 Q 0 01110 size 10000 10010 10 Rn Rd)
        if word & 0xbf3f_fc00 == 0x0e21_2800 {
            let size = (word >> 22) & 3;
            if size == 3 {
                return Err(DecodeError::ReservedEncoding(word));
            }
            return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::Xtn {
                q: word & (1 << 30) != 0,
                elem: elem_from_u32(size),
                rd,
                rn,
            }));
        }
        // AdvSIMD SHLL/SHLL2 (0 Q 1 01110 size 10000 10011 10 Rn Rd)
        if word & 0xbf3f_fc00 == 0x2e21_3800 {
            let size = (word >> 22) & 3;
            let (elem, shift) = match size {
                0 => (VecElemSize::B8, 8u8),
                1 => (VecElemSize::H16, 16u8),
                2 => (VecElemSize::S32, 32u8),
                _ => return Err(DecodeError::ReservedEncoding(word)),
            };
            return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::Shll {
                q: word & (1 << 30) != 0,
                elem,
                unsigned: true,
                shift,
                rd,
                rn,
            }));
        }
        // AdvSIMD FCVTN/FCVTN2 (0 Q 0 01110 0 sz 10000 10110 10 Rn Rd)
        // and FCVTL/FCVTL2   (0 Q 0 01110 0 sz 10000 10111 10 Rn Rd)
        if word & 0xbfbf_ec00 == 0x0e21_6800 {
            let q = word & (1 << 30) != 0;
            let half = word & (1 << 22) == 0;
            let lengthen = word & (1 << 12) != 0;
            return Ok(DbtOp::ExtSimdFp(if lengthen {
                ExtSimdFpOp::Fcvtl { q, half, rd, rn }
            } else {
                ExtSimdFpOp::Fcvtn { q, half, rd, rn }
            }));
        }
        // Scalar FCCMP / FCCMPE: 000 11110 0(double) 1 Rm cond(4) 01 Rn 0(e) nzcv(4)
        if word & 0xffa0_0c00 == 0x1e20_0400 {
            return Ok(DbtOp::ExtSimdFp(ExtSimdFpOp::FpCCmp {
                double: word & (1 << 22) != 0,
                cond: ((word >> 12) & 0xf) as u8,
                nzcv_imm: (word & 0xf) as u8,
                rn,
                rm,
            }));
        }
    }

    Err(DecodeError::Unsupported(word))
}

#[inline]
fn decode_brk(word: u32) -> Option<u16> {
    if word & 0xffe0_001f == 0xd420_0000 {
        Some(((word >> 5) & 0xffff) as u16)
    } else {
        None
    }
}

fn reg(n: u8, role: Reg31Role) -> Result<Reg, MachineError> {
    Reg::new(n, role).map_err(MachineError::InvalidRegister)
}

/// Reference interpreter step for the expanded `DbtOp` instruction set.
/// Delegates base instructions directly to `guest_machine::step`.
pub fn step_dbt(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
) -> Result<StepOutcome, MachineError> {
    let mut monitor = ExclusiveMonitor::default();
    step_dbt_with_monitor(cpu, mem, return_sentinel, &mut monitor)
}

/// Reference interpreter step preserving single-threaded exclusive monitor state.
pub fn step_dbt_with_monitor(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    monitor: &mut ExclusiveMonitor,
) -> Result<StepOutcome, MachineError> {
    let mut fp = FpRegs::default();
    step_dbt_with_fp(cpu, mem, return_sentinel, monitor, &mut fp)
}

/// Reference interpreter step preserving exclusive monitor and scalar FP registers.
pub fn step_dbt_with_fp(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    monitor: &mut ExclusiveMonitor,
    fp: &mut FpRegs,
) -> Result<StepOutcome, MachineError> {
    let mut vecs = VecRegs {
        lo: fp.v,
        hi: [0; 32],
    };
    let out = step_dbt_with_vec(cpu, mem, return_sentinel, monitor, &mut vecs);
    fp.v = vecs.lo;
    out
}

/// Reference interpreter step preserving exclusive monitor and 128-bit NEON/FP registers.
pub fn step_dbt_with_vec(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    monitor: &mut ExclusiveMonitor,
    vecs: &mut VecRegs,
) -> Result<StepOutcome, MachineError> {
    step_dbt_with_vec_inner(cpu, mem, return_sentinel, monitor, vecs, false)
}

fn step_dbt_with_vec_inner(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    monitor: &mut ExclusiveMonitor,
    vecs: &mut VecRegs,
    extended_isa: bool,
) -> Result<StepOutcome, MachineError> {
    if return_sentinel & 3 != 0 {
        return Err(MachineError::InvalidSentinel(return_sentinel));
    }
    let pc = cpu.pc();
    let word = mem
        .fetch_u32(pc)
        .map_err(|error| MachineError::Memory { pc, error })?;
    let op =
        decode_dbt_inner(word, extended_isa).map_err(|error| MachineError::Decode { pc, error })?;
    let DbtOp::Base(_) = op else {
        let mut next = cpu.clone();
        let pc_fault = |error| MachineError::InvalidPc { pc, error };
        let mem_fault = |error| MachineError::Memory { pc, error };
        use Reg31Role::{StackPointer as Sp, Zero as Zr};
        match op {
            DbtOp::Base(_) => unreachable!(),
            DbtOp::MovN {
                width,
                rd,
                imm16,
                hw,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let v = (!(u64::from(imm16) << (u32::from(hw) * 16))) & width_mask(width);
                next.write(reg(rd, Zr)?, width, v);
            }
            DbtOp::MovK {
                width,
                rd,
                imm16,
                hw,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let shift = u32::from(hw) * 16;
                let r = reg(rd, Zr)?;
                let cur = cpu.read(r, width);
                let v = (cur & !(0xffff_u64 << shift)) | (u64::from(imm16) << shift);
                next.write(r, width, v & width_mask(width));
            }
            DbtOp::AddSubReg {
                width,
                rd,
                rn,
                rm,
                shift,
                amount,
                sub,
                set_flags,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let lhs = cpu.read(reg(rn, Zr)?, width);
                let rhs = apply_shift(width, cpu.read(reg(rm, Zr)?, width), shift, amount);
                let (val, flags) = if sub {
                    sub_flags(width, lhs, rhs)
                } else {
                    add_flags(width, lhs, rhs)
                };
                next.write(reg(rd, Zr)?, width, val);
                if set_flags {
                    next.nzcv = flags;
                }
            }
            DbtOp::AddUxtwX { rd, rn, rm, amount } | DbtOp::AddSxtwX { rd, rn, rm, amount } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let lhs = cpu.read(reg(rn, Sp)?, Width::X64);
                let wm = cpu.read(reg(rm, Zr)?, Width::W32);
                let extended = if matches!(op, DbtOp::AddSxtwX { .. }) {
                    (wm as i32 as i64) as u64
                } else {
                    wm
                };
                next.write(
                    reg(rd, Sp)?,
                    Width::X64,
                    lhs.wrapping_add(extended << amount),
                );
            }
            DbtOp::AddSubExt {
                width,
                rd,
                rn,
                rm,
                option,
                amount,
                sub,
                set_flags,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let lhs = cpu.read(reg(rn, Sp)?, width);
                let raw_m = cpu.read(reg(rm, Zr)?, Width::X64);
                let ext = match option {
                    0 => u64::from(raw_m as u8),
                    1 => u64::from(raw_m as u16),
                    2 => u64::from(raw_m as u32),
                    3 => raw_m,
                    4 => (raw_m as i8 as i64) as u64,
                    5 => (raw_m as i16 as i64) as u64,
                    6 => (raw_m as i32 as i64) as u64,
                    _ => raw_m,
                };
                let rhs = (ext << amount) & width_mask(width);
                let (val, flags) = if sub {
                    sub_flags(width, lhs, rhs)
                } else {
                    add_flags(width, lhs, rhs)
                };
                let dst_role = if set_flags { Zr } else { Sp };
                next.write(reg(rd, dst_role)?, width, val);
                if set_flags {
                    next.nzcv = flags;
                }
            }
            DbtOp::LogicalReg {
                width,
                rd,
                rn,
                rm,
                shift,
                amount,
                op,
                invert_m,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let m = width_mask(width);
                let lhs = cpu.read(reg(rn, Zr)?, width);
                let mut rhs = apply_shift(width, cpu.read(reg(rm, Zr)?, width), shift, amount);
                if invert_m {
                    rhs = (!rhs) & m;
                }
                let val = match op {
                    LogicOp::And | LogicOp::Ands => lhs & rhs,
                    LogicOp::Orr => lhs | rhs,
                    LogicOp::Eor => lhs ^ rhs,
                } & m;
                next.write(reg(rd, Zr)?, width, val);
                if op == LogicOp::Ands {
                    let sign = if width == Width::W32 {
                        1 << 31
                    } else {
                        1 << 63
                    };
                    next.nzcv = Nzcv {
                        n: val & sign != 0,
                        z: val == 0,
                        c: false,
                        v: false,
                    };
                }
            }
            DbtOp::LoadStoreByteUimm {
                rt,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let r = reg(rt, Zr)?;
                if load {
                    let mut b = [0u8; 1];
                    mem.read(addr, &mut b).map_err(mem_fault)?;
                    next.write(r, Width::W32, u64::from(b[0]));
                } else {
                    let b = [cpu.read(r, Width::W32) as u8];
                    mem.write(addr, &b).map_err(mem_fault)?;
                    monitor.valid = false;
                }
            }
            DbtOp::LoadStoreHalfUimm {
                rt,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let r = reg(rt, Zr)?;
                if load {
                    let mut b = [0u8; 2];
                    mem.read(addr, &mut b).map_err(mem_fault)?;
                    next.write(r, Width::W32, u64::from(u16::from_le_bytes(b)));
                } else {
                    let b = (cpu.read(r, Width::W32) as u16).to_le_bytes();
                    mem.write(addr, &b).map_err(mem_fault)?;
                    monitor.valid = false;
                }
            }
            DbtOp::LoadSignedWordUimm { rt, rn, offset } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let r = reg(rt, Zr)?;
                let val = mem.read_u32(addr).map_err(mem_fault)?;
                next.write(r, Width::X64, (val as i32 as i64) as u64);
            }
            DbtOp::LoadStorePair {
                width,
                mode,
                rt,
                rt2,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let rn_reg = reg(rn, Sp)?;
                let r1 = reg(rt, Zr)?;
                let r2 = reg(rt2, Zr)?;
                let base = cpu.read(rn_reg, Width::X64);
                let (addr, wb) = match mode {
                    PairMode::SignedOffset => (
                        base.checked_add_signed(offset)
                            .ok_or_else(|| mem_fault(MemError::AddressOverflow))?,
                        None,
                    ),
                    PairMode::PreIndex => {
                        let ea = base
                            .checked_add_signed(offset)
                            .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                        (ea, Some(ea))
                    }
                    PairMode::PostIndex => {
                        let next_rn = base
                            .checked_add_signed(offset)
                            .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                        (base, Some(next_rn))
                    }
                };
                if load {
                    if width == Width::W32 {
                        let mut b = [0u8; 8];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        let v1 = u32::from_le_bytes(b[0..4].try_into().unwrap());
                        let v2 = u32::from_le_bytes(b[4..8].try_into().unwrap());
                        next.write(r1, Width::W32, u64::from(v1));
                        next.write(r2, Width::W32, u64::from(v2));
                    } else {
                        let mut b = [0u8; 16];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        let v1 = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        let v2 = u64::from_le_bytes(b[8..16].try_into().unwrap());
                        next.write(r1, Width::X64, v1);
                        next.write(r2, Width::X64, v2);
                    }
                } else if width == Width::W32 {
                    let v1 = (cpu.read(r1, Width::W32) as u32).to_le_bytes();
                    let v2 = (cpu.read(r2, Width::W32) as u32).to_le_bytes();
                    let mut b = [0u8; 8];
                    b[0..4].copy_from_slice(&v1);
                    b[4..8].copy_from_slice(&v2);
                    mem.write(addr, &b).map_err(mem_fault)?;
                } else {
                    let v1 = cpu.read(r1, Width::X64).to_le_bytes();
                    let v2 = cpu.read(r2, Width::X64).to_le_bytes();
                    let mut b = [0u8; 16];
                    b[0..8].copy_from_slice(&v1);
                    b[8..16].copy_from_slice(&v2);
                    mem.write(addr, &b).map_err(mem_fault)?;
                    monitor.valid = false;
                }
                if let Some(wb_val) = wb {
                    next.write(rn_reg, Width::X64, wb_val);
                }
            }
            DbtOp::LogicalImm {
                width,
                rd,
                rn,
                imm,
                op,
                set_flags,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let a = cpu.read(reg(rn, Zr)?, width);
                let res = match op {
                    LogicOp::And | LogicOp::Ands => a & imm,
                    LogicOp::Orr => a | imm,
                    LogicOp::Eor => a ^ imm,
                };
                let dst_role = if set_flags { Zr } else { Sp };
                next.write(reg(rd, dst_role)?, width, res);
                if set_flags {
                    let sign_bit = if width == Width::X64 {
                        1u64 << 63
                    } else {
                        1u64 << 31
                    };
                    let masked = if width == Width::X64 {
                        res
                    } else {
                        res & 0xffff_ffff
                    };
                    next.nzcv = Nzcv {
                        n: masked & sign_bit != 0,
                        z: masked == 0,
                        c: false,
                        v: false,
                    };
                }
            }
            DbtOp::FpLoadStorePair {
                elem_size,
                mode,
                rt,
                rt2,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let rn_reg = reg(rn, Sp)?;
                let base = cpu.read(rn_reg, Width::X64);
                let (addr, wb) = match mode {
                    PairMode::SignedOffset => (
                        base.checked_add_signed(offset)
                            .ok_or_else(|| mem_fault(MemError::AddressOverflow))?,
                        None,
                    ),
                    PairMode::PreIndex => {
                        let ea = base
                            .checked_add_signed(offset)
                            .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                        (ea, Some(ea))
                    }
                    PairMode::PostIndex => {
                        let next_rn = base
                            .checked_add_signed(offset)
                            .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                        (base, Some(next_rn))
                    }
                };
                let i1 = usize::from(rt & 31);
                let i2 = usize::from(rt2 & 31);
                match (elem_size, load) {
                    (4, true) => {
                        let mut b = [0u8; 8];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[i1] = u64::from(u32::from_le_bytes(b[0..4].try_into().unwrap()));
                        vecs.hi[i1] = 0;
                        vecs.lo[i2] = u64::from(u32::from_le_bytes(b[4..8].try_into().unwrap()));
                        vecs.hi[i2] = 0;
                    }
                    (4, false) => {
                        let mut b = [0u8; 8];
                        b[0..4].copy_from_slice(&(vecs.lo[i1] as u32).to_le_bytes());
                        b[4..8].copy_from_slice(&(vecs.lo[i2] as u32).to_le_bytes());
                        mem.write(addr, &b).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (8, true) => {
                        let mut b = [0u8; 16];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[i1] = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        vecs.hi[i1] = 0;
                        vecs.lo[i2] = u64::from_le_bytes(b[8..16].try_into().unwrap());
                        vecs.hi[i2] = 0;
                    }
                    (8, false) => {
                        let mut b = [0u8; 16];
                        b[0..8].copy_from_slice(&vecs.lo[i1].to_le_bytes());
                        b[8..16].copy_from_slice(&vecs.lo[i2].to_le_bytes());
                        mem.write(addr, &b).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (16, true) => {
                        let mut b = [0u8; 32];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[i1] = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        vecs.hi[i1] = u64::from_le_bytes(b[8..16].try_into().unwrap());
                        vecs.lo[i2] = u64::from_le_bytes(b[16..24].try_into().unwrap());
                        vecs.hi[i2] = u64::from_le_bytes(b[24..32].try_into().unwrap());
                    }
                    (16, false) => {
                        let mut b = [0u8; 32];
                        b[0..8].copy_from_slice(&vecs.lo[i1].to_le_bytes());
                        b[8..16].copy_from_slice(&vecs.hi[i1].to_le_bytes());
                        b[16..24].copy_from_slice(&vecs.lo[i2].to_le_bytes());
                        b[24..32].copy_from_slice(&vecs.hi[i2].to_le_bytes());
                        mem.write(addr, &b).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    _ => unreachable!(),
                }
                if let Some(wb_val) = wb {
                    next.write(rn_reg, Width::X64, wb_val);
                }
            }
            DbtOp::MaddSub {
                width,
                rd,
                rn,
                rm,
                ra,
                sub,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let lhs = cpu.read(reg(rn, Zr)?, width);
                let rhs = cpu.read(reg(rm, Zr)?, width);
                let acc = cpu.read(reg(ra, Zr)?, width);
                let val = match width {
                    Width::W32 => {
                        let prod = (lhs as u32).wrapping_mul(rhs as u32);
                        let res = if sub {
                            (acc as u32).wrapping_sub(prod)
                        } else {
                            (acc as u32).wrapping_add(prod)
                        };
                        u64::from(res)
                    }
                    Width::X64 => {
                        let prod = lhs.wrapping_mul(rhs);
                        if sub {
                            acc.wrapping_sub(prod)
                        } else {
                            acc.wrapping_add(prod)
                        }
                    }
                };
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::MaddLong {
                rd,
                rn,
                rm,
                ra,
                signed,
                sub,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let lhs = cpu.read(reg(rn, Zr)?, Width::W32) as u32;
                let rhs = cpu.read(reg(rm, Zr)?, Width::W32) as u32;
                let acc = cpu.read(reg(ra, Zr)?, Width::X64);
                let prod = if signed {
                    i64::from(lhs as i32).wrapping_mul(i64::from(rhs as i32)) as u64
                } else {
                    u64::from(lhs).wrapping_mul(u64::from(rhs))
                };
                let val = if sub {
                    acc.wrapping_sub(prod)
                } else {
                    acc.wrapping_add(prod)
                };
                next.write(reg(rd, Zr)?, Width::X64, val);
            }
            DbtOp::Div {
                width,
                rd,
                rn,
                rm,
                signed,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let num = cpu.read(reg(rn, Zr)?, width);
                let den = cpu.read(reg(rm, Zr)?, width);
                let val = if den == 0 {
                    0
                } else {
                    match (width, signed) {
                        (Width::W32, false) => u64::from((num as u32) / (den as u32)),
                        (Width::W32, true) => {
                            (num as u32 as i32).wrapping_div(den as u32 as i32) as u32 as u64
                        }
                        (Width::X64, false) => num / den,
                        (Width::X64, true) => (num as i64).wrapping_div(den as i64) as u64,
                    }
                };
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::Adr { rd, offset } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let val = pc.wrapping_add_signed(offset);
                next.write(reg(rd, Zr)?, Width::X64, val);
            }
            DbtOp::BitfieldMove {
                width,
                rd,
                rn,
                immr,
                imms,
                signed,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let src = cpu.read(reg(rn, Zr)?, width);
                let val = eval_bitfield_move(width, src, immr, imms, signed);
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::BitfieldInsert {
                width,
                rd,
                rn,
                immr,
                imms,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let dst = cpu.read(reg(rd, Zr)?, width);
                let src = cpu.read(reg(rn, Zr)?, width);
                let val = eval_bitfield_insert(width, dst, src, immr, imms);
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::CondSelect {
                width,
                rd,
                rn,
                rm,
                cond,
                op,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let m = width_mask(width);
                let val = if cond_holds(cond, cpu.nzcv) {
                    cpu.read(reg(rn, Zr)?, width)
                } else {
                    let v = cpu.read(reg(rm, Zr)?, width);
                    match op {
                        CondSelectOp::Sel => v,
                        CondSelectOp::Inc => v.wrapping_add(1) & m,
                        CondSelectOp::Inv => (!v) & m,
                        CondSelectOp::Neg => v.wrapping_neg() & m,
                    }
                };
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::ShiftVar {
                width,
                rd,
                rn,
                rm,
                shift,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let mask = if width == Width::X64 { 63u64 } else { 31u64 };
                let val = cpu.read(reg(rn, Zr)?, width);
                let amount = (cpu.read(reg(rm, Zr)?, width) & mask) as u8;
                next.write(reg(rd, Zr)?, width, apply_shift(width, val, shift, amount));
            }
            DbtOp::Extr {
                width,
                rd,
                rn,
                rm,
                lsb,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let hi = cpu.read(reg(rn, Zr)?, width);
                let lo = cpu.read(reg(rm, Zr)?, width);
                let bits = if width == Width::X64 { 64u32 } else { 32u32 };
                let val = if lsb == 0 {
                    lo
                } else {
                    ((lo >> u32::from(lsb)) | (hi << (bits - u32::from(lsb)))) & width_mask(width)
                };
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::BitUnary { width, rd, rn, op } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let src = cpu.read(reg(rn, Zr)?, width);
                let val = match (width, op) {
                    (Width::W32, BitOp::Rbit) => u64::from((src as u32).reverse_bits()),
                    (Width::X64, BitOp::Rbit) => src.reverse_bits(),
                    (Width::W32, BitOp::Rev16) => {
                        let x = src as u32;
                        u64::from(((x & 0x00ff_00ff) << 8) | ((x & 0xff00_ff00) >> 8))
                    }
                    (Width::X64, BitOp::Rev16) => {
                        ((src & 0x00ff_00ff_00ff_00ff) << 8) | ((src & 0xff00_ff00_ff00_ff00) >> 8)
                    }
                    (Width::X64, BitOp::Rev32) => {
                        let lo = u64::from((src as u32).swap_bytes());
                        let hi = u64::from(((src >> 32) as u32).swap_bytes());
                        lo | (hi << 32)
                    }
                    (Width::W32, BitOp::Rev) | (Width::W32, BitOp::Rev32) => {
                        u64::from((src as u32).swap_bytes())
                    }
                    (Width::X64, BitOp::Rev) => src.swap_bytes(),
                    (Width::W32, BitOp::Clz) => u64::from((src as u32).leading_zeros()),
                    (Width::X64, BitOp::Clz) => u64::from(src.leading_zeros()),
                    (Width::W32, BitOp::Cls) => {
                        let s = src as u32 as i32;
                        let x = (s ^ (s >> 31)) as u32;
                        u64::from(x.leading_zeros() - 1)
                    }
                    (Width::X64, BitOp::Cls) => {
                        let s = src as i64;
                        let x = (s ^ (s >> 63)) as u64;
                        u64::from(x.leading_zeros() - 1)
                    }
                };
                next.write(reg(rd, Zr)?, width, val);
            }
            DbtOp::CondCmp {
                width,
                rn,
                rm_or_imm,
                cond,
                nzcv,
                sub,
                is_imm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                if cond_holds(cond, cpu.nzcv) {
                    let lhs = cpu.read(reg(rn, Zr)?, width);
                    let rhs = if is_imm {
                        u64::from(rm_or_imm)
                    } else {
                        cpu.read(reg(rm_or_imm, Zr)?, width)
                    };
                    let (_, flags) = if sub {
                        sub_flags(width, lhs, rhs)
                    } else {
                        add_flags(width, lhs, rhs)
                    };
                    next.nzcv = flags;
                } else {
                    next.nzcv = Nzcv {
                        n: nzcv & 8 != 0,
                        z: nzcv & 4 != 0,
                        c: nzcv & 2 != 0,
                        v: nzcv & 1 != 0,
                    };
                }
            }
            DbtOp::LoadStoreUnscaled {
                rt,
                rn,
                offset,
                size,
                load,
                sign_extend,
                dst_w64,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add_signed(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let r = reg(rt, Zr)?;
                if load {
                    match (size, sign_extend, dst_w64) {
                        (1, false, _) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(b[0]));
                        }
                        (1, true, false) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, (b[0] as i8 as i32) as u32 as u64);
                        }
                        (1, true, true) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::X64, (b[0] as i8 as i64) as u64);
                        }
                        (2, false, _) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(u16::from_le_bytes(b)));
                        }
                        (2, true, false) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            let v = u16::from_le_bytes(b);
                            next.write(r, Width::W32, (v as i16 as i32) as u32 as u64);
                        }
                        (2, true, true) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            let v = u16::from_le_bytes(b);
                            next.write(r, Width::X64, (v as i16 as i64) as u64);
                        }
                        (4, false, _) => {
                            let val = mem.read_u32(addr).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(val));
                        }
                        (4, true, _) => {
                            let val = mem.read_u32(addr).map_err(mem_fault)?;
                            next.write(r, Width::X64, (val as i32 as i64) as u64);
                        }
                        (8, false, _) => {
                            let val = mem.read_u64(addr).map_err(mem_fault)?;
                            next.write(r, Width::X64, val);
                        }
                        _ => return Err(mem_fault(MemError::AddressOverflow)),
                    }
                } else {
                    match size {
                        1 => mem
                            .write(addr, &[cpu.read(r, Width::W32) as u8])
                            .map_err(mem_fault)?,
                        2 => mem
                            .write(addr, &(cpu.read(r, Width::W32) as u16).to_le_bytes())
                            .map_err(mem_fault)?,
                        4 => mem
                            .write_u32(addr, cpu.read(r, Width::W32) as u32)
                            .map_err(mem_fault)?,
                        8 => mem
                            .write_u64(addr, cpu.read(r, Width::X64))
                            .map_err(mem_fault)?,
                        _ => return Err(mem_fault(MemError::AddressOverflow)),
                    }
                    monitor.valid = false;
                }
            }
            DbtOp::LoadStoreRegOffset {
                rt,
                rn,
                rm,
                extend,
                shift,
                size,
                load,
                sign_extend,
                dst_w64,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let rm_val = cpu.read(reg(rm, Zr)?, Width::X64);
                let idx = match extend {
                    IndexExtend::Uxtw => u64::from(rm_val as u32).wrapping_shl(u32::from(shift)),
                    IndexExtend::Lsl => rm_val.wrapping_shl(u32::from(shift)),
                    IndexExtend::Sxtw => {
                        ((rm_val as u32 as i32 as i64) as u64).wrapping_shl(u32::from(shift))
                    }
                    IndexExtend::Sxtx => rm_val.wrapping_shl(u32::from(shift)),
                };
                let addr = match extend {
                    IndexExtend::Sxtw | IndexExtend::Sxtx => base.checked_add_signed(idx as i64),
                    IndexExtend::Uxtw | IndexExtend::Lsl => base.checked_add(idx),
                }
                .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let r = reg(rt, Zr)?;
                if load {
                    match (size, sign_extend, dst_w64) {
                        (1, false, _) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(b[0]));
                        }
                        (1, true, false) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, (b[0] as i8 as i32) as u32 as u64);
                        }
                        (1, true, true) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::X64, (b[0] as i8 as i64) as u64);
                        }
                        (2, false, _) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(u16::from_le_bytes(b)));
                        }
                        (2, true, false) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            let v = u16::from_le_bytes(b);
                            next.write(r, Width::W32, (v as i16 as i32) as u32 as u64);
                        }
                        (2, true, true) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            let v = u16::from_le_bytes(b);
                            next.write(r, Width::X64, (v as i16 as i64) as u64);
                        }
                        (4, false, _) => {
                            let val = mem.read_u32(addr).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(val));
                        }
                        (4, true, _) => {
                            let val = mem.read_u32(addr).map_err(mem_fault)?;
                            next.write(r, Width::X64, (val as i32 as i64) as u64);
                        }
                        (8, false, _) => {
                            let val = mem.read_u64(addr).map_err(mem_fault)?;
                            next.write(r, Width::X64, val);
                        }
                        _ => return Err(mem_fault(MemError::AddressOverflow)),
                    }
                } else {
                    match size {
                        1 => mem
                            .write(addr, &[cpu.read(r, Width::W32) as u8])
                            .map_err(mem_fault)?,
                        2 => mem
                            .write(addr, &(cpu.read(r, Width::W32) as u16).to_le_bytes())
                            .map_err(mem_fault)?,
                        4 => mem
                            .write_u32(addr, cpu.read(r, Width::W32) as u32)
                            .map_err(mem_fault)?,
                        8 => mem
                            .write_u64(addr, cpu.read(r, Width::X64))
                            .map_err(mem_fault)?,
                        _ => return Err(mem_fault(MemError::AddressOverflow)),
                    }
                    monitor.valid = false;
                }
            }
            DbtOp::LoadExclusive { rt, rn, size } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let addr = cpu.read(reg(rn, Sp)?, Width::X64);
                let r = reg(rt, Zr)?;
                match size {
                    1 => {
                        let mut b = [0u8; 1];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        next.write(r, Width::W32, u64::from(b[0]));
                    }
                    2 => {
                        let mut b = [0u8; 2];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        next.write(r, Width::W32, u64::from(u16::from_le_bytes(b)));
                    }
                    4 => {
                        let val = mem.read_u32(addr).map_err(mem_fault)?;
                        next.write(r, Width::W32, u64::from(val));
                    }
                    8 => {
                        let val = mem.read_u64(addr).map_err(mem_fault)?;
                        next.write(r, Width::X64, val);
                    }
                    _ => return Err(mem_fault(MemError::AddressOverflow)),
                }
                *monitor = ExclusiveMonitor {
                    valid: true,
                    addr,
                    size,
                };
            }
            DbtOp::StoreExclusive { rs, rt, rn, size } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let addr = cpu.read(reg(rn, Sp)?, Width::X64);
                let status_reg = reg(rs, Zr)?;
                if monitor.valid && monitor.addr == addr && monitor.size == size {
                    let r = reg(rt, Zr)?;
                    match size {
                        1 => mem
                            .write(addr, &[cpu.read(r, Width::W32) as u8])
                            .map_err(mem_fault)?,
                        2 => mem
                            .write(addr, &(cpu.read(r, Width::W32) as u16).to_le_bytes())
                            .map_err(mem_fault)?,
                        4 => mem
                            .write_u32(addr, cpu.read(r, Width::W32) as u32)
                            .map_err(mem_fault)?,
                        8 => mem
                            .write_u64(addr, cpu.read(r, Width::X64))
                            .map_err(mem_fault)?,
                        _ => return Err(mem_fault(MemError::AddressOverflow)),
                    }
                    monitor.valid = false;
                    next.write(status_reg, Width::W32, 0);
                } else {
                    monitor.valid = false;
                    next.write(status_reg, Width::W32, 1);
                }
            }
            DbtOp::Clrex => {
                next.advance_pc(4).map_err(pc_fault)?;
                monitor.valid = false;
            }
            DbtOp::Barrier => {
                next.advance_pc(4).map_err(pc_fault)?;
            }
            DbtOp::ReadSysReg { rt, kind } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let val = match kind {
                    SysRegKind::CntfrqEl0 => 1_000_000_000,
                    SysRegKind::CntvctEl0 => next.advance_cntvct(1_000),
                    SysRegKind::CtrEl0 => 0x8444_c004,
                };
                next.write(reg(rt, Zr)?, Width::X64, val);
            }
            DbtOp::FpMovReg { double, rd, rn } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let v = vecs.lo[usize::from(rn & 31)];
                vecs.lo[usize::from(rd & 31)] = if double { v } else { u64::from(v as u32) };
                vecs.hi[usize::from(rd & 31)] = 0;
            }
            DbtOp::FpUnary { double, op, rd, rn } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let src = vecs.lo[usize::from(rn & 31)];
                let val = match op {
                    FpUnaryOp::Abs => {
                        if double {
                            src & 0x7fff_ffff_ffff_ffff
                        } else {
                            u64::from((src as u32) & 0x7fff_ffff)
                        }
                    }
                    FpUnaryOp::Neg => {
                        if double {
                            src ^ 0x8000_0000_0000_0000
                        } else {
                            u64::from((src as u32) ^ 0x8000_0000)
                        }
                    }
                    FpUnaryOp::Sqrt => {
                        if double {
                            f64::from_bits(src).sqrt().to_bits()
                        } else {
                            u64::from(f32::from_bits(src as u32).sqrt().to_bits())
                        }
                    }
                    FpUnaryOp::CvtPrecision => {
                        if double {
                            u64::from((f64::from_bits(src) as f32).to_bits())
                        } else {
                            f64::from(f32::from_bits(src as u32)).to_bits()
                        }
                    }
                    FpUnaryOp::RintN => eval_fp_aux(src, 0, double, 2),
                    FpUnaryOp::RintP => eval_fp_aux(src, 0, double, 3),
                    FpUnaryOp::RintM => eval_fp_aux(src, 0, double, 4),
                    FpUnaryOp::RintZ => eval_fp_aux(src, 0, double, 5),
                };
                vecs.lo[usize::from(rd & 31)] = val;
                vecs.hi[usize::from(rd & 31)] = 0;
            }
            DbtOp::FpMovGpr {
                double,
                rd,
                rn,
                to_gpr,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let w = if double { Width::X64 } else { Width::W32 };
                if to_gpr {
                    let v = vecs.lo[usize::from(rn & 31)] & width_mask(w);
                    next.write(reg(rd, Zr)?, w, v);
                } else {
                    let v = cpu.read(reg(rn, Zr)?, w);
                    vecs.lo[usize::from(rd & 31)] = v;
                    vecs.hi[usize::from(rd & 31)] = 0;
                }
            }
            DbtOp::FpMovImm {
                double: _,
                rd,
                bits,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                vecs.lo[usize::from(rd & 31)] = bits;
                vecs.hi[usize::from(rd & 31)] = 0;
            }
            DbtOp::FpArith {
                double,
                op,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let a = vecs.lo[usize::from(rn & 31)];
                let b = vecs.lo[usize::from(rm & 31)];
                let res = match op {
                    FpArithOp::Max => eval_fp_aux(a, b, double, 0),
                    FpArithOp::Min => eval_fp_aux(a, b, double, 1),
                    FpArithOp::Add | FpArithOp::Sub | FpArithOp::Mul | FpArithOp::Div => {
                        if double {
                            let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                            let z = match op {
                                FpArithOp::Add => x + y,
                                FpArithOp::Sub => x - y,
                                FpArithOp::Mul => x * y,
                                FpArithOp::Div => x / y,
                                _ => unreachable!(),
                            };
                            z.to_bits()
                        } else {
                            let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                            let z = match op {
                                FpArithOp::Add => x + y,
                                FpArithOp::Sub => x - y,
                                FpArithOp::Mul => x * y,
                                FpArithOp::Div => x / y,
                                _ => unreachable!(),
                            };
                            u64::from(z.to_bits())
                        }
                    }
                };
                vecs.lo[usize::from(rd & 31)] = res;
                vecs.hi[usize::from(rd & 31)] = 0;
            }
            DbtOp::FpCSelect {
                double,
                rd,
                rn,
                rm,
                cond,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let raw = if cond_holds(cond, cpu.nzcv) {
                    vecs.lo[usize::from(rn & 31)]
                } else {
                    vecs.lo[usize::from(rm & 31)]
                };
                vecs.lo[usize::from(rd & 31)] = if double { raw } else { u64::from(raw as u32) };
                vecs.hi[usize::from(rd & 31)] = 0;
            }
            DbtOp::FpFma {
                double,
                rd,
                rn,
                rm,
                ra,
                neg_prod,
                neg_acc,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let a = vecs.lo[usize::from(rn & 31)];
                let b = vecs.lo[usize::from(rm & 31)];
                let c = vecs.lo[usize::from(ra & 31)];
                vecs.lo[usize::from(rd & 31)] = eval_fp_fma(a, b, c, double, neg_prod, neg_acc);
                vecs.hi[usize::from(rd & 31)] = 0;
            }
            DbtOp::FpCmp {
                double,
                rn,
                rm,
                zero,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let a = vecs.lo[usize::from(rn & 31)];
                let b = if zero {
                    0
                } else {
                    vecs.lo[usize::from(rm & 31)]
                };
                next.nzcv = eval_fp_cmp(a, b, double);
            }
            DbtOp::FpCvt {
                int_w64,
                double,
                kind,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let w = if int_w64 { Width::X64 } else { Width::W32 };
                match kind {
                    FpCvtKind::Scvtf | FpCvtKind::Ucvtf => {
                        let bits = cpu.read(reg(rn, Zr)?, w);
                        vecs.lo[usize::from(rd & 31)] = eval_fp_cvt(bits, int_w64, double, kind);
                        vecs.hi[usize::from(rd & 31)] = 0;
                    }
                    FpCvtKind::Fcvtzs | FpCvtKind::Fcvtzu => {
                        let bits = vecs.lo[usize::from(rn & 31)];
                        let val = eval_fp_cvt(bits, int_w64, double, kind);
                        next.write(reg(rd, Zr)?, w, val);
                    }
                }
            }
            DbtOp::FpLoadStoreUimm {
                double,
                rt,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                if load {
                    let val = if double {
                        mem.read_u64(addr).map_err(mem_fault)?
                    } else {
                        u64::from(mem.read_u32(addr).map_err(mem_fault)?)
                    };
                    vecs.lo[usize::from(rt & 31)] = val;
                    vecs.hi[usize::from(rt & 31)] = 0;
                } else {
                    let v = vecs.lo[usize::from(rt & 31)];
                    if double {
                        mem.write_u64(addr, v).map_err(mem_fault)?;
                    } else {
                        mem.write_u32(addr, v as u32).map_err(mem_fault)?;
                    }
                    monitor.valid = false;
                }
            }
            DbtOp::VecLoadStoreUimm {
                rt,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add_signed(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let idx = usize::from(rt & 31);
                if load {
                    let mut b = [0u8; 16];
                    mem.read(addr, &mut b).map_err(mem_fault)?;
                    vecs.lo[idx] = u64::from_le_bytes(b[0..8].try_into().unwrap());
                    vecs.hi[idx] = u64::from_le_bytes(b[8..16].try_into().unwrap());
                } else {
                    let mut b = [0u8; 16];
                    b[0..8].copy_from_slice(&vecs.lo[idx].to_le_bytes());
                    b[8..16].copy_from_slice(&vecs.hi[idx].to_le_bytes());
                    mem.write(addr, &b).map_err(mem_fault)?;
                    monitor.valid = false;
                }
            }
            DbtOp::LoadStoreIdx {
                rt,
                rn,
                offset,
                size,
                load,
                sign_extend,
                dst_w64,
                pre_index,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let rn_reg = reg(rn, Sp)?;
                let base = cpu.read(rn_reg, Width::X64);
                let wb_val = base
                    .checked_add_signed(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let addr = if pre_index { wb_val } else { base };
                let r = reg(rt, Zr)?;
                if load {
                    match (size, sign_extend, dst_w64) {
                        (1, false, _) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(b[0]));
                        }
                        (1, true, false) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, (b[0] as i8 as i32) as u32 as u64);
                        }
                        (1, true, true) => {
                            let mut b = [0u8; 1];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::X64, (b[0] as i8 as i64) as u64);
                        }
                        (2, false, _) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(u16::from_le_bytes(b)));
                        }
                        (2, true, false) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            let v = u16::from_le_bytes(b);
                            next.write(r, Width::W32, (v as i16 as i32) as u32 as u64);
                        }
                        (2, true, true) => {
                            let mut b = [0u8; 2];
                            mem.read(addr, &mut b).map_err(mem_fault)?;
                            let v = u16::from_le_bytes(b);
                            next.write(r, Width::X64, (v as i16 as i64) as u64);
                        }
                        (4, false, _) => {
                            let val = mem.read_u32(addr).map_err(mem_fault)?;
                            next.write(r, Width::W32, u64::from(val));
                        }
                        (4, true, _) => {
                            let val = mem.read_u32(addr).map_err(mem_fault)?;
                            next.write(r, Width::X64, (val as i32 as i64) as u64);
                        }
                        (8, false, _) => {
                            let val = mem.read_u64(addr).map_err(mem_fault)?;
                            next.write(r, Width::X64, val);
                        }
                        _ => unreachable!(),
                    }
                } else {
                    match size {
                        1 => mem
                            .write(addr, &[cpu.read(r, Width::W32) as u8])
                            .map_err(mem_fault)?,
                        2 => mem
                            .write(addr, &(cpu.read(r, Width::W32) as u16).to_le_bytes())
                            .map_err(mem_fault)?,
                        4 => mem
                            .write_u32(addr, cpu.read(r, Width::W32) as u32)
                            .map_err(mem_fault)?,
                        8 => mem
                            .write_u64(addr, cpu.read(r, Width::X64))
                            .map_err(mem_fault)?,
                        _ => unreachable!(),
                    }
                    monitor.valid = false;
                }
                next.write(rn_reg, Width::X64, wb_val);
            }
            DbtOp::VecLoadStoreRegOffset {
                rt,
                rn,
                rm,
                extend,
                shift,
                elem_size,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let rm_val = cpu.read(reg(rm, Zr)?, Width::X64);
                let idx_off = match extend {
                    IndexExtend::Uxtw => u64::from(rm_val as u32).wrapping_shl(u32::from(shift)),
                    IndexExtend::Lsl => rm_val.wrapping_shl(u32::from(shift)),
                    IndexExtend::Sxtw => {
                        ((rm_val as u32 as i32 as i64) as u64).wrapping_shl(u32::from(shift))
                    }
                    IndexExtend::Sxtx => rm_val.wrapping_shl(u32::from(shift)),
                };
                let addr = match extend {
                    IndexExtend::Sxtw | IndexExtend::Sxtx => {
                        base.checked_add_signed(idx_off as i64)
                    }
                    IndexExtend::Uxtw | IndexExtend::Lsl => base.checked_add(idx_off),
                }
                .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let vidx = usize::from(rt & 31);
                match (elem_size, load) {
                    (1, true) => {
                        let mut b = [0u8; 1];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[vidx] = u64::from(b[0]);
                        vecs.hi[vidx] = 0;
                    }
                    (1, false) => {
                        mem.write(addr, &[vecs.lo[vidx] as u8]).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (2, true) => {
                        let mut b = [0u8; 2];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[vidx] = u64::from(u16::from_le_bytes(b));
                        vecs.hi[vidx] = 0;
                    }
                    (2, false) => {
                        mem.write(addr, &(vecs.lo[vidx] as u16).to_le_bytes())
                            .map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (4, true) => {
                        let v = mem.read_u32(addr).map_err(mem_fault)?;
                        vecs.lo[vidx] = u64::from(v);
                        vecs.hi[vidx] = 0;
                    }
                    (4, false) => {
                        mem.write_u32(addr, vecs.lo[vidx] as u32)
                            .map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (8, true) => {
                        let v = mem.read_u64(addr).map_err(mem_fault)?;
                        vecs.lo[vidx] = v;
                        vecs.hi[vidx] = 0;
                    }
                    (8, false) => {
                        mem.write_u64(addr, vecs.lo[vidx]).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (16, true) => {
                        let mut b = [0u8; 16];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[vidx] = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        vecs.hi[vidx] = u64::from_le_bytes(b[8..16].try_into().unwrap());
                    }
                    (16, false) => {
                        let mut b = [0u8; 16];
                        b[0..8].copy_from_slice(&vecs.lo[vidx].to_le_bytes());
                        b[8..16].copy_from_slice(&vecs.hi[vidx].to_le_bytes());
                        mem.write(addr, &b).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    _ => unreachable!(),
                }
            }
            DbtOp::VecLoadStoreIdx {
                rt,
                rn,
                offset,
                elem_size,
                load,
                pre_index,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let rn_reg = reg(rn, Sp)?;
                let base = cpu.read(rn_reg, Width::X64);
                let wb_val = base
                    .checked_add_signed(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let addr = if pre_index { wb_val } else { base };
                let idx = usize::from(rt & 31);
                match (elem_size, load) {
                    (4, true) => {
                        let v = mem.read_u32(addr).map_err(mem_fault)?;
                        vecs.lo[idx] = u64::from(v);
                        vecs.hi[idx] = 0;
                    }
                    (4, false) => {
                        mem.write_u32(addr, vecs.lo[idx] as u32)
                            .map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (8, true) => {
                        let v = mem.read_u64(addr).map_err(mem_fault)?;
                        vecs.lo[idx] = v;
                        vecs.hi[idx] = 0;
                    }
                    (8, false) => {
                        mem.write_u64(addr, vecs.lo[idx]).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    (16, true) => {
                        let mut b = [0u8; 16];
                        mem.read(addr, &mut b).map_err(mem_fault)?;
                        vecs.lo[idx] = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        vecs.hi[idx] = u64::from_le_bytes(b[8..16].try_into().unwrap());
                    }
                    (16, false) => {
                        let mut b = [0u8; 16];
                        b[0..8].copy_from_slice(&vecs.lo[idx].to_le_bytes());
                        b[8..16].copy_from_slice(&vecs.hi[idx].to_le_bytes());
                        mem.write(addr, &b).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                    _ => unreachable!(),
                }
                next.write(rn_reg, Width::X64, wb_val);
            }
            DbtOp::VecMovi { rd, lo, hi } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let idx = usize::from(rd & 31);
                vecs.lo[idx] = lo;
                vecs.hi[idx] = hi;
            }
            DbtOp::VecDupGpr { q, elem, rd, rn } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let w = if elem == VecElemSize::D64 {
                    Width::X64
                } else {
                    Width::W32
                };
                let v = cpu.read(reg(rn, Zr)?, w);
                let lane64 = match elem {
                    VecElemSize::B8 => u64::from_ne_bytes([v as u8; 8]),
                    VecElemSize::H16 => {
                        let h = v as u16;
                        u64::from(h)
                            | (u64::from(h) << 16)
                            | (u64::from(h) << 32)
                            | (u64::from(h) << 48)
                    }
                    VecElemSize::S32 => {
                        let s = v as u32;
                        u64::from(s) | (u64::from(s) << 32)
                    }
                    VecElemSize::D64 => v,
                };
                let idx = usize::from(rd & 31);
                vecs.lo[idx] = lane64;
                vecs.hi[idx] = if q { lane64 } else { 0 };
            }
            DbtOp::VecShiftImm {
                q,
                elem,
                op,
                shift,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let s = u32::from(shift);
                let apply64 = |v: u64| match elem {
                    VecElemSize::B8 => {
                        let mut b = v.to_le_bytes();
                        for x in &mut b {
                            *x = match op {
                                VecShiftOp::Shl => *x << s,
                                VecShiftOp::Ushr => {
                                    if s >= 8 {
                                        0
                                    } else {
                                        *x >> s
                                    }
                                }
                                VecShiftOp::Sshr => ((*x as i8) >> s.min(7)) as u8,
                            };
                        }
                        u64::from_le_bytes(b)
                    }
                    VecElemSize::H16 => {
                        let mut out = 0u64;
                        for i in 0..4u32 {
                            let x = (v >> (i * 16)) as u16;
                            let r = match op {
                                VecShiftOp::Shl => x << s,
                                VecShiftOp::Ushr => {
                                    if s >= 16 {
                                        0
                                    } else {
                                        x >> s
                                    }
                                }
                                VecShiftOp::Sshr => ((x as i16) >> s.min(15)) as u16,
                            };
                            out |= u64::from(r) << (i * 16);
                        }
                        out
                    }
                    VecElemSize::S32 => {
                        let mut out = 0u64;
                        for i in 0..2u32 {
                            let x = (v >> (i * 32)) as u32;
                            let r = match op {
                                VecShiftOp::Shl => x << s,
                                VecShiftOp::Ushr => {
                                    if s >= 32 {
                                        0
                                    } else {
                                        x >> s
                                    }
                                }
                                VecShiftOp::Sshr => ((x as i32) >> s.min(31)) as u32,
                            };
                            out |= u64::from(r) << (i * 32);
                        }
                        out
                    }
                    VecElemSize::D64 => match op {
                        VecShiftOp::Shl => v << s,
                        VecShiftOp::Ushr => {
                            if s >= 64 {
                                0
                            } else {
                                v >> s
                            }
                        }
                        VecShiftOp::Sshr => ((v as i64) >> s.min(63)) as u64,
                    },
                };
                vecs.lo[di] = apply64(vecs.lo[ni]);
                vecs.hi[di] = if q { apply64(vecs.hi[ni]) } else { 0 };
            }
            DbtOp::VecIntMul {
                q,
                elem,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply64 = |a: u64, b: u64| match elem {
                    VecElemSize::B8 => {
                        let ab = a.to_le_bytes();
                        let bb = b.to_le_bytes();
                        let mut out = [0u8; 8];
                        for i in 0..8 {
                            out[i] = ab[i].wrapping_mul(bb[i]);
                        }
                        u64::from_le_bytes(out)
                    }
                    VecElemSize::H16 => {
                        let mut out = 0u64;
                        for i in 0..4u32 {
                            let x = (a >> (i * 16)) as u16;
                            let y = (b >> (i * 16)) as u16;
                            out |= u64::from(x.wrapping_mul(y)) << (i * 16);
                        }
                        out
                    }
                    VecElemSize::S32 => {
                        let mut out = 0u64;
                        for i in 0..2u32 {
                            let x = (a >> (i * 32)) as u32;
                            let y = (b >> (i * 32)) as u32;
                            out |= u64::from(x.wrapping_mul(y)) << (i * 32);
                        }
                        out
                    }
                    VecElemSize::D64 => unreachable!(),
                };
                vecs.lo[di] = apply64(vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply64(vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::VecDupElem {
                q,
                elem,
                index,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let mut src = [0u8; 16];
                src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                let idx = usize::from(index);
                let lane64 = match elem {
                    VecElemSize::B8 => u64::from_ne_bytes([src[idx]; 8]),
                    VecElemSize::H16 => {
                        let h = u16::from_le_bytes(src[idx * 2..idx * 2 + 2].try_into().unwrap());
                        u64::from(h)
                            | (u64::from(h) << 16)
                            | (u64::from(h) << 32)
                            | (u64::from(h) << 48)
                    }
                    VecElemSize::S32 => {
                        let s = u32::from_le_bytes(src[idx * 4..idx * 4 + 4].try_into().unwrap());
                        u64::from(s) | (u64::from(s) << 32)
                    }
                    VecElemSize::D64 => {
                        u64::from_le_bytes(src[idx * 8..idx * 8 + 8].try_into().unwrap())
                    }
                };
                vecs.lo[di] = lane64;
                vecs.hi[di] = if q { lane64 } else { 0 };
            }
            DbtOp::VecUmov {
                elem,
                index,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mut src = [0u8; 16];
                src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                let idx = usize::from(index);
                let (val, w) = match elem {
                    VecElemSize::B8 => (u64::from(src[idx]), Width::W32),
                    VecElemSize::H16 => (
                        u64::from(u16::from_le_bytes(
                            src[idx * 2..idx * 2 + 2].try_into().unwrap(),
                        )),
                        Width::W32,
                    ),
                    VecElemSize::S32 => (
                        u64::from(u32::from_le_bytes(
                            src[idx * 4..idx * 4 + 4].try_into().unwrap(),
                        )),
                        Width::W32,
                    ),
                    VecElemSize::D64 => (
                        u64::from_le_bytes(src[idx * 8..idx * 8 + 8].try_into().unwrap()),
                        Width::X64,
                    ),
                };
                next.write(reg(rd, Zr)?, w, val);
            }
            DbtOp::VecInsGpr {
                elem,
                index,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let di = usize::from(rd & 31);
                let mut dst = [0u8; 16];
                dst[0..8].copy_from_slice(&vecs.lo[di].to_le_bytes());
                dst[8..16].copy_from_slice(&vecs.hi[di].to_le_bytes());
                let idx = usize::from(index);
                let w = if elem == VecElemSize::D64 {
                    Width::X64
                } else {
                    Width::W32
                };
                let v = cpu.read(reg(rn, Zr)?, w);
                match elem {
                    VecElemSize::B8 => dst[idx] = v as u8,
                    VecElemSize::H16 => {
                        dst[idx * 2..idx * 2 + 2].copy_from_slice(&(v as u16).to_le_bytes())
                    }
                    VecElemSize::S32 => {
                        dst[idx * 4..idx * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes())
                    }
                    VecElemSize::D64 => dst[idx * 8..idx * 8 + 8].copy_from_slice(&v.to_le_bytes()),
                }
                vecs.lo[di] = u64::from_le_bytes(dst[0..8].try_into().unwrap());
                vecs.hi[di] = u64::from_le_bytes(dst[8..16].try_into().unwrap());
            }
            DbtOp::VecLd1St1 {
                q,
                load,
                rt,
                rn,
                post,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base_reg = reg(rn, Sp)?;
                let base = cpu.read(base_reg, Width::X64);
                let inc = match post {
                    VecPostIndex::None => 0u64,
                    VecPostIndex::Imm => {
                        if q {
                            16
                        } else {
                            8
                        }
                    }
                    VecPostIndex::Reg(rm) => cpu.read(reg(rm, Zr)?, Width::X64),
                };
                let ti = usize::from(rt & 31);
                if q {
                    if load {
                        let mut b = [0u8; 16];
                        mem.read(base, &mut b).map_err(mem_fault)?;
                        vecs.lo[ti] = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        vecs.hi[ti] = u64::from_le_bytes(b[8..16].try_into().unwrap());
                    } else {
                        let mut b = [0u8; 16];
                        b[0..8].copy_from_slice(&vecs.lo[ti].to_le_bytes());
                        b[8..16].copy_from_slice(&vecs.hi[ti].to_le_bytes());
                        mem.write(base, &b).map_err(mem_fault)?;
                        monitor.valid = false;
                    }
                } else if load {
                    let mut b = [0u8; 8];
                    mem.read(base, &mut b).map_err(mem_fault)?;
                    vecs.lo[ti] = u64::from_le_bytes(b);
                    vecs.hi[ti] = 0;
                } else {
                    mem.write(base, &vecs.lo[ti].to_le_bytes())
                        .map_err(mem_fault)?;
                    monitor.valid = false;
                }
                if post != VecPostIndex::None {
                    next.write(base_reg, Width::X64, base.wrapping_add(inc));
                }
            }
            DbtOp::VecPermute {
                q,
                elem,
                op,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let total = if q { 16usize } else { 8usize };
                let eb = match elem {
                    VecElemSize::B8 => 1usize,
                    VecElemSize::H16 => 2,
                    VecElemSize::S32 => 4,
                    VecElemSize::D64 => 8,
                };
                let lanes = total / eb;
                let mut n = [0u8; 16];
                let mut m = [0u8; 16];
                let mut out = [0u8; 16];
                n[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                n[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                m[0..8].copy_from_slice(&vecs.lo[mi].to_le_bytes());
                m[8..16].copy_from_slice(&vecs.hi[mi].to_le_bytes());
                let copy_lane = |dst: &mut [u8; 16], di_lane: usize, src: &[u8; 16], si: usize| {
                    dst[di_lane * eb..di_lane * eb + eb]
                        .copy_from_slice(&src[si * eb..si * eb + eb]);
                };
                match op {
                    VecPermuteOp::Zip1 => {
                        for i in 0..(lanes / 2) {
                            copy_lane(&mut out, i * 2, &n, i);
                            copy_lane(&mut out, i * 2 + 1, &m, i);
                        }
                    }
                    VecPermuteOp::Zip2 => {
                        for i in 0..(lanes / 2) {
                            copy_lane(&mut out, i * 2, &n, lanes / 2 + i);
                            copy_lane(&mut out, i * 2 + 1, &m, lanes / 2 + i);
                        }
                    }
                    VecPermuteOp::Uzp1 => {
                        for i in 0..(lanes / 2) {
                            copy_lane(&mut out, i, &n, i * 2);
                            copy_lane(&mut out, lanes / 2 + i, &m, i * 2);
                        }
                    }
                    VecPermuteOp::Uzp2 => {
                        for i in 0..(lanes / 2) {
                            copy_lane(&mut out, i, &n, i * 2 + 1);
                            copy_lane(&mut out, lanes / 2 + i, &m, i * 2 + 1);
                        }
                    }
                    VecPermuteOp::Trn1 => {
                        for i in 0..(lanes / 2) {
                            copy_lane(&mut out, i * 2, &n, i * 2);
                            copy_lane(&mut out, i * 2 + 1, &m, i * 2);
                        }
                    }
                    VecPermuteOp::Trn2 => {
                        for i in 0..(lanes / 2) {
                            copy_lane(&mut out, i * 2, &n, i * 2 + 1);
                            copy_lane(&mut out, i * 2 + 1, &m, i * 2 + 1);
                        }
                    }
                }
                vecs.lo[di] = u64::from_le_bytes(out[0..8].try_into().unwrap());
                vecs.hi[di] = if q {
                    u64::from_le_bytes(out[8..16].try_into().unwrap())
                } else {
                    0
                };
            }
            DbtOp::VecFpFma {
                q,
                double,
                sub,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                if double {
                    let lo = eval_fp_fma(vecs.lo[ni], vecs.lo[mi], vecs.lo[di], true, sub, false);
                    let hi = eval_fp_fma(vecs.hi[ni], vecs.hi[mi], vecs.hi[di], true, sub, false);
                    vecs.lo[di] = lo;
                    vecs.hi[di] = hi;
                } else {
                    let f32_pair = |a: u64, b: u64, c: u64| {
                        let l0 = eval_fp_fma(
                            a & 0xffff_ffff,
                            b & 0xffff_ffff,
                            c & 0xffff_ffff,
                            false,
                            sub,
                            false,
                        );
                        let l1 = eval_fp_fma(a >> 32, b >> 32, c >> 32, false, sub, false);
                        (l0 & 0xffff_ffff) | (l1 << 32)
                    };
                    let lo = f32_pair(vecs.lo[ni], vecs.lo[mi], vecs.lo[di]);
                    let hi = if q {
                        f32_pair(vecs.hi[ni], vecs.hi[mi], vecs.hi[di])
                    } else {
                        0
                    };
                    vecs.lo[di] = lo;
                    vecs.hi[di] = hi;
                }
            }
            DbtOp::VecFpCvt {
                q,
                double,
                kind,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                if double {
                    let lo = eval_fp_cvt(vecs.lo[ni], true, true, kind);
                    let hi = eval_fp_cvt(vecs.hi[ni], true, true, kind);
                    vecs.lo[di] = lo;
                    vecs.hi[di] = hi;
                } else {
                    let f32_pair = |a: u64| {
                        let l0 = eval_fp_cvt(a & 0xffff_ffff, false, false, kind);
                        let l1 = eval_fp_cvt(a >> 32, false, false, kind);
                        (l0 & 0xffff_ffff) | (l1 << 32)
                    };
                    let lo = f32_pair(vecs.lo[ni]);
                    let hi = if q { f32_pair(vecs.hi[ni]) } else { 0 };
                    vecs.lo[di] = lo;
                    vecs.hi[di] = hi;
                }
            }
            DbtOp::ScalarSimdFpCvt {
                double,
                kind,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                vecs.lo[di] = if double {
                    eval_fp_cvt(vecs.lo[ni], true, true, kind)
                } else {
                    eval_fp_cvt(vecs.lo[ni] & 0xffff_ffff, false, false, kind) & 0xffff_ffff
                };
                vecs.hi[di] = 0;
            }
            DbtOp::VecReduce {
                q,
                elem,
                op,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let mut src = [0u8; 16];
                src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                let total = if q { 16usize } else { 8usize };
                let res = match elem {
                    VecElemSize::B8 => {
                        let s = &src[..total];
                        match op {
                            VecReduceOp::Addv => {
                                u64::from(s.iter().fold(0u8, |a, &x| a.wrapping_add(x)))
                            }
                            VecReduceOp::Smaxv => {
                                u64::from(s.iter().map(|&x| x as i8).max().unwrap() as u8)
                            }
                            VecReduceOp::Umaxv => u64::from(*s.iter().max().unwrap()),
                            VecReduceOp::Sminv => {
                                u64::from(s.iter().map(|&x| x as i8).min().unwrap() as u8)
                            }
                            VecReduceOp::Uminv => u64::from(*s.iter().min().unwrap()),
                        }
                    }
                    VecElemSize::H16 => {
                        let vals: Vec<u16> = (0..(total / 2))
                            .map(|i| u16::from_le_bytes(src[i * 2..i * 2 + 2].try_into().unwrap()))
                            .collect();
                        match op {
                            VecReduceOp::Addv => {
                                u64::from(vals.iter().fold(0u16, |a, &x| a.wrapping_add(x)))
                            }
                            VecReduceOp::Smaxv => {
                                u64::from(vals.iter().map(|&x| x as i16).max().unwrap() as u16)
                            }
                            VecReduceOp::Umaxv => u64::from(*vals.iter().max().unwrap()),
                            VecReduceOp::Sminv => {
                                u64::from(vals.iter().map(|&x| x as i16).min().unwrap() as u16)
                            }
                            VecReduceOp::Uminv => u64::from(*vals.iter().min().unwrap()),
                        }
                    }
                    VecElemSize::S32 => {
                        let vals: Vec<u32> = (0..(total / 4))
                            .map(|i| u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap()))
                            .collect();
                        match op {
                            VecReduceOp::Addv => {
                                u64::from(vals.iter().fold(0u32, |a, &x| a.wrapping_add(x)))
                            }
                            VecReduceOp::Smaxv => {
                                u64::from(vals.iter().map(|&x| x as i32).max().unwrap() as u32)
                            }
                            VecReduceOp::Umaxv => u64::from(*vals.iter().max().unwrap()),
                            VecReduceOp::Sminv => {
                                u64::from(vals.iter().map(|&x| x as i32).min().unwrap() as u32)
                            }
                            VecReduceOp::Uminv => u64::from(*vals.iter().min().unwrap()),
                        }
                    }
                    VecElemSize::D64 => unreachable!(),
                };
                vecs.lo[di] = res;
                vecs.hi[di] = 0;
            }
            DbtOp::VecLogic { q, op, rd, rn, rm } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply = |d: u64, n: u64, m: u64| match op {
                    VecLogicOp::And => n & m,
                    VecLogicOp::Orr => n | m,
                    VecLogicOp::Eor => n ^ m,
                    VecLogicOp::Bic => n & !m,
                    VecLogicOp::Bsl => (n & d) | (m & !d),
                    VecLogicOp::Bit => (n & m) | (d & !m),
                    VecLogicOp::Bif => (n & !m) | (d & m),
                };
                vecs.lo[di] = apply(vecs.lo[di], vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply(vecs.hi[di], vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::VecExt {
                q,
                rd,
                rn,
                rm,
                index,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let idx = usize::from(index);
                if q {
                    let mut src = [0u8; 32];
                    src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                    src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                    src[16..24].copy_from_slice(&vecs.lo[mi].to_le_bytes());
                    src[24..32].copy_from_slice(&vecs.hi[mi].to_le_bytes());
                    vecs.lo[di] = u64::from_le_bytes(src[idx..idx + 8].try_into().unwrap());
                    vecs.hi[di] = u64::from_le_bytes(src[idx + 8..idx + 16].try_into().unwrap());
                } else {
                    let mut src = [0u8; 16];
                    src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                    src[8..16].copy_from_slice(&vecs.lo[mi].to_le_bytes());
                    vecs.lo[di] = u64::from_le_bytes(src[idx..idx + 8].try_into().unwrap());
                    vecs.hi[di] = 0;
                }
            }
            DbtOp::VecIntCmp {
                q,
                elem,
                op,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply64 = |a: u64, b: u64| match elem {
                    VecElemSize::B8 => {
                        let ab = a.to_le_bytes();
                        let bb = b.to_le_bytes();
                        let mut out = [0u8; 8];
                        for i in 0..8 {
                            let (x, y) = (ab[i] as i8, bb[i] as i8);
                            let hit = match op {
                                VecCmpOp::Eq => x == y,
                                VecCmpOp::Gt => x > y,
                                VecCmpOp::Ge => x >= y,
                            };
                            out[i] = if hit { 0xff } else { 0 };
                        }
                        u64::from_le_bytes(out)
                    }
                    VecElemSize::H16 => {
                        let mut out = 0u64;
                        for i in 0..4u32 {
                            let x = (a >> (i * 16)) as u16 as i16;
                            let y = (b >> (i * 16)) as u16 as i16;
                            let hit = match op {
                                VecCmpOp::Eq => x == y,
                                VecCmpOp::Gt => x > y,
                                VecCmpOp::Ge => x >= y,
                            };
                            if hit {
                                out |= 0xffffu64 << (i * 16);
                            }
                        }
                        out
                    }
                    VecElemSize::S32 => {
                        let mut out = 0u64;
                        for i in 0..2u32 {
                            let x = (a >> (i * 32)) as u32 as i32;
                            let y = (b >> (i * 32)) as u32 as i32;
                            let hit = match op {
                                VecCmpOp::Eq => x == y,
                                VecCmpOp::Gt => x > y,
                                VecCmpOp::Ge => x >= y,
                            };
                            if hit {
                                out |= 0xffff_ffffu64 << (i * 32);
                            }
                        }
                        out
                    }
                    VecElemSize::D64 => unreachable!(),
                };
                vecs.lo[di] = apply64(vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply64(vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::VecFpSign {
                q,
                double,
                neg,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let mask = match (double, neg) {
                    (false, false) => 0x7fff_ffff_7fff_ffffu64,
                    (false, true) => 0x8000_0000_8000_0000u64,
                    (true, false) => 0x7fff_ffff_ffff_ffffu64,
                    (true, true) => 0x8000_0000_0000_0000u64,
                };
                let f = |v: u64| if neg { v ^ mask } else { v & mask };
                vecs.lo[di] = f(vecs.lo[ni]);
                vecs.hi[di] = if q { f(vecs.hi[ni]) } else { 0 };
            }
            DbtOp::VecIntAddSub {
                q,
                elem,
                sub,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply64 = |a: u64, b: u64| match elem {
                    VecElemSize::B8 => {
                        let ab = a.to_le_bytes();
                        let bb = b.to_le_bytes();
                        let mut out = [0u8; 8];
                        for i in 0..8 {
                            out[i] = if sub {
                                ab[i].wrapping_sub(bb[i])
                            } else {
                                ab[i].wrapping_add(bb[i])
                            };
                        }
                        u64::from_le_bytes(out)
                    }
                    VecElemSize::H16 => {
                        let mut out = 0u64;
                        for i in 0..4u32 {
                            let ah = (a >> (i * 16)) as u16;
                            let bh = (b >> (i * 16)) as u16;
                            let r = if sub {
                                ah.wrapping_sub(bh)
                            } else {
                                ah.wrapping_add(bh)
                            };
                            out |= u64::from(r) << (i * 16);
                        }
                        out
                    }
                    VecElemSize::S32 => {
                        let lo = if sub {
                            (a as u32).wrapping_sub(b as u32)
                        } else {
                            (a as u32).wrapping_add(b as u32)
                        };
                        let hi = if sub {
                            ((a >> 32) as u32).wrapping_sub((b >> 32) as u32)
                        } else {
                            ((a >> 32) as u32).wrapping_add((b >> 32) as u32)
                        };
                        u64::from(lo) | (u64::from(hi) << 32)
                    }
                    VecElemSize::D64 => {
                        if sub {
                            a.wrapping_sub(b)
                        } else {
                            a.wrapping_add(b)
                        }
                    }
                };
                vecs.lo[di] = apply64(vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply64(vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::VecFpArith {
                q,
                double,
                op,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply64 = |a: u64, b: u64| {
                    if double {
                        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                        match op {
                            FpArithOp::Add => (x + y).to_bits(),
                            FpArithOp::Sub => (x - y).to_bits(),
                            FpArithOp::Mul => (x * y).to_bits(),
                            FpArithOp::Div => (x / y).to_bits(),
                            FpArithOp::Max => eval_fp_aux(a, b, true, 0),
                            FpArithOp::Min => eval_fp_aux(a, b, true, 1),
                        }
                    } else {
                        let lo = {
                            let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                            match op {
                                FpArithOp::Add => (x + y).to_bits(),
                                FpArithOp::Sub => (x - y).to_bits(),
                                FpArithOp::Mul => (x * y).to_bits(),
                                FpArithOp::Div => (x / y).to_bits(),
                                FpArithOp::Max => {
                                    eval_fp_aux(a & 0xffff_ffff, b & 0xffff_ffff, false, 0) as u32
                                }
                                FpArithOp::Min => {
                                    eval_fp_aux(a & 0xffff_ffff, b & 0xffff_ffff, false, 1) as u32
                                }
                            }
                        };
                        let hi = {
                            let (x, y) = (
                                f32::from_bits((a >> 32) as u32),
                                f32::from_bits((b >> 32) as u32),
                            );
                            match op {
                                FpArithOp::Add => (x + y).to_bits(),
                                FpArithOp::Sub => (x - y).to_bits(),
                                FpArithOp::Mul => (x * y).to_bits(),
                                FpArithOp::Div => (x / y).to_bits(),
                                FpArithOp::Max => eval_fp_aux(a >> 32, b >> 32, false, 0) as u32,
                                FpArithOp::Min => eval_fp_aux(a >> 32, b >> 32, false, 1) as u32,
                            }
                        };
                        u64::from(lo) | (u64::from(hi) << 32)
                    }
                };
                vecs.lo[di] = apply64(vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply64(vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::VecFpCmp {
                q,
                double,
                op,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply64 = |a: u64, b: u64| {
                    if double {
                        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                        let hit = match op {
                            VecCmpOp::Eq => x == y,
                            VecCmpOp::Gt => x > y,
                            VecCmpOp::Ge => x >= y,
                        };
                        if hit { u64::MAX } else { 0 }
                    } else {
                        let cmp32 = |x: f32, y: f32| match op {
                            VecCmpOp::Eq => x == y,
                            VecCmpOp::Gt => x > y,
                            VecCmpOp::Ge => x >= y,
                        };
                        let lo = if cmp32(f32::from_bits(a as u32), f32::from_bits(b as u32)) {
                            0xffff_ffffu64
                        } else {
                            0
                        };
                        let hi = if cmp32(
                            f32::from_bits((a >> 32) as u32),
                            f32::from_bits((b >> 32) as u32),
                        ) {
                            0xffff_ffffu64
                        } else {
                            0
                        };
                        lo | (hi << 32)
                    }
                };
                vecs.lo[di] = apply64(vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply64(vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::VecIntAddp {
                q,
                elem,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let total = if q { 16usize } else { 8usize };
                let mut src = [0u8; 32];
                src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                if q {
                    src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                    src[16..24].copy_from_slice(&vecs.lo[mi].to_le_bytes());
                    src[24..32].copy_from_slice(&vecs.hi[mi].to_le_bytes());
                } else {
                    src[8..16].copy_from_slice(&vecs.lo[mi].to_le_bytes());
                }
                let mut out = [0u8; 16];
                match elem {
                    VecElemSize::B8 => {
                        for i in 0..total {
                            out[i] = src[i * 2].wrapping_add(src[i * 2 + 1]);
                        }
                    }
                    VecElemSize::H16 => {
                        for i in 0..(total / 2) {
                            let a = u16::from_le_bytes(src[i * 4..i * 4 + 2].try_into().unwrap());
                            let b =
                                u16::from_le_bytes(src[i * 4 + 2..i * 4 + 4].try_into().unwrap());
                            out[i * 2..i * 2 + 2].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                        }
                    }
                    VecElemSize::S32 => {
                        for i in 0..(total / 4) {
                            let a = u32::from_le_bytes(src[i * 8..i * 8 + 4].try_into().unwrap());
                            let b =
                                u32::from_le_bytes(src[i * 8 + 4..i * 8 + 8].try_into().unwrap());
                            out[i * 4..i * 4 + 4].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                        }
                    }
                    VecElemSize::D64 => {
                        for i in 0..(total / 8) {
                            let a = u64::from_le_bytes(src[i * 16..i * 16 + 8].try_into().unwrap());
                            let b = u64::from_le_bytes(
                                src[i * 16 + 8..i * 16 + 16].try_into().unwrap(),
                            );
                            out[i * 8..i * 8 + 8].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                        }
                    }
                }
                vecs.lo[di] = u64::from_le_bytes(out[0..8].try_into().unwrap());
                vecs.hi[di] = if q {
                    u64::from_le_bytes(out[8..16].try_into().unwrap())
                } else {
                    0
                };
            }
            DbtOp::VecCnt { q, rd, rn } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let cnt64 = |v: u64| {
                    let mut b = v.to_le_bytes();
                    for x in &mut b {
                        *x = x.count_ones() as u8;
                    }
                    u64::from_le_bytes(b)
                };
                vecs.lo[di] = cnt64(vecs.lo[ni]);
                vecs.hi[di] = if q { cnt64(vecs.hi[ni]) } else { 0 };
            }
            DbtOp::VecLd1r {
                q,
                elem,
                rt,
                rn,
                post,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base_reg = reg(rn, Sp)?;
                let base = cpu.read(base_reg, Width::X64);
                let size = match elem {
                    VecElemSize::B8 => 1u64,
                    VecElemSize::H16 => 2,
                    VecElemSize::S32 => 4,
                    VecElemSize::D64 => 8,
                };
                let inc = match post {
                    VecPostIndex::None => 0u64,
                    VecPostIndex::Imm => size,
                    VecPostIndex::Reg(rm) => cpu.read(reg(rm, Zr)?, Width::X64),
                };
                let mut b = [0u8; 8];
                mem.read(base, &mut b[..size as usize]).map_err(mem_fault)?;
                let lane64 = match elem {
                    VecElemSize::B8 => u64::from_ne_bytes([b[0]; 8]),
                    VecElemSize::H16 => {
                        let h = u16::from_le_bytes([b[0], b[1]]);
                        u64::from(h)
                            | (u64::from(h) << 16)
                            | (u64::from(h) << 32)
                            | (u64::from(h) << 48)
                    }
                    VecElemSize::S32 => {
                        let s = u32::from_le_bytes(b[0..4].try_into().unwrap());
                        u64::from(s) | (u64::from(s) << 32)
                    }
                    VecElemSize::D64 => u64::from_le_bytes(b),
                };
                let ti = usize::from(rt & 31);
                vecs.lo[ti] = lane64;
                vecs.hi[ti] = if q { lane64 } else { 0 };
                if post != VecPostIndex::None {
                    next.write(base_reg, Width::X64, base.wrapping_add(inc));
                }
            }
            DbtOp::FpLoadStoreUnscaled {
                double,
                rt,
                rn,
                offset,
                load,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let base = cpu.read(reg(rn, Sp)?, Width::X64);
                let addr = base
                    .checked_add_signed(offset)
                    .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
                let idx = usize::from(rt & 31);
                if load {
                    vecs.lo[idx] = if double {
                        mem.read_u64(addr).map_err(mem_fault)?
                    } else {
                        u64::from(mem.read_u32(addr).map_err(mem_fault)?)
                    };
                    vecs.hi[idx] = 0;
                } else {
                    if double {
                        mem.write_u64(addr, vecs.lo[idx]).map_err(mem_fault)?;
                    } else {
                        mem.write_u32(addr, vecs.lo[idx] as u32)
                            .map_err(mem_fault)?;
                    }
                    monitor.valid = false;
                }
            }
            DbtOp::FpCvtRound {
                int_w64,
                double,
                unsigned,
                rmode,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let src = vecs.lo[usize::from(rn & 31)];
                let out = eval_fp_cvt_round(src, int_w64, double, unsigned, rmode);
                let w = if int_w64 { Width::X64 } else { Width::W32 };
                next.write(reg(rd, Zr)?, w, out);
            }
            DbtOp::VecAddlv {
                q,
                elem,
                unsigned,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let mut src = [0u8; 16];
                src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                let total = if q { 16usize } else { 8usize };
                let res = match (elem, unsigned) {
                    (VecElemSize::B8, true) => src[..total].iter().map(|&x| u64::from(x)).sum(),
                    (VecElemSize::B8, false) => {
                        (src[..total]
                            .iter()
                            .map(|&x| i64::from(x as i8))
                            .sum::<i64>() as u16) as u64
                    }
                    (VecElemSize::H16, true) => (0..(total / 2))
                        .map(|i| {
                            u64::from(u16::from_le_bytes(
                                src[i * 2..i * 2 + 2].try_into().unwrap(),
                            ))
                        })
                        .sum(),
                    (VecElemSize::H16, false) => {
                        ((0..(total / 2))
                            .map(|i| {
                                i64::from(u16::from_le_bytes(
                                    src[i * 2..i * 2 + 2].try_into().unwrap(),
                                ) as i16)
                            })
                            .sum::<i64>() as u32) as u64
                    }
                    (VecElemSize::S32, true) => (0..(total / 4))
                        .map(|i| {
                            u64::from(u32::from_le_bytes(
                                src[i * 4..i * 4 + 4].try_into().unwrap(),
                            ))
                        })
                        .sum(),
                    (VecElemSize::S32, false) => (0..(total / 4))
                        .map(|i| {
                            i64::from(
                                u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap())
                                    as i32,
                            )
                        })
                        .sum::<i64>() as u64,
                    (VecElemSize::D64, _) => unreachable!(),
                };
                vecs.lo[di] = res;
                vecs.hi[di] = 0;
            }
            DbtOp::VecFmulElem {
                q,
                double,
                index,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let idx = usize::from(index);
                if double {
                    let s = f64::from_bits(if idx == 0 { vecs.lo[mi] } else { vecs.hi[mi] });
                    vecs.lo[di] = (f64::from_bits(vecs.lo[ni]) * s).to_bits();
                    vecs.hi[di] = (f64::from_bits(vecs.hi[ni]) * s).to_bits();
                } else {
                    let m_word = if idx < 2 { vecs.lo[mi] } else { vecs.hi[mi] };
                    let s = f32::from_bits((m_word >> ((idx & 1) * 32)) as u32);
                    let mul_pair = |a: u64| {
                        let l0 = (f32::from_bits(a as u32) * s).to_bits();
                        let l1 = (f32::from_bits((a >> 32) as u32) * s).to_bits();
                        u64::from(l0) | (u64::from(l1) << 32)
                    };
                    vecs.lo[di] = mul_pair(vecs.lo[ni]);
                    vecs.hi[di] = if q { mul_pair(vecs.hi[ni]) } else { 0 };
                }
            }
            DbtOp::VecRev64 { q, elem, rd, rn } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let rev = |v: u64| match elem {
                    VecElemSize::B8 => v.swap_bytes(),
                    VecElemSize::H16 => {
                        let b = [
                            (v & 0xffff) as u16,
                            ((v >> 16) & 0xffff) as u16,
                            ((v >> 32) & 0xffff) as u16,
                            ((v >> 48) & 0xffff) as u16,
                        ];
                        u64::from(b[3])
                            | (u64::from(b[2]) << 16)
                            | (u64::from(b[1]) << 32)
                            | (u64::from(b[0]) << 48)
                    }
                    VecElemSize::S32 => (v >> 32) | (v << 32),
                    VecElemSize::D64 => unreachable!(),
                };
                vecs.lo[di] = rev(vecs.lo[ni]);
                vecs.hi[di] = if q { rev(vecs.hi[ni]) } else { 0 };
            }
            DbtOp::VecFaddp {
                q,
                double,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                if double {
                    let lo = (f64::from_bits(vecs.lo[ni]) + f64::from_bits(vecs.hi[ni])).to_bits();
                    let hi = (f64::from_bits(vecs.lo[mi]) + f64::from_bits(vecs.hi[mi])).to_bits();
                    vecs.lo[di] = lo;
                    vecs.hi[di] = hi;
                } else {
                    let sum_pair = |a: u64| {
                        (f32::from_bits(a as u32) + f32::from_bits((a >> 32) as u32)).to_bits()
                    };
                    if q {
                        let lo = u64::from(sum_pair(vecs.lo[ni]))
                            | (u64::from(sum_pair(vecs.hi[ni])) << 32);
                        let hi = u64::from(sum_pair(vecs.lo[mi]))
                            | (u64::from(sum_pair(vecs.hi[mi])) << 32);
                        vecs.lo[di] = lo;
                        vecs.hi[di] = hi;
                    } else {
                        vecs.lo[di] = u64::from(sum_pair(vecs.lo[ni]))
                            | (u64::from(sum_pair(vecs.lo[mi])) << 32);
                        vecs.hi[di] = 0;
                    }
                }
            }
            DbtOp::VecInsElem {
                elem,
                dst_idx,
                src_idx,
                rd,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let di = usize::from(rd & 31);
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                src[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                dst[0..8].copy_from_slice(&vecs.lo[di].to_le_bytes());
                dst[8..16].copy_from_slice(&vecs.hi[di].to_le_bytes());
                let eb = match elem {
                    VecElemSize::B8 => 1usize,
                    VecElemSize::H16 => 2,
                    VecElemSize::S32 => 4,
                    VecElemSize::D64 => 8,
                };
                let si = usize::from(src_idx) * eb;
                let di_off = usize::from(dst_idx) * eb;
                dst[di_off..di_off + eb].copy_from_slice(&src[si..si + eb]);
                vecs.lo[di] = u64::from_le_bytes(dst[0..8].try_into().unwrap());
                vecs.hi[di] = u64::from_le_bytes(dst[8..16].try_into().unwrap());
            }
            DbtOp::VecLd1Single {
                elem,
                index,
                rt,
                rn,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let addr = cpu.read(reg(rn, Sp)?, Width::X64);
                let eb = match elem {
                    VecElemSize::B8 => 1usize,
                    VecElemSize::H16 => 2,
                    VecElemSize::S32 => 4,
                    VecElemSize::D64 => 8,
                };
                let mut val = [0u8; 8];
                mem.read(addr, &mut val[..eb]).map_err(mem_fault)?;
                let ti = usize::from(rt & 31);
                let mut dst = [0u8; 16];
                dst[0..8].copy_from_slice(&vecs.lo[ti].to_le_bytes());
                dst[8..16].copy_from_slice(&vecs.hi[ti].to_le_bytes());
                let off = usize::from(index) * eb;
                dst[off..off + eb].copy_from_slice(&val[..eb]);
                vecs.lo[ti] = u64::from_le_bytes(dst[0..8].try_into().unwrap());
                vecs.hi[ti] = u64::from_le_bytes(dst[8..16].try_into().unwrap());
            }
            DbtOp::VecIntCmpU {
                q,
                elem,
                ge,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let apply64 = |a: u64, b: u64| match elem {
                    VecElemSize::B8 => {
                        let ab = a.to_le_bytes();
                        let bb = b.to_le_bytes();
                        let mut out = [0u8; 8];
                        for i in 0..8 {
                            let hit = if ge { ab[i] >= bb[i] } else { ab[i] > bb[i] };
                            out[i] = if hit { 0xff } else { 0 };
                        }
                        u64::from_le_bytes(out)
                    }
                    VecElemSize::H16 => {
                        let mut out = 0u64;
                        for i in 0..4u32 {
                            let x = (a >> (i * 16)) as u16;
                            let y = (b >> (i * 16)) as u16;
                            if (ge && x >= y) || (!ge && x > y) {
                                out |= 0xffffu64 << (i * 16);
                            }
                        }
                        out
                    }
                    VecElemSize::S32 => {
                        let mut out = 0u64;
                        for i in 0..2u32 {
                            let x = (a >> (i * 32)) as u32;
                            let y = (b >> (i * 32)) as u32;
                            if (ge && x >= y) || (!ge && x > y) {
                                out |= 0xffff_ffffu64 << (i * 32);
                            }
                        }
                        out
                    }
                    VecElemSize::D64 => {
                        if (ge && a >= b) || (!ge && a > b) {
                            u64::MAX
                        } else {
                            0
                        }
                    }
                };
                vecs.lo[di] = apply64(vecs.lo[ni], vecs.lo[mi]);
                vecs.hi[di] = if q {
                    apply64(vecs.hi[ni], vecs.hi[mi])
                } else {
                    0
                };
            }
            DbtOp::MulHigh { rd, rn, rm, signed } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let a = cpu.read(reg(rn, Zr)?, Width::X64);
                let b = cpu.read(reg(rm, Zr)?, Width::X64);
                let hi = if signed {
                    ((i128::from(a as i64) * i128::from(b as i64)) >> 64) as u64
                } else {
                    ((u128::from(a) * u128::from(b)) >> 64) as u64
                };
                next.write(reg(rd, Zr)?, Width::X64, hi);
            }
            DbtOp::VecShiftReg {
                q,
                elem,
                unsigned,
                rd,
                rn,
                rm,
            } => {
                next.advance_pc(4).map_err(pc_fault)?;
                let ni = usize::from(rn & 31);
                let mi = usize::from(rm & 31);
                let di = usize::from(rd & 31);
                let total = if q { 16usize } else { 8usize };
                let eb = match elem {
                    VecElemSize::B8 => 1usize,
                    VecElemSize::H16 => 2,
                    VecElemSize::S32 => 4,
                    VecElemSize::D64 => 8,
                };
                let wb = (eb * 8) as u32;
                let mut n = [0u8; 16];
                let mut m = [0u8; 16];
                let mut out = [0u8; 16];
                n[0..8].copy_from_slice(&vecs.lo[ni].to_le_bytes());
                n[8..16].copy_from_slice(&vecs.hi[ni].to_le_bytes());
                m[0..8].copy_from_slice(&vecs.lo[mi].to_le_bytes());
                m[8..16].copy_from_slice(&vecs.hi[mi].to_le_bytes());
                for i in (0..total).step_by(eb) {
                    let mut val_b = [0u8; 8];
                    val_b[..eb].copy_from_slice(&n[i..i + eb]);
                    let val = u64::from_le_bytes(val_b);
                    let r = eval_vec_shift_lane(val, m[i] as i8, wb, unsigned);
                    out[i..i + eb].copy_from_slice(&r.to_le_bytes()[..eb]);
                }
                vecs.lo[di] = u64::from_le_bytes(out[0..8].try_into().unwrap());
                vecs.hi[di] = if q {
                    u64::from_le_bytes(out[8..16].try_into().unwrap())
                } else {
                    0
                };
            }
            DbtOp::ExtSimdFp(ext_op) => {
                next.advance_pc(4).map_err(pc_fault)?;
                let mut fp_bank = [[0u64; 2]; 32];
                for (i, slot) in fp_bank.iter_mut().enumerate() {
                    *slot = [vecs.lo[i], vecs.hi[i]];
                }
                exec_ext_simd_fp(ext_op, &mut fp_bank, &mut next.nzcv);
                for (i, slot) in fp_bank.iter().enumerate() {
                    vecs.lo[i] = slot[0];
                    vecs.hi[i] = slot[1];
                }
            }
            DbtOp::ExtSimdMem(ext_mem) => {
                next.advance_pc(4).map_err(pc_fault)?;
                let mut regs = *next.raw_regs();
                let mut sp_val = next.raw_sp();
                let mut fp_bank = [[0u64; 2]; 32];
                for (i, slot) in fp_bank.iter_mut().enumerate() {
                    *slot = [vecs.lo[i], vecs.hi[i]];
                }
                exec_ext_simd_mem(
                    ext_mem,
                    &mut regs,
                    &mut sp_val,
                    &mut fp_bank,
                    &mut monitor.valid,
                    mem,
                )
                .map_err(mem_fault)?;
                next.set_raw_regs(regs);
                next.set_raw_sp(sp_val);
                for (i, slot) in fp_bank.iter().enumerate() {
                    vecs.lo[i] = slot[0];
                    vecs.hi[i] = slot[1];
                }
            }
            DbtOp::B { offset } => {
                next.advance_pc(offset).map_err(pc_fault)?;
            }
            DbtOp::BCond { cond, offset } => {
                let delta = if cond_holds(cond, cpu.nzcv) {
                    offset
                } else {
                    4
                };
                next.advance_pc(delta).map_err(pc_fault)?;
            }
            DbtOp::Tbz {
                rt,
                bit,
                offset,
                nonzero,
            } => {
                let read_w = if bit >= 32 { Width::X64 } else { Width::W32 };
                let val = cpu.read(reg(rt, Zr)?, read_w);
                let bit_set = (val >> u32::from(bit)) & 1 != 0;
                let delta = if bit_set == nonzero { offset } else { 4 };
                next.advance_pc(delta).map_err(pc_fault)?;
            }
        }
        *cpu = next;
        return Ok(StepOutcome::Continue);
    };
    let out = guest_machine::step(cpu, mem, return_sentinel)?;
    if matches!(
        op,
        DbtOp::Base(Instruction::LoadStoreUimm { load: false, .. })
    ) {
        monitor.valid = false;
    }
    Ok(out)
}

/// Reference interpreter loop for `DbtOp`.
pub fn run_dbt_ref(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
) -> Result<guest_machine::RunReport, MachineError> {
    let mut fp = FpRegs::default();
    run_dbt_ref_with_fp(cpu, mem, return_sentinel, budget, &mut fp)
}

/// Reference interpreter loop preserving scalar FP registers across execution.
pub fn run_dbt_ref_with_fp(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
    fp: &mut FpRegs,
) -> Result<guest_machine::RunReport, MachineError> {
    let mut vecs = VecRegs {
        lo: fp.v,
        hi: [0; 32],
    };
    let rep = run_dbt_ref_with_vec(cpu, mem, return_sentinel, budget, &mut vecs);
    fp.v = vecs.lo;
    rep
}

/// Reference interpreter loop preserving 128-bit NEON/FP registers across execution.
pub fn run_dbt_ref_with_vec(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
    vecs: &mut VecRegs,
) -> Result<guest_machine::RunReport, MachineError> {
    run_dbt_ref_with_vec_mode(cpu, mem, return_sentinel, budget, vecs, false)
}

/// Reference interpreter loop with opt-in extended ARMv8-A ISA (`AddSubExt`, `PRFUM`) enabled.
pub fn run_dbt_ref_with_vec_ext(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
    vecs: &mut VecRegs,
) -> Result<guest_machine::RunReport, MachineError> {
    run_dbt_ref_with_vec_mode(cpu, mem, return_sentinel, budget, vecs, true)
}

fn run_dbt_ref_with_vec_mode(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
    vecs: &mut VecRegs,
    extended_isa: bool,
) -> Result<guest_machine::RunReport, MachineError> {
    if return_sentinel & 3 != 0 {
        return Err(MachineError::InvalidSentinel(return_sentinel));
    }
    if budget > guest_machine::MAX_STEPS {
        return Err(MachineError::ExcessiveBudget(budget));
    }
    let x0 = reg(0, Reg31Role::Zero)?;
    let mut monitor = ExclusiveMonitor::default();
    for retired in 1..=budget {
        if step_dbt_with_vec_inner(cpu, mem, return_sentinel, &mut monitor, vecs, extended_isa)?
            == StepOutcome::Returned
        {
            return Ok(guest_machine::RunReport {
                instructions: retired,
                x0: cpu.read(x0, Width::X64),
            });
        }
    }
    Err(MachineError::BudgetExhausted {
        retired: budget,
        pc: cpu.pc(),
    })
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
pub struct DbtEngine {
    extended_isa: bool,
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
impl DbtEngine {
    pub fn new() -> Self {
        Self {
            extended_isa: false,
        }
    }
    pub fn set_extended_isa(&mut self, enable: bool) {
        self.extended_isa = enable;
    }
    pub fn clear(&mut self) {}
    pub fn run(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        budget: u64,
    ) -> Result<DbtReport, MachineError> {
        let r = run_dbt_ref(cpu, mem, return_sentinel, budget)?;
        Ok(DbtReport {
            instructions: r.instructions,
            x0: r.x0,
            interpreter_steps: r.instructions,
            ..Default::default()
        })
    }
    pub fn run_with_fp(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        budget: u64,
        fp: &mut FpRegs,
    ) -> Result<DbtReport, MachineError> {
        let r = run_dbt_ref_with_fp(cpu, mem, return_sentinel, budget, fp)?;
        Ok(DbtReport {
            instructions: r.instructions,
            x0: r.x0,
            interpreter_steps: r.instructions,
            ..Default::default()
        })
    }
    pub fn run_with_vec(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        budget: u64,
        vecs: &mut VecRegs,
    ) -> Result<DbtReport, MachineError> {
        let r =
            run_dbt_ref_with_vec_mode(cpu, mem, return_sentinel, budget, vecs, self.extended_isa)?;
        Ok(DbtReport {
            instructions: r.instructions,
            x0: r.x0,
            interpreter_steps: r.instructions,
            ..Default::default()
        })
    }
    pub fn run_with_traps(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        budget: u64,
    ) -> Result<DbtStop, MachineError> {
        self.run_trap_loop(cpu, mem, return_sentinel, budget, None)
    }

    pub(crate) fn run_with_traps_with_vec(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        budget: u64,
        vecs: &mut VecRegs,
    ) -> Result<DbtStop, MachineError> {
        self.run_trap_loop(cpu, mem, return_sentinel, budget, Some(vecs))
    }

    fn run_trap_loop(
        &mut self,
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        budget: u64,
        mut vecs: Option<&mut VecRegs>,
    ) -> Result<DbtStop, MachineError> {
        if return_sentinel & 3 != 0 {
            return Err(MachineError::InvalidSentinel(return_sentinel));
        }
        if budget > guest_machine::MAX_STEPS {
            return Err(MachineError::ExcessiveBudget(budget));
        }
        let x0 = reg(0, Reg31Role::Zero)?;
        let mut monitor = ExclusiveMonitor::default();
        for retired in 1..=budget {
            let pc = cpu.pc();
            let word = mem
                .fetch_u32(pc)
                .map_err(|error| MachineError::Memory { pc, error })?;
            if let Some(imm) = decode_brk(word) {
                return Ok(DbtStop::Trap {
                    imm,
                    pc,
                    report: DbtReport {
                        instructions: retired,
                        x0: cpu.read(x0, Width::X64),
                        interpreter_steps: retired,
                        ..Default::default()
                    },
                });
            }
            let outcome = if let Some(vecs) = vecs.as_deref_mut() {
                step_dbt_with_vec_inner(
                    cpu,
                    mem,
                    return_sentinel,
                    &mut monitor,
                    vecs,
                    self.extended_isa,
                )?
            } else {
                let mut tmp = VecRegs::default();
                step_dbt_with_vec_inner(
                    cpu,
                    mem,
                    return_sentinel,
                    &mut monitor,
                    &mut tmp,
                    self.extended_isa,
                )?
            };
            if outcome == StepOutcome::Returned {
                return Ok(DbtStop::Returned(DbtReport {
                    instructions: retired,
                    x0: cpu.read(x0, Width::X64),
                    interpreter_steps: retired,
                    ..Default::default()
                }));
            }
        }
        Err(MachineError::BudgetExhausted {
            retired: budget,
            pc: cpu.pc(),
        })
    }
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
impl Default for DbtEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub use win64::DbtEngine;

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod win64 {
    use super::*;
    use crate::guest_block::arena::{CodeHandle, RxArena};
    use crate::guest_decode::{Instruction as BaseIns, Width as DWidth};
    use std::collections::HashMap;
    use std::mem::offset_of;

    const MAX_BLOCK_OPS: usize = 64;
    const MAX_BLOCKS: usize = 4096;
    const SLAB_BYTES: usize = 256 * 1024;
    const MAX_ARENA_BYTES: usize = 16 * 1024 * 1024;

    const EXIT_CONTINUE: u32 = 0;
    const EXIT_RETURNED: u32 = 1;
    const EXIT_BUDGET: u32 = 2;
    const EXIT_MEM_FAULT: u32 = 3;
    const EXIT_TRAP: u32 = 4;
    const EXIT_PC_FAULT: u32 = 5;

    #[repr(C)]
    struct DbtContext {
        regs: [u64; 31],
        sp: u64,
        pc: u64,
        nzcv: u32,
        exit_reason: u32,
        fuel: u64,
        tpidr: u64,
        sentinel: u64,
        rw_base: u64,
        rw_len: u64,
        rw_ptr: *mut u8,
        mem_ctx: *mut GuestMemory,
        load_fn: unsafe extern "system" fn(*mut DbtContext, u64, u32) -> u32,
        store_fn: unsafe extern "system" fn(*mut DbtContext, u64, u32, u64) -> u32,
        load_pair_fn: unsafe extern "system" fn(*mut DbtContext, u64, u32) -> u32,
        store_pair_fn: unsafe extern "system" fn(*mut DbtContext, u64, u32) -> u32,
        scratch: u64,
        scratch2: u64,
        wb_scratch: u64,
        trap_imm: u32,
        excl_valid: u32,
        excl_size: u32,
        excl_addr: u64,
        fp_regs: [[u64; 2]; 32],
        fp_cvt_fn: unsafe extern "system" fn(u64, u32) -> u64,
        fp_aux_fn: unsafe extern "system" fn(u64, u64, u32) -> u64,
        fp_fma_fn: unsafe extern "system" fn(*mut DbtContext, u32, u32) -> u64,
        ext_simd_fp_fn: unsafe extern "system" fn(*mut DbtContext, u32, u32),
        ext_simd_mem_fn: unsafe extern "system" fn(*mut DbtContext, u32, u32) -> u32,
        cntvct: u64,
    }

    const OFF_REGS: i32 = offset_of!(DbtContext, regs) as i32;
    const OFF_SP: i32 = offset_of!(DbtContext, sp) as i32;
    const OFF_PC: i32 = offset_of!(DbtContext, pc) as i32;
    const OFF_NZCV: i32 = offset_of!(DbtContext, nzcv) as i32;
    const OFF_EXIT: i32 = offset_of!(DbtContext, exit_reason) as i32;
    const OFF_FUEL: i32 = offset_of!(DbtContext, fuel) as i32;
    const OFF_TPIDR: i32 = offset_of!(DbtContext, tpidr) as i32;
    const OFF_SENTINEL: i32 = offset_of!(DbtContext, sentinel) as i32;
    const OFF_RW_BASE: i32 = offset_of!(DbtContext, rw_base) as i32;
    const OFF_RW_LEN: i32 = offset_of!(DbtContext, rw_len) as i32;
    const OFF_RW_PTR: i32 = offset_of!(DbtContext, rw_ptr) as i32;
    const OFF_LOAD_FN: i32 = offset_of!(DbtContext, load_fn) as i32;
    const OFF_STORE_FN: i32 = offset_of!(DbtContext, store_fn) as i32;
    const OFF_LOAD_PAIR_FN: i32 = offset_of!(DbtContext, load_pair_fn) as i32;
    const OFF_STORE_PAIR_FN: i32 = offset_of!(DbtContext, store_pair_fn) as i32;
    const OFF_SCRATCH: i32 = offset_of!(DbtContext, scratch) as i32;
    const OFF_SCRATCH2: i32 = offset_of!(DbtContext, scratch2) as i32;
    const OFF_WB_SCRATCH: i32 = offset_of!(DbtContext, wb_scratch) as i32;
    const OFF_TRAP_IMM: i32 = offset_of!(DbtContext, trap_imm) as i32;
    const OFF_EXCL_VALID: i32 = offset_of!(DbtContext, excl_valid) as i32;
    const OFF_EXCL_SIZE: i32 = offset_of!(DbtContext, excl_size) as i32;
    const OFF_EXCL_ADDR: i32 = offset_of!(DbtContext, excl_addr) as i32;
    const OFF_FP_REGS: i32 = offset_of!(DbtContext, fp_regs) as i32;
    const OFF_FP_CVT_FN: i32 = offset_of!(DbtContext, fp_cvt_fn) as i32;
    const OFF_FP_AUX_FN: i32 = offset_of!(DbtContext, fp_aux_fn) as i32;
    const OFF_FP_FMA_FN: i32 = offset_of!(DbtContext, fp_fma_fn) as i32;
    const OFF_EXT_SIMD_FP_FN: i32 = offset_of!(DbtContext, ext_simd_fp_fn) as i32;
    const OFF_EXT_SIMD_MEM_FN: i32 = offset_of!(DbtContext, ext_simd_mem_fn) as i32;
    const OFF_CNTVCT: i32 = offset_of!(DbtContext, cntvct) as i32;

    unsafe extern "system" fn ext_simd_fp_helper(ctx: *mut DbtContext, raw_a: u32, raw_b: u32) {
        // SAFETY: `ctx` is uniquely owned by `DbtEngine::run_inner` during block execution.
        let ctx = unsafe { &mut *ctx };
        let mut nzcv = unpack_nzcv(ctx.nzcv);
        exec_ext_simd_fp(
            ExtSimdFpOp::from_raw(raw_a, raw_b),
            &mut ctx.fp_regs,
            &mut nzcv,
        );
        ctx.nzcv = pack_nzcv(nzcv);
    }

    unsafe extern "system" fn ext_simd_mem_helper(
        ctx: *mut DbtContext,
        raw_a: u32,
        raw_b: u32,
    ) -> u32 {
        // SAFETY: `ctx` and `ctx.mem_ctx` are uniquely owned by `DbtEngine::run_inner`.
        let ctx = unsafe { &mut *ctx };
        let mem = unsafe { &mut *ctx.mem_ctx };
        let mut excl = ctx.excl_valid != 0;
        let res = exec_ext_simd_mem(
            ExtSimdMemOp::from_raw(raw_a, raw_b),
            &mut ctx.regs,
            &mut ctx.sp,
            &mut ctx.fp_regs,
            &mut excl,
            mem,
        );
        ctx.excl_valid = u32::from(excl);
        u32::from(res.is_err())
    }

    unsafe extern "system" fn fp_aux_helper(a: u64, b: u64, flags: u32) -> u64 {
        let double = flags & 1 != 0;
        let op_id = flags >> 1;
        eval_fp_aux(a, b, double, op_id)
    }

    #[inline]
    const fn fp_off(reg_idx: u8) -> i32 {
        OFF_FP_REGS + ((reg_idx & 31) as i32) * 16
    }

    unsafe extern "system" fn fp_fma_helper(
        ctx: *mut DbtContext,
        regs_packed: u32,
        flags: u32,
    ) -> u64 {
        // SAFETY: `ctx` is exclusively owned by `DbtEngine::run_inner` during execution.
        let ctx = unsafe { &*ctx };
        let rn = (regs_packed & 31) as usize;
        let rm = ((regs_packed >> 8) & 31) as usize;
        let ra = ((regs_packed >> 16) & 31) as usize;
        let lane = ((regs_packed >> 24) & 3) as usize;
        let double = flags & 1 != 0;
        let neg_prod = flags & 2 != 0;
        let neg_acc = flags & 4 != 0;
        let pick = |r: usize| {
            if double {
                ctx.fp_regs[r][lane & 1]
            } else {
                (ctx.fp_regs[r][lane >> 1] >> ((lane & 1) * 32)) & 0xffff_ffff
            }
        };
        eval_fp_fma(pick(rn), pick(rm), pick(ra), double, neg_prod, neg_acc)
    }

    unsafe extern "system" fn fp_cvt_helper(bits: u64, flags: u32) -> u64 {
        let int_w64 = flags & 1 != 0;
        let double = flags & 2 != 0;
        if flags & (1 << 6) != 0 {
            let unsigned = flags & (1 << 2) != 0;
            let rmode = ((flags >> 4) & 3) as u8;
            return eval_fp_cvt_round(bits, int_w64, double, unsigned, rmode);
        }
        let kind = match (flags >> 2) & 3 {
            0 => FpCvtKind::Scvtf,
            1 => FpCvtKind::Ucvtf,
            2 => FpCvtKind::Fcvtzs,
            _ => FpCvtKind::Fcvtzu,
        };
        eval_fp_cvt(bits, int_w64, double, kind)
    }

    const fn pack_nzcv(f: Nzcv) -> u32 {
        ((f.n as u32) << 3) | ((f.z as u32) << 2) | ((f.c as u32) << 1) | (f.v as u32)
    }

    const fn unpack_nzcv(bits: u32) -> Nzcv {
        Nzcv {
            n: bits & 8 != 0,
            z: bits & 4 != 0,
            c: bits & 2 != 0,
            v: bits & 1 != 0,
        }
    }

    fn cond_mask(cond: u8) -> u16 {
        let mut mask = 0u16;
        for bits in 0u32..16 {
            if cond_holds(cond, unpack_nzcv(bits)) {
                mask |= 1u16 << bits;
            }
        }
        mask
    }

    unsafe extern "system" fn load_helper(ctx: *mut DbtContext, addr: u64, size: u32) -> u32 {
        // SAFETY: `ctx` is exclusively owned by `DbtEngine::run`, and `mem_ctx` is
        // valid and unaliased for the duration of this helper call. We refresh the
        // RW TLB descriptor after any borrow of `GuestMemory` ends.
        let ctx = unsafe { &mut *ctx };
        let mem = unsafe { &mut *ctx.mem_ctx };
        let res = match size {
            1 => {
                let mut b = [0u8; 1];
                mem.read(addr, &mut b).map(|()| u64::from(b[0]))
            }
            2 => {
                let mut b = [0u8; 2];
                mem.read(addr, &mut b)
                    .map(|()| u64::from(u16::from_le_bytes(b)))
            }
            4 => mem.read_u32(addr).map(u64::from),
            8 => mem.read_u64(addr),
            _ => Err(MemError::AddressOverflow),
        };
        if let Some((base, len, ptr)) = mem.rw_region_at(addr) {
            ctx.rw_base = base;
            ctx.rw_len = len;
            ctx.rw_ptr = ptr;
        } else {
            ctx.rw_base = 0;
            ctx.rw_len = 0;
            ctx.rw_ptr = std::ptr::null_mut();
        }
        match res {
            Ok(v) => {
                ctx.scratch = v;
                0
            }
            Err(_) => 1,
        }
    }

    unsafe extern "system" fn store_helper(
        ctx: *mut DbtContext,
        addr: u64,
        size: u32,
        val: u64,
    ) -> u32 {
        // SAFETY: same exclusive-ownership contract as `load_helper`.
        let ctx = unsafe { &mut *ctx };
        let mem = unsafe { &mut *ctx.mem_ctx };
        let res = match size {
            1 => mem.write(addr, &[val as u8]),
            2 => mem.write(addr, &(val as u16).to_le_bytes()),
            4 => mem.write_u32(addr, val as u32),
            8 => mem.write_u64(addr, val),
            _ => Err(MemError::AddressOverflow),
        };
        if let Some((base, len, ptr)) = mem.rw_region_at(addr) {
            ctx.rw_base = base;
            ctx.rw_len = len;
            ctx.rw_ptr = ptr;
        } else {
            ctx.rw_base = 0;
            ctx.rw_len = 0;
            ctx.rw_ptr = std::ptr::null_mut();
        }
        u32::from(res.is_err())
    }

    unsafe extern "system" fn load_pair_helper(
        ctx: *mut DbtContext,
        addr: u64,
        elem_size: u32,
    ) -> u32 {
        // SAFETY: same exclusive-ownership contract as `load_helper`.
        let ctx = unsafe { &mut *ctx };
        let mem = unsafe { &mut *ctx.mem_ctx };
        let res = match elem_size {
            4 => {
                let mut b = [0u8; 8];
                mem.read(addr, &mut b).map(|()| {
                    let v1 = u64::from(u32::from_le_bytes(b[0..4].try_into().unwrap()));
                    let v2 = u64::from(u32::from_le_bytes(b[4..8].try_into().unwrap()));
                    (v1, v2)
                })
            }
            8 => {
                let mut b = [0u8; 16];
                mem.read(addr, &mut b).map(|()| {
                    let v1 = u64::from_le_bytes(b[0..8].try_into().unwrap());
                    let v2 = u64::from_le_bytes(b[8..16].try_into().unwrap());
                    (v1, v2)
                })
            }
            _ => Err(MemError::AddressOverflow),
        };
        if let Some((base, len, ptr)) = mem.rw_region_at(addr) {
            ctx.rw_base = base;
            ctx.rw_len = len;
            ctx.rw_ptr = ptr;
        } else {
            ctx.rw_base = 0;
            ctx.rw_len = 0;
            ctx.rw_ptr = std::ptr::null_mut();
        }
        match res {
            Ok((v1, v2)) => {
                ctx.scratch = v1;
                ctx.scratch2 = v2;
                0
            }
            Err(_) => 1,
        }
    }

    unsafe extern "system" fn store_pair_helper(
        ctx: *mut DbtContext,
        addr: u64,
        elem_size: u32,
    ) -> u32 {
        // SAFETY: same exclusive-ownership contract as `load_helper`.
        let ctx = unsafe { &mut *ctx };
        let mem = unsafe { &mut *ctx.mem_ctx };
        let res = match elem_size {
            4 => {
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&(ctx.scratch as u32).to_le_bytes());
                b[4..8].copy_from_slice(&(ctx.scratch2 as u32).to_le_bytes());
                mem.write(addr, &b)
            }
            8 => {
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&ctx.scratch.to_le_bytes());
                b[8..16].copy_from_slice(&ctx.scratch2.to_le_bytes());
                mem.write(addr, &b)
            }
            _ => Err(MemError::AddressOverflow),
        };
        if let Some((base, len, ptr)) = mem.rw_region_at(addr) {
            ctx.rw_base = base;
            ctx.rw_len = len;
            ctx.rw_ptr = ptr;
        } else {
            ctx.rw_base = 0;
            ctx.rw_len = 0;
            ctx.rw_ptr = std::ptr::null_mut();
        }
        u32::from(res.is_err())
    }

    struct MemAccess {
        rt: u8,
        rn: u8,
        offset: i64,
        size: u32,
        load: bool,
        sign_extend: bool,
        dst_w64: bool,
        fault_pc: u64,
        refund: u64,
    }

    struct PairAccess {
        mode: PairMode,
        rt: u8,
        rt2: u8,
        rn: u8,
        offset: i64,
        size: u32,
        load: bool,
        fault_pc: u64,
        refund: u64,
    }

    struct Emitter {
        code: Vec<u8>,
        links: Vec<(usize, u64)>, // (offset of rel32 in block, target_pc)
    }

    impl Emitter {
        fn new() -> Self {
            Self {
                code: Vec::with_capacity(512),
                links: Vec::new(),
            }
        }

        fn push(&mut self, b: &[u8]) {
            self.code.extend_from_slice(b);
        }

        fn disp(v: i32) -> [u8; 4] {
            v.to_le_bytes()
        }

        fn patch_rel32_local(&mut self, at: usize, target: usize) {
            let rel = (target as isize - (at + 4) as isize) as i32;
            self.code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
        }

        fn emit_jcc_placeholder(&mut self, cc: u8) -> usize {
            self.push(&[0x0f, 0x80 | cc, 0, 0, 0, 0]);
            self.code.len() - 4
        }

        fn emit_jmp_placeholder(&mut self) -> usize {
            self.push(&[0xe9, 0, 0, 0, 0]);
            self.code.len() - 4
        }

        fn emit_exit(&mut self, reason: u32) {
            self.push(&[0x41, 0xc7, 0x84, 0x24]);
            self.push(&Self::disp(OFF_EXIT));
            self.push(&reason.to_le_bytes());
            self.push(&[0xff, 0xe3]); // jmp rbx (trampoline epilogue)
        }

        fn emit_load_r12_rax(&mut self, off: i32, w64: bool) {
            if w64 {
                self.push(&[0x49, 0x8b, 0x84, 0x24]);
            } else {
                self.push(&[0x41, 0x8b, 0x84, 0x24]);
            }
            self.push(&Self::disp(off));
        }

        fn emit_load_r12_rdx(&mut self, off: i32, w64: bool) {
            if w64 {
                self.push(&[0x49, 0x8b, 0x94, 0x24]);
            } else {
                self.push(&[0x41, 0x8b, 0x94, 0x24]);
            }
            self.push(&Self::disp(off));
        }

        fn emit_store_r12_rax(&mut self, off: i32) {
            self.push(&[0x49, 0x89, 0x84, 0x24]);
            self.push(&Self::disp(off));
        }

        fn emit_load_reg_rax(&mut self, r: u8, sp_role: bool, w64: bool) {
            if r == 31 {
                if sp_role {
                    self.emit_load_r12_rax(OFF_SP, w64);
                } else {
                    self.push(&[0x31, 0xc0]); // xor eax,eax
                }
            } else {
                self.emit_load_r12_rax(OFF_REGS + i32::from(r) * 8, w64);
            }
        }

        fn emit_load_reg_rdx(&mut self, r: u8, sp_role: bool, w64: bool) {
            if r == 31 {
                if sp_role {
                    self.emit_load_r12_rdx(OFF_SP, w64);
                } else {
                    self.push(&[0x31, 0xd2]); // xor edx,edx
                }
            } else {
                self.emit_load_r12_rdx(OFF_REGS + i32::from(r) * 8, w64);
            }
        }

        fn emit_store_reg_rax(&mut self, r: u8, sp_role: bool) {
            if r == 31 {
                if sp_role {
                    self.emit_store_r12_rax(OFF_SP);
                }
            } else {
                self.emit_store_r12_rax(OFF_REGS + i32::from(r) * 8);
            }
        }

        fn emit_store_pc(&mut self, pc: u64) {
            self.push(&[0x48, 0xb8]);
            self.push(&pc.to_le_bytes());
            self.emit_store_r12_rax(OFF_PC);
        }

        fn emit_pack_flags(&mut self, sub: bool) {
            // Sets N=bit3, Z=bit2, C=bit1 (!CF on sub, CF on add/and), V=bit0.
            self.push(&[0x41, 0x0f, 0x98, 0xc0]); // sets r8b
            self.push(&[0x41, 0x0f, 0x94, 0xc1]); // sete r9b
            self.push(&[0x41, 0x0f, if sub { 0x93 } else { 0x92 }, 0xc2]); // setnc/setc r10b
            self.push(&[0x41, 0x0f, 0x90, 0xc3]); // seto r11b
            self.push(&[0x45, 0x0f, 0xb6, 0xc0]); // movzx r8d, r8b
            self.push(&[0x45, 0x0f, 0xb6, 0xc9]); // movzx r9d, r9b
            self.push(&[0x45, 0x0f, 0xb6, 0xd2]); // movzx r10d, r10b
            self.push(&[0x45, 0x0f, 0xb6, 0xdb]); // movzx r11d, r11b
            self.push(&[0x41, 0xc1, 0xe0, 0x03]); // shl r8d, 3
            self.push(&[0x41, 0xc1, 0xe1, 0x02]); // shl r9d, 2
            self.push(&[0x41, 0xc1, 0xe2, 0x01]); // shl r10d, 1
            self.push(&[0x45, 0x09, 0xc8]); // or r8d, r9d
            self.push(&[0x45, 0x09, 0xd0]); // or r8d, r10d
            self.push(&[0x45, 0x09, 0xd8]); // or r8d, r11d
            self.push(&[0x45, 0x89, 0x84, 0x24]); // mov [r12 + OFF_NZCV], r8d
            self.push(&Self::disp(OFF_NZCV));
        }

        fn emit_shift_rdx(&mut self, w64: bool, shift: ShiftKind, amount: u8) {
            if amount == 0 {
                if !w64 {
                    self.push(&[0x89, 0xd2]); // mov edx, edx (zero high 32)
                }
                return;
            }
            if w64 {
                self.push(&[0x48]);
            }
            let modrm = match shift {
                ShiftKind::Lsl => 0xe2,
                ShiftKind::Lsr => 0xea,
                ShiftKind::Asr => 0xfa,
                ShiftKind::Ror => 0xca,
            };
            self.push(&[0xc1, modrm, amount]);
        }

        fn emit_chain_exit(&mut self, target_pc: u64) {
            self.emit_store_pc(target_pc);
            let jmp_at = self.emit_jmp_placeholder();
            self.links.push((jmp_at - 1, target_pc)); // jmp rel32 opcode starts at jmp_at - 1
        }

        fn emit_mem_fault_exit(&mut self, fault_pc: u64, refund: u64) {
            self.emit_store_pc(fault_pc);
            self.push(&[0x48, 0xb8]); // movabs rax, refund
            self.push(&refund.to_le_bytes());
            self.push(&[0x49, 0x01, 0x84, 0x24]); // add [r12 + OFF_FUEL], rax
            self.push(&Self::disp(OFF_FUEL));
            self.emit_exit(EXIT_MEM_FAULT);
        }

        fn emit_checked_add_signed_rax(&mut self, offset: i64, fault_pc: u64, refund: u64) {
            if offset == 0 {
                return;
            }
            self.push(&[0x48, 0xba]); // movabs rdx, offset
            self.push(&(offset as u64).to_le_bytes());
            self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
            // Positive offset overflows when CF=1 (jc); negative offset underflows when CF=0 (jnc).
            let ovf = self.emit_jcc_placeholder(if offset >= 0 { 0x2 } else { 0x3 });
            let ok = self.emit_jmp_placeholder();
            let fault_here = self.code.len();
            self.patch_rel32_local(ovf, fault_here);
            self.emit_mem_fault_exit(fault_pc, refund);
            let cont = self.code.len();
            self.patch_rel32_local(ok, cont);
        }

        fn emit_mem_access(&mut self, access: MemAccess) {
            let MemAccess {
                rt,
                rn,
                offset,
                size,
                load,
                sign_extend,
                dst_w64,
                fault_pc,
                refund,
            } = access;
            // Compute effective address into rcx; overflow/underflow -> fault path.
            self.emit_load_reg_rax(rn, true, true);
            self.emit_checked_add_signed_rax(offset, fault_pc, refund);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            self.emit_mem_access_at_rcx(rt, size, load, sign_extend, dst_w64, fault_pc, refund);
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_mem_reg_offset(
            &mut self,
            rt: u8,
            rn: u8,
            rm: u8,
            extend: IndexExtend,
            shift: u8,
            size: u32,
            load: bool,
            sign_extend: bool,
            dst_w64: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            self.emit_load_reg_rax(rn, true, true);
            match extend {
                IndexExtend::Uxtw => {
                    self.emit_load_reg_rdx(rm, false, false);
                }
                IndexExtend::Lsl | IndexExtend::Sxtx => {
                    self.emit_load_reg_rdx(rm, false, true);
                }
                IndexExtend::Sxtw => {
                    self.emit_load_reg_rdx(rm, false, false);
                    self.push(&[0x48, 0x63, 0xd2]); // movsxd rdx, edx
                }
            }
            if shift != 0 {
                self.push(&[0x48, 0xc1, 0xe2, shift]); // shl rdx, shift
            }
            self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
            let ovf = match extend {
                IndexExtend::Uxtw | IndexExtend::Lsl => self.emit_jcc_placeholder(0x2), // jc fault
                IndexExtend::Sxtw | IndexExtend::Sxtx => {
                    // Preserve CF across `test rdx, rdx`? NO: `test` clears CF! Use `setc`/`setnc`.
                    self.push(&[0x41, 0x0f, 0x92, 0xc0]); // setc r8b
                    self.push(&[0x48, 0x85, 0xd2]); // test rdx, rdx
                    let neg = self.emit_jcc_placeholder(0x8); // js neg
                    self.push(&[0x45, 0x84, 0xc0]); // test r8b, r8b
                    let ovf_pos = self.emit_jcc_placeholder(0x5); // jne fault (CF=1 on pos)
                    let ok_pos = self.emit_jmp_placeholder();
                    let neg_here = self.code.len();
                    self.patch_rel32_local(neg, neg_here);
                    self.push(&[0x45, 0x84, 0xc0]); // test r8b, r8b
                    let ovf_neg = self.emit_jcc_placeholder(0x4); // je fault (CF=0 on neg)
                    let ok_here = self.code.len();
                    self.patch_rel32_local(ok_pos, ok_here);
                    let skip_fault = self.emit_jmp_placeholder();
                    let fault_here = self.code.len();
                    self.patch_rel32_local(ovf_pos, fault_here);
                    self.patch_rel32_local(ovf_neg, fault_here);
                    self.emit_mem_fault_exit(fault_pc, refund);
                    let cont = self.code.len();
                    self.patch_rel32_local(skip_fault, cont);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                    self.emit_mem_access_at_rcx(
                        rt,
                        size,
                        load,
                        sign_extend,
                        dst_w64,
                        fault_pc,
                        refund,
                    );
                    return;
                }
            };
            let ok = self.emit_jmp_placeholder();
            let fault_here = self.code.len();
            self.patch_rel32_local(ovf, fault_here);
            self.emit_mem_fault_exit(fault_pc, refund);
            let cont = self.code.len();
            self.patch_rel32_local(ok, cont);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            self.emit_mem_access_at_rcx(rt, size, load, sign_extend, dst_w64, fault_pc, refund);
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_mem_access_at_rcx(
            &mut self,
            rt: u8,
            size: u32,
            load: bool,
            sign_extend: bool,
            dst_w64: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            // RW TLB fast path:
            // rdx = addr - rw_base; r8 = rw_len - size; if len < size || rdx > r8 -> slow
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, size as u8]); // sub r8, size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            if load {
                match (size, sign_extend, dst_w64) {
                    (1, false, _) => self.push(&[0x0f, 0xb6, 0x02]), // movzx eax, byte ptr [rdx]
                    (1, true, false) => self.push(&[0x0f, 0xbe, 0x02]), // movsx eax, byte ptr [rdx]
                    (1, true, true) => self.push(&[0x48, 0x0f, 0xbe, 0x02]), // movsx rax, byte ptr [rdx]
                    (2, false, _) => self.push(&[0x0f, 0xb7, 0x02]), // movzx eax, word ptr [rdx]
                    (2, true, false) => self.push(&[0x0f, 0xbf, 0x02]), // movsx eax, word ptr [rdx]
                    (2, true, true) => self.push(&[0x48, 0x0f, 0xbf, 0x02]), // movsx rax, word ptr [rdx]
                    (4, false, _) => self.push(&[0x8b, 0x02]), // mov eax, dword ptr [rdx]
                    (4, true, _) => self.push(&[0x48, 0x63, 0x02]), // movsxd rax, dword ptr [rdx]
                    _ => self.push(&[0x48, 0x8b, 0x02]),       // mov rax, qword ptr [rdx]
                }
                self.emit_store_reg_rax(rt, false);
            } else {
                self.emit_load_reg_rax(rt, false, size == 8);
                match size {
                    1 => self.push(&[0x88, 0x02]),       // mov byte ptr [rdx], al
                    2 => self.push(&[0x66, 0x89, 0x02]), // mov word ptr [rdx], ax
                    4 => self.push(&[0x89, 0x02]),       // mov dword ptr [rdx], eax
                    _ => self.push(&[0x48, 0x89, 0x02]), // mov qword ptr [rdx], rax
                }
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            // Helper call: (ctx=rcx, addr=rdx, size=r8d[, val=r9])
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx (addr)
            self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12 (ctx)
            self.push(&[0x41, 0xb8]); // mov r8d, size
            self.push(&size.to_le_bytes());
            if load {
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_LOAD_FN]
                self.push(&Self::disp(OFF_LOAD_FN));
            } else {
                self.emit_load_reg_rax(rt, false, size == 8);
                self.push(&[0x49, 0x89, 0xc1]); // mov r9, rax
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_STORE_FN]
                self.push(&Self::disp(OFF_STORE_FN));
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                match (size, sign_extend, dst_w64) {
                    (1, true, false) => {
                        self.push(&[0x41, 0x0f, 0xbe, 0x84, 0x24]); // movsx eax, byte ptr [r12 + OFF_SCRATCH]
                        self.push(&Self::disp(OFF_SCRATCH));
                    }
                    (1, true, true) => {
                        self.push(&[0x49, 0x0f, 0xbe, 0x84, 0x24]); // movsx rax, byte ptr [r12 + OFF_SCRATCH]
                        self.push(&Self::disp(OFF_SCRATCH));
                    }
                    (2, true, false) => {
                        self.push(&[0x41, 0x0f, 0xbf, 0x84, 0x24]); // movsx eax, word ptr [r12 + OFF_SCRATCH]
                        self.push(&Self::disp(OFF_SCRATCH));
                    }
                    (2, true, true) => {
                        self.push(&[0x49, 0x0f, 0xbf, 0x84, 0x24]); // movsx rax, word ptr [r12 + OFF_SCRATCH]
                        self.push(&Self::disp(OFF_SCRATCH));
                    }
                    (4, true, _) => {
                        self.push(&[0x49, 0x63, 0x84, 0x24]); // movsxd rax, dword ptr [r12 + OFF_SCRATCH]
                        self.push(&Self::disp(OFF_SCRATCH));
                    }
                    _ => self.emit_load_r12_rax(OFF_SCRATCH, size == 8),
                }
                self.emit_store_reg_rax(rt, false);
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
        }

        fn emit_mem_pair(&mut self, access: PairAccess) {
            let PairAccess {
                mode,
                rt,
                rt2,
                rn,
                offset,
                size,
                load,
                fault_pc,
                refund,
            } = access;
            let pair_size = size * 2;
            self.emit_load_reg_rax(rn, true, true);
            match mode {
                PairMode::SignedOffset => {
                    self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                }
                PairMode::PreIndex => {
                    self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                    self.emit_store_r12_rax(OFF_WB_SCRATCH);
                }
                PairMode::PostIndex => {
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (addr = base)
                    self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                    self.emit_store_r12_rax(OFF_WB_SCRATCH);
                }
            }

            // RW TLB fast path for `[addr, addr + 2 * size)`.
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, pair_size as u8]); // sub r8, pair_size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            if load {
                if size == 4 {
                    self.push(&[0x8b, 0x02]); // mov eax, dword ptr [rdx]
                    self.emit_store_reg_rax(rt, false);
                    self.push(&[0x8b, 0x42, 0x04]); // mov eax, dword ptr [rdx + 4]
                    self.emit_store_reg_rax(rt2, false);
                } else {
                    self.push(&[0x48, 0x8b, 0x02]); // mov rax, qword ptr [rdx]
                    self.emit_store_reg_rax(rt, false);
                    self.push(&[0x48, 0x8b, 0x42, 0x08]); // mov rax, qword ptr [rdx + 8]
                    self.emit_store_reg_rax(rt2, false);
                }
            } else {
                self.emit_load_reg_rax(rt, false, size == 8);
                if size == 4 {
                    self.push(&[0x89, 0x02]); // mov dword ptr [rdx], eax
                } else {
                    self.push(&[0x48, 0x89, 0x02]); // mov qword ptr [rdx], rax
                }
                self.emit_load_reg_rax(rt2, false, size == 8);
                if size == 4 {
                    self.push(&[0x89, 0x42, 0x04]); // mov dword ptr [rdx + 4], eax
                } else {
                    self.push(&[0x48, 0x89, 0x42, 0x08]); // mov qword ptr [rdx + 8], rax
                }
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            if load {
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx (addr)
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12 (ctx)
                self.push(&[0x41, 0xb8]); // mov r8d, size
                self.push(&size.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_LOAD_PAIR_FN]
                self.push(&Self::disp(OFF_LOAD_PAIR_FN));
            } else {
                self.emit_load_reg_rax(rt, false, size == 8);
                self.emit_store_r12_rax(OFF_SCRATCH);
                self.emit_load_reg_rax(rt2, false, size == 8);
                self.emit_store_r12_rax(OFF_SCRATCH2);
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx (addr)
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12 (ctx)
                self.push(&[0x41, 0xb8]); // mov r8d, size
                self.push(&size.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_STORE_PAIR_FN]
                self.push(&Self::disp(OFF_STORE_PAIR_FN));
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                self.emit_load_r12_rax(OFF_SCRATCH, size == 8);
                self.emit_store_reg_rax(rt, false);
                self.emit_load_r12_rax(OFF_SCRATCH2, size == 8);
                self.emit_store_reg_rax(rt2, false);
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
            if mode != PairMode::SignedOffset {
                self.emit_load_r12_rax(OFF_WB_SCRATCH, true);
                self.emit_store_reg_rax(rn, true);
            }
        }

        fn emit_madd_sub(&mut self, width: Width, rd: u8, rn: u8, rm: u8, ra: u8, sub: bool) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rn, false, w64);
            self.emit_load_reg_rdx(rm, false, w64);
            if w64 {
                self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
            } else {
                self.push(&[0x0f, 0xaf, 0xc2]); // imul eax, edx
            }
            if ra == 31 {
                if sub {
                    if w64 {
                        self.push(&[0x48, 0xf7, 0xd8]); // neg rax
                    } else {
                        self.push(&[0xf7, 0xd8]); // neg eax
                    }
                }
            } else {
                self.emit_load_reg_rdx(ra, false, w64);
                if sub {
                    if w64 {
                        self.push(&[0x48, 0x29, 0xc2]); // sub rdx, rax
                        self.push(&[0x48, 0x89, 0xd0]); // mov rax, rdx
                    } else {
                        self.push(&[0x29, 0xc2]); // sub edx, eax
                        self.push(&[0x89, 0xd0]); // mov eax, edx
                    }
                } else if w64 {
                    self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
                } else {
                    self.push(&[0x01, 0xd0]); // add eax, edx
                }
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_madd_long(&mut self, rd: u8, rn: u8, rm: u8, ra: u8, signed: bool, sub: bool) {
            if rd == 31 {
                return;
            }
            self.emit_load_reg_rax(rn, false, false);
            self.emit_load_reg_rdx(rm, false, false);
            if signed {
                self.push(&[0x48, 0x63, 0xc0]); // movsxd rax, eax
                self.push(&[0x48, 0x63, 0xd2]); // movsxd rdx, edx
            }
            self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
            if ra == 31 {
                if sub {
                    self.push(&[0x48, 0xf7, 0xd8]); // neg rax
                }
            } else {
                self.emit_load_reg_rdx(ra, false, true);
                if sub {
                    self.push(&[0x48, 0x29, 0xc2]); // sub rdx, rax
                    self.push(&[0x48, 0x89, 0xd0]); // mov rax, rdx
                } else {
                    self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
                }
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_shl_rax(&mut self, w64: bool, amount: u8) {
            if amount == 0 {
                return;
            }
            if w64 {
                self.push(&[0x48]);
            }
            self.push(&[0xc1, 0xe0, amount]);
        }

        fn emit_shr_rax(&mut self, w64: bool, amount: u8, arithmetic: bool) {
            if amount == 0 {
                return;
            }
            if w64 {
                self.push(&[0x48]);
            }
            self.push(&[0xc1, if arithmetic { 0xf8 } else { 0xe8 }, amount]);
        }

        fn emit_div(&mut self, width: Width, rd: u8, rn: u8, rm: u8, signed: bool) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rn, false, w64);
            self.emit_load_reg_rdx(rm, false, w64);
            if w64 {
                self.push(&[0x48, 0x89, 0xd1]); // mov rcx, rdx
                self.push(&[0x48, 0x85, 0xc9]); // test rcx, rcx
            } else {
                self.push(&[0x89, 0xd1]); // mov ecx, edx
                self.push(&[0x85, 0xc9]); // test ecx, ecx
            }
            let nz = self.emit_jcc_placeholder(0x5); // jne nz
            self.push(&[0x31, 0xc0]); // xor eax, eax (div by 0 -> 0)
            let done_zero = self.emit_jmp_placeholder();

            let nz_here = self.code.len();
            self.patch_rel32_local(nz, nz_here);
            let mut done_ovf = None;
            if signed {
                if w64 {
                    self.push(&[0x48, 0x83, 0xf9, 0xff]); // cmp rcx, -1
                    let do_div = self.emit_jcc_placeholder(0x5); // jne do_div
                    self.push(&[0x48, 0xba]); // movabs rdx, i64::MIN
                    self.push(&i64::MIN.to_le_bytes());
                    self.push(&[0x48, 0x39, 0xd0]); // cmp rax, rdx
                    done_ovf = Some(self.emit_jcc_placeholder(0x4)); // je done
                    let do_div_here = self.code.len();
                    self.patch_rel32_local(do_div, do_div_here);
                    self.push(&[0x48, 0x99]); // cqo
                    self.push(&[0x48, 0xf7, 0xf9]); // idiv rcx
                } else {
                    self.push(&[0x83, 0xf9, 0xff]); // cmp ecx, -1
                    let do_div = self.emit_jcc_placeholder(0x5); // jne do_div
                    self.push(&[0x3d]); // cmp eax, i32::MIN
                    self.push(&(i32::MIN as u32).to_le_bytes());
                    done_ovf = Some(self.emit_jcc_placeholder(0x4)); // je done
                    let do_div_here = self.code.len();
                    self.patch_rel32_local(do_div, do_div_here);
                    self.push(&[0x99]); // cdq
                    self.push(&[0xf7, 0xf9]); // idiv ecx
                }
            } else {
                self.push(&[0x31, 0xd2]); // xor edx, edx
                if w64 {
                    self.push(&[0x48, 0xf7, 0xf1]); // div rcx
                } else {
                    self.push(&[0xf7, 0xf1]); // div ecx
                }
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_zero, done_here);
            if let Some(j) = done_ovf {
                self.patch_rel32_local(j, done_here);
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_bitfield_move(
            &mut self,
            width: Width,
            rd: u8,
            rn: u8,
            immr: u8,
            imms: u8,
            signed: bool,
        ) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            let bits = if w64 { 64u8 } else { 32u8 };
            self.emit_load_reg_rax(rn, false, w64);
            if imms >= immr {
                let left = bits - 1 - imms;
                let right = left + immr;
                self.emit_shl_rax(w64, left);
                self.emit_shr_rax(w64, right, signed);
            } else {
                let low = bits - 1 - imms;
                let dst_shift = bits - immr;
                if !signed && imms == immr - 1 {
                    self.emit_shl_rax(w64, dst_shift);
                } else {
                    self.emit_shl_rax(w64, low);
                    self.emit_shr_rax(w64, low, signed);
                    self.emit_shl_rax(w64, dst_shift);
                }
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_bitfield_insert(&mut self, width: Width, rd: u8, rn: u8, immr: u8, imms: u8) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            let bits = if w64 { 64u32 } else { 32u32 };
            let r = u32::from(immr);
            let s = u32::from(imms);
            self.emit_load_reg_rax(rn, false, w64);
            if s >= r {
                let w = s - r + 1;
                if w >= bits {
                    if immr != 0 {
                        self.emit_shr_rax(w64, immr, false);
                    }
                    self.emit_store_reg_rax(rd, false);
                    return;
                }
                if immr != 0 {
                    self.emit_shr_rax(w64, immr, false);
                }
                let fmask = (1u64 << w) - 1;
                let keep = (!fmask) & width_mask(width);
                self.push(&[0x48, 0xb9]); // movabs rcx, fmask
                self.push(&fmask.to_le_bytes());
                self.push(&[0x48, 0x21, 0xc8]); // and rax, rcx
                self.emit_load_reg_rdx(rd, false, w64);
                self.push(&[0x48, 0xb9]); // movabs rcx, keep
                self.push(&keep.to_le_bytes());
                self.push(&[0x48, 0x21, 0xca]); // and rdx, rcx
                self.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
            } else {
                let w = s + 1;
                let lsb = (bits - r) as u8;
                let smask = (1u64 << w) - 1;
                let dmask = smask << u32::from(lsb);
                let keep = (!dmask) & width_mask(width);
                self.push(&[0x48, 0xb9]); // movabs rcx, smask
                self.push(&smask.to_le_bytes());
                self.push(&[0x48, 0x21, 0xc8]); // and rax, rcx
                self.emit_shl_rax(w64, lsb);
                self.emit_load_reg_rdx(rd, false, w64);
                self.push(&[0x48, 0xb9]); // movabs rcx, keep
                self.push(&keep.to_le_bytes());
                self.push(&[0x48, 0x21, 0xca]); // and rdx, rcx
                self.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_cond_select(
            &mut self,
            width: Width,
            rd: u8,
            rn: u8,
            rm: u8,
            cond: u8,
            op: CondSelectOp,
        ) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rn, false, w64);
            self.emit_load_reg_rdx(rm, false, w64);
            match op {
                CondSelectOp::Sel => {}
                CondSelectOp::Inc => {
                    if w64 {
                        self.push(&[0x48, 0xff, 0xc2]); // inc rdx
                    } else {
                        self.push(&[0xff, 0xc2]); // inc edx
                    }
                }
                CondSelectOp::Inv => {
                    if w64 {
                        self.push(&[0x48, 0xf7, 0xd2]); // not rdx
                    } else {
                        self.push(&[0xf7, 0xd2]); // not edx
                    }
                }
                CondSelectOp::Neg => {
                    if w64 {
                        self.push(&[0x48, 0xf7, 0xda]); // neg rdx
                    } else {
                        self.push(&[0xf7, 0xda]); // neg edx
                    }
                }
            }
            self.push(&[0x41, 0x8b, 0x8c, 0x24]); // mov ecx, [r12 + OFF_NZCV]
            self.push(&Self::disp(OFF_NZCV));
            self.push(&[0x41, 0xb8]); // mov r8d, cond_mask
            self.push(&u32::from(cond_mask(cond)).to_le_bytes());
            self.push(&[0x41, 0x0f, 0xa3, 0xc8]); // bt r8d, ecx
            if w64 {
                self.push(&[0x48, 0x0f, 0x43, 0xc2]); // cmovnc rax, rdx
            } else {
                self.push(&[0x0f, 0x43, 0xc2]); // cmovnc eax, edx
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_shift_var(&mut self, width: Width, rd: u8, rn: u8, rm: u8, shift: ShiftKind) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rn, false, w64);
            self.emit_load_reg_rdx(rm, false, w64);
            self.push(&[0x89, 0xd1]); // mov ecx, edx
            if w64 {
                self.push(&[0x48]);
            }
            let modrm = match shift {
                ShiftKind::Lsl => 0xe0,
                ShiftKind::Lsr => 0xe8,
                ShiftKind::Asr => 0xf8,
                ShiftKind::Ror => 0xc8,
            };
            self.push(&[0xd3, modrm]);
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_extr(&mut self, width: Width, rd: u8, rn: u8, rm: u8, lsb: u8) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rm, false, w64);
            if lsb != 0 {
                if rn == rm {
                    if w64 {
                        self.push(&[0x48]);
                    }
                    self.push(&[0xc1, 0xc8, lsb]); // ror rax/eax, lsb
                } else {
                    self.emit_load_reg_rdx(rn, false, w64);
                    if w64 {
                        self.push(&[0x48]);
                    }
                    self.push(&[0x0f, 0xac, 0xd0, lsb]); // shrd rax/eax, rdx/edx, lsb
                }
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_swar_swap(&mut self, w64: bool, mask: u64, shift: u8) {
            // rax = ((rax & mask) << shift) | ((rax >> shift) & mask)
            if w64 {
                self.push(&[0x48, 0xb9]); // movabs rcx, mask
                self.push(&mask.to_le_bytes());
                self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
                self.push(&[0x48, 0x21, 0xc8]); // and rax, rcx
                self.push(&[0x48, 0xc1, 0xe0, shift]); // shl rax, shift
                self.push(&[0x48, 0xc1, 0xea, shift]); // shr rdx, shift
                self.push(&[0x48, 0x21, 0xca]); // and rdx, rcx
                self.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
            } else {
                self.push(&[0xb9]); // mov ecx, mask32
                self.push(&(mask as u32).to_le_bytes());
                self.push(&[0x89, 0xc2]); // mov edx, eax
                self.push(&[0x21, 0xc8]); // and eax, ecx
                self.push(&[0xc1, 0xe0, shift]); // shl eax, shift
                self.push(&[0xc1, 0xea, shift]); // shr edx, shift
                self.push(&[0x21, 0xca]); // and edx, ecx
                self.push(&[0x09, 0xd0]); // or eax, edx
            }
        }

        fn emit_bit_unary(&mut self, width: Width, rd: u8, rn: u8, op: BitOp) {
            if rd == 31 {
                return;
            }
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rn, false, w64);
            match op {
                BitOp::Rev => {
                    if w64 {
                        self.push(&[0x48, 0x0f, 0xc8]); // bswap rax
                    } else {
                        self.push(&[0x0f, 0xc8]); // bswap eax
                    }
                }
                BitOp::Rev32 => {
                    if w64 {
                        self.push(&[0x48, 0x0f, 0xc8]); // bswap rax
                        self.push(&[0x48, 0xc1, 0xc8, 0x20]); // ror rax, 32
                    } else {
                        self.push(&[0x0f, 0xc8]); // bswap eax
                    }
                }
                BitOp::Rev16 => {
                    self.emit_swar_swap(w64, 0x00ff_00ff_00ff_00ff, 8);
                }
                BitOp::Rbit => {
                    self.emit_swar_swap(w64, 0x5555_5555_5555_5555, 1);
                    self.emit_swar_swap(w64, 0x3333_3333_3333_3333, 2);
                    self.emit_swar_swap(w64, 0x0f0f_0f0f_0f0f_0f0f, 4);
                    if w64 {
                        self.push(&[0x48, 0x0f, 0xc8]); // bswap rax
                    } else {
                        self.push(&[0x0f, 0xc8]); // bswap eax
                    }
                }
                BitOp::Clz => {
                    if w64 {
                        self.push(&[0x48, 0x85, 0xc0]); // test rax, rax
                    } else {
                        self.push(&[0x85, 0xc0]); // test eax, eax
                    }
                    let nz = self.emit_jcc_placeholder(0x5); // jne nz
                    self.push(&[0xb8]); // mov eax, 64/32
                    self.push(&if w64 { 64u32 } else { 32u32 }.to_le_bytes());
                    let done = self.emit_jmp_placeholder();
                    let nz_here = self.code.len();
                    self.patch_rel32_local(nz, nz_here);
                    if w64 {
                        self.push(&[0x48, 0x0f, 0xbd, 0xd0]); // bsr rdx, rax
                        self.push(&[0x83, 0xf2, 63]); // xor edx, 63
                    } else {
                        self.push(&[0x0f, 0xbd, 0xd0]); // bsr edx, eax
                        self.push(&[0x83, 0xf2, 31]); // xor edx, 31
                    }
                    self.push(&[0x89, 0xd0]); // mov eax, edx
                    let done_here = self.code.len();
                    self.patch_rel32_local(done, done_here);
                }
                BitOp::Cls => {
                    if w64 {
                        self.push(&[0x48, 0x99]); // cqo
                        self.push(&[0x48, 0x31, 0xd0]); // xor rax, rdx
                        self.push(&[0x48, 0x85, 0xc0]); // test rax, rax
                    } else {
                        self.push(&[0x99]); // cdq
                        self.push(&[0x31, 0xd0]); // xor eax, edx
                        self.push(&[0x85, 0xc0]); // test eax, eax
                    }
                    let nz = self.emit_jcc_placeholder(0x5); // jne nz
                    self.push(&[0xb8]); // mov eax, 63/31
                    self.push(&if w64 { 63u32 } else { 31u32 }.to_le_bytes());
                    let done = self.emit_jmp_placeholder();
                    let nz_here = self.code.len();
                    self.patch_rel32_local(nz, nz_here);
                    if w64 {
                        self.push(&[0x48, 0x0f, 0xbd, 0xd0]); // bsr rdx, rax
                        self.push(&[0xb8]); // mov eax, 62
                        self.push(&62u32.to_le_bytes());
                    } else {
                        self.push(&[0x0f, 0xbd, 0xd0]); // bsr edx, eax
                        self.push(&[0xb8]); // mov eax, 30
                        self.push(&30u32.to_le_bytes());
                    }
                    self.push(&[0x29, 0xd0]); // sub eax, edx
                    let done_here = self.code.len();
                    self.patch_rel32_local(done, done_here);
                }
            }
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_cond_cmp(
            &mut self,
            width: Width,
            rn: u8,
            rm_or_imm: u8,
            cond: u8,
            nzcv: u8,
            sub: bool,
            is_imm: bool,
        ) {
            let w64 = width == Width::X64;
            self.push(&[0x41, 0x8b, 0x8c, 0x24]); // mov ecx, [r12 + OFF_NZCV]
            self.push(&Self::disp(OFF_NZCV));
            self.push(&[0xb8]); // mov eax, cond_mask
            self.push(&u32::from(cond_mask(cond)).to_le_bytes());
            self.push(&[0x0f, 0xa3, 0xc8]); // bt eax, ecx
            let taken = self.emit_jcc_placeholder(0x2); // jc do_cmp
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_NZCV], nzcv
            self.push(&Self::disp(OFF_NZCV));
            self.push(&u32::from(nzcv).to_le_bytes());
            let done = self.emit_jmp_placeholder();
            let cmp_here = self.code.len();
            self.patch_rel32_local(taken, cmp_here);
            self.emit_load_reg_rax(rn, false, w64);
            if is_imm {
                if w64 {
                    self.push(&[0x48, 0xba]);
                    self.push(&u64::from(rm_or_imm).to_le_bytes());
                } else {
                    self.push(&[0xba]);
                    self.push(&u32::from(rm_or_imm).to_le_bytes());
                }
            } else {
                self.emit_load_reg_rdx(rm_or_imm, false, w64);
            }
            if w64 {
                self.push(&[0x48, if sub { 0x29 } else { 0x01 }, 0xd0]);
            } else {
                self.push(&[if sub { 0x29 } else { 0x01 }, 0xd0]);
            }
            self.emit_pack_flags(sub);
            let done_here = self.code.len();
            self.patch_rel32_local(done, done_here);
        }

        fn emit_ldxr(&mut self, rt: u8, rn: u8, size: u32, fault_pc: u64, refund: u64) {
            // Save address before load in case rt == rn.
            self.emit_load_reg_rax(rn, true, true);
            self.emit_store_r12_rax(OFF_WB_SCRATCH);
            self.emit_mem_access(MemAccess {
                rt,
                rn,
                offset: 0,
                size,
                load: true,
                sign_extend: false,
                dst_w64: size == 8,
                fault_pc,
                refund,
            });
            self.emit_load_r12_rax(OFF_WB_SCRATCH, true);
            self.emit_store_r12_rax(OFF_EXCL_ADDR);
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_SIZE], size
            self.push(&Self::disp(OFF_EXCL_SIZE));
            self.push(&size.to_le_bytes());
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 1
            self.push(&Self::disp(OFF_EXCL_VALID));
            self.push(&1u32.to_le_bytes());
        }

        fn emit_stxr(&mut self, rs: u8, rt: u8, rn: u8, size: u32, fault_pc: u64, refund: u64) {
            self.push(&[0x41, 0x83, 0xbc, 0x24]); // cmp dword ptr [r12 + OFF_EXCL_VALID], 1
            self.push(&Self::disp(OFF_EXCL_VALID));
            self.push(&[0x01]);
            let f1 = self.emit_jcc_placeholder(0x5); // jne fail
            self.push(&[0x41, 0x83, 0xbc, 0x24]); // cmp dword ptr [r12 + OFF_EXCL_SIZE], size
            self.push(&Self::disp(OFF_EXCL_SIZE));
            self.push(&[size as u8]);
            let f2 = self.emit_jcc_placeholder(0x5); // jne fail
            self.emit_load_reg_rax(rn, true, true);
            self.push(&[0x49, 0x3b, 0x84, 0x24]); // cmp rax, [r12 + OFF_EXCL_ADDR]
            self.push(&Self::disp(OFF_EXCL_ADDR));
            let f3 = self.emit_jcc_placeholder(0x5); // jne fail

            // Monitor matched: attempt store (clears OFF_EXCL_VALID on success, never on fault).
            self.emit_mem_access(MemAccess {
                rt,
                rn,
                offset: 0,
                size,
                load: false,
                sign_extend: false,
                dst_w64: size == 8,
                fault_pc,
                refund,
            });
            if rs != 31 {
                self.push(&[0x31, 0xc0]); // xor eax, eax (status 0 = succeeded)
                self.emit_store_reg_rax(rs, false);
            }
            let done = self.emit_jmp_placeholder();

            let fail_here = self.code.len();
            self.patch_rel32_local(f1, fail_here);
            self.patch_rel32_local(f2, fail_here);
            self.patch_rel32_local(f3, fail_here);
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
            self.push(&Self::disp(OFF_EXCL_VALID));
            self.push(&0u32.to_le_bytes());
            if rs != 31 {
                self.push(&[0xb8]); // mov eax, 1 (status 1 = failed)
                self.push(&1u32.to_le_bytes());
                self.emit_store_reg_rax(rs, false);
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done, done_here);
        }

        fn emit_zero_vec_hi(&mut self, rd: u8) {
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + fp_off(rd) + 8], 0
            self.push(&Self::disp(fp_off(rd) + 8));
            self.push(&0u32.to_le_bytes());
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + fp_off(rd) + 12], 0
            self.push(&Self::disp(fp_off(rd) + 12));
            self.push(&0u32.to_le_bytes());
        }

        fn emit_fp_arith(&mut self, double: bool, op: FpArithOp, rd: u8, rn: u8, rm: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            if matches!(op, FpArithOp::Max | FpArithOp::Min) {
                self.emit_load_r12_rax(off_n, double);
                self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                self.emit_load_r12_rdx(off_m, double);
                let op_id = if op == FpArithOp::Max { 0u32 } else { 1 };
                let flags = u32::from(double) | (op_id << 1);
                self.push(&[0x41, 0xb8]); // mov r8d, flags
                self.push(&flags.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_AUX_FN]
                self.push(&Self::disp(OFF_FP_AUX_FN));
                self.emit_store_r12_rax(off_d);
                self.emit_zero_vec_hi(rd);
                return;
            }
            let pfx = if double { 0xf2 } else { 0xf3 };
            // movss/movsd xmm0, [r12 + off_n]
            self.push(&[pfx, 0x41, 0x0f, 0x10, 0x84, 0x24]);
            self.push(&Self::disp(off_n));
            // movss/movsd xmm1, [r12 + off_m]
            self.push(&[pfx, 0x41, 0x0f, 0x10, 0x8c, 0x24]);
            self.push(&Self::disp(off_m));
            let opc = match op {
                FpArithOp::Add => 0x58,
                FpArithOp::Sub => 0x5c,
                FpArithOp::Mul => 0x59,
                FpArithOp::Div => 0x5e,
                _ => unreachable!(),
            };
            self.push(&[pfx, 0x0f, opc, 0xc1]); // add/sub/mul/div xmm0, xmm1
            // movss/movsd [r12 + off_d], xmm0
            self.push(&[pfx, 0x41, 0x0f, 0x11, 0x84, 0x24]);
            self.push(&Self::disp(off_d));
            if !double {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // zero high 32 bits of S slot
                self.push(&Self::disp(off_d + 4));
                self.push(&0u32.to_le_bytes());
            }
            self.emit_zero_vec_hi(rd);
        }

        fn emit_fp_unary(&mut self, double: bool, op: FpUnaryOp, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            match op {
                FpUnaryOp::Abs => {
                    self.emit_load_r12_rax(off_n, double);
                    if double {
                        self.push(&[0x48, 0xba]); // movabs rdx, 0x7fff_ffff_ffff_ffff
                        self.push(&0x7fff_ffff_ffff_ffffu64.to_le_bytes());
                        self.push(&[0x48, 0x21, 0xd0]); // and rax, rdx
                    } else {
                        self.push(&[0x25]); // and eax, 0x7fff_ffff
                        self.push(&0x7fff_ffffu32.to_le_bytes());
                    }
                    self.emit_store_r12_rax(off_d);
                }
                FpUnaryOp::Neg => {
                    self.emit_load_r12_rax(off_n, double);
                    if double {
                        self.push(&[0x48, 0xba]); // movabs rdx, 0x8000_0000_0000_0000
                        self.push(&0x8000_0000_0000_0000u64.to_le_bytes());
                        self.push(&[0x48, 0x31, 0xd0]); // xor rax, rdx
                    } else {
                        self.push(&[0x35]); // xor eax, 0x8000_0000
                        self.push(&0x8000_0000u32.to_le_bytes());
                    }
                    self.emit_store_r12_rax(off_d);
                }
                FpUnaryOp::Sqrt => {
                    let pfx = if double { 0xf2 } else { 0xf3 };
                    self.push(&[pfx, 0x41, 0x0f, 0x10, 0x84, 0x24]); // movss/sd xmm0, [r12+off_n]
                    self.push(&Self::disp(off_n));
                    self.push(&[pfx, 0x0f, 0x51, 0xc0]); // sqrtss/sd xmm0, xmm0
                    self.push(&[pfx, 0x41, 0x0f, 0x11, 0x84, 0x24]); // movss/sd [r12+off_d], xmm0
                    self.push(&Self::disp(off_d));
                    if !double {
                        self.push(&[0x41, 0xc7, 0x84, 0x24]);
                        self.push(&Self::disp(off_d + 4));
                        self.push(&0u32.to_le_bytes());
                    }
                }
                FpUnaryOp::CvtPrecision => {
                    let src_pfx = if double { 0xf2 } else { 0xf3 };
                    let dst_pfx = if double { 0xf3 } else { 0xf2 };
                    self.push(&[src_pfx, 0x41, 0x0f, 0x10, 0x84, 0x24]);
                    self.push(&Self::disp(off_n));
                    self.push(&[src_pfx, 0x0f, 0x5a, 0xc0]); // cvtsd2ss / cvtss2sd xmm0, xmm0
                    self.push(&[dst_pfx, 0x41, 0x0f, 0x11, 0x84, 0x24]);
                    self.push(&Self::disp(off_d));
                    if double {
                        self.push(&[0x41, 0xc7, 0x84, 0x24]);
                        self.push(&Self::disp(off_d + 4));
                        self.push(&0u32.to_le_bytes());
                    }
                }
                FpUnaryOp::RintN | FpUnaryOp::RintP | FpUnaryOp::RintM | FpUnaryOp::RintZ => {
                    self.emit_load_r12_rax(off_n, double);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                    self.push(&[0x31, 0xd2]); // xor edx, edx
                    let op_id = match op {
                        FpUnaryOp::RintN => 2u32,
                        FpUnaryOp::RintP => 3,
                        FpUnaryOp::RintM => 4,
                        FpUnaryOp::RintZ => 5,
                        _ => unreachable!(),
                    };
                    let flags = u32::from(double) | (op_id << 1);
                    self.push(&[0x41, 0xb8]); // mov r8d, flags
                    self.push(&flags.to_le_bytes());
                    self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_AUX_FN]
                    self.push(&Self::disp(OFF_FP_AUX_FN));
                    self.emit_store_r12_rax(off_d);
                }
            }
            self.emit_zero_vec_hi(rd);
        }

        fn emit_fp_cselect(&mut self, double: bool, rd: u8, rn: u8, rm: u8, cond: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            self.emit_load_r12_rax(off_n, double);
            self.emit_load_r12_rdx(off_m, double);
            self.push(&[0x41, 0x8b, 0x8c, 0x24]); // mov ecx, [r12 + OFF_NZCV]
            self.push(&Self::disp(OFF_NZCV));
            self.push(&[0x41, 0xb8]); // mov r8d, cond_mask
            self.push(&u32::from(cond_mask(cond)).to_le_bytes());
            self.push(&[0x41, 0x0f, 0xa3, 0xc8]); // bt r8d, ecx
            if double {
                self.push(&[0x48, 0x0f, 0x43, 0xc2]); // cmovnc rax, rdx
            } else {
                self.push(&[0x0f, 0x43, 0xc2]); // cmovnc eax, edx
            }
            self.emit_store_r12_rax(off_d);
            self.emit_zero_vec_hi(rd);
        }
        #[allow(clippy::too_many_arguments)]
        fn emit_fp_fma(
            &mut self,
            double: bool,
            rd: u8,
            rn: u8,
            rm: u8,
            ra: u8,
            neg_prod: bool,
            neg_acc: bool,
        ) {
            let regs_packed =
                u32::from(rn & 31) | (u32::from(rm & 31) << 8) | (u32::from(ra & 31) << 16);
            let flags = u32::from(double) | (u32::from(neg_prod) << 1) | (u32::from(neg_acc) << 2);
            self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
            self.push(&[0xba]); // mov edx, regs_packed
            self.push(&regs_packed.to_le_bytes());
            self.push(&[0x41, 0xb8]); // mov r8d, flags
            self.push(&flags.to_le_bytes());
            self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_FMA_FN]
            self.push(&Self::disp(OFF_FP_FMA_FN));
            self.emit_store_r12_rax(fp_off(rd));
            self.emit_zero_vec_hi(rd);
        }

        fn emit_fp_cmp(&mut self, double: bool, rn: u8, rm: u8, zero: bool) {
            let pfx = if double { 0xf2 } else { 0xf3 };
            let off_n = fp_off(rn);
            self.push(&[pfx, 0x41, 0x0f, 0x10, 0x84, 0x24]); // movss/movsd xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            if zero {
                self.push(&[0x0f, 0x57, 0xc9]); // xorps xmm1, xmm1
            } else {
                let off_m = fp_off(rm);
                self.push(&[pfx, 0x41, 0x0f, 0x10, 0x8c, 0x24]); // movss/movsd xmm1, [r12 + off_m]
                self.push(&Self::disp(off_m));
            }
            if double {
                self.push(&[0x66, 0x0f, 0x2e, 0xc1]); // ucomisd xmm0, xmm1
            } else {
                self.push(&[0x0f, 0x2e, 0xc1]); // ucomiss xmm0, xmm1
            }
            let unord = self.emit_jcc_placeholder(0x0a); // jp unordered
            let eq = self.emit_jcc_placeholder(0x04); // je equal
            let lt = self.emit_jcc_placeholder(0x02); // jb less_than
            self.push(&[0x41, 0xc7, 0x84, 0x24]);
            self.push(&Self::disp(OFF_NZCV));
            self.push(&0b0010u32.to_le_bytes());
            let d1 = self.emit_jmp_placeholder();
            let unord_here = self.code.len();
            self.patch_rel32_local(unord, unord_here);
            self.push(&[0x41, 0xc7, 0x84, 0x24]);
            self.push(&Self::disp(OFF_NZCV));
            self.push(&0b0011u32.to_le_bytes());
            let d2 = self.emit_jmp_placeholder();
            let eq_here = self.code.len();
            self.patch_rel32_local(eq, eq_here);
            self.push(&[0x41, 0xc7, 0x84, 0x24]);
            self.push(&Self::disp(OFF_NZCV));
            self.push(&0b0110u32.to_le_bytes());
            let d3 = self.emit_jmp_placeholder();
            let lt_here = self.code.len();
            self.patch_rel32_local(lt, lt_here);
            self.push(&[0x41, 0xc7, 0x84, 0x24]);
            self.push(&Self::disp(OFF_NZCV));
            self.push(&0b1000u32.to_le_bytes());
            let done_here = self.code.len();
            self.patch_rel32_local(d1, done_here);
            self.patch_rel32_local(d2, done_here);
            self.patch_rel32_local(d3, done_here);
        }

        fn emit_fp_cvt(&mut self, int_w64: bool, double: bool, kind: FpCvtKind, rd: u8, rn: u8) {
            let from_fp = matches!(kind, FpCvtKind::Fcvtzs | FpCvtKind::Fcvtzu);
            if from_fp && rd == 31 {
                return;
            }
            if from_fp {
                self.emit_load_r12_rax(fp_off(rn), double);
            } else {
                self.emit_load_reg_rax(rn, false, int_w64);
            }
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            let kind_id = match kind {
                FpCvtKind::Scvtf => 0u32,
                FpCvtKind::Ucvtf => 1,
                FpCvtKind::Fcvtzs => 2,
                FpCvtKind::Fcvtzu => 3,
            };
            let flags = u32::from(int_w64) | (u32::from(double) << 1) | (kind_id << 2);
            self.push(&[0xba]); // mov edx, flags
            self.push(&flags.to_le_bytes());
            self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_CVT_FN]
            self.push(&Self::disp(OFF_FP_CVT_FN));
            if from_fp {
                self.emit_store_reg_rax(rd, false);
            } else {
                self.emit_store_r12_rax(fp_off(rd));
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_fp_mem_access(
            &mut self,
            double: bool,
            rt: u8,
            rn: u8,
            offset: u64,
            load: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            let size = if double { 8u32 } else { 4u32 };
            let off_rt = fp_off(rt);
            self.emit_load_reg_rax(rn, true, true);
            self.emit_checked_add_signed_rax(offset as i64, fault_pc, refund);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax

            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, size as u8]); // sub r8, size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            if load {
                if double {
                    self.push(&[0x48, 0x8b, 0x02]); // mov rax, [rdx]
                } else {
                    self.push(&[0x8b, 0x02]); // mov eax, [rdx]
                }
                self.emit_store_r12_rax(off_rt);
            } else {
                self.emit_load_r12_rax(off_rt, double);
                if double {
                    self.push(&[0x48, 0x89, 0x02]); // mov [rdx], rax
                } else {
                    self.push(&[0x89, 0x02]); // mov [rdx], eax
                }
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx (addr)
            self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12 (ctx)
            self.push(&[0x41, 0xb8]); // mov r8d, size
            self.push(&size.to_le_bytes());
            if load {
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_LOAD_FN]
                self.push(&Self::disp(OFF_LOAD_FN));
            } else {
                self.emit_load_r12_rax(off_rt, double);
                self.push(&[0x49, 0x89, 0xc1]); // mov r9, rax
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_STORE_FN]
                self.push(&Self::disp(OFF_STORE_FN));
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                self.emit_load_r12_rax(OFF_SCRATCH, double);
                self.emit_store_r12_rax(off_rt);
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if load {
                self.emit_zero_vec_hi(rt);
            } else {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
        }

        fn emit_vec_mem_access(
            &mut self,
            rt: u8,
            rn: u8,
            offset: i64,
            load: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            let off_rt = fp_off(rt);
            self.emit_load_reg_rax(rn, true, true);
            self.emit_checked_add_signed_rax(offset, fault_pc, refund);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax

            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, 16]); // sub r8, 16
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            if load {
                self.push(&[0xf3, 0x0f, 0x6f, 0x02]); // movdqu xmm0, [rdx]
                self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_rt], xmm0
                self.push(&Self::disp(off_rt));
            } else {
                self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_rt]
                self.push(&Self::disp(off_rt));
                self.push(&[0xf3, 0x0f, 0x7f, 0x02]); // movdqu [rdx], xmm0
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            if load {
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8 (elem_size=8 => 16 bytes)
                self.push(&8u32.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_LOAD_PAIR_FN]
                self.push(&Self::disp(OFF_LOAD_PAIR_FN));
            } else {
                self.emit_load_r12_rax(off_rt, true);
                self.emit_store_r12_rax(OFF_SCRATCH);
                self.emit_load_r12_rax(off_rt + 8, true);
                self.emit_store_r12_rax(OFF_SCRATCH2);
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_STORE_PAIR_FN]
                self.push(&Self::disp(OFF_STORE_PAIR_FN));
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                self.emit_load_r12_rax(OFF_SCRATCH, true);
                self.emit_store_r12_rax(off_rt);
                self.emit_load_r12_rax(OFF_SCRATCH2, true);
                self.emit_store_r12_rax(off_rt + 8);
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
        }

        fn emit_vec_dup_gpr(&mut self, q: bool, elem: VecElemSize, rd: u8, rn: u8) {
            let off_d = fp_off(rd);
            let w64 = elem == VecElemSize::D64;
            self.emit_load_reg_rax(rn, false, w64);
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x0f, 0xb6, 0xc0]); // movzx eax, al
                    self.push(&[0x48, 0xba]); // movabs rdx, 0x0101_0101_0101_0101
                    self.push(&0x0101_0101_0101_0101u64.to_le_bytes());
                    self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
                }
                VecElemSize::H16 => {
                    self.push(&[0x0f, 0xb7, 0xc0]); // movzx eax, ax
                    self.push(&[0x48, 0xba]); // movabs rdx, 0x0001_0001_0001_0001
                    self.push(&0x0001_0001_0001_0001u64.to_le_bytes());
                    self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
                }
                VecElemSize::S32 => {
                    self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax (high 32 already 0)
                    self.push(&[0x48, 0xc1, 0xe2, 32]); // shl rdx, 32
                    self.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
                }
                VecElemSize::D64 => {}
            }
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_shift_imm(
            &mut self,
            q: bool,
            elem: VecElemSize,
            op: VecShiftOp,
            shift: u8,
            rd: u8,
            rn: u8,
        ) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            if elem == VecElemSize::D64 && op == VecShiftOp::Sshr {
                let s = shift.min(63);
                self.emit_load_r12_rax(off_n, true);
                self.push(&[0x48, 0xc1, 0xf8, s]); // sar rax, s
                self.emit_store_r12_rax(off_d);
                if q {
                    self.emit_load_r12_rax(off_n + 8, true);
                    self.push(&[0x48, 0xc1, 0xf8, s]); // sar rax, s
                    self.emit_store_r12_rax(off_d + 8);
                } else {
                    self.emit_zero_vec_hi(rd);
                }
                return;
            }
            if elem == VecElemSize::B8 && op == VecShiftOp::Ushr && shift >= 8 {
                self.push(&[0x31, 0xc0]); // xor eax, eax
                self.emit_store_r12_rax(off_d);
                self.emit_store_r12_rax(off_d + 8);
                return;
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            match (elem, op) {
                (VecElemSize::B8, VecShiftOp::Shl) => {
                    if shift > 0 {
                        self.push(&[0x66, 0x0f, 0x71, 0xf0, shift]); // psllw xmm0, shift
                        let mask = u64::from_ne_bytes([0xffu8 << shift; 8]);
                        self.push(&[0x48, 0xb8]); // movabs rax, mask
                        self.push(&mask.to_le_bytes());
                        self.push(&[0x66, 0x48, 0x0f, 0x6e, 0xc8]); // movq xmm1, rax
                        self.push(&[0x66, 0x0f, 0x6c, 0xc9]); // punpcklqdq xmm1, xmm1
                        self.push(&[0x66, 0x0f, 0xdb, 0xc1]); // pand xmm0, xmm1
                    }
                }
                (VecElemSize::B8, VecShiftOp::Ushr) => {
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, shift]); // psrlw xmm0, shift
                    let mask = u64::from_ne_bytes([0xffu8 >> shift; 8]);
                    self.push(&[0x48, 0xb8]); // movabs rax, mask
                    self.push(&mask.to_le_bytes());
                    self.push(&[0x66, 0x48, 0x0f, 0x6e, 0xc8]); // movq xmm1, rax
                    self.push(&[0x66, 0x0f, 0x6c, 0xc9]); // punpcklqdq xmm1, xmm1
                    self.push(&[0x66, 0x0f, 0xdb, 0xc1]); // pand xmm0, xmm1
                }
                (VecElemSize::B8, VecShiftOp::Sshr) => {
                    // Odd bytes shifted directly via psraw; even bytes shifted up to [15:8] first.
                    self.push(&[0x66, 0x0f, 0x6f, 0xc8]); // movdqa xmm1, xmm0
                    self.push(&[0x66, 0x0f, 0x71, 0xe1, shift]); // psraw xmm1, shift
                    self.push(&[0x66, 0x0f, 0x71, 0xf0, 8]); // psllw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xe0, shift + 8]); // psraw xmm0, shift + 8
                    self.push(&[0x66, 0x0f, 0x76, 0xd2]); // pcmpeqd xmm2, xmm2
                    self.push(&[0x66, 0x0f, 0x71, 0xd2, 8]); // psrlw xmm2, 8 (0x00ff)
                    self.push(&[0x66, 0x0f, 0xdb, 0xc2]); // pand xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0xdf, 0xd1]); // pandn xmm2, xmm1 (0xff00 & xmm1)
                    self.push(&[0x66, 0x0f, 0xeb, 0xc2]); // por xmm0, xmm2
                }
                _ => {
                    if shift != 0 {
                        let opc = match elem {
                            VecElemSize::H16 => 0x71,
                            VecElemSize::S32 => 0x72,
                            VecElemSize::D64 => 0x73,
                            VecElemSize::B8 => unreachable!(),
                        };
                        let modrm = match op {
                            VecShiftOp::Shl => 0xf0,
                            VecShiftOp::Ushr => 0xd0,
                            VecShiftOp::Sshr => 0xe0,
                        };
                        self.push(&[0x66, 0x0f, opc, modrm, shift]);
                    }
                }
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_int_mul(&mut self, q: bool, elem: VecElemSize, rd: u8, rn: u8, rm: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + off_m]
            self.push(&Self::disp(off_m));
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x66, 0x0f, 0x6f, 0xd9]); // movdqa xmm3, xmm1
                    self.push(&[0x66, 0x0f, 0xd5, 0xc1]); // pmullw xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x76, 0xe4]); // pcmpeqd xmm4, xmm4
                    self.push(&[0x66, 0x0f, 0x71, 0xd4, 8]); // psrlw xmm4, 8
                    self.push(&[0x66, 0x0f, 0xdb, 0xc4]); // pand xmm0, xmm4
                    self.push(&[0x66, 0x0f, 0x71, 0xd2, 8]); // psrlw xmm2, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd3, 8]); // psrlw xmm3, 8
                    self.push(&[0x66, 0x0f, 0xd5, 0xd3]); // pmullw xmm2, xmm3
                    self.push(&[0x66, 0x0f, 0x71, 0xf2, 8]); // psllw xmm2, 8
                    self.push(&[0x66, 0x0f, 0xeb, 0xc2]); // por xmm0, xmm2
                }
                VecElemSize::H16 => {
                    self.push(&[0x66, 0x0f, 0xd5, 0xc1]); // pmullw xmm0, xmm1
                }
                VecElemSize::S32 => {
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x66, 0x0f, 0x6f, 0xd9]); // movdqa xmm3, xmm1
                    self.push(&[0x66, 0x0f, 0xf4, 0xc1]); // pmuludq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x73, 0xd2, 32]); // psrlq xmm2, 32
                    self.push(&[0x66, 0x0f, 0x73, 0xd3, 32]); // psrlq xmm3, 32
                    self.push(&[0x66, 0x0f, 0xf4, 0xd3]); // pmuludq xmm2, xmm3
                    self.push(&[0x66, 0x0f, 0x70, 0xc0, 0x08]); // pshufd xmm0, xmm0, 0x08
                    self.push(&[0x66, 0x0f, 0x70, 0xd2, 0x08]); // pshufd xmm2, xmm2, 0x08
                    self.push(&[0x66, 0x0f, 0x62, 0xc2]); // punpckldq xmm0, xmm2
                }
                VecElemSize::D64 => unreachable!(),
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_load_vec_lane_rax(&mut self, elem: VecElemSize, reg_idx: u8, index: u8) {
            let scale = match elem {
                VecElemSize::B8 => 1i32,
                VecElemSize::H16 => 2i32,
                VecElemSize::S32 => 4i32,
                VecElemSize::D64 => 8i32,
            };
            let byte_off = fp_off(reg_idx) + i32::from(index) * scale;
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x41, 0x0f, 0xb6, 0x84, 0x24]); // movzx eax, byte ptr [r12 + off]
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::H16 => {
                    self.push(&[0x41, 0x0f, 0xb7, 0x84, 0x24]); // movzx eax, word ptr [r12 + off]
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::S32 => self.emit_load_r12_rax(byte_off, false),
                VecElemSize::D64 => self.emit_load_r12_rax(byte_off, true),
            }
        }

        fn emit_vec_dup_elem(&mut self, q: bool, elem: VecElemSize, index: u8, rd: u8, rn: u8) {
            let off_d = fp_off(rd);
            self.emit_load_vec_lane_rax(elem, rn, index);
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x48, 0xba]); // movabs rdx, 0x0101_0101_0101_0101
                    self.push(&0x0101_0101_0101_0101u64.to_le_bytes());
                    self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
                }
                VecElemSize::H16 => {
                    self.push(&[0x48, 0xba]); // movabs rdx, 0x0001_0001_0001_0001
                    self.push(&0x0001_0001_0001_0001u64.to_le_bytes());
                    self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
                }
                VecElemSize::S32 => {
                    self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
                    self.push(&[0x48, 0xc1, 0xe2, 32]); // shl rdx, 32
                    self.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
                }
                VecElemSize::D64 => {}
            }
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_umov(&mut self, elem: VecElemSize, index: u8, rd: u8, rn: u8) {
            if rd == 31 {
                return;
            }
            self.emit_load_vec_lane_rax(elem, rn, index);
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_vec_ins_gpr(&mut self, elem: VecElemSize, index: u8, rd: u8, rn: u8) {
            let scale = match elem {
                VecElemSize::B8 => 1i32,
                VecElemSize::H16 => 2i32,
                VecElemSize::S32 => 4i32,
                VecElemSize::D64 => 8i32,
            };
            let byte_off = fp_off(rd) + i32::from(index) * scale;
            self.emit_load_reg_rax(rn, false, elem == VecElemSize::D64);
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x41, 0x88, 0x84, 0x24]); // mov byte ptr [r12 + off], al
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::H16 => {
                    self.push(&[0x66, 0x41, 0x89, 0x84, 0x24]); // mov word ptr [r12 + off], ax
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::S32 => {
                    self.push(&[0x41, 0x89, 0x84, 0x24]); // mov dword ptr [r12 + off], eax
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::D64 => self.emit_store_r12_rax(byte_off),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_vec_ld1_st1(
            &mut self,
            q: bool,
            load: bool,
            rt: u8,
            rn: u8,
            post: VecPostIndex,
            fault_pc: u64,
            refund: u64,
        ) {
            let size = if q { 16u8 } else { 8u8 };
            let off_rt = fp_off(rt);
            self.emit_load_reg_rax(rn, true, true);
            match post {
                VecPostIndex::None => {}
                VecPostIndex::Imm => {
                    self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
                    self.push(&[0x48, 0x83, 0xc2, size]); // add rdx, size
                    self.push(&[0x49, 0x89, 0x94, 0x24]); // mov [r12 + OFF_WB_SCRATCH], rdx
                    self.push(&Self::disp(OFF_WB_SCRATCH));
                }
                VecPostIndex::Reg(rm) => {
                    self.emit_load_reg_rdx(rm, false, true);
                    self.push(&[0x48, 0x01, 0xc2]); // add rdx, rax
                    self.push(&[0x49, 0x89, 0x94, 0x24]); // mov [r12 + OFF_WB_SCRATCH], rdx
                    self.push(&Self::disp(OFF_WB_SCRATCH));
                }
            }
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax

            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, size]); // sub r8, size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            if q {
                if load {
                    self.push(&[0xf3, 0x0f, 0x6f, 0x02]); // movdqu xmm0, [rdx]
                    self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_rt], xmm0
                    self.push(&Self::disp(off_rt));
                } else {
                    self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_rt]
                    self.push(&Self::disp(off_rt));
                    self.push(&[0xf3, 0x0f, 0x7f, 0x02]); // movdqu [rdx], xmm0
                }
            } else if load {
                self.push(&[0x48, 0x8b, 0x02]); // mov rax, [rdx]
                self.emit_store_r12_rax(off_rt);
            } else {
                self.emit_load_r12_rax(off_rt, true);
                self.push(&[0x48, 0x89, 0x02]); // mov [rdx], rax
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            if q {
                if !load {
                    self.emit_load_r12_rax(off_rt, true);
                    self.emit_store_r12_rax(OFF_SCRATCH);
                    self.emit_load_r12_rax(off_rt + 8, true);
                    self.emit_store_r12_rax(OFF_SCRATCH2);
                }
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                let fn_off = if load {
                    OFF_LOAD_PAIR_FN
                } else {
                    OFF_STORE_PAIR_FN
                };
                self.push(&[0x41, 0xff, 0x94, 0x24]);
                self.push(&Self::disp(fn_off));
            } else {
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                if load {
                    self.push(&[0x41, 0xff, 0x94, 0x24]);
                    self.push(&Self::disp(OFF_LOAD_FN));
                } else {
                    self.emit_load_r12_rax(off_rt, true);
                    self.push(&[0x49, 0x89, 0xc1]); // mov r9, rax
                    self.push(&[0x41, 0xff, 0x94, 0x24]);
                    self.push(&Self::disp(OFF_STORE_FN));
                }
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                self.emit_load_r12_rax(OFF_SCRATCH, true);
                self.emit_store_r12_rax(off_rt);
                if q {
                    self.emit_load_r12_rax(OFF_SCRATCH2, true);
                    self.emit_store_r12_rax(off_rt + 8);
                }
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if load && !q {
                self.emit_zero_vec_hi(rt);
            }
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
            if post != VecPostIndex::None {
                self.emit_load_r12_rax(OFF_WB_SCRATCH, true);
                self.emit_store_reg_rax(rn, true);
            }
        }

        fn emit_vec_logic(&mut self, q: bool, op: VecLogicOp, rd: u8, rn: u8, rm: u8) {
            let off_d = fp_off(rd);
            if matches!(op, VecLogicOp::Bsl | VecLogicOp::Bit | VecLogicOp::Bif) {
                // Result = f ^ ((t ^ f) & sel), where sel=1 chooses t, sel=0 chooses f.
                let (sel, t, f) = match op {
                    VecLogicOp::Bsl => (off_d, fp_off(rn), fp_off(rm)),
                    VecLogicOp::Bit => (fp_off(rm), fp_off(rn), off_d),
                    _ => (fp_off(rm), off_d, fp_off(rn)),
                };
                self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [sel]
                self.push(&Self::disp(sel));
                self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [t]
                self.push(&Self::disp(t));
                self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x94, 0x24]); // movdqu xmm2, [f]
                self.push(&Self::disp(f));
                self.push(&[0x66, 0x0f, 0xef, 0xca]); // pxor xmm1, xmm2
                self.push(&[0x66, 0x0f, 0xdb, 0xc8]); // pand xmm1, xmm0
                self.push(&[0x66, 0x0f, 0xef, 0xca]); // pxor xmm1, xmm2
                self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x8c, 0x24]); // movdqu [off_d], xmm1
                self.push(&Self::disp(off_d));
                if !q {
                    self.emit_zero_vec_hi(rd);
                }
                return;
            }
            let (first, second) = if op == VecLogicOp::Bic {
                // SSE2 pandn dst, src computes (!dst) & src, so put rm first for rn & !rm.
                (fp_off(rm), fp_off(rn))
            } else {
                (fp_off(rn), fp_off(rm))
            };
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + first]
            self.push(&Self::disp(first));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + second]
            self.push(&Self::disp(second));
            let opc = match op {
                VecLogicOp::And => 0xdb,
                VecLogicOp::Orr => 0xeb,
                VecLogicOp::Eor => 0xef,
                VecLogicOp::Bic => 0xdf,
                _ => unreachable!(),
            };
            self.push(&[0x66, 0x0f, opc, 0xc1]);
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_ext(&mut self, q: bool, rd: u8, rn: u8, rm: u8, index: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            // For Q=0 (8B), movq zeroes upper 64 bits so psrldq never shifts vn.hi into low bytes.
            let ld_opc = if q { 0x6f } else { 0x7e }; // movdqu / movq
            self.push(&[0xf3, 0x41, 0x0f, ld_opc, 0x84, 0x24]); // xmm0 = vn
            self.push(&Self::disp(off_n));
            if index != 0 {
                self.push(&[0xf3, 0x41, 0x0f, ld_opc, 0x8c, 0x24]); // xmm1 = vm
                self.push(&Self::disp(off_m));
                self.push(&[0x66, 0x0f, 0x73, 0xd8, index]); // psrldq xmm0, index
                let left = (if q { 16 } else { 8 }) - index;
                self.push(&[0x66, 0x0f, 0x73, 0xf9, left]); // pslldq xmm1, left
                self.push(&[0x66, 0x0f, 0xeb, 0xc1]); // por xmm0, xmm1
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_int_cmp(
            &mut self,
            q: bool,
            elem: VecElemSize,
            op: VecCmpOp,
            rd: u8,
            rn: u8,
            rm: u8,
        ) {
            let (first, second) = if op == VecCmpOp::Ge {
                // rn >= rm  <=>  !(rm > rn)
                (fp_off(rm), fp_off(rn))
            } else {
                (fp_off(rn), fp_off(rm))
            };
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [first]
            self.push(&Self::disp(first));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [second]
            self.push(&Self::disp(second));
            let opc = match (op, elem) {
                (VecCmpOp::Eq, VecElemSize::B8) => 0x74,  // pcmpeqb
                (VecCmpOp::Eq, VecElemSize::H16) => 0x75, // pcmpeqw
                (VecCmpOp::Eq, VecElemSize::S32) => 0x76, // pcmpeqd
                (_, VecElemSize::B8) => 0x64,             // pcmpgtb
                (_, VecElemSize::H16) => 0x65,            // pcmpgtw
                (_, VecElemSize::S32) => 0x66,            // pcmpgtd
                (_, VecElemSize::D64) => unreachable!(),
            };
            self.push(&[0x66, 0x0f, opc, 0xc1]);
            if op == VecCmpOp::Ge {
                self.push(&[0x66, 0x0f, 0x76, 0xc9]); // pcmpeqd xmm1, xmm1 (all 1s)
                self.push(&[0x66, 0x0f, 0xef, 0xc1]); // pxor xmm0, xmm1 (invert)
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_fp_sign(&mut self, q: bool, double: bool, neg: bool, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            let mask = match (double, neg) {
                (false, false) => 0x7fff_ffff_7fff_ffffu64,
                (false, true) => 0x8000_0000_8000_0000u64,
                (true, false) => 0x7fff_ffff_ffff_ffffu64,
                (true, true) => 0x8000_0000_0000_0000u64,
            };
            self.push(&[0x48, 0xba]); // movabs rdx, mask
            self.push(&mask.to_le_bytes());
            self.emit_load_r12_rax(off_n, true);
            self.push(&[0x48, if neg { 0x31 } else { 0x21 }, 0xd0]); // xor/and rax, rdx
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_load_r12_rax(off_n + 8, true);
                self.push(&[0x48, if neg { 0x31 } else { 0x21 }, 0xd0]);
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_int_add_sub(
            &mut self,
            q: bool,
            elem: VecElemSize,
            sub: bool,
            rd: u8,
            rn: u8,
            rm: u8,
        ) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + off_m]
            self.push(&Self::disp(off_m));
            let opc = match (elem, sub) {
                (VecElemSize::B8, false) => 0xfc,  // paddb
                (VecElemSize::H16, false) => 0xfd, // paddw
                (VecElemSize::S32, false) => 0xfe, // paddd
                (VecElemSize::D64, false) => 0xd4, // paddq
                (VecElemSize::B8, true) => 0xf8,   // psubb
                (VecElemSize::H16, true) => 0xf9,  // psubw
                (VecElemSize::S32, true) => 0xfa,  // psubd
                (VecElemSize::D64, true) => 0xfb,  // psubq
            };
            self.push(&[0x66, 0x0f, opc, 0xc1]);
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_fp_arith(
            &mut self,
            q: bool,
            double: bool,
            op: FpArithOp,
            rd: u8,
            rn: u8,
            rm: u8,
        ) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            if matches!(op, FpArithOp::Max | FpArithOp::Min) {
                let lanes = if double || !q { 2usize } else { 4usize };
                let op_id = if op == FpArithOp::Max { 0u32 } else { 1u32 };
                let flags = u32::from(double) | (op_id << 1);
                for lane in 0..lanes {
                    let off = (lane * if double { 8 } else { 4 }) as i32;
                    self.emit_load_r12_rax(off_n + off, double);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                    self.emit_load_r12_rdx(off_m + off, double);
                    self.push(&[0x41, 0xb8]); // mov r8d, flags
                    self.push(&flags.to_le_bytes());
                    self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_AUX_FN]
                    self.push(&Self::disp(OFF_FP_AUX_FN));
                    if double {
                        self.emit_store_r12_rax(if lane == 0 { OFF_SCRATCH } else { OFF_SCRATCH2 });
                    } else {
                        let dst = if lane < 2 {
                            OFF_SCRATCH + (lane as i32) * 4
                        } else {
                            OFF_SCRATCH2 + ((lane - 2) as i32) * 4
                        };
                        self.push(&[0x41, 0x89, 0x84, 0x24]); // mov dword ptr [r12 + dst], eax
                        self.push(&Self::disp(dst));
                    }
                }
                self.emit_load_r12_rax(OFF_SCRATCH, true);
                self.emit_store_r12_rax(off_d);
                if q {
                    self.emit_load_r12_rax(OFF_SCRATCH2, true);
                    self.emit_store_r12_rax(off_d + 8);
                } else {
                    self.emit_zero_vec_hi(rd);
                }
                return;
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + off_m]
            self.push(&Self::disp(off_m));
            let opc = match op {
                FpArithOp::Add => 0x58,
                FpArithOp::Sub => 0x5c,
                FpArithOp::Mul => 0x59,
                FpArithOp::Div => 0x5e,
                _ => unreachable!(),
            };
            if double {
                self.push(&[0x66, 0x0f, opc, 0xc1]); // addpd/subpd/mulpd xmm0, xmm1
            } else {
                self.push(&[0x0f, opc, 0xc1]); // addps/subps/mulps xmm0, xmm1
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_permute(
            &mut self,
            q: bool,
            elem: VecElemSize,
            op: VecPermuteOp,
            rd: u8,
            rn: u8,
            rm: u8,
        ) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + off_m]
            self.push(&Self::disp(off_m));
            match (op, elem, q) {
                (VecPermuteOp::Zip1, VecElemSize::B8, _) => self.push(&[0x66, 0x0f, 0x60, 0xc1]),
                (VecPermuteOp::Zip1, VecElemSize::H16, _) => self.push(&[0x66, 0x0f, 0x61, 0xc1]),
                (VecPermuteOp::Zip1, VecElemSize::S32, _)
                | (VecPermuteOp::Uzp1, VecElemSize::S32, false) => {
                    self.push(&[0x66, 0x0f, 0x62, 0xc1]); // punpckldq
                }
                (
                    VecPermuteOp::Zip1 | VecPermuteOp::Uzp1 | VecPermuteOp::Trn1,
                    VecElemSize::D64,
                    true,
                ) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq
                }
                (VecPermuteOp::Zip2, VecElemSize::B8, true) => self.push(&[0x66, 0x0f, 0x68, 0xc1]),
                (VecPermuteOp::Zip2, VecElemSize::H16, true) => {
                    self.push(&[0x66, 0x0f, 0x69, 0xc1])
                }
                (VecPermuteOp::Zip2, VecElemSize::S32, true) => {
                    self.push(&[0x66, 0x0f, 0x6a, 0xc1])
                }
                (
                    VecPermuteOp::Zip2 | VecPermuteOp::Uzp2 | VecPermuteOp::Trn2,
                    VecElemSize::D64,
                    true,
                ) => {
                    self.push(&[0x66, 0x0f, 0x6d, 0xc1]); // punpckhqdq
                }
                (VecPermuteOp::Zip2, VecElemSize::B8, false) => {
                    self.push(&[0x66, 0x0f, 0x73, 0xd8, 4]); // psrldq xmm0, 4
                    self.push(&[0x66, 0x0f, 0x73, 0xd9, 4]); // psrldq xmm1, 4
                    self.push(&[0x66, 0x0f, 0x60, 0xc1]); // punpcklbw
                }
                (VecPermuteOp::Zip2, VecElemSize::H16, false) => {
                    self.push(&[0x66, 0x0f, 0x73, 0xd8, 4]);
                    self.push(&[0x66, 0x0f, 0x73, 0xd9, 4]);
                    self.push(&[0x66, 0x0f, 0x61, 0xc1]); // punpcklwd
                }
                (VecPermuteOp::Zip2 | VecPermuteOp::Uzp2, VecElemSize::S32, false) => {
                    self.push(&[0x66, 0x0f, 0x73, 0xd8, 4]);
                    self.push(&[0x66, 0x0f, 0x73, 0xd9, 4]);
                    self.push(&[0x66, 0x0f, 0x62, 0xc1]); // punpckldq
                }
                (VecPermuteOp::Uzp1, VecElemSize::B8, true) => {
                    self.push(&[0x66, 0x0f, 0x71, 0xf0, 8]); // psllw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]); // psrlw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xf1, 8]); // psllw xmm1, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd1, 8]); // psrlw xmm1, 8
                    self.push(&[0x66, 0x0f, 0x67, 0xc1]); // packuswb xmm0, xmm1
                }
                (VecPermuteOp::Uzp1, VecElemSize::B8, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x71, 0xf0, 8]);
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]);
                    self.push(&[0x66, 0x0f, 0x67, 0xc0]); // packuswb xmm0, xmm0
                }
                (VecPermuteOp::Uzp2, VecElemSize::B8, true) => {
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]); // psrlw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd1, 8]); // psrlw xmm1, 8
                    self.push(&[0x66, 0x0f, 0x67, 0xc1]); // packuswb xmm0, xmm1
                }
                (VecPermuteOp::Uzp2, VecElemSize::B8, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]);
                    self.push(&[0x66, 0x0f, 0x67, 0xc0]); // packuswb xmm0, xmm0
                }
                (VecPermuteOp::Uzp1, VecElemSize::H16, true) => {
                    self.push(&[0x66, 0x0f, 0x72, 0xf0, 16]); // pslld xmm0, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xe0, 16]); // psrad xmm0, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xf1, 16]); // pslld xmm1, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xe1, 16]); // psrad xmm1, 16
                    self.push(&[0x66, 0x0f, 0x6b, 0xc1]); // packssdw xmm0, xmm1
                }
                (VecPermuteOp::Uzp1, VecElemSize::H16, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x72, 0xf0, 16]);
                    self.push(&[0x66, 0x0f, 0x72, 0xe0, 16]);
                    self.push(&[0x66, 0x0f, 0x6b, 0xc0]); // packssdw xmm0, xmm0
                }
                (VecPermuteOp::Uzp2, VecElemSize::H16, true) => {
                    self.push(&[0x66, 0x0f, 0x72, 0xe0, 16]); // psrad xmm0, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xe1, 16]); // psrad xmm1, 16
                    self.push(&[0x66, 0x0f, 0x6b, 0xc1]); // packssdw xmm0, xmm1
                }
                (VecPermuteOp::Uzp2, VecElemSize::H16, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x72, 0xe0, 16]);
                    self.push(&[0x66, 0x0f, 0x6b, 0xc0]); // packssdw xmm0, xmm0
                }
                (VecPermuteOp::Uzp1, VecElemSize::S32, true) => {
                    self.push(&[0x0f, 0xc6, 0xc1, 0x88]); // shufps xmm0, xmm1, 0x88
                }
                (VecPermuteOp::Uzp2, VecElemSize::S32, true) => {
                    self.push(&[0x0f, 0xc6, 0xc1, 0xdd]); // shufps xmm0, xmm1, 0xdd
                }
                (VecPermuteOp::Trn1, VecElemSize::B8, _) => {
                    self.push(&[0x66, 0x0f, 0x76, 0xd2]); // pcmpeqd xmm2, xmm2
                    self.push(&[0x66, 0x0f, 0x71, 0xd2, 8]); // psrlw xmm2, 8
                    self.push(&[0x66, 0x0f, 0xdb, 0xc2]); // pand xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0x71, 0xf1, 8]); // psllw xmm1, 8
                    self.push(&[0x66, 0x0f, 0xeb, 0xc1]); // por xmm0, xmm1
                }
                (VecPermuteOp::Trn2, VecElemSize::B8, _) => {
                    self.push(&[0x66, 0x0f, 0x76, 0xd2]); // pcmpeqd xmm2, xmm2
                    self.push(&[0x66, 0x0f, 0x71, 0xd2, 8]); // psrlw xmm2, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]); // psrlw xmm0, 8
                    self.push(&[0x66, 0x0f, 0xdf, 0xd1]); // pandn xmm2, xmm1
                    self.push(&[0x66, 0x0f, 0xeb, 0xc2]); // por xmm0, xmm2
                }
                (VecPermuteOp::Trn1, VecElemSize::H16, _) => {
                    self.push(&[0x66, 0x0f, 0x76, 0xd2]); // pcmpeqd xmm2, xmm2
                    self.push(&[0x66, 0x0f, 0x72, 0xd2, 16]); // psrld xmm2, 16
                    self.push(&[0x66, 0x0f, 0xdb, 0xc2]); // pand xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0x72, 0xf1, 16]); // pslld xmm1, 16
                    self.push(&[0x66, 0x0f, 0xeb, 0xc1]); // por xmm0, xmm1
                }
                (VecPermuteOp::Trn2, VecElemSize::H16, _) => {
                    self.push(&[0x66, 0x0f, 0x76, 0xd2]); // pcmpeqd xmm2, xmm2
                    self.push(&[0x66, 0x0f, 0x72, 0xd2, 16]); // psrld xmm2, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xd0, 16]); // psrld xmm0, 16
                    self.push(&[0x66, 0x0f, 0xdf, 0xd1]); // pandn xmm2, xmm1
                    self.push(&[0x66, 0x0f, 0xeb, 0xc2]); // por xmm0, xmm2
                }
                (VecPermuteOp::Trn1, VecElemSize::S32, _) => {
                    self.push(&[0x0f, 0xc6, 0xc1, 0x88]); // shufps xmm0, xmm1, 0x88
                    self.push(&[0x0f, 0xc6, 0xc0, 0xd8]); // shufps xmm0, xmm0, 0xd8
                }
                (VecPermuteOp::Trn2, VecElemSize::S32, _) => {
                    self.push(&[0x0f, 0xc6, 0xc1, 0xdd]); // shufps xmm0, xmm1, 0xdd
                    self.push(&[0x0f, 0xc6, 0xc0, 0xd8]); // shufps xmm0, xmm0, 0xd8
                }
                (_, VecElemSize::D64, false) => unreachable!(),
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_fp_fma(&mut self, q: bool, double: bool, sub: bool, rd: u8, rn: u8, rm: u8) {
            let off_d = fp_off(rd);
            let lanes = if double || !q { 2u32 } else { 4u32 };
            let flags = u32::from(double) | (u32::from(sub) << 1);
            let base_regs =
                u32::from(rn & 31) | (u32::from(rm & 31) << 8) | (u32::from(rd & 31) << 16);
            // Stage results into scratch slots so rd == rn / rd == rm aliasing cannot clobber inputs.
            for lane in 0..lanes {
                let regs_packed = base_regs | (lane << 24);
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0xba]); // mov edx, regs_packed
                self.push(&regs_packed.to_le_bytes());
                self.push(&[0x41, 0xb8]); // mov r8d, flags
                self.push(&flags.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_FMA_FN]
                self.push(&Self::disp(OFF_FP_FMA_FN));
                if double {
                    self.emit_store_r12_rax(if lane == 0 { OFF_SCRATCH } else { OFF_SCRATCH2 });
                } else {
                    let dst = if lane < 2 {
                        OFF_SCRATCH + (lane as i32) * 4
                    } else {
                        OFF_SCRATCH2 + ((lane - 2) as i32) * 4
                    };
                    self.push(&[0x41, 0x89, 0x84, 0x24]); // mov dword ptr [r12 + dst], eax
                    self.push(&Self::disp(dst));
                }
            }
            self.emit_load_r12_rax(OFF_SCRATCH, true);
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_load_r12_rax(OFF_SCRATCH2, true);
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_scalar_simd_fp_cvt(&mut self, double: bool, kind: FpCvtKind, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            let kind_id = match kind {
                FpCvtKind::Scvtf => 0u32,
                FpCvtKind::Ucvtf => 1,
                FpCvtKind::Fcvtzs => 2,
                FpCvtKind::Fcvtzu => 3,
            };
            let flags = u32::from(double) | (u32::from(double) << 1) | (kind_id << 2);
            self.emit_load_r12_rax(off_n, double);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            self.push(&[0xba]); // mov edx, flags
            self.push(&flags.to_le_bytes());
            self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_CVT_FN]
            self.push(&Self::disp(OFF_FP_CVT_FN));
            if !double {
                self.push(&[0x89, 0xc0]); // mov eax, eax (zero high 32 bits)
            }
            self.emit_store_r12_rax(off_d);
            self.emit_zero_vec_hi(rd);
        }

        fn emit_vec_fp_cvt(&mut self, q: bool, double: bool, kind: FpCvtKind, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            let lanes = if double || !q { 2u32 } else { 4u32 };
            let kind_id = match kind {
                FpCvtKind::Scvtf => 0u32,
                FpCvtKind::Ucvtf => 1,
                FpCvtKind::Fcvtzs => 2,
                FpCvtKind::Fcvtzu => 3,
            };
            let flags = u32::from(double) | (u32::from(double) << 1) | (kind_id << 2);
            for lane in 0..lanes {
                let src = off_n + (lane as i32) * if double { 8 } else { 4 };
                self.emit_load_r12_rax(src, double);
                self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
                self.push(&[0xba]); // mov edx, flags
                self.push(&flags.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_CVT_FN]
                self.push(&Self::disp(OFF_FP_CVT_FN));
                if double {
                    self.emit_store_r12_rax(if lane == 0 { OFF_SCRATCH } else { OFF_SCRATCH2 });
                } else {
                    let dst = if lane < 2 {
                        OFF_SCRATCH + (lane as i32) * 4
                    } else {
                        OFF_SCRATCH2 + ((lane - 2) as i32) * 4
                    };
                    self.push(&[0x41, 0x89, 0x84, 0x24]); // mov dword ptr [r12 + dst], eax
                    self.push(&Self::disp(dst));
                }
            }
            self.emit_load_r12_rax(OFF_SCRATCH, true);
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_load_r12_rax(OFF_SCRATCH2, true);
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_reduce(&mut self, q: bool, elem: VecElemSize, op: VecReduceOp, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            let total = if q { 16usize } else { 8usize };
            let scale = match elem {
                VecElemSize::B8 => 1usize,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => unreachable!(),
            };
            let lanes = total / scale;
            let signed = matches!(op, VecReduceOp::Smaxv | VecReduceOp::Sminv);
            let emit_load_lane = |em: &mut Self, dst_rdx: bool, lane: usize| {
                let off = off_n + (lane * scale) as i32;
                let modrm = if dst_rdx { 0x94 } else { 0x84 };
                match elem {
                    VecElemSize::B8 => {
                        let opc = if signed { 0xbe } else { 0xb6 };
                        em.push(&[0x41, 0x0f, opc, modrm, 0x24]);
                        em.push(&Self::disp(off));
                    }
                    VecElemSize::H16 => {
                        let opc = if signed { 0xbf } else { 0xb7 };
                        em.push(&[0x41, 0x0f, opc, modrm, 0x24]);
                        em.push(&Self::disp(off));
                    }
                    VecElemSize::S32 => {
                        if dst_rdx {
                            em.emit_load_r12_rdx(off, false);
                        } else {
                            em.emit_load_r12_rax(off, false);
                        }
                    }
                    VecElemSize::D64 => unreachable!(),
                }
            };
            emit_load_lane(self, false, 0);
            for lane in 1..lanes {
                emit_load_lane(self, true, lane);
                if op == VecReduceOp::Addv {
                    self.push(&[0x01, 0xd0]); // add eax, edx
                } else {
                    self.push(&[0x39, 0xc2]); // cmp edx, eax
                    let cc = match op {
                        VecReduceOp::Smaxv => 0x4f, // cmovg
                        VecReduceOp::Sminv => 0x4c, // cmovl
                        VecReduceOp::Umaxv => 0x47, // cmova
                        VecReduceOp::Uminv => 0x42, // cmovb
                        VecReduceOp::Addv => unreachable!(),
                    };
                    self.push(&[0x0f, cc, 0xc2]); // cmovcc eax, edx
                }
            }
            match elem {
                VecElemSize::B8 => self.push(&[0x0f, 0xb6, 0xc0]), // movzx eax, al
                VecElemSize::H16 => self.push(&[0x0f, 0xb7, 0xc0]), // movzx eax, ax
                VecElemSize::S32 => {}
                VecElemSize::D64 => unreachable!(),
            }
            self.emit_store_r12_rax(off_d);
            self.emit_zero_vec_hi(rd);
        }

        fn emit_vec_fp_cmp(&mut self, q: bool, double: bool, op: VecCmpOp, rd: u8, rn: u8, rm: u8) {
            let (first, second, imm) = match op {
                VecCmpOp::Eq => (fp_off(rn), fp_off(rm), 0u8), // cmpeq*
                VecCmpOp::Gt => (fp_off(rm), fp_off(rn), 1u8), // vm < vn => vn > vm
                VecCmpOp::Ge => (fp_off(rm), fp_off(rn), 2u8), // vm <= vn => vn >= vm
            };
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + first]
            self.push(&Self::disp(first));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + second]
            self.push(&Self::disp(second));
            if double {
                self.push(&[0x66, 0x0f, 0xc2, 0xc1, imm]); // cmppd xmm0, xmm1, imm
            } else {
                self.push(&[0x0f, 0xc2, 0xc1, imm]); // cmpps xmm0, xmm1, imm
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_int_addp(&mut self, q: bool, elem: VecElemSize, rd: u8, rn: u8, rm: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            if elem == VecElemSize::D64 {
                self.emit_load_r12_rax(off_n, true);
                self.emit_load_r12_rdx(off_n + 8, true);
                self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
                self.push(&[0x49, 0x89, 0x84, 0x24]); // mov [r12 + OFF_SCRATCH], rax
                self.push(&Self::disp(OFF_SCRATCH));
                self.emit_load_r12_rax(off_m, true);
                self.emit_load_r12_rdx(off_m + 8, true);
                self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
                self.emit_store_r12_rax(off_d + 8);
                self.emit_load_r12_rax(OFF_SCRATCH, true);
                self.emit_store_r12_rax(off_d);
                return;
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + off_m]
            self.push(&Self::disp(off_m));
            match (elem, q) {
                (VecElemSize::B8, true) => {
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x66, 0x0f, 0x71, 0xd2, 8]); // psrlw xmm2, 8
                    self.push(&[0x66, 0x0f, 0xfc, 0xc2]); // paddb xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0x71, 0xf0, 8]); // psllw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]); // psrlw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x6f, 0xd9]); // movdqa xmm3, xmm1
                    self.push(&[0x66, 0x0f, 0x71, 0xd3, 8]); // psrlw xmm3, 8
                    self.push(&[0x66, 0x0f, 0xfc, 0xcb]); // paddb xmm1, xmm3
                    self.push(&[0x66, 0x0f, 0x71, 0xf1, 8]); // psllw xmm1, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd1, 8]); // psrlw xmm1, 8
                    self.push(&[0x66, 0x0f, 0x67, 0xc1]); // packuswb xmm0, xmm1
                }
                (VecElemSize::B8, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x66, 0x0f, 0x71, 0xd2, 8]); // psrlw xmm2, 8
                    self.push(&[0x66, 0x0f, 0xfc, 0xc2]); // paddb xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0x71, 0xf0, 8]); // psllw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x71, 0xd0, 8]); // psrlw xmm0, 8
                    self.push(&[0x66, 0x0f, 0x67, 0xc0]); // packuswb xmm0, xmm0
                }
                (VecElemSize::H16, true) => {
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x66, 0x0f, 0x72, 0xd2, 16]); // psrld xmm2, 16
                    self.push(&[0x66, 0x0f, 0xfd, 0xc2]); // paddw xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0x72, 0xf0, 16]); // pslld xmm0, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xe0, 16]); // psrad xmm0, 16
                    self.push(&[0x66, 0x0f, 0x6f, 0xd9]); // movdqa xmm3, xmm1
                    self.push(&[0x66, 0x0f, 0x72, 0xd3, 16]); // psrld xmm3, 16
                    self.push(&[0x66, 0x0f, 0xfd, 0xcb]); // paddw xmm1, xmm3
                    self.push(&[0x66, 0x0f, 0x72, 0xf1, 16]); // pslld xmm1, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xe1, 16]); // psrad xmm1, 16
                    self.push(&[0x66, 0x0f, 0x6b, 0xc1]); // packssdw xmm0, xmm1
                }
                (VecElemSize::H16, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x66, 0x0f, 0x72, 0xd2, 16]); // psrld xmm2, 16
                    self.push(&[0x66, 0x0f, 0xfd, 0xc2]); // paddw xmm0, xmm2
                    self.push(&[0x66, 0x0f, 0x72, 0xf0, 16]); // pslld xmm0, 16
                    self.push(&[0x66, 0x0f, 0x72, 0xe0, 16]); // psrad xmm0, 16
                    self.push(&[0x66, 0x0f, 0x6b, 0xc0]); // packssdw xmm0, xmm0
                }
                (VecElemSize::S32, true) => {
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x0f, 0xc6, 0xc1, 0x88]); // shufps xmm0, xmm1, 0x88
                    self.push(&[0x0f, 0xc6, 0xd1, 0xdd]); // shufps xmm2, xmm1, 0xdd
                    self.push(&[0x66, 0x0f, 0xfe, 0xc2]); // paddd xmm0, xmm2
                }
                (VecElemSize::S32, false) => {
                    self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                    self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                    self.push(&[0x0f, 0xc6, 0xc0, 0x88]); // shufps xmm0, xmm0, 0x88
                    self.push(&[0x0f, 0xc6, 0xd2, 0xdd]); // shufps xmm2, xmm2, 0xdd
                    self.push(&[0x66, 0x0f, 0xfe, 0xc2]); // paddd xmm0, xmm2
                }
                (VecElemSize::D64, _) => unreachable!(),
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_swar_popcnt_rax(&mut self) {
            self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
            self.push(&[0x48, 0xd1, 0xea]); // shr rdx, 1
            self.push(&[0x49, 0xb8]); // movabs r8, 0x5555_...
            self.push(&0x5555_5555_5555_5555u64.to_le_bytes());
            self.push(&[0x4c, 0x21, 0xc2]); // and rdx, r8
            self.push(&[0x48, 0x29, 0xd0]); // sub rax, rdx
            self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
            self.push(&[0x48, 0xc1, 0xea, 2]); // shr rdx, 2
            self.push(&[0x49, 0xb8]); // movabs r8, 0x3333_...
            self.push(&0x3333_3333_3333_3333u64.to_le_bytes());
            self.push(&[0x4c, 0x21, 0xc0]); // and rax, r8
            self.push(&[0x4c, 0x21, 0xc2]); // and rdx, r8
            self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
            self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
            self.push(&[0x48, 0xc1, 0xea, 4]); // shr rdx, 4
            self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
            self.push(&[0x49, 0xb8]); // movabs r8, 0x0f0f_...
            self.push(&0x0f0f_0f0f_0f0f_0f0fu64.to_le_bytes());
            self.push(&[0x4c, 0x21, 0xc0]); // and rax, r8
        }

        fn emit_vec_cnt(&mut self, q: bool, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            self.emit_load_r12_rax(off_n, true);
            self.emit_swar_popcnt_rax();
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_load_r12_rax(off_n + 8, true);
                self.emit_swar_popcnt_rax();
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_vec_ld1r(
            &mut self,
            q: bool,
            elem: VecElemSize,
            rt: u8,
            rn: u8,
            post: VecPostIndex,
            fault_pc: u64,
            refund: u64,
        ) {
            let size = match elem {
                VecElemSize::B8 => 1u8,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let off_rt = fp_off(rt);
            self.emit_load_reg_rax(rn, true, true);
            match post {
                VecPostIndex::None => {}
                VecPostIndex::Imm => {
                    self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
                    self.push(&[0x48, 0x83, 0xc2, size]); // add rdx, size
                    self.push(&[0x49, 0x89, 0x94, 0x24]); // mov [r12 + OFF_WB_SCRATCH], rdx
                    self.push(&Self::disp(OFF_WB_SCRATCH));
                }
                VecPostIndex::Reg(rm) => {
                    self.emit_load_reg_rdx(rm, false, true);
                    self.push(&[0x48, 0x01, 0xc2]); // add rdx, rax
                    self.push(&[0x49, 0x89, 0x94, 0x24]); // mov [r12 + OFF_WB_SCRATCH], rdx
                    self.push(&Self::disp(OFF_WB_SCRATCH));
                }
            }
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, size]); // sub r8, size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            match elem {
                VecElemSize::B8 => self.push(&[0x0f, 0xb6, 0x02]), // movzx eax, byte ptr [rdx]
                VecElemSize::H16 => self.push(&[0x0f, 0xb7, 0x02]), // movzx eax, word ptr [rdx]
                VecElemSize::S32 => self.push(&[0x8b, 0x02]),      // mov eax, [rdx]
                VecElemSize::D64 => self.push(&[0x48, 0x8b, 0x02]), // mov rax, [rdx]
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
            self.push(&[0x41, 0xb8]); // mov r8d, size
            self.push(&u32::from(size).to_le_bytes());
            self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_LOAD_FN]
            self.push(&Self::disp(OFF_LOAD_FN));
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            self.emit_load_r12_rax(OFF_SCRATCH, elem == VecElemSize::D64);

            let rep_here = self.code.len();
            self.patch_rel32_local(done_fast, rep_here);
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x0f, 0xb6, 0xc0]); // movzx eax, al
                    self.push(&[0x48, 0xba]); // movabs rdx, 0x0101_...
                    self.push(&0x0101_0101_0101_0101u64.to_le_bytes());
                    self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
                }
                VecElemSize::H16 => {
                    self.push(&[0x0f, 0xb7, 0xc0]); // movzx eax, ax
                    self.push(&[0x48, 0xba]); // movabs rdx, 0x0001_...
                    self.push(&0x0001_0001_0001_0001u64.to_le_bytes());
                    self.push(&[0x48, 0x0f, 0xaf, 0xc2]); // imul rax, rdx
                }
                VecElemSize::S32 => {
                    self.push(&[0x48, 0x89, 0xc2]); // mov rdx, rax
                    self.push(&[0x48, 0xc1, 0xe2, 32]); // shl rdx, 32
                    self.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
                }
                VecElemSize::D64 => {}
            }
            self.emit_store_r12_rax(off_rt);
            if q {
                self.emit_store_r12_rax(off_rt + 8);
            } else {
                self.emit_zero_vec_hi(rt);
            }
            if post != VecPostIndex::None {
                self.emit_load_r12_rax(OFF_WB_SCRATCH, true);
                self.emit_store_reg_rax(rn, true);
            }
        }

        fn emit_logical_imm(
            &mut self,
            width: Width,
            rd: u8,
            rn: u8,
            imm: u64,
            op: LogicOp,
            set_flags: bool,
        ) {
            let w64 = width == Width::X64;
            self.emit_load_reg_rax(rn, false, w64);
            if w64 {
                self.push(&[0x48, 0xba]); // movabs rdx, imm
                self.push(&imm.to_le_bytes());
                let opc = match op {
                    LogicOp::And | LogicOp::Ands => 0x21,
                    LogicOp::Orr => 0x09,
                    LogicOp::Eor => 0x31,
                };
                self.push(&[0x48, opc, 0xd0]);
            } else {
                self.push(&[0xba]); // mov edx, imm32
                self.push(&(imm as u32).to_le_bytes());
                let opc = match op {
                    LogicOp::And | LogicOp::Ands => 0x21,
                    LogicOp::Orr => 0x09,
                    LogicOp::Eor => 0x31,
                };
                self.push(&[opc, 0xd0]);
            }
            if set_flags {
                self.push(&[0x31, 0xc9]); // xor ecx, ecx
                self.push(&[0x45, 0x31, 0xc0]); // xor r8d, r8d
                if w64 {
                    self.push(&[0x48, 0x85, 0xc0]); // test rax, rax
                } else {
                    self.push(&[0x85, 0xc0]); // test eax, eax
                }
                self.push(&[0x0f, 0x98, 0xc1]); // sets cl
                self.push(&[0x41, 0x0f, 0x94, 0xc0]); // setz r8b
                self.push(&[0xc1, 0xe1, 0x03]); // shl ecx, 3 (N)
                self.push(&[0x41, 0xc1, 0xe0, 0x02]); // shl r8d, 2 (Z)
                self.push(&[0x44, 0x09, 0xc1]); // or ecx, r8d (C=0, V=0)
                self.push(&[0x41, 0x89, 0x8c, 0x24]); // mov [r12 + OFF_NZCV], ecx
                self.push(&Self::disp(OFF_NZCV));
            }
            self.emit_store_reg_rax(rd, !set_flags);
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_fp_mem_pair(
            &mut self,
            elem_size: u8,
            mode: PairMode,
            rt: u8,
            rt2: u8,
            rn: u8,
            offset: i64,
            load: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            let total = elem_size * 2;
            let off1 = fp_off(rt);
            let off2 = fp_off(rt2);
            self.emit_load_reg_rax(rn, true, true);
            match mode {
                PairMode::SignedOffset => {
                    self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea)
                }
                PairMode::PreIndex => {
                    self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                    self.emit_store_r12_rax(OFF_WB_SCRATCH);
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea)
                }
                PairMode::PostIndex => {
                    self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea = base)
                    self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                    self.emit_store_r12_rax(OFF_WB_SCRATCH);
                }
            }

            // RW TLB fast path for `total` bytes (8, 16, or 32).
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, total]); // sub r8, total
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            match (elem_size, load) {
                (4, true) => {
                    self.push(&[0x8b, 0x02]); // mov eax, [rdx]
                    self.emit_store_r12_rax(off1);
                    self.push(&[0x8b, 0x42, 0x04]); // mov eax, [rdx + 4]
                    self.emit_store_r12_rax(off2);
                }
                (4, false) => {
                    self.emit_load_r12_rax(off1, false);
                    self.push(&[0x89, 0x02]); // mov [rdx], eax
                    self.emit_load_r12_rax(off2, false);
                    self.push(&[0x89, 0x42, 0x04]); // mov [rdx + 4], eax
                }
                (8, true) => {
                    self.push(&[0x48, 0x8b, 0x02]); // mov rax, [rdx]
                    self.emit_store_r12_rax(off1);
                    self.push(&[0x48, 0x8b, 0x42, 0x08]); // mov rax, [rdx + 8]
                    self.emit_store_r12_rax(off2);
                }
                (8, false) => {
                    self.emit_load_r12_rax(off1, true);
                    self.push(&[0x48, 0x89, 0x02]); // mov [rdx], rax
                    self.emit_load_r12_rax(off2, true);
                    self.push(&[0x48, 0x89, 0x42, 0x08]); // mov [rdx + 8], rax
                }
                (16, true) => {
                    self.push(&[0xf3, 0x0f, 0x6f, 0x02]); // movdqu xmm0, [rdx]
                    self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off1], xmm0
                    self.push(&Self::disp(off1));
                    self.push(&[0xf3, 0x0f, 0x6f, 0x42, 0x10]); // movdqu xmm0, [rdx + 16]
                    self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off2], xmm0
                    self.push(&Self::disp(off2));
                }
                (16, false) => {
                    self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off1]
                    self.push(&Self::disp(off1));
                    self.push(&[0xf3, 0x0f, 0x7f, 0x02]); // movdqu [rdx], xmm0
                    self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off2]
                    self.push(&Self::disp(off2));
                    self.push(&[0xf3, 0x0f, 0x7f, 0x42, 0x10]); // movdqu [rdx + 16], xmm0
                }
                _ => unreachable!(),
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            if elem_size <= 8 {
                if !load {
                    let w64 = elem_size == 8;
                    self.emit_load_r12_rax(off1, w64);
                    self.emit_store_r12_rax(OFF_SCRATCH);
                    self.emit_load_r12_rax(off2, w64);
                    self.emit_store_r12_rax(OFF_SCRATCH2);
                }
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, elem_size
                self.push(&u32::from(elem_size).to_le_bytes());
                let fn_off = if load {
                    OFF_LOAD_PAIR_FN
                } else {
                    OFF_STORE_PAIR_FN
                };
                self.push(&[0x41, 0xff, 0x94, 0x24]);
                self.push(&Self::disp(fn_off));
                self.push(&[0x85, 0xc0]); // test eax, eax
                let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
                self.emit_mem_fault_exit(fault_pc, refund);
                let ok_here = self.code.len();
                self.patch_rel32_local(ok_slow, ok_here);
                if load {
                    let w64 = elem_size == 8;
                    self.emit_load_r12_rax(OFF_SCRATCH, w64);
                    self.emit_store_r12_rax(off1);
                    self.emit_load_r12_rax(OFF_SCRATCH2, w64);
                    self.emit_store_r12_rax(off2);
                }
            } else {
                // Q128 slow path: reserve 32B above Win64 shadow space for atomic load staging + ea.
                self.push(&[0x48, 0x83, 0xec, 0x20]); // sub rsp, 32 (keeps rsp % 16 == 0)
                self.push(&[0x48, 0x89, 0x4c, 0x24, 0x30]); // mov [rsp + 48], rcx (ea)
                if !load {
                    self.emit_load_r12_rax(off1, true);
                    self.emit_store_r12_rax(OFF_SCRATCH);
                    self.emit_load_r12_rax(off1 + 8, true);
                    self.emit_store_r12_rax(OFF_SCRATCH2);
                }
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                let fn_off = if load {
                    OFF_LOAD_PAIR_FN
                } else {
                    OFF_STORE_PAIR_FN
                };
                self.push(&[0x41, 0xff, 0x94, 0x24]);
                self.push(&Self::disp(fn_off));
                self.push(&[0x85, 0xc0]); // test eax, eax
                let f1 = self.emit_jcc_placeholder(0x5); // jne fault
                if load {
                    self.emit_load_r12_rax(OFF_SCRATCH, true);
                    self.push(&[0x48, 0x89, 0x44, 0x24, 0x20]); // mov [rsp + 32], rax
                    self.emit_load_r12_rax(OFF_SCRATCH2, true);
                    self.push(&[0x48, 0x89, 0x44, 0x24, 0x28]); // mov [rsp + 40], rax
                } else {
                    self.emit_load_r12_rax(off2, true);
                    self.emit_store_r12_rax(OFF_SCRATCH);
                    self.emit_load_r12_rax(off2 + 8, true);
                    self.emit_store_r12_rax(OFF_SCRATCH2);
                }
                self.push(&[0x48, 0x8b, 0x54, 0x24, 0x30]); // mov rdx, [rsp + 48] (ea)
                self.push(&[0x48, 0x83, 0xc2, 0x10]); // add rdx, 16
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                self.push(&[0x41, 0xff, 0x94, 0x24]);
                self.push(&Self::disp(fn_off));
                self.push(&[0x85, 0xc0]); // test eax, eax
                let f2 = self.emit_jcc_placeholder(0x5); // jne fault
                if load {
                    self.push(&[0x48, 0x8b, 0x44, 0x24, 0x20]); // mov rax, [rsp + 32]
                    self.emit_store_r12_rax(off1);
                    self.push(&[0x48, 0x8b, 0x44, 0x24, 0x28]); // mov rax, [rsp + 40]
                    self.emit_store_r12_rax(off1 + 8);
                    self.emit_load_r12_rax(OFF_SCRATCH, true);
                    self.emit_store_r12_rax(off2);
                    self.emit_load_r12_rax(OFF_SCRATCH2, true);
                    self.emit_store_r12_rax(off2 + 8);
                }
                self.push(&[0x48, 0x83, 0xc4, 0x20]); // add rsp, 32
                let ok_q = self.emit_jmp_placeholder();
                let fault_q = self.code.len();
                self.patch_rel32_local(f1, fault_q);
                self.patch_rel32_local(f2, fault_q);
                self.push(&[0x48, 0x83, 0xc4, 0x20]); // add rsp, 32
                self.emit_mem_fault_exit(fault_pc, refund);
                let ok_q_here = self.code.len();
                self.patch_rel32_local(ok_q, ok_q_here);
            }

            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if load && elem_size <= 8 {
                self.emit_zero_vec_hi(rt);
                self.emit_zero_vec_hi(rt2);
            }
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
            if mode != PairMode::SignedOffset {
                self.emit_load_r12_rax(OFF_WB_SCRATCH, true);
                self.emit_store_reg_rax(rn, true);
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_vec_mem_idx(
            &mut self,
            rt: u8,
            rn: u8,
            offset: i64,
            elem_size: u8,
            load: bool,
            pre_index: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            let off_rt = fp_off(rt);
            self.emit_load_reg_rax(rn, true, true);
            if pre_index {
                self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                self.emit_store_r12_rax(OFF_WB_SCRATCH);
                self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea)
            } else {
                self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea = base)
                self.emit_checked_add_signed_rax(offset, fault_pc, refund);
                self.emit_store_r12_rax(OFF_WB_SCRATCH);
            }
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, elem_size]); // sub r8, elem_size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            match (elem_size, load) {
                (4, true) => {
                    self.push(&[0x8b, 0x02]); // mov eax, [rdx]
                    self.emit_store_r12_rax(off_rt);
                }
                (4, false) => {
                    self.emit_load_r12_rax(off_rt, false);
                    self.push(&[0x89, 0x02]); // mov [rdx], eax
                }
                (8, true) => {
                    self.push(&[0x48, 0x8b, 0x02]); // mov rax, [rdx]
                    self.emit_store_r12_rax(off_rt);
                }
                (8, false) => {
                    self.emit_load_r12_rax(off_rt, true);
                    self.push(&[0x48, 0x89, 0x02]); // mov [rdx], rax
                }
                (16, true) => {
                    self.push(&[0xf3, 0x0f, 0x6f, 0x02]); // movdqu xmm0, [rdx]
                    self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_rt], xmm0
                    self.push(&Self::disp(off_rt));
                }
                (16, false) => {
                    self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_rt]
                    self.push(&Self::disp(off_rt));
                    self.push(&[0xf3, 0x0f, 0x7f, 0x02]); // movdqu [rdx], xmm0
                }
                _ => unreachable!(),
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            if elem_size == 16 {
                if !load {
                    self.emit_load_r12_rax(off_rt, true);
                    self.emit_store_r12_rax(OFF_SCRATCH);
                    self.emit_load_r12_rax(off_rt + 8, true);
                    self.emit_store_r12_rax(OFF_SCRATCH2);
                }
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                let fn_off = if load {
                    OFF_LOAD_PAIR_FN
                } else {
                    OFF_STORE_PAIR_FN
                };
                self.push(&[0x41, 0xff, 0x94, 0x24]);
                self.push(&Self::disp(fn_off));
            } else {
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, elem_size
                self.push(&u32::from(elem_size).to_le_bytes());
                if load {
                    self.push(&[0x41, 0xff, 0x94, 0x24]);
                    self.push(&Self::disp(OFF_LOAD_FN));
                } else {
                    self.emit_load_r12_rax(off_rt, elem_size == 8);
                    self.push(&[0x49, 0x89, 0xc1]); // mov r9, rax
                    self.push(&[0x41, 0xff, 0x94, 0x24]);
                    self.push(&Self::disp(OFF_STORE_FN));
                }
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                self.emit_load_r12_rax(OFF_SCRATCH, elem_size >= 8);
                self.emit_store_r12_rax(off_rt);
                if elem_size == 16 {
                    self.emit_load_r12_rax(OFF_SCRATCH2, true);
                    self.emit_store_r12_rax(off_rt + 8);
                }
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if load && elem_size <= 8 {
                self.emit_zero_vec_hi(rt);
            }
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
            self.emit_load_r12_rax(OFF_WB_SCRATCH, true);
            self.emit_store_reg_rax(rn, true);
        }

        #[allow(clippy::too_many_arguments)]
        fn emit_vec_mem_reg_offset(
            &mut self,
            rt: u8,
            rn: u8,
            rm: u8,
            extend: IndexExtend,
            shift: u8,
            elem_size: u8,
            load: bool,
            fault_pc: u64,
            refund: u64,
        ) {
            self.emit_load_reg_rax(rn, true, true);
            match extend {
                IndexExtend::Uxtw => {
                    self.emit_load_reg_rdx(rm, false, false);
                }
                IndexExtend::Lsl | IndexExtend::Sxtx => {
                    self.emit_load_reg_rdx(rm, false, true);
                }
                IndexExtend::Sxtw => {
                    self.emit_load_reg_rdx(rm, false, false);
                    self.push(&[0x48, 0x63, 0xd2]); // movsxd rdx, edx
                }
            }
            if shift != 0 {
                self.push(&[0x48, 0xc1, 0xe2, shift]); // shl rdx, shift
            }
            self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
            match extend {
                IndexExtend::Uxtw | IndexExtend::Lsl => {
                    let ovf = self.emit_jcc_placeholder(0x2); // jc fault
                    let ok = self.emit_jmp_placeholder();
                    let fault_here = self.code.len();
                    self.patch_rel32_local(ovf, fault_here);
                    self.emit_mem_fault_exit(fault_pc, refund);
                    let cont = self.code.len();
                    self.patch_rel32_local(ok, cont);
                }
                IndexExtend::Sxtw | IndexExtend::Sxtx => {
                    self.push(&[0x41, 0x0f, 0x92, 0xc0]); // setc r8b
                    self.push(&[0x48, 0x85, 0xd2]); // test rdx, rdx
                    let neg = self.emit_jcc_placeholder(0x8); // js neg
                    self.push(&[0x45, 0x84, 0xc0]); // test r8b, r8b
                    let ovf_pos = self.emit_jcc_placeholder(0x5); // jne fault
                    let ok_pos = self.emit_jmp_placeholder();
                    let neg_here = self.code.len();
                    self.patch_rel32_local(neg, neg_here);
                    self.push(&[0x45, 0x84, 0xc0]); // test r8b, r8b
                    let ovf_neg = self.emit_jcc_placeholder(0x4); // je fault
                    let ok_here = self.code.len();
                    self.patch_rel32_local(ok_pos, ok_here);
                    let skip_fault = self.emit_jmp_placeholder();
                    let fault_here = self.code.len();
                    self.patch_rel32_local(ovf_pos, fault_here);
                    self.patch_rel32_local(ovf_neg, fault_here);
                    self.emit_mem_fault_exit(fault_pc, refund);
                    let cont = self.code.len();
                    self.patch_rel32_local(skip_fault, cont);
                }
            }
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea)
            let off_rt = fp_off(rt);
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, elem_size]); // sub r8, elem_size
            let miss_len = self.emit_jcc_placeholder(0x2); // jb slow
            self.push(&[0x4c, 0x39, 0xc2]); // cmp rdx, r8
            let miss_hi = self.emit_jcc_placeholder(0x7); // ja slow
            self.push(&[0x49, 0x03, 0x94, 0x24]); // add rdx, [r12 + OFF_RW_PTR]
            self.push(&Self::disp(OFF_RW_PTR));
            match (elem_size, load) {
                (1, true) => {
                    self.push(&[0x0f, 0xb6, 0x02]); // movzx eax, byte ptr [rdx]
                    self.emit_store_r12_rax(off_rt);
                }
                (1, false) => {
                    self.emit_load_r12_rax(off_rt, false);
                    self.push(&[0x88, 0x02]); // mov [rdx], al
                }
                (2, true) => {
                    self.push(&[0x0f, 0xb7, 0x02]); // movzx eax, word ptr [rdx]
                    self.emit_store_r12_rax(off_rt);
                }
                (2, false) => {
                    self.emit_load_r12_rax(off_rt, false);
                    self.push(&[0x66, 0x89, 0x02]); // mov [rdx], ax
                }
                (4, true) => {
                    self.push(&[0x8b, 0x02]); // mov eax, [rdx]
                    self.emit_store_r12_rax(off_rt);
                }
                (4, false) => {
                    self.emit_load_r12_rax(off_rt, false);
                    self.push(&[0x89, 0x02]); // mov [rdx], eax
                }
                (8, true) => {
                    self.push(&[0x48, 0x8b, 0x02]); // mov rax, [rdx]
                    self.emit_store_r12_rax(off_rt);
                }
                (8, false) => {
                    self.emit_load_r12_rax(off_rt, true);
                    self.push(&[0x48, 0x89, 0x02]); // mov [rdx], rax
                }
                (16, true) => {
                    self.push(&[0xf3, 0x0f, 0x6f, 0x02]); // movdqu xmm0, [rdx]
                    self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_rt], xmm0
                    self.push(&Self::disp(off_rt));
                }
                (16, false) => {
                    self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_rt]
                    self.push(&Self::disp(off_rt));
                    self.push(&[0xf3, 0x0f, 0x7f, 0x02]); // movdqu [rdx], xmm0
                }
                _ => unreachable!(),
            }
            let done_fast = self.emit_jmp_placeholder();

            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            if elem_size == 16 {
                if !load {
                    self.emit_load_r12_rax(off_rt, true);
                    self.emit_store_r12_rax(OFF_SCRATCH);
                    self.emit_load_r12_rax(off_rt + 8, true);
                    self.emit_store_r12_rax(OFF_SCRATCH2);
                }
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, 8
                self.push(&8u32.to_le_bytes());
                let fn_off = if load {
                    OFF_LOAD_PAIR_FN
                } else {
                    OFF_STORE_PAIR_FN
                };
                self.push(&[0x41, 0xff, 0x94, 0x24]);
                self.push(&Self::disp(fn_off));
            } else {
                self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
                self.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                self.push(&[0x41, 0xb8]); // mov r8d, elem_size
                self.push(&u32::from(elem_size).to_le_bytes());
                if load {
                    self.push(&[0x41, 0xff, 0x94, 0x24]);
                    self.push(&Self::disp(OFF_LOAD_FN));
                } else {
                    self.emit_load_r12_rax(off_rt, elem_size == 8);
                    self.push(&[0x49, 0x89, 0xc1]); // mov r9, rax
                    self.push(&[0x41, 0xff, 0x94, 0x24]);
                    self.push(&Self::disp(OFF_STORE_FN));
                }
            }
            self.push(&[0x85, 0xc0]); // test eax, eax
            let ok_slow = self.emit_jcc_placeholder(0x4); // je ok_slow
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            if load {
                self.emit_load_r12_rax(OFF_SCRATCH, elem_size >= 8);
                self.emit_store_r12_rax(off_rt);
                if elem_size == 16 {
                    self.emit_load_r12_rax(OFF_SCRATCH2, true);
                    self.emit_store_r12_rax(off_rt + 8);
                }
            }
            let done_here = self.code.len();
            self.patch_rel32_local(done_fast, done_here);
            if load && elem_size <= 8 {
                self.emit_zero_vec_hi(rt);
            }
            if !load {
                self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                self.push(&Self::disp(OFF_EXCL_VALID));
                self.push(&0u32.to_le_bytes());
            }
        }

        fn emit_fp_cvt_round(
            &mut self,
            int_w64: bool,
            double: bool,
            unsigned: bool,
            rmode: u8,
            rd: u8,
            rn: u8,
        ) {
            if rd == 31 {
                return;
            }
            self.emit_load_r12_rax(fp_off(rn), double);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            let flags = u32::from(int_w64)
                | (u32::from(double) << 1)
                | (u32::from(unsigned) << 2)
                | (u32::from(rmode & 3) << 4)
                | (1 << 6);
            self.push(&[0xba]); // mov edx, flags
            self.push(&flags.to_le_bytes());
            self.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_FP_CVT_FN]
            self.push(&Self::disp(OFF_FP_CVT_FN));
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_vec_addlv(&mut self, q: bool, elem: VecElemSize, unsigned: bool, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            let total = if q { 16usize } else { 8usize };
            let scale = match elem {
                VecElemSize::B8 => 1usize,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => unreachable!(),
            };
            let lanes = total / scale;
            let emit_load = |em: &mut Self, dst_rdx: bool, lane: usize| {
                let off = off_n + (lane * scale) as i32;
                let modrm = if dst_rdx { 0x94 } else { 0x84 };
                match (elem, unsigned) {
                    (VecElemSize::B8, true) => {
                        em.push(&[0x41, 0x0f, 0xb6, modrm, 0x24]);
                        em.push(&Self::disp(off));
                    }
                    (VecElemSize::B8, false) => {
                        em.push(&[0x49, 0x0f, 0xbe, modrm, 0x24]); // movsx r64, byte
                        em.push(&Self::disp(off));
                    }
                    (VecElemSize::H16, true) => {
                        em.push(&[0x41, 0x0f, 0xb7, modrm, 0x24]);
                        em.push(&Self::disp(off));
                    }
                    (VecElemSize::H16, false) => {
                        em.push(&[0x49, 0x0f, 0xbf, modrm, 0x24]); // movsx r64, word
                        em.push(&Self::disp(off));
                    }
                    (VecElemSize::S32, true) => {
                        if dst_rdx {
                            em.emit_load_r12_rdx(off, false);
                        } else {
                            em.emit_load_r12_rax(off, false);
                        }
                    }
                    (VecElemSize::S32, false) => {
                        em.push(&[0x49, 0x63, modrm, 0x24]); // movsxd r64, dword
                        em.push(&Self::disp(off));
                    }
                    (VecElemSize::D64, _) => unreachable!(),
                }
            };
            emit_load(self, false, 0);
            for lane in 1..lanes {
                emit_load(self, true, lane);
                self.push(&[0x48, 0x01, 0xd0]); // add rax, rdx
            }
            match elem {
                VecElemSize::B8 => self.push(&[0x0f, 0xb7, 0xc0]), // movzx eax, ax (16-bit)
                VecElemSize::H16 => self.push(&[0x89, 0xc0]),      // mov eax, eax (32-bit)
                VecElemSize::S32 => {}                             // 64-bit
                VecElemSize::D64 => unreachable!(),
            }
            self.emit_store_r12_rax(off_d);
            self.emit_zero_vec_hi(rd);
        }

        fn emit_vec_fmul_elem(&mut self, q: bool, double: bool, index: u8, rd: u8, rn: u8, rm: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm) + i32::from(index) * if double { 8 } else { 4 };
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            if double {
                self.push(&[0xf2, 0x41, 0x0f, 0x10, 0x8c, 0x24]); // movsd xmm1, [r12 + off_m]
                self.push(&Self::disp(off_m));
                self.push(&[0x66, 0x0f, 0x6c, 0xc9]); // punpcklqdq xmm1, xmm1
                self.push(&[0x66, 0x0f, 0x59, 0xc1]); // mulpd xmm0, xmm1
            } else {
                self.push(&[0xf3, 0x41, 0x0f, 0x10, 0x8c, 0x24]); // movss xmm1, [r12 + off_m]
                self.push(&Self::disp(off_m));
                self.push(&[0x0f, 0xc6, 0xc9, 0x00]); // shufps xmm1, xmm1, 0
                self.push(&[0x0f, 0x59, 0xc1]); // mulps xmm0, xmm1
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_rev64(&mut self, q: bool, elem: VecElemSize, rd: u8, rn: u8) {
            let off_n = fp_off(rn);
            let off_d = fp_off(rd);
            if elem == VecElemSize::B8 {
                self.emit_load_r12_rax(off_n, true);
                self.push(&[0x48, 0x0f, 0xc8]); // bswap rax
                self.emit_store_r12_rax(off_d);
                if q {
                    self.emit_load_r12_rax(off_n + 8, true);
                    self.push(&[0x48, 0x0f, 0xc8]); // bswap rax
                    self.emit_store_r12_rax(off_d + 8);
                } else {
                    self.emit_zero_vec_hi(rd);
                }
                return;
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            match elem {
                VecElemSize::H16 => {
                    self.push(&[0xf2, 0x0f, 0x70, 0xc0, 0x1b]); // pshuflw xmm0, xmm0, 0x1b
                    self.push(&[0xf3, 0x0f, 0x70, 0xc0, 0x1b]); // pshufhw xmm0, xmm0, 0x1b
                }
                VecElemSize::S32 => {
                    self.push(&[0x66, 0x0f, 0x70, 0xc0, 0xb1]); // pshufd xmm0, xmm0, 0xb1
                }
                _ => unreachable!(),
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_faddp(&mut self, q: bool, double: bool, rd: u8, rn: u8, rm: u8) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]); // movdqu xmm0, [r12 + off_n]
            self.push(&Self::disp(off_n));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]); // movdqu xmm1, [r12 + off_m]
            self.push(&Self::disp(off_m));
            if double {
                self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                self.push(&[0x66, 0x0f, 0x6d, 0xd1]); // punpckhqdq xmm2, xmm1
                self.push(&[0x66, 0x0f, 0x58, 0xc2]); // addpd xmm0, xmm2
            } else if q {
                self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                self.push(&[0x0f, 0xc6, 0xc1, 0x88]); // shufps xmm0, xmm1, 0x88
                self.push(&[0x0f, 0xc6, 0xd1, 0xdd]); // shufps xmm2, xmm1, 0xdd
                self.push(&[0x0f, 0x58, 0xc2]); // addps xmm0, xmm2
            } else {
                self.push(&[0x66, 0x0f, 0x6c, 0xc1]); // punpcklqdq xmm0, xmm1
                self.push(&[0x66, 0x0f, 0x6f, 0xd0]); // movdqa xmm2, xmm0
                self.push(&[0x0f, 0xc6, 0xc0, 0x88]); // shufps xmm0, xmm0, 0x88
                self.push(&[0x0f, 0xc6, 0xd2, 0xdd]); // shufps xmm2, xmm2, 0xdd
                self.push(&[0x0f, 0x58, 0xc2]); // addps xmm0, xmm2
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]); // movdqu [r12 + off_d], xmm0
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_vec_ins_elem(
            &mut self,
            elem: VecElemSize,
            dst_idx: u8,
            src_idx: u8,
            rd: u8,
            rn: u8,
        ) {
            self.emit_load_vec_lane_rax(elem, rn, src_idx);
            let scale = match elem {
                VecElemSize::B8 => 1i32,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let byte_off = fp_off(rd) + i32::from(dst_idx) * scale;
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x41, 0x88, 0x84, 0x24]);
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::H16 => {
                    self.push(&[0x66, 0x41, 0x89, 0x84, 0x24]);
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::S32 => {
                    self.push(&[0x41, 0x89, 0x84, 0x24]);
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::D64 => self.emit_store_r12_rax(byte_off),
            }
        }

        fn emit_vec_ld1_single(
            &mut self,
            elem: VecElemSize,
            index: u8,
            rt: u8,
            rn: u8,
            fault_pc: u64,
            refund: u64,
        ) {
            let size = match elem {
                VecElemSize::B8 => 1u8,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let byte_off = fp_off(rt) + i32::from(index) * i32::from(size);
            self.emit_load_reg_rax(rn, true, true);
            self.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax
            self.push(&[0x48, 0x89, 0xca]); // mov rdx, rcx
            self.push(&[0x49, 0x2b, 0x94, 0x24]); // sub rdx, [r12 + OFF_RW_BASE]
            self.push(&Self::disp(OFF_RW_BASE));
            self.push(&[0x4d, 0x8b, 0x84, 0x24]); // mov r8, [r12 + OFF_RW_LEN]
            self.push(&Self::disp(OFF_RW_LEN));
            self.push(&[0x49, 0x83, 0xe8, size]);
            let miss_len = self.emit_jcc_placeholder(0x2);
            self.push(&[0x4c, 0x39, 0xc2]);
            let miss_hi = self.emit_jcc_placeholder(0x7);
            self.push(&[0x49, 0x03, 0x94, 0x24]);
            self.push(&Self::disp(OFF_RW_PTR));
            match elem {
                VecElemSize::B8 => self.push(&[0x0f, 0xb6, 0x02]),
                VecElemSize::H16 => self.push(&[0x0f, 0xb7, 0x02]),
                VecElemSize::S32 => self.push(&[0x8b, 0x02]),
                VecElemSize::D64 => self.push(&[0x48, 0x8b, 0x02]),
            }
            let done_fast = self.emit_jmp_placeholder();
            let slow_here = self.code.len();
            self.patch_rel32_local(miss_len, slow_here);
            self.patch_rel32_local(miss_hi, slow_here);
            self.push(&[0x48, 0x89, 0xca]);
            self.push(&[0x4c, 0x89, 0xe1]);
            self.push(&[0x41, 0xb8]);
            self.push(&u32::from(size).to_le_bytes());
            self.push(&[0x41, 0xff, 0x94, 0x24]);
            self.push(&Self::disp(OFF_LOAD_FN));
            self.push(&[0x85, 0xc0]);
            let ok_slow = self.emit_jcc_placeholder(0x4);
            self.emit_mem_fault_exit(fault_pc, refund);
            let ok_here = self.code.len();
            self.patch_rel32_local(ok_slow, ok_here);
            self.emit_load_r12_rax(OFF_SCRATCH, elem == VecElemSize::D64);
            let store_here = self.code.len();
            self.patch_rel32_local(done_fast, store_here);
            match elem {
                VecElemSize::B8 => {
                    self.push(&[0x41, 0x88, 0x84, 0x24]);
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::H16 => {
                    self.push(&[0x66, 0x41, 0x89, 0x84, 0x24]);
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::S32 => {
                    self.push(&[0x41, 0x89, 0x84, 0x24]);
                    self.push(&Self::disp(byte_off));
                }
                VecElemSize::D64 => self.emit_store_r12_rax(byte_off),
            }
        }

        fn emit_vec_int_cmp_u(
            &mut self,
            q: bool,
            elem: VecElemSize,
            ge: bool,
            rd: u8,
            rn: u8,
            rm: u8,
        ) {
            let off_d = fp_off(rd);
            if elem == VecElemSize::D64 {
                let (first, second) = if ge {
                    (fp_off(rm), fp_off(rn))
                } else {
                    (fp_off(rn), fp_off(rm))
                };
                for lane in 0..2i32 {
                    self.emit_load_r12_rax(first + lane * 8, true);
                    self.emit_load_r12_rdx(second + lane * 8, true);
                    self.push(&[0x48, 0x39, 0xd0]); // cmp rax, rdx
                    // ge: !(rm > rn) => setbe; gt: rn > rm => seta
                    self.push(&[0x0f, if ge { 0x96 } else { 0x97 }, 0xc0]); // setbe/seta al
                    self.push(&[0x0f, 0xb6, 0xc0]); // movzx eax, al
                    self.push(&[0x48, 0xf7, 0xd8]); // neg rax (0 or u64::MAX)
                    self.emit_store_r12_rax(if lane == 0 { OFF_SCRATCH } else { OFF_SCRATCH2 });
                }
                self.emit_load_r12_rax(OFF_SCRATCH, true);
                self.emit_store_r12_rax(off_d);
                self.emit_load_r12_rax(OFF_SCRATCH2, true);
                self.emit_store_r12_rax(off_d + 8);
                return;
            }
            let (first, second) = if ge {
                (fp_off(rm), fp_off(rn))
            } else {
                (fp_off(rn), fp_off(rm))
            };
            let sign_mask = match elem {
                VecElemSize::B8 => 0x8080_8080_8080_8080u64,
                VecElemSize::H16 => 0x8000_8000_8000_8000u64,
                VecElemSize::S32 => 0x8000_0000_8000_0000u64,
                VecElemSize::D64 => unreachable!(),
            };
            self.push(&[0x48, 0xb8]); // movabs rax, sign_mask
            self.push(&sign_mask.to_le_bytes());
            self.push(&[0x66, 0x48, 0x0f, 0x6e, 0xd0]); // movq xmm2, rax
            self.push(&[0x66, 0x0f, 0x6c, 0xd2]); // punpcklqdq xmm2, xmm2
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24]);
            self.push(&Self::disp(first));
            self.push(&[0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24]);
            self.push(&Self::disp(second));
            self.push(&[0x66, 0x0f, 0xef, 0xc2]); // pxor xmm0, xmm2
            self.push(&[0x66, 0x0f, 0xef, 0xca]); // pxor xmm1, xmm2
            let opc = match elem {
                VecElemSize::B8 => 0x64,
                VecElemSize::H16 => 0x65,
                VecElemSize::S32 => 0x66,
                VecElemSize::D64 => unreachable!(),
            };
            self.push(&[0x66, 0x0f, opc, 0xc1]); // pcmpgt* xmm0, xmm1
            if ge {
                self.push(&[0x66, 0x0f, 0x76, 0xc9]); // pcmpeqd xmm1, xmm1
                self.push(&[0x66, 0x0f, 0xef, 0xc1]); // pxor xmm0, xmm1
            }
            self.push(&[0xf3, 0x41, 0x0f, 0x7f, 0x84, 0x24]);
            self.push(&Self::disp(off_d));
            if !q {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_mul_high(&mut self, rd: u8, rn: u8, rm: u8, signed: bool) {
            if rd == 31 {
                return;
            }
            self.emit_load_reg_rax(rn, false, true);
            self.emit_load_reg_rdx(rm, false, true);
            self.push(&[0x48, 0xf7, if signed { 0xea } else { 0xe2 }]); // imul/mul rdx
            self.push(&[0x48, 0x89, 0xd0]); // mov rax, rdx
            self.emit_store_reg_rax(rd, false);
        }

        fn emit_vec_shift_reg(
            &mut self,
            q: bool,
            elem: VecElemSize,
            unsigned: bool,
            rd: u8,
            rn: u8,
            rm: u8,
        ) {
            let off_n = fp_off(rn);
            let off_m = fp_off(rm);
            let off_d = fp_off(rd);
            let total = if q { 16usize } else { 8usize };
            let eb = match elem {
                VecElemSize::B8 => 1usize,
                VecElemSize::H16 => 2,
                VecElemSize::S32 => 4,
                VecElemSize::D64 => 8,
            };
            let width_bits = (eb * 8) as u8;
            let lanes = total / eb;
            for lane in 0..lanes {
                let byte_off = (lane * eb) as i32;
                let src_n = off_n + byte_off;
                let src_m = off_m + byte_off;
                match (elem, unsigned) {
                    (VecElemSize::B8, true) => {
                        self.push(&[0x41, 0x0f, 0xb6, 0x84, 0x24]);
                        self.push(&Self::disp(src_n));
                    }
                    (VecElemSize::B8, false) => {
                        self.push(&[0x49, 0x0f, 0xbe, 0x84, 0x24]);
                        self.push(&Self::disp(src_n));
                    }
                    (VecElemSize::H16, true) => {
                        self.push(&[0x41, 0x0f, 0xb7, 0x84, 0x24]);
                        self.push(&Self::disp(src_n));
                    }
                    (VecElemSize::H16, false) => {
                        self.push(&[0x49, 0x0f, 0xbf, 0x84, 0x24]);
                        self.push(&Self::disp(src_n));
                    }
                    (VecElemSize::S32, true) => self.emit_load_r12_rax(src_n, false),
                    (VecElemSize::S32, false) => {
                        self.push(&[0x49, 0x63, 0x84, 0x24]);
                        self.push(&Self::disp(src_n));
                    }
                    (VecElemSize::D64, _) => self.emit_load_r12_rax(src_n, true),
                }
                self.push(&[0x41, 0x0f, 0xbe, 0x8c, 0x24]); // movsx ecx, byte ptr [r12 + src_m]
                self.push(&Self::disp(src_m));
                self.push(&[0x85, 0xc9]); // test ecx, ecx
                let neg_jcc = self.emit_jcc_placeholder(0x8); // js neg_shift
                self.push(&[0x83, 0xf9, width_bits]); // cmp ecx, width_bits
                let zero_pos = self.emit_jcc_placeholder(0x3); // jae zero_pos
                self.push(&[0x48, 0xd3, 0xe0]); // shl rax, cl
                let done_pos = self.emit_jmp_placeholder();
                let zero_pos_here = self.code.len();
                self.patch_rel32_local(zero_pos, zero_pos_here);
                self.push(&[0x31, 0xc0]); // xor eax, eax
                let done_zero_pos = self.emit_jmp_placeholder();

                let neg_here = self.code.len();
                self.patch_rel32_local(neg_jcc, neg_here);
                self.push(&[0xf7, 0xd9]); // neg ecx
                let zero_neg_patch = if unsigned {
                    self.push(&[0x83, 0xf9, width_bits]); // cmp ecx, width_bits
                    let zn = self.emit_jcc_placeholder(0x3); // jae zero_neg
                    self.push(&[0x48, 0xd3, 0xe8]); // shr rax, cl
                    let dn = self.emit_jmp_placeholder();
                    let zn_here = self.code.len();
                    self.patch_rel32_local(zn, zn_here);
                    self.push(&[0x31, 0xc0]); // xor eax, eax
                    Some(dn)
                } else {
                    self.push(&[0x83, 0xf9, 63]); // cmp ecx, 63
                    self.push(&[0x41, 0xb8, 63, 0, 0, 0]); // mov r8d, 63
                    self.push(&[0x41, 0x0f, 0x47, 0xc8]); // cmova ecx, r8d
                    self.push(&[0x48, 0xd3, 0xf8]); // sar rax, cl
                    None
                };

                let store_here = self.code.len();
                self.patch_rel32_local(done_pos, store_here);
                self.patch_rel32_local(done_zero_pos, store_here);
                if let Some(dn) = zero_neg_patch {
                    self.patch_rel32_local(dn, store_here);
                }
                let dst_slot = if byte_off < 8 {
                    OFF_SCRATCH + byte_off
                } else {
                    OFF_SCRATCH2 + (byte_off - 8)
                };
                match elem {
                    VecElemSize::B8 => {
                        self.push(&[0x41, 0x88, 0x84, 0x24]);
                        self.push(&Self::disp(dst_slot));
                    }
                    VecElemSize::H16 => {
                        self.push(&[0x66, 0x41, 0x89, 0x84, 0x24]);
                        self.push(&Self::disp(dst_slot));
                    }
                    VecElemSize::S32 => {
                        self.push(&[0x41, 0x89, 0x84, 0x24]);
                        self.push(&Self::disp(dst_slot));
                    }
                    VecElemSize::D64 => self.emit_store_r12_rax(dst_slot),
                }
            }
            self.emit_load_r12_rax(OFF_SCRATCH, true);
            self.emit_store_r12_rax(off_d);
            if q {
                self.emit_load_r12_rax(OFF_SCRATCH2, true);
                self.emit_store_r12_rax(off_d + 8);
            } else {
                self.emit_zero_vec_hi(rd);
            }
        }

        fn emit_trap_exit(&mut self, trap_pc: u64, imm: u16) {
            self.emit_store_pc(trap_pc);
            self.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_TRAP_IMM], imm
            self.push(&Self::disp(OFF_TRAP_IMM));
            self.push(&u32::from(imm).to_le_bytes());
            self.emit_exit(EXIT_TRAP);
        }

        fn emit_pc_fault_exit(&mut self, fault_pc: u64, refund: u64) {
            self.emit_store_pc(fault_pc);
            self.push(&[0x48, 0xb8]);
            self.push(&refund.to_le_bytes());
            self.push(&[0x49, 0x01, 0x84, 0x24]);
            self.push(&Self::disp(OFF_FUEL));
            self.emit_exit(EXIT_PC_FAULT);
        }
    }

    #[derive(Clone, Copy)]
    enum BlockOp {
        Op(DbtOp),
        Brk { imm: u16 },
    }

    #[derive(Clone, Copy)]
    enum TrapStep {
        Continue,
        Returned,
        Trap(u16),
    }

    fn step_dbt_or_trap(
        cpu: &mut CpuState,
        mem: &mut GuestMemory,
        return_sentinel: u64,
        allow_traps: bool,
        extended_isa: bool,
        monitor: &mut ExclusiveMonitor,
        vecs: &mut VecRegs,
    ) -> Result<TrapStep, MachineError> {
        if allow_traps {
            if return_sentinel & 3 != 0 {
                return Err(MachineError::InvalidSentinel(return_sentinel));
            }
            let pc = cpu.pc();
            let word = mem
                .fetch_u32(pc)
                .map_err(|error| MachineError::Memory { pc, error })?;
            if let Some(imm) = decode_brk(word) {
                return Ok(TrapStep::Trap(imm));
            }
        }
        match step_dbt_with_vec_inner(cpu, mem, return_sentinel, monitor, vecs, extended_isa)? {
            StepOutcome::Continue => Ok(TrapStep::Continue),
            StepOutcome::Returned => Ok(TrapStep::Returned),
        }
    }

    struct CompiledDbtBlock {
        handle: CodeHandle,
        len: usize,
    }

    pub struct DbtEngine {
        arena: RxArena,
        trampoline: CodeHandle,
        code_gen: u64,
        max_blocks: usize,
        blocks: HashMap<u64, CompiledDbtBlock>,
        // target_pc -> list of (slab_idx, jmp_opcode_offset_in_slab)
        waiting: HashMap<u64, Vec<(usize, usize)>>,
        compiled_blocks: u64,
        chained_links: u64,
        extended_isa: bool,
    }

    impl Default for DbtEngine {
        fn default() -> Self {
            Self::new()
        }
    }

    impl DbtEngine {
        pub fn new() -> Self {
            Self::with_limits(MAX_BLOCKS, MAX_ARENA_BYTES)
        }

        pub(super) fn with_limits(max_blocks: usize, max_arena_bytes: usize) -> Self {
            let mut arena = RxArena::new(SLAB_BYTES, max_arena_bytes);
            // Trampoline: Win64 entry(ctx: rcx, block_entry: rdx)
            // Maintains RSP % 16 == 0 and 32-byte shadow space across all chained blocks.
            let mut t = Vec::with_capacity(32);
            t.extend_from_slice(&[0x41, 0x54]); // push r12
            t.extend_from_slice(&[0x53]); // push rbx
            t.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]); // sub rsp, 40
            t.extend_from_slice(&[0x49, 0x89, 0xcc]); // mov r12, rcx
            t.extend_from_slice(&[0x48, 0x8d, 0x1d, 0x02, 0x00, 0x00, 0x00]); // lea rbx, [rip + 2]
            t.extend_from_slice(&[0xff, 0xe2]); // jmp rdx (2 bytes)
            // epilogue:
            t.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28]); // add rsp, 40
            t.extend_from_slice(&[0x5b]); // pop rbx
            t.extend_from_slice(&[0x41, 0x5c]); // pop r12
            t.push(0xc3); // ret
            let trampoline = arena
                .alloc_and_seal(&t)
                .expect("Win64 DBT trampoline allocation");
            Self {
                arena,
                trampoline,
                code_gen: 0,
                max_blocks,
                blocks: HashMap::new(),
                waiting: HashMap::new(),
                compiled_blocks: 0,
                chained_links: 0,
                extended_isa: false,
            }
        }

        pub fn set_extended_isa(&mut self, enable: bool) {
            if self.extended_isa != enable {
                self.clear();
                self.extended_isa = enable;
            }
        }

        pub fn clear(&mut self) {
            self.blocks.clear();
            self.waiting.clear();
            self.arena.reset();
            // Re-install trampoline at slab 0 offset 0.
            let mut t = Vec::with_capacity(32);
            t.extend_from_slice(&[0x41, 0x54]);
            t.extend_from_slice(&[0x53]);
            t.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]);
            t.extend_from_slice(&[0x49, 0x89, 0xcc]);
            t.extend_from_slice(&[0x48, 0x8d, 0x1d, 0x02, 0x00, 0x00, 0x00]);
            t.extend_from_slice(&[0xff, 0xe2]);
            t.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28]);
            t.extend_from_slice(&[0x5b]);
            t.extend_from_slice(&[0x41, 0x5c]);
            t.push(0xc3);
            self.trampoline = self
                .arena
                .alloc_and_seal(&t)
                .expect("Win64 DBT trampoline reset");
        }

        pub fn slab_count(&self) -> usize {
            self.arena.slab_count()
        }

        pub fn arena_bytes(&self) -> usize {
            self.arena.allocated_bytes()
        }

        pub fn cached_block_count(&self) -> usize {
            self.blocks.len()
        }

        fn patch_links(&mut self, slab: usize, patches: &[(usize, usize)]) -> bool {
            if patches.is_empty() {
                return true;
            }
            let min_off = patches.iter().map(|&(j, _)| j).min().unwrap_or(0);
            let max_end = patches.iter().map(|&(j, _)| j + 5).max().unwrap_or(min_off);
            match self
                .arena
                .patch_slab(slab, min_off, max_end - min_off, |base| {
                    for &(jmp_off, target_entry_off) in patches {
                        let rel = (target_entry_off as isize - (jmp_off + 5) as isize) as i32;
                        // SAFETY: `jmp_off..jmp_off+5` is a reserved `jmp rel32` placeholder inside this slab.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                rel.to_le_bytes().as_ptr(),
                                base.add(jmp_off + 1),
                                4,
                            );
                        }
                    }
                }) {
                Ok(()) => {
                    self.chained_links = self.chained_links.saturating_add(patches.len() as u64);
                    true
                }
                Err(_) => {
                    self.clear();
                    false
                }
            }
        }

        fn compile_block(
            &mut self,
            start_pc: u64,
            mem: &GuestMemory,
            allow_traps: bool,
        ) -> Option<CodeHandle> {
            let mut ops = Vec::with_capacity(MAX_BLOCK_OPS);
            let mut pc = start_pc;
            let mut terminated = false;
            for _ in 0..MAX_BLOCK_OPS {
                let Ok(word) = mem.fetch_u32(pc) else { break };
                let op = match decode_dbt_inner(word, self.extended_isa) {
                    Ok(op) => BlockOp::Op(op),
                    Err(_) if allow_traps => {
                        let Some(imm) = decode_brk(word) else { break };
                        BlockOp::Brk { imm }
                    }
                    Err(_) => break,
                };
                let is_term = matches!(
                    op,
                    BlockOp::Brk { .. }
                        | BlockOp::Op(
                            DbtOp::B { .. }
                                | DbtOp::BCond { .. }
                                | DbtOp::Tbz { .. }
                                | DbtOp::Base(
                                    BaseIns::Cbnz { .. }
                                        | BaseIns::Bl { .. }
                                        | BaseIns::Br { .. }
                                        | BaseIns::Blr { .. }
                                        | BaseIns::Ret { .. }
                                )
                        )
                );
                let next_pc = pc.checked_add(4);
                // Do not execute a non-terminating op whose fallthrough PC overflows u64:
                // step_dbt validates advance_pc(4) before mutating registers/flags/memory.
                if !is_term && next_pc.is_none() {
                    break;
                }
                ops.push((pc, op));
                if is_term {
                    terminated = true;
                    break;
                }
                pc = next_pc.expect("checked fallthrough PC");
            }
            if ops.is_empty() {
                return None;
            }
            if self.blocks.len() >= self.max_blocks {
                self.clear();
            }

            let count = ops.len() as u64;
            let mut em = Emitter::new();

            // Prologue: check fuel >= count; if insufficient exit with EXIT_BUDGET.
            em.emit_load_r12_rax(OFF_FUEL, true);
            em.push(&[0x48, 0xba]); // movabs rdx, count
            em.push(&count.to_le_bytes());
            em.push(&[0x48, 0x39, 0xd0]); // cmp rax, rdx
            let no_fuel = em.emit_jcc_placeholder(0x2); // jb exit_budget
            em.push(&[0x48, 0x29, 0xd0]); // sub rax, rdx
            em.emit_store_r12_rax(OFF_FUEL);

            let mut fallthrough_pc = None;
            for (idx, &(opc_pc, op)) in ops.iter().enumerate() {
                let refund = count - idx as u64;
                match op {
                    BlockOp::Brk { imm } => {
                        em.emit_trap_exit(opc_pc, imm);
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::MovZ { width, rd, value })) => {
                        if rd != 31 {
                            if width == DWidth::X64 && value > u32::MAX as u64 {
                                em.push(&[0x48, 0xb8]);
                                em.push(&value.to_le_bytes());
                            } else {
                                em.push(&[0xb8]);
                                em.push(&(value as u32).to_le_bytes());
                            }
                            em.emit_store_reg_rax(rd, false);
                        }
                    }
                    BlockOp::Op(DbtOp::MovN {
                        width,
                        rd,
                        imm16,
                        hw,
                    }) => {
                        if rd != 31 {
                            let m = width_mask(width);
                            let v = (!(u64::from(imm16) << (u32::from(hw) * 16))) & m;
                            if width == Width::X64 && v > u32::MAX as u64 {
                                em.push(&[0x48, 0xb8]);
                                em.push(&v.to_le_bytes());
                            } else {
                                em.push(&[0xb8]);
                                em.push(&(v as u32).to_le_bytes());
                            }
                            em.emit_store_reg_rax(rd, false);
                        }
                    }
                    BlockOp::Op(DbtOp::MovK {
                        width,
                        rd,
                        imm16,
                        hw,
                    }) => {
                        if rd != 31 {
                            let shift = u32::from(hw) * 16;
                            let clear = !(0xffff_u64 << shift) & width_mask(width);
                            let set = u64::from(imm16) << shift;
                            em.emit_load_reg_rax(rd, false, width == Width::X64);
                            em.push(&[0x48, 0xba]);
                            em.push(&clear.to_le_bytes());
                            em.push(&[0x48, 0x21, 0xd0]); // and rax, rdx
                            if set != 0 {
                                em.push(&[0x48, 0xba]);
                                em.push(&set.to_le_bytes());
                                em.push(&[0x48, 0x09, 0xd0]); // or rax, rdx
                            }
                            if width == Width::W32 {
                                em.push(&[0x89, 0xc0]); // mov eax, eax
                            }
                            em.emit_store_reg_rax(rd, false);
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::ReadThreadPointer { rt })) => {
                        if rt != 31 {
                            em.emit_load_r12_rax(OFF_TPIDR, true);
                            em.emit_store_reg_rax(rt, false);
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::Adrp { rd, offset })) => {
                        if rd != 31 {
                            let val = (opc_pc & !0xfff).wrapping_add_signed(offset);
                            em.push(&[0x48, 0xb8]);
                            em.push(&val.to_le_bytes());
                            em.emit_store_reg_rax(rd, false);
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::AddSubImm {
                        width,
                        rd,
                        rn,
                        imm,
                        sub,
                        set_flags,
                    })) => {
                        let w64 = width == DWidth::X64;
                        em.emit_load_reg_rax(rn, true, w64);
                        if w64 {
                            em.push(&[0x48, 0xba]);
                            em.push(&imm.to_le_bytes());
                            em.push(&[0x48, if sub { 0x29 } else { 0x01 }, 0xd0]);
                        } else {
                            em.push(&[0xba]);
                            em.push(&(imm as u32).to_le_bytes());
                            em.push(&[if sub { 0x29 } else { 0x01 }, 0xd0]);
                        }
                        if set_flags {
                            em.emit_pack_flags(sub);
                        }
                        em.emit_store_reg_rax(rd, !set_flags);
                    }
                    BlockOp::Op(DbtOp::AddSubReg {
                        width,
                        rd,
                        rn,
                        rm,
                        shift,
                        amount,
                        sub,
                        set_flags,
                    }) => {
                        let w64 = width == Width::X64;
                        em.emit_load_reg_rax(rn, false, w64);
                        em.emit_load_reg_rdx(rm, false, w64);
                        em.emit_shift_rdx(w64, shift, amount);
                        if w64 {
                            em.push(&[0x48, if sub { 0x29 } else { 0x01 }, 0xd0]);
                        } else {
                            em.push(&[if sub { 0x29 } else { 0x01 }, 0xd0]);
                        }
                        if set_flags {
                            em.emit_pack_flags(sub);
                        }
                        em.emit_store_reg_rax(rd, false);
                    }
                    BlockOp::Op(
                        op @ (DbtOp::AddUxtwX { rd, rn, rm, amount }
                        | DbtOp::AddSxtwX { rd, rn, rm, amount }),
                    ) => {
                        em.emit_load_reg_rax(rn, true, true);
                        em.emit_load_reg_rdx(rm, false, false); // EDX write zero-extends Wm.
                        if matches!(op, DbtOp::AddSxtwX { .. }) {
                            em.push(&[0x48, 0x63, 0xd2]); // movsxd rdx, edx
                        }
                        em.emit_shift_rdx(true, ShiftKind::Lsl, amount);
                        em.push(&[0x48, 0x01, 0xd0]); // add rax, rdx; do not pack guest flags.
                        em.emit_store_reg_rax(rd, true);
                    }
                    BlockOp::Op(DbtOp::AddSubExt {
                        width,
                        rd,
                        rn,
                        rm,
                        option,
                        amount,
                        sub,
                        set_flags,
                    }) => {
                        let w64 = width == Width::X64;
                        em.emit_load_reg_rax(rn, true, w64);
                        em.emit_load_reg_rdx(rm, false, true);
                        match option {
                            0 => em.push(&[0x0f, 0xb6, 0xd2]),       // movzx edx, dl
                            1 => em.push(&[0x0f, 0xb7, 0xd2]),       // movzx edx, dx
                            2 => em.push(&[0x89, 0xd2]),             // mov edx, edx
                            4 => em.push(&[0x48, 0x0f, 0xbe, 0xd2]), // movsx rdx, dl
                            5 => em.push(&[0x48, 0x0f, 0xbf, 0xd2]), // movsx rdx, dx
                            6 => em.push(&[0x48, 0x63, 0xd2]),       // movsxd rdx, edx
                            _ => {}                                  // 3 (UXTX) | 7 (SXTX)
                        }
                        em.emit_shift_rdx(w64, ShiftKind::Lsl, amount);
                        if w64 {
                            em.push(&[0x48, if sub { 0x29 } else { 0x01 }, 0xd0]);
                        } else {
                            em.push(&[if sub { 0x29 } else { 0x01 }, 0xd0]);
                        }
                        if set_flags {
                            em.emit_pack_flags(sub);
                        }
                        em.emit_store_reg_rax(rd, !set_flags);
                    }
                    BlockOp::Op(DbtOp::LogicalReg {
                        width,
                        rd,
                        rn,
                        rm,
                        shift,
                        amount,
                        op,
                        invert_m,
                    }) => {
                        let w64 = width == Width::X64;
                        em.emit_load_reg_rax(rn, false, w64);
                        em.emit_load_reg_rdx(rm, false, w64);
                        em.emit_shift_rdx(w64, shift, amount);
                        if invert_m {
                            if w64 {
                                em.push(&[0x48, 0xf7, 0xd2]); // not rdx
                            } else {
                                em.push(&[0xf7, 0xd2]); // not edx
                            }
                        }
                        let opc = match op {
                            LogicOp::And | LogicOp::Ands => 0x21,
                            LogicOp::Orr => 0x09,
                            LogicOp::Eor => 0x31,
                        };
                        if w64 {
                            em.push(&[0x48, opc, 0xd0]);
                        } else {
                            em.push(&[opc, 0xd0]);
                        }
                        if op == LogicOp::Ands {
                            em.emit_pack_flags(false);
                        }
                        em.emit_store_reg_rax(rd, false);
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::LoadStoreUimm {
                        width,
                        rt,
                        rn,
                        offset,
                        load,
                    })) => {
                        let size = if width == DWidth::X64 { 8 } else { 4 };
                        em.emit_mem_access(MemAccess {
                            rt,
                            rn,
                            offset: offset as i64,
                            size,
                            load,
                            sign_extend: false,
                            dst_w64: size == 8,
                            fault_pc: opc_pc,
                            refund,
                        });
                    }
                    BlockOp::Op(DbtOp::LoadStoreByteUimm {
                        rt,
                        rn,
                        offset,
                        load,
                    }) => {
                        em.emit_mem_access(MemAccess {
                            rt,
                            rn,
                            offset: offset as i64,
                            size: 1,
                            load,
                            sign_extend: false,
                            dst_w64: false,
                            fault_pc: opc_pc,
                            refund,
                        });
                    }
                    BlockOp::Op(DbtOp::LoadStoreHalfUimm {
                        rt,
                        rn,
                        offset,
                        load,
                    }) => {
                        em.emit_mem_access(MemAccess {
                            rt,
                            rn,
                            offset: offset as i64,
                            size: 2,
                            load,
                            sign_extend: false,
                            dst_w64: false,
                            fault_pc: opc_pc,
                            refund,
                        });
                    }
                    BlockOp::Op(DbtOp::LoadSignedWordUimm { rt, rn, offset }) => {
                        em.emit_mem_access(MemAccess {
                            rt,
                            rn,
                            offset: offset as i64,
                            size: 4,
                            load: true,
                            sign_extend: true,
                            dst_w64: true,
                            fault_pc: opc_pc,
                            refund,
                        });
                    }
                    BlockOp::Op(DbtOp::LoadStorePair {
                        width,
                        mode,
                        rt,
                        rt2,
                        rn,
                        offset,
                        load,
                    }) => {
                        let size = if width == Width::X64 { 8 } else { 4 };
                        em.emit_mem_pair(PairAccess {
                            mode,
                            rt,
                            rt2,
                            rn,
                            offset,
                            size,
                            load,
                            fault_pc: opc_pc,
                            refund,
                        });
                    }
                    BlockOp::Op(DbtOp::LogicalImm {
                        width,
                        rd,
                        rn,
                        imm,
                        op,
                        set_flags,
                    }) => {
                        em.emit_logical_imm(width, rd, rn, imm, op, set_flags);
                    }
                    BlockOp::Op(DbtOp::FpLoadStorePair {
                        elem_size,
                        mode,
                        rt,
                        rt2,
                        rn,
                        offset,
                        load,
                    }) => {
                        em.emit_fp_mem_pair(
                            elem_size, mode, rt, rt2, rn, offset, load, opc_pc, refund,
                        );
                    }
                    BlockOp::Op(DbtOp::MaddSub {
                        width,
                        rd,
                        rn,
                        rm,
                        ra,
                        sub,
                    }) => {
                        em.emit_madd_sub(width, rd, rn, rm, ra, sub);
                    }
                    BlockOp::Op(DbtOp::MaddLong {
                        rd,
                        rn,
                        rm,
                        ra,
                        signed,
                        sub,
                    }) => {
                        em.emit_madd_long(rd, rn, rm, ra, signed, sub);
                    }
                    BlockOp::Op(DbtOp::Div {
                        width,
                        rd,
                        rn,
                        rm,
                        signed,
                    }) => {
                        em.emit_div(width, rd, rn, rm, signed);
                    }
                    BlockOp::Op(DbtOp::Adr { rd, offset }) => {
                        if rd != 31 {
                            let val = opc_pc.wrapping_add_signed(offset);
                            em.push(&[0x48, 0xb8]);
                            em.push(&val.to_le_bytes());
                            em.emit_store_reg_rax(rd, false);
                        }
                    }
                    BlockOp::Op(DbtOp::BitfieldMove {
                        width,
                        rd,
                        rn,
                        immr,
                        imms,
                        signed,
                    }) => {
                        em.emit_bitfield_move(width, rd, rn, immr, imms, signed);
                    }
                    BlockOp::Op(DbtOp::BitfieldInsert {
                        width,
                        rd,
                        rn,
                        immr,
                        imms,
                    }) => {
                        em.emit_bitfield_insert(width, rd, rn, immr, imms);
                    }
                    BlockOp::Op(DbtOp::CondSelect {
                        width,
                        rd,
                        rn,
                        rm,
                        cond,
                        op,
                    }) => {
                        em.emit_cond_select(width, rd, rn, rm, cond, op);
                    }
                    BlockOp::Op(DbtOp::ShiftVar {
                        width,
                        rd,
                        rn,
                        rm,
                        shift,
                    }) => {
                        em.emit_shift_var(width, rd, rn, rm, shift);
                    }
                    BlockOp::Op(DbtOp::Extr {
                        width,
                        rd,
                        rn,
                        rm,
                        lsb,
                    }) => {
                        em.emit_extr(width, rd, rn, rm, lsb);
                    }
                    BlockOp::Op(DbtOp::BitUnary { width, rd, rn, op }) => {
                        em.emit_bit_unary(width, rd, rn, op);
                    }
                    BlockOp::Op(DbtOp::CondCmp {
                        width,
                        rn,
                        rm_or_imm,
                        cond,
                        nzcv,
                        sub,
                        is_imm,
                    }) => {
                        em.emit_cond_cmp(width, rn, rm_or_imm, cond, nzcv, sub, is_imm);
                    }
                    BlockOp::Op(DbtOp::LoadStoreUnscaled {
                        rt,
                        rn,
                        offset,
                        size,
                        load,
                        sign_extend,
                        dst_w64,
                    }) => {
                        em.emit_mem_access(MemAccess {
                            rt,
                            rn,
                            offset,
                            size: u32::from(size),
                            load,
                            sign_extend,
                            dst_w64,
                            fault_pc: opc_pc,
                            refund,
                        });
                    }
                    BlockOp::Op(DbtOp::LoadStoreIdx {
                        rt,
                        rn,
                        offset,
                        size,
                        load,
                        sign_extend,
                        dst_w64,
                        pre_index,
                    }) => {
                        em.emit_load_reg_rax(rn, true, true);
                        if pre_index {
                            em.emit_checked_add_signed_rax(offset, opc_pc, refund);
                            em.emit_store_r12_rax(OFF_WB_SCRATCH);
                            em.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea)
                        } else {
                            em.push(&[0x48, 0x89, 0xc1]); // mov rcx, rax (ea = base)
                            em.emit_checked_add_signed_rax(offset, opc_pc, refund);
                            em.emit_store_r12_rax(OFF_WB_SCRATCH);
                        }
                        em.emit_mem_access_at_rcx(
                            rt,
                            u32::from(size),
                            load,
                            sign_extend,
                            dst_w64,
                            opc_pc,
                            refund,
                        );
                        em.emit_load_r12_rax(OFF_WB_SCRATCH, true);
                        em.emit_store_reg_rax(rn, true);
                    }
                    BlockOp::Op(DbtOp::VecLoadStoreRegOffset {
                        rt,
                        rn,
                        rm,
                        extend,
                        shift,
                        elem_size,
                        load,
                    }) => {
                        em.emit_vec_mem_reg_offset(
                            rt, rn, rm, extend, shift, elem_size, load, opc_pc, refund,
                        );
                    }
                    BlockOp::Op(DbtOp::VecLoadStoreIdx {
                        rt,
                        rn,
                        offset,
                        elem_size,
                        load,
                        pre_index,
                    }) => {
                        em.emit_vec_mem_idx(
                            rt, rn, offset, elem_size, load, pre_index, opc_pc, refund,
                        );
                    }
                    BlockOp::Op(DbtOp::LoadStoreRegOffset {
                        rt,
                        rn,
                        rm,
                        extend,
                        shift,
                        size,
                        load,
                        sign_extend,
                        dst_w64,
                    }) => {
                        em.emit_mem_reg_offset(
                            rt,
                            rn,
                            rm,
                            extend,
                            shift,
                            u32::from(size),
                            load,
                            sign_extend,
                            dst_w64,
                            opc_pc,
                            refund,
                        );
                    }
                    BlockOp::Op(DbtOp::LoadExclusive { rt, rn, size }) => {
                        em.emit_ldxr(rt, rn, u32::from(size), opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::StoreExclusive { rs, rt, rn, size }) => {
                        em.emit_stxr(rs, rt, rn, u32::from(size), opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::Clrex) => {
                        em.push(&[0x41, 0xc7, 0x84, 0x24]); // mov dword ptr [r12 + OFF_EXCL_VALID], 0
                        em.push(&Emitter::disp(OFF_EXCL_VALID));
                        em.push(&0u32.to_le_bytes());
                    }
                    BlockOp::Op(DbtOp::Barrier) => {}
                    BlockOp::Op(DbtOp::ReadSysReg { rt, kind }) => match kind {
                        SysRegKind::CntfrqEl0 | SysRegKind::CtrEl0 => {
                            if rt != 31 {
                                let val = match kind {
                                    SysRegKind::CntfrqEl0 => 1_000_000_000u64,
                                    SysRegKind::CtrEl0 => 0x8444_c004u64,
                                    SysRegKind::CntvctEl0 => unreachable!(),
                                };
                                em.push(&[0x48, 0xb8]);
                                em.push(&val.to_le_bytes());
                                em.emit_store_reg_rax(rt, false);
                            }
                        }
                        SysRegKind::CntvctEl0 => {
                            em.emit_load_r12_rax(OFF_CNTVCT, true);
                            em.push(&[0x48, 0x05]); // add rax, 1000
                            em.push(&1_000u32.to_le_bytes());
                            em.emit_store_r12_rax(OFF_CNTVCT);
                            if rt != 31 {
                                em.emit_store_reg_rax(rt, false);
                            }
                        }
                    },
                    BlockOp::Op(DbtOp::FpMovReg { double, rd, rn }) => {
                        em.emit_load_r12_rax(fp_off(rn), double);
                        em.emit_store_r12_rax(fp_off(rd));
                        em.emit_zero_vec_hi(rd);
                    }
                    BlockOp::Op(DbtOp::FpUnary { double, op, rd, rn }) => {
                        em.emit_fp_unary(double, op, rd, rn);
                    }
                    BlockOp::Op(DbtOp::FpCSelect {
                        double,
                        rd,
                        rn,
                        rm,
                        cond,
                    }) => {
                        em.emit_fp_cselect(double, rd, rn, rm, cond);
                    }
                    BlockOp::Op(DbtOp::FpFma {
                        double,
                        rd,
                        rn,
                        rm,
                        ra,
                        neg_prod,
                        neg_acc,
                    }) => {
                        em.emit_fp_fma(double, rd, rn, rm, ra, neg_prod, neg_acc);
                    }
                    BlockOp::Op(DbtOp::FpMovGpr {
                        double,
                        rd,
                        rn,
                        to_gpr,
                    }) => {
                        if to_gpr {
                            if rd != 31 {
                                em.emit_load_r12_rax(fp_off(rn), double);
                                em.emit_store_reg_rax(rd, false);
                            }
                        } else {
                            em.emit_load_reg_rax(rn, false, double);
                            em.emit_store_r12_rax(fp_off(rd));
                            em.emit_zero_vec_hi(rd);
                        }
                    }
                    BlockOp::Op(DbtOp::FpMovImm { double, rd, bits }) => {
                        if double && bits > u32::MAX as u64 {
                            em.push(&[0x48, 0xb8]);
                            em.push(&bits.to_le_bytes());
                        } else {
                            em.push(&[0xb8]);
                            em.push(&(bits as u32).to_le_bytes());
                        }
                        em.emit_store_r12_rax(fp_off(rd));
                        em.emit_zero_vec_hi(rd);
                    }
                    BlockOp::Op(DbtOp::FpArith {
                        double,
                        op,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_fp_arith(double, op, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::FpCmp {
                        double,
                        rn,
                        rm,
                        zero,
                    }) => {
                        em.emit_fp_cmp(double, rn, rm, zero);
                    }
                    BlockOp::Op(DbtOp::FpCvt {
                        int_w64,
                        double,
                        kind,
                        rd,
                        rn,
                    }) => {
                        em.emit_fp_cvt(int_w64, double, kind, rd, rn);
                    }
                    BlockOp::Op(DbtOp::FpLoadStoreUimm {
                        double,
                        rt,
                        rn,
                        offset,
                        load,
                    }) => {
                        em.emit_fp_mem_access(double, rt, rn, offset, load, opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::VecLoadStoreUimm {
                        rt,
                        rn,
                        offset,
                        load,
                    }) => {
                        em.emit_vec_mem_access(rt, rn, offset, load, opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::VecMovi { rd, lo, hi }) => {
                        let off_d = fp_off(rd);
                        em.push(&[0x48, 0xb8]);
                        em.push(&lo.to_le_bytes());
                        em.emit_store_r12_rax(off_d);
                        if hi == lo {
                            em.emit_store_r12_rax(off_d + 8);
                        } else {
                            em.push(&[0x48, 0xb8]);
                            em.push(&hi.to_le_bytes());
                            em.emit_store_r12_rax(off_d + 8);
                        }
                    }
                    BlockOp::Op(DbtOp::VecDupGpr { q, elem, rd, rn }) => {
                        em.emit_vec_dup_gpr(q, elem, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecLogic { q, op, rd, rn, rm }) => {
                        em.emit_vec_logic(q, op, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecExt {
                        q,
                        rd,
                        rn,
                        rm,
                        index,
                    }) => {
                        em.emit_vec_ext(q, rd, rn, rm, index);
                    }
                    BlockOp::Op(DbtOp::VecIntCmp {
                        q,
                        elem,
                        op,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_int_cmp(q, elem, op, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecFpSign {
                        q,
                        double,
                        neg,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_fp_sign(q, double, neg, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecIntAddSub {
                        q,
                        elem,
                        sub,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_int_add_sub(q, elem, sub, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecFpArith {
                        q,
                        double,
                        op,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_fp_arith(q, double, op, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecShiftImm {
                        q,
                        elem,
                        op,
                        shift,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_shift_imm(q, elem, op, shift, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecIntMul {
                        q,
                        elem,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_int_mul(q, elem, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecDupElem {
                        q,
                        elem,
                        index,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_dup_elem(q, elem, index, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecUmov {
                        elem,
                        index,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_umov(elem, index, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecInsGpr {
                        elem,
                        index,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_ins_gpr(elem, index, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecLd1St1 {
                        q,
                        load,
                        rt,
                        rn,
                        post,
                    }) => {
                        em.emit_vec_ld1_st1(q, load, rt, rn, post, opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::VecPermute {
                        q,
                        elem,
                        op,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_permute(q, elem, op, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecFpFma {
                        q,
                        double,
                        sub,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_fp_fma(q, double, sub, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecFpCvt {
                        q,
                        double,
                        kind,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_fp_cvt(q, double, kind, rd, rn);
                    }
                    BlockOp::Op(DbtOp::ScalarSimdFpCvt {
                        double,
                        kind,
                        rd,
                        rn,
                    }) => {
                        em.emit_scalar_simd_fp_cvt(double, kind, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecReduce {
                        q,
                        elem,
                        op,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_reduce(q, elem, op, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecFpCmp {
                        q,
                        double,
                        op,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_fp_cmp(q, double, op, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecIntAddp {
                        q,
                        elem,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_int_addp(q, elem, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecCnt { q, rd, rn }) => {
                        em.emit_vec_cnt(q, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecLd1r {
                        q,
                        elem,
                        rt,
                        rn,
                        post,
                    }) => {
                        em.emit_vec_ld1r(q, elem, rt, rn, post, opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::FpLoadStoreUnscaled {
                        double,
                        rt,
                        rn,
                        offset,
                        load,
                    }) => {
                        em.emit_fp_mem_access(double, rt, rn, offset as u64, load, opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::FpCvtRound {
                        int_w64,
                        double,
                        unsigned,
                        rmode,
                        rd,
                        rn,
                    }) => {
                        em.emit_fp_cvt_round(int_w64, double, unsigned, rmode, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecAddlv {
                        q,
                        elem,
                        unsigned,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_addlv(q, elem, unsigned, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecFmulElem {
                        q,
                        double,
                        index,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_fmul_elem(q, double, index, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecRev64 { q, elem, rd, rn }) => {
                        em.emit_vec_rev64(q, elem, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecFaddp {
                        q,
                        double,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_faddp(q, double, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::VecInsElem {
                        elem,
                        dst_idx,
                        src_idx,
                        rd,
                        rn,
                    }) => {
                        em.emit_vec_ins_elem(elem, dst_idx, src_idx, rd, rn);
                    }
                    BlockOp::Op(DbtOp::VecLd1Single {
                        elem,
                        index,
                        rt,
                        rn,
                    }) => {
                        em.emit_vec_ld1_single(elem, index, rt, rn, opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::VecIntCmpU {
                        q,
                        elem,
                        ge,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_int_cmp_u(q, elem, ge, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::MulHigh { rd, rn, rm, signed }) => {
                        em.emit_mul_high(rd, rn, rm, signed);
                    }
                    BlockOp::Op(DbtOp::VecShiftReg {
                        q,
                        elem,
                        unsigned,
                        rd,
                        rn,
                        rm,
                    }) => {
                        em.emit_vec_shift_reg(q, elem, unsigned, rd, rn, rm);
                    }
                    BlockOp::Op(DbtOp::ExtSimdFp(ext_op)) => {
                        let (raw_a, raw_b) = ext_op.to_raw();
                        em.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                        em.push(&[0xba]); // mov edx, raw_a
                        em.push(&raw_a.to_le_bytes());
                        em.push(&[0x41, 0xb8]); // mov r8d, raw_b
                        em.push(&raw_b.to_le_bytes());
                        em.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_EXT_SIMD_FP_FN]
                        em.push(&Emitter::disp(OFF_EXT_SIMD_FP_FN));
                    }
                    BlockOp::Op(DbtOp::ExtSimdMem(ext_mem)) => {
                        let (raw_a, raw_b) = ext_mem.to_raw();
                        em.push(&[0x4c, 0x89, 0xe1]); // mov rcx, r12
                        em.push(&[0xba]); // mov edx, raw_a
                        em.push(&raw_a.to_le_bytes());
                        em.push(&[0x41, 0xb8]); // mov r8d, raw_b
                        em.push(&raw_b.to_le_bytes());
                        em.push(&[0x41, 0xff, 0x94, 0x24]); // call [r12 + OFF_EXT_SIMD_MEM_FN]
                        em.push(&Emitter::disp(OFF_EXT_SIMD_MEM_FN));
                        em.push(&[0x85, 0xc0]); // test eax, eax
                        let ok_lbl = em.emit_jcc_placeholder(0x4); // je ok_lbl
                        em.emit_mem_fault_exit(opc_pc, refund);
                        let ok_here = em.code.len();
                        em.patch_rel32_local(ok_lbl, ok_here);
                    }
                    BlockOp::Op(DbtOp::B { offset }) => {
                        if let Some(target) =
                            opc_pc.checked_add_signed(offset).filter(|p| p & 3 == 0)
                        {
                            em.emit_chain_exit(target);
                        } else {
                            em.emit_pc_fault_exit(opc_pc, refund);
                        }
                    }
                    BlockOp::Op(DbtOp::BCond { cond, offset }) => {
                        let taken_pc = opc_pc.checked_add_signed(offset).filter(|p| p & 3 == 0);
                        let fall_pc = opc_pc.checked_add(4);
                        if let (Some(taken), Some(fall)) = (taken_pc, fall_pc) {
                            // Load nzcv (0..15), bt cond_mask, ecx
                            em.push(&[0x41, 0x8b, 0x8c, 0x24]); // mov ecx, [r12 + OFF_NZCV]
                            em.push(&Emitter::disp(OFF_NZCV));
                            em.push(&[0xb8]); // mov eax, cond_mask
                            em.push(&u32::from(cond_mask(cond)).to_le_bytes());
                            em.push(&[0x0f, 0xa3, 0xc8]); // bt eax, ecx
                            let taken_jcc = em.emit_jcc_placeholder(0x2); // jc taken
                            em.emit_chain_exit(fall);
                            let taken_here = em.code.len();
                            em.patch_rel32_local(taken_jcc, taken_here);
                            em.emit_chain_exit(taken);
                        } else {
                            em.emit_pc_fault_exit(opc_pc, refund);
                        }
                    }
                    BlockOp::Op(DbtOp::Tbz {
                        rt,
                        bit,
                        offset,
                        nonzero,
                    }) => {
                        let taken_pc = opc_pc.checked_add_signed(offset).filter(|p| p & 3 == 0);
                        let fall_pc = opc_pc.checked_add(4);
                        if let (Some(taken), Some(fall)) = (taken_pc, fall_pc) {
                            em.emit_load_reg_rax(rt, false, bit >= 32);
                            em.push(&[0x48, 0x0f, 0xba, 0xe0, bit]); // bt rax, bit
                            let taken_jcc =
                                em.emit_jcc_placeholder(if nonzero { 0x2 } else { 0x3 });
                            em.emit_chain_exit(fall);
                            let taken_here = em.code.len();
                            em.patch_rel32_local(taken_jcc, taken_here);
                            em.emit_chain_exit(taken);
                        } else {
                            em.emit_pc_fault_exit(opc_pc, refund);
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::Cbnz {
                        width,
                        rt,
                        offset,
                        nonzero,
                    })) => {
                        let taken_pc = opc_pc.checked_add_signed(offset).filter(|p| p & 3 == 0);
                        let fall_pc = opc_pc.checked_add(4);
                        if let (Some(taken), Some(fall)) = (taken_pc, fall_pc) {
                            let w64 = width == DWidth::X64;
                            em.emit_load_reg_rax(rt, false, w64);
                            if w64 {
                                em.push(&[0x48, 0x85, 0xc0]); // test rax, rax
                            } else {
                                em.push(&[0x85, 0xc0]); // test eax, eax
                            }
                            let taken_jcc =
                                em.emit_jcc_placeholder(if nonzero { 0x5 } else { 0x4 });
                            em.emit_chain_exit(fall);
                            let taken_here = em.code.len();
                            em.patch_rel32_local(taken_jcc, taken_here);
                            em.emit_chain_exit(taken);
                        } else {
                            em.emit_pc_fault_exit(opc_pc, refund);
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::Bl { offset })) => {
                        match (
                            opc_pc.checked_add(4),
                            opc_pc.checked_add_signed(offset).filter(|p| p & 3 == 0),
                        ) {
                            (Some(link), Some(target)) => {
                                em.push(&[0x48, 0xb8]);
                                em.push(&link.to_le_bytes());
                                em.emit_store_reg_rax(30, false);
                                em.emit_chain_exit(target);
                            }
                            _ => em.emit_pc_fault_exit(opc_pc, refund),
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::Br { rn })) => {
                        em.emit_load_reg_rax(rn, false, true);
                        em.push(&[0xa8, 0x03]); // test al, 3
                        let bad = em.emit_jcc_placeholder(0x5); // jne pc_fault
                        em.emit_store_r12_rax(OFF_PC);
                        em.emit_exit(EXIT_CONTINUE);
                        let bad_here = em.code.len();
                        em.patch_rel32_local(bad, bad_here);
                        em.emit_pc_fault_exit(opc_pc, refund);
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::Blr { rn })) => {
                        if let Some(link) = opc_pc.checked_add(4) {
                            em.emit_load_reg_rax(rn, false, true);
                            em.push(&[0xa8, 0x03]);
                            let bad = em.emit_jcc_placeholder(0x5);
                            em.emit_store_r12_rax(OFF_PC);
                            em.push(&[0x48, 0xb8]);
                            em.push(&link.to_le_bytes());
                            em.emit_store_reg_rax(30, false);
                            em.emit_exit(EXIT_CONTINUE);
                            let bad_here = em.code.len();
                            em.patch_rel32_local(bad, bad_here);
                            em.emit_pc_fault_exit(opc_pc, refund);
                        } else {
                            em.emit_pc_fault_exit(opc_pc, refund);
                        }
                    }
                    BlockOp::Op(DbtOp::Base(BaseIns::Ret { rn })) => {
                        em.emit_load_reg_rax(rn, false, true);
                        em.push(&[0xa8, 0x03]);
                        let bad = em.emit_jcc_placeholder(0x5);
                        em.emit_store_r12_rax(OFF_PC);
                        em.push(&[0x49, 0x3b, 0x84, 0x24]); // cmp rax, [r12 + OFF_SENTINEL]
                        em.push(&Emitter::disp(OFF_SENTINEL));
                        let is_ret = em.emit_jcc_placeholder(0x4); // je returned
                        em.emit_exit(EXIT_CONTINUE);
                        let ret_here = em.code.len();
                        em.patch_rel32_local(is_ret, ret_here);
                        em.emit_exit(EXIT_RETURNED);
                        let bad_here = em.code.len();
                        em.patch_rel32_local(bad, bad_here);
                        em.emit_pc_fault_exit(opc_pc, refund);
                    }
                }
                if !terminated && idx + 1 == ops.len() {
                    fallthrough_pc = opc_pc.checked_add(4);
                }
            }

            if !terminated {
                if let Some(next_pc) = fallthrough_pc {
                    em.emit_chain_exit(next_pc);
                } else {
                    em.emit_pc_fault_exit(ops.last().unwrap().0, 1);
                }
            }

            let dispatch_stub = em.code.len();
            em.emit_exit(EXIT_CONTINUE);
            let budget_stub = em.code.len();
            em.emit_exit(EXIT_BUDGET);
            em.patch_rel32_local(no_fuel, budget_stub);

            // Initially wire every chain placeholder to `dispatch_stub`.
            let links = std::mem::take(&mut em.links);
            for &(jmp_off, _) in &links {
                em.patch_rel32_local(jmp_off + 1, dispatch_stub);
            }

            let handle = match self.arena.alloc_and_seal(&em.code) {
                Ok(handle) => handle,
                Err(crate::guest_block::BlockError::Host {
                    operation: "RxArena limit",
                    ..
                }) => {
                    self.clear();
                    self.arena.alloc_and_seal(&em.code).ok()?
                }
                Err(_) => {
                    self.clear();
                    return None;
                }
            };
            let entry_slab = handle.slab;
            let entry_off = handle.offset;

            // Batch outgoing intra-slab patches (including self-loops) into one RW/RX toggle.
            let mut outgoing = Vec::new();
            for (jmp_local, target_pc) in links {
                let jmp_abs = entry_off + jmp_local;
                if target_pc == start_pc {
                    outgoing.push((jmp_abs, entry_off));
                } else if let Some(target) = self.blocks.get(&target_pc)
                    && target.handle.slab == entry_slab
                {
                    outgoing.push((jmp_abs, target.handle.offset));
                } else {
                    self.waiting
                        .entry(target_pc)
                        .or_default()
                        .push((entry_slab, jmp_abs));
                }
            }
            if !self.patch_links(entry_slab, &outgoing) {
                return None;
            }

            // Back-patch existing blocks waiting on `start_pc` in the same slab.
            if let Some(waiters) = self.waiting.remove(&start_pc) {
                let incoming: Vec<(usize, usize)> = waiters
                    .into_iter()
                    .filter(|&(w_slab, _)| w_slab == entry_slab)
                    .map(|(_, w_jmp_off)| (w_jmp_off, entry_off))
                    .collect();
                if !self.patch_links(entry_slab, &incoming) {
                    return None;
                }
            }

            self.blocks.insert(
                start_pc,
                CompiledDbtBlock {
                    handle,
                    len: ops.len(),
                },
            );
            self.compiled_blocks = self.compiled_blocks.saturating_add(1);
            Some(handle)
        }

        pub fn run(
            &mut self,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            return_sentinel: u64,
            budget: u64,
        ) -> Result<DbtReport, MachineError> {
            let mut vecs = VecRegs::default();
            match self.run_inner(cpu, mem, return_sentinel, budget, false, &mut vecs)? {
                DbtStop::Returned(report) => Ok(report),
                DbtStop::Trap { .. } => unreachable!("run does not allow traps"),
            }
        }

        pub fn run_with_fp(
            &mut self,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            return_sentinel: u64,
            budget: u64,
            fp: &mut FpRegs,
        ) -> Result<DbtReport, MachineError> {
            let mut vecs = VecRegs {
                lo: fp.v,
                hi: [0; 32],
            };
            let res = self.run_inner(cpu, mem, return_sentinel, budget, false, &mut vecs);
            fp.v = vecs.lo;
            match res? {
                DbtStop::Returned(report) => Ok(report),
                DbtStop::Trap { .. } => unreachable!("run_with_fp does not allow traps"),
            }
        }

        pub fn run_with_vec(
            &mut self,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            return_sentinel: u64,
            budget: u64,
            vecs: &mut VecRegs,
        ) -> Result<DbtReport, MachineError> {
            match self.run_inner(cpu, mem, return_sentinel, budget, false, vecs)? {
                DbtStop::Returned(report) => Ok(report),
                DbtStop::Trap { .. } => unreachable!("run_with_vec does not allow traps"),
            }
        }

        pub fn run_with_traps(
            &mut self,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            return_sentinel: u64,
            budget: u64,
        ) -> Result<DbtStop, MachineError> {
            let mut vecs = VecRegs::default();
            self.run_with_traps_with_vec(cpu, mem, return_sentinel, budget, &mut vecs)
        }

        pub(crate) fn run_with_traps_with_vec(
            &mut self,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            return_sentinel: u64,
            budget: u64,
            vecs: &mut VecRegs,
        ) -> Result<DbtStop, MachineError> {
            self.run_inner(cpu, mem, return_sentinel, budget, true, vecs)
        }

        fn run_inner(
            &mut self,
            cpu: &mut CpuState,
            mem: &mut GuestMemory,
            return_sentinel: u64,
            budget: u64,
            allow_traps: bool,
            vecs: &mut VecRegs,
        ) -> Result<DbtStop, MachineError> {
            if return_sentinel & 3 != 0 {
                return Err(MachineError::InvalidSentinel(return_sentinel));
            }
            if budget > guest_machine::MAX_STEPS {
                return Err(MachineError::ExcessiveBudget(budget));
            }
            let cur_gen = mem.code_generation();
            if self.code_gen != cur_gen {
                self.clear();
                self.code_gen = cur_gen;
            }

            let mut report = DbtReport {
                compiled_blocks: 0,
                ..Default::default()
            };
            let before_compiled = self.compiled_blocks;
            let before_chained = self.chained_links;
            let mut remaining = budget;
            let mut monitor = ExclusiveMonitor::default();

            while remaining > 0 {
                let pc = cpu.pc();
                let handle = if let Some(b) = self.blocks.get(&pc) {
                    if (b.len as u64) > remaining {
                        None
                    } else {
                        Some(b.handle)
                    }
                } else {
                    self.compile_block(pc, mem, allow_traps)
                };

                if let Some(block_handle) = handle {
                    let (rw_base, rw_len, rw_ptr) =
                        mem.rw_region_at(cpu.raw_sp())
                            .unwrap_or((0, 0, std::ptr::null_mut()));
                    let mut fp_regs_init = [[0u64; 2]; 32];
                    for (i, slot) in fp_regs_init.iter_mut().enumerate() {
                        *slot = [vecs.lo[i], vecs.hi[i]];
                    }
                    let mut ctx = DbtContext {
                        regs: *cpu.raw_regs(),
                        sp: cpu.raw_sp(),
                        pc: cpu.pc(),
                        nzcv: pack_nzcv(cpu.nzcv),
                        exit_reason: EXIT_CONTINUE,
                        fuel: remaining,
                        tpidr: cpu.thread_pointer(),
                        sentinel: return_sentinel,
                        rw_base,
                        rw_len,
                        rw_ptr,
                        mem_ctx: mem as *mut GuestMemory,
                        load_fn: load_helper,
                        store_fn: store_helper,
                        load_pair_fn: load_pair_helper,
                        store_pair_fn: store_pair_helper,
                        scratch: 0,
                        scratch2: 0,
                        wb_scratch: 0,
                        trap_imm: 0,
                        excl_valid: u32::from(monitor.valid),
                        excl_size: u32::from(monitor.size),
                        excl_addr: monitor.addr,
                        fp_regs: fp_regs_init,
                        fp_cvt_fn: fp_cvt_helper,
                        fp_aux_fn: fp_aux_helper,
                        fp_fma_fn: fp_fma_helper,
                        ext_simd_fp_fn: ext_simd_fp_helper,
                        ext_simd_mem_fn: ext_simd_mem_helper,
                        cntvct: cpu.raw_cntvct(),
                    };
                    let before_fuel = remaining;
                    type Tramp = unsafe extern "system" fn(*mut DbtContext, *const u8);
                    // SAFETY: trampoline and block_handle are sealed RX inside `self.arena`,
                    // `ctx` is uniquely owned here, and `mem_ctx` is uniquely borrowed as `mem`.
                    unsafe {
                        let entry: Tramp = std::mem::transmute(self.trampoline.ptr.as_ptr());
                        entry(&mut ctx, block_handle.ptr.as_ptr().cast::<u8>());
                    }
                    let spent = before_fuel - ctx.fuel;
                    report.instructions += spent;
                    report.native_entries += 1;
                    remaining = ctx.fuel;

                    cpu.set_raw_regs(ctx.regs);
                    cpu.set_raw_sp(ctx.sp);
                    cpu.set_raw_cntvct(ctx.cntvct);
                    cpu.nzcv = unpack_nzcv(ctx.nzcv);
                    let _ = cpu.set_pc(ctx.pc);
                    monitor = ExclusiveMonitor {
                        valid: ctx.excl_valid != 0,
                        addr: ctx.excl_addr,
                        size: ctx.excl_size as u8,
                    };
                    for (i, slot) in ctx.fp_regs.iter().enumerate() {
                        vecs.lo[i] = slot[0];
                        vecs.hi[i] = slot[1];
                    }

                    match ctx.exit_reason {
                        EXIT_RETURNED => {
                            report.x0 = cpu.read(reg(0, Reg31Role::Zero)?, Width::X64);
                            report.compiled_blocks = self.compiled_blocks - before_compiled;
                            report.chained_links = self.chained_links - before_chained;
                            return Ok(DbtStop::Returned(report));
                        }
                        EXIT_TRAP => {
                            if allow_traps {
                                report.x0 = cpu.read(reg(0, Reg31Role::Zero)?, Width::X64);
                                report.compiled_blocks = self.compiled_blocks - before_compiled;
                                report.chained_links = self.chained_links - before_chained;
                                return Ok(DbtStop::Trap {
                                    imm: ctx.trap_imm as u16,
                                    pc: cpu.pc(),
                                    report,
                                });
                            } else {
                                // Cached EXIT_TRAP block encountered in `DbtEngine::run`:
                                // replay `step_dbt` so `DecodeError::Unsupported` is returned.
                                let _ = step_dbt_with_vec_inner(
                                    cpu,
                                    mem,
                                    return_sentinel,
                                    &mut monitor,
                                    vecs,
                                    self.extended_isa,
                                )?;
                                continue;
                            }
                        }
                        EXIT_CONTINUE => continue,
                        EXIT_BUDGET => {
                            // Fall through to single-stepping the remaining < block.len instructions
                            // so budget exhaustion matches the interpreter at every prefix.
                            while remaining > 0 {
                                let out = step_dbt_or_trap(
                                    cpu,
                                    mem,
                                    return_sentinel,
                                    allow_traps,
                                    self.extended_isa,
                                    &mut monitor,
                                    vecs,
                                )?;
                                report.instructions += 1;
                                report.interpreter_steps += 1;
                                remaining -= 1;
                                match out {
                                    TrapStep::Continue => {}
                                    TrapStep::Returned => {
                                        report.x0 = cpu.read(reg(0, Reg31Role::Zero)?, Width::X64);
                                        report.compiled_blocks =
                                            self.compiled_blocks - before_compiled;
                                        report.chained_links = self.chained_links - before_chained;
                                        return Ok(DbtStop::Returned(report));
                                    }
                                    TrapStep::Trap(imm) => {
                                        report.x0 = cpu.read(reg(0, Reg31Role::Zero)?, Width::X64);
                                        report.compiled_blocks =
                                            self.compiled_blocks - before_compiled;
                                        report.chained_links = self.chained_links - before_chained;
                                        return Ok(DbtStop::Trap {
                                            imm,
                                            pc: cpu.pc(),
                                            report,
                                        });
                                    }
                                }
                            }
                            break;
                        }
                        EXIT_MEM_FAULT | EXIT_PC_FAULT => {
                            // Replay faulting instruction via interpreter to produce exact error
                            // (or handle taken B.cond/CBNZ at u64::MAX - 3).
                            let _ = step_dbt_with_vec_inner(
                                cpu,
                                mem,
                                return_sentinel,
                                &mut monitor,
                                vecs,
                                self.extended_isa,
                            )?;
                            report.instructions += 1;
                            report.interpreter_steps += 1;
                            remaining = remaining.saturating_sub(1);
                            continue;
                        }
                        _ => continue,
                    }
                } else {
                    let out = step_dbt_or_trap(
                        cpu,
                        mem,
                        return_sentinel,
                        allow_traps,
                        self.extended_isa,
                        &mut monitor,
                        vecs,
                    )?;
                    report.instructions += 1;
                    report.interpreter_steps += 1;
                    remaining -= 1;
                    match out {
                        TrapStep::Continue => {}
                        TrapStep::Returned => {
                            report.x0 = cpu.read(reg(0, Reg31Role::Zero)?, Width::X64);
                            report.compiled_blocks = self.compiled_blocks - before_compiled;
                            report.chained_links = self.chained_links - before_chained;
                            return Ok(DbtStop::Returned(report));
                        }
                        TrapStep::Trap(imm) => {
                            report.x0 = cpu.read(reg(0, Reg31Role::Zero)?, Width::X64);
                            report.compiled_blocks = self.compiled_blocks - before_compiled;
                            report.chained_links = self.chained_links - before_chained;
                            return Ok(DbtStop::Trap {
                                imm,
                                pc: cpu.pc(),
                                report,
                            });
                        }
                    }
                }
            }

            Err(MachineError::BudgetExhausted {
                retired: report.instructions,
                pc: cpu.pc(),
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn patch_links_error_clears_cache_and_returns_false() {
            use crate::guest_mem::Perms;
            const CODE: u64 = 0x1_0000;
            const EXIT: u64 = 0x3_0000;
            let prog: [u32; 2] = [0xd280_0540, 0xd65f_03c0]; // MOVZ X0,#42; RET
            let bytes: Vec<u8> = prog.iter().flat_map(|w| w.to_le_bytes()).collect();
            let mut mem = GuestMemory::new();
            mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
                .unwrap();
            let mut cpu = CpuState::default();
            cpu.set_pc(CODE).unwrap();
            cpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);

            let mut engine = DbtEngine::new();
            assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 42);
            assert_eq!(engine.cached_block_count(), 1);
            engine.waiting.insert(CODE + 0x100, vec![(0, 0)]);
            let chained_before = engine.chained_links;

            assert!(!engine.patch_links(usize::MAX, &[(0, 0)]));
            assert_eq!(engine.cached_block_count(), 0);
            assert!(engine.waiting.is_empty());
            assert_eq!(engine.chained_links, chained_before);

            cpu.set_pc(CODE).unwrap();
            assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 42);
            assert_eq!(engine.cached_block_count(), 1);
            engine.waiting.insert(CODE + 0x100, vec![(0, 0)]);
            let chained_before = engine.chained_links;

            // Force patch_slab failure on live RX slab 0 (out-of-range span, rejected before patch).
            assert!(!engine.patch_links(0, &[(SLAB_BYTES, 0)]));
            assert_eq!(engine.cached_block_count(), 0);
            assert!(engine.waiting.is_empty());
            assert_eq!(engine.chained_links, chained_before);

            cpu.set_pc(CODE).unwrap();
            assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 42);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_gen_invalidates_same_pc_after_unmap_and_remap() {
        use crate::guest_mem::Perms;
        const CODE: u64 = 0x1_0000;
        const EXIT: u64 = 0x3_0000;
        let prog_a: [u32; 2] = [0xd280_0160, 0xd65f_03c0]; // MOVZ X0,#11; RET
        let prog_b: [u32; 2] = [0xd280_09a0, 0xd65f_03c0]; // MOVZ X0,#77; RET
        let to_bytes = |w: &[u32]| w.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let mut mem = GuestMemory::new();
        mem.map(CODE, 8, Perms::READ_EXECUTE, &to_bytes(&prog_a))
            .unwrap();
        let mut cpu = CpuState::default();
        cpu.set_pc(CODE).unwrap();
        cpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);

        let mut engine = DbtEngine::new();
        assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 11);

        let gen_before = mem.code_generation();
        mem.unmap_exact(CODE, 8).unwrap();
        mem.map(CODE, 8, Perms::READ_EXECUTE, &to_bytes(&prog_b))
            .unwrap();
        assert_ne!(mem.code_generation(), gen_before);
        cpu.set_pc(CODE).unwrap();
        assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 77);
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    #[test]
    fn arena_limit_and_max_blocks_reset_recover_cleanly() {
        use crate::guest_mem::Perms;
        const CODE: u64 = 0x1_0000;
        const EXIT: u64 = 0x3_0000;
        // 16 chained blocks: each sets X0 = idx + 1 and branches to next block; last returns.
        let mut words = Vec::new();
        for i in 0..16u32 {
            words.push(0xd280_0000 | ((i + 1) << 5)); // MOVZ X0, #(i+1)
            if i + 1 < 16 {
                words.push(0x1400_0001); // B +4 (next block)
            } else {
                words.push(0xd65f_03c0); // RET
            }
        }
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut mem = GuestMemory::new();
        mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
            .unwrap();

        // Force frequent max_blocks resets (max_blocks = 3) while blocks chain.
        let mut engine = win64::DbtEngine::with_limits(3, 256 * 1024);
        let mut cpu = CpuState::default();
        cpu.set_pc(CODE).unwrap();
        cpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let rep = engine.run(&mut cpu, &mut mem, EXIT, 100).unwrap();
        assert_eq!((rep.instructions, rep.x0), (32, 16));
        assert!(engine.cached_block_count() <= 3);

        // Force RxArena limit (1 slab = 256 KiB) with > 256 KiB of memory-op blocks.
        let mut big = Vec::new();
        let blocks = 200usize;
        for i in 0..blocks {
            big.extend(std::iter::repeat_n(0xf940_03e0u32, 16)); // LDR X0, [SP, #0]
            big.push(0xd280_0000u32 | (((i as u32 + 1) & 0xffff) << 5)); // MOVZ X0, #(i+1)
            if i + 1 < blocks {
                big.push(0x1400_0001u32); // B +4
            } else {
                big.push(0xd65f_03c0u32); // RET
            }
        }
        let big_bytes: Vec<u8> = big.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut bmem = GuestMemory::new();
        bmem.map(CODE, big_bytes.len(), Perms::READ_EXECUTE, &big_bytes)
            .unwrap();
        bmem.map(0x2_0000, 64, Perms::READ_WRITE, &[0u8; 64])
            .unwrap();
        let mut bcpu = CpuState::default();
        bcpu.set_pc(CODE).unwrap();
        bcpu.write(
            reg(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            0x2_0000,
        );
        bcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut tight = win64::DbtEngine::with_limits(4096, 256 * 1024);
        let r1 = tight.run(&mut bcpu, &mut bmem, EXIT, 10_000).unwrap();
        assert_eq!(r1.x0, blocks as u64);
        assert!(r1.native_entries > 0);
        assert!(tight.arena_bytes() <= 256 * 1024);
        assert!(
            tight.cached_block_count() < blocks,
            "expected RxArena reset"
        );
    }

    fn enc_stp_ldp(w64: bool, mode: u32, load: bool, imm7: i32, rt2: u32, rn: u32, rt: u32) -> u32 {
        let opc = if w64 { 0b10 } else { 0b00 };
        (opc << 30)
            | (0b1010 << 26)
            | (mode << 23)
            | (u32::from(load) << 22)
            | (((imm7 as u32) & 0x7f) << 15)
            | (rt2 << 10)
            | (rn << 5)
            | rt
    }

    fn enc_madd_sub(w64: bool, sub: bool, rm: u32, ra: u32, rn: u32, rd: u32) -> u32 {
        (u32::from(w64) << 31)
            | 0x1b00_0000
            | (rm << 16)
            | (u32::from(sub) << 15)
            | (ra << 10)
            | (rn << 5)
            | rd
    }

    fn enc_ldrh_strh(load: bool, rt: u32, rn: u32, imm12: u32) -> u32 {
        0x7900_0000 | (u32::from(load) << 22) | (imm12 << 10) | (rn << 5) | rt
    }

    fn enc_ldrsw(rt: u32, rn: u32, imm12: u32) -> u32 {
        0xb980_0000 | (imm12 << 10) | (rn << 5) | rt
    }

    fn enc_movz_w(w64: bool, rd: u32, imm16: u16, hw: u32) -> u32 {
        (u32::from(w64) << 31) | 0x5280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
    }

    fn setup_prog(words: &[u32], data: &[u8]) -> (CpuState, GuestMemory) {
        use crate::guest_mem::Perms;
        const CODE: u64 = 0x1_0000;
        const DATA: u64 = 0x2_0000;
        const EXIT: u64 = 0x3_0000;
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut mem = GuestMemory::new();
        mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
            .unwrap();
        mem.map(DATA, data.len().max(128), Perms::READ_WRITE, data)
            .unwrap();
        let mut cpu = CpuState::default();
        cpu.set_pc(CODE).unwrap();
        cpu.write(
            reg(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            DATA + 64,
        );
        cpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        (cpu, mem)
    }

    fn check_budgets_with_data(name: &str, words: &[u32], data: &[u8], expected_steps: u64) {
        const DATA: u64 = 0x2_0000;
        const EXIT: u64 = 0x3_0000;
        let mut engine = DbtEngine::new();
        let data_len = data.len().max(128);
        for budget in 0..=expected_steps + 1 {
            let (mut rcpu, mut rmem) = setup_prog(words, data);
            let (mut dcpu, mut dmem) = setup_prog(words, data);
            let ref_res = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, budget);
            let dbt_res = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
            assert_eq!(
                dbt_res.map(|r| (r.instructions, r.x0)),
                ref_res.map(|r| (r.instructions, r.x0)),
                "{name} budget={budget}"
            );
            assert_eq!(dcpu, rcpu, "{name} cpu mismatch at budget={budget}");
            let mut rbuf = vec![0u8; data_len];
            let mut dbuf = vec![0u8; data_len];
            rmem.read(DATA, &mut rbuf).unwrap();
            dmem.read(DATA, &mut dbuf).unwrap();
            assert_eq!(dbuf, rbuf, "{name} ram mismatch at budget={budget}");
        }
    }

    #[test]
    fn decode_stp_ldp_rejects_invalid_opc_and_aliasing() {
        // opc=01 (LDPSW) and opc=11 must be Unsupported.
        let ldpsw = (0b01 << 30) | (0b1010 << 26) | (0b010 << 23) | (1 << 22) | 1;
        let opc11 = (0b11 << 30) | (0b1010 << 26) | (0b010 << 23) | 1;
        assert_eq!(decode_dbt(ldpsw), Err(DecodeError::Unsupported(ldpsw)));
        assert_eq!(decode_dbt(opc11), Err(DecodeError::Unsupported(opc11)));
        // mode=000 (STNP/LDNP) must be Unsupported.
        let stnp = enc_stp_ldp(true, 0b000, false, 0, 1, 31, 0);
        assert_eq!(decode_dbt(stnp), Err(DecodeError::Unsupported(stnp)));
        // LDP with Rt == Rt2 must be Unsupported.
        let ldp_same = enc_stp_ldp(true, 0b010, true, 0, 5, 31, 5);
        assert_eq!(
            decode_dbt(ldp_same),
            Err(DecodeError::Unsupported(ldp_same))
        );
        let ldp_xzr_same = enc_stp_ldp(true, 0b010, true, 0, 31, 31, 31);
        assert_eq!(
            decode_dbt(ldp_xzr_same),
            Err(DecodeError::Unsupported(ldp_xzr_same))
        );
        // Writeback aliasing when rn != 31 must be Unsupported.
        let ldp_wb_alias = enc_stp_ldp(true, 0b011, true, 2, 1, 0, 0);
        assert_eq!(
            decode_dbt(ldp_wb_alias),
            Err(DecodeError::Unsupported(ldp_wb_alias))
        );
        let stp_wb_alias = enc_stp_ldp(false, 0b001, false, 2, 3, 3, 1);
        assert_eq!(
            decode_dbt(stp_wb_alias),
            Err(DecodeError::Unsupported(stp_wb_alias))
        );
        // Valid: STP XZR, X0, [SP, #-16]! (rt=31, rn=31) and LDP X0, X1, [X0, #16] (signed-offset).
        assert!(decode_dbt(enc_stp_ldp(true, 0b011, false, -2, 0, 31, 31)).is_ok());
        assert!(decode_dbt(enc_stp_ldp(true, 0b010, true, 2, 1, 0, 0)).is_ok());
    }

    #[test]
    fn stp_ldp_all_modes_xzr_aliasing_and_fault_atomicity_match_ref() {
        use crate::guest_mem::Perms;
        const CODE: u64 = 0x1_0000;
        const DATA: u64 = 0x2_0000;
        const EXIT: u64 = 0x3_0000;
        const RET: u32 = 0xd65f_03c0;

        let words = [
            enc_movz_w(true, 0, 0x1111, 0),
            enc_movz_w(true, 1, 0x2222, 0),
            enc_movz_w(true, 2, 0x3333, 0),
            // Pre-index X64: STP XZR, X0, [SP, #-16]!
            enc_stp_ldp(true, 0b011, false, -2, 0, 31, 31),
            // Pre-index W32: STP W1, W2, [SP, #-8]!
            enc_stp_ldp(false, 0b011, false, -2, 2, 31, 1),
            // Signed-offset X64: STP X0, X1, [SP, #24]
            enc_stp_ldp(true, 0b010, false, 3, 1, 31, 0),
            // Post-index W32: LDP W3, W4, [SP], #8
            enc_stp_ldp(false, 0b001, true, 2, 4, 31, 3),
            // Post-index X64: LDP X5, XZR, [SP], #16
            enc_stp_ldp(true, 0b001, true, 2, 31, 31, 5),
            // Signed-offset X64 aliasing base: X6 = SP; store pair at [X6, #16], then LDP X6, X7, [X6, #16]
            enc_stp_ldp(true, 0b010, false, 2, 2, 31, 1),
            0x9100_03e6,                                // ADD X6, SP, #0
            enc_stp_ldp(true, 0b010, true, 2, 7, 6, 6), // LDP X6, X7, [X6, #16]
            0x8b07_00c0,                                // ADD X0, X6, X7
            0x8b03_0000,                                // ADD X0, X0, X3
            0x8b04_0000,                                // ADD X0, X0, X4
            0x8b05_0000,                                // ADD X0, X0, X5
            RET,
        ];
        let data = [0xaa_u8; 128];
        check_budgets_with_data("stp_ldp_modes", &words, &data, words.len() as u64);

        // Fault atomicity: 16-byte STP where first 8 bytes are RW and second 8 bytes are unmapped.
        // Neither memory nor SP (writeback) may be modified on fault.
        let mut engine = DbtEngine::new();
        let fault_stp = [
            enc_movz_w(true, 0, 0x5555, 0),
            enc_movz_w(true, 1, 0x6666, 0),
            enc_stp_ldp(true, 0b011, false, -2, 1, 31, 0), // STP X0, X1, [SP, #-16]!
            RET,
        ];
        let fbytes: Vec<u8> = fault_stp.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut rmem = GuestMemory::new();
        rmem.map(CODE, fbytes.len(), Perms::READ_EXECUTE, &fbytes)
            .unwrap();
        rmem.map(DATA, 8, Perms::READ_WRITE, &[0x77; 8]).unwrap();
        let mut dmem = GuestMemory::new();
        dmem.map(CODE, fbytes.len(), Perms::READ_EXECUTE, &fbytes)
            .unwrap();
        dmem.map(DATA, 8, Perms::READ_WRITE, &[0x77; 8]).unwrap();

        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(
            reg(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            DATA + 16,
        );
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();

        let rerr = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err();
        let derr = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err();
        assert_eq!(derr, rerr);
        assert_eq!(dcpu, rcpu);
        assert_eq!(dmem.read_u64(DATA).unwrap(), 0x7777_7777_7777_7777);

        // Fault atomicity on LDP when second slot is unmapped: Rt/Rt2/SP remain unchanged.
        let fault_ldp = [
            enc_movz_w(true, 0, 0x1234, 0),
            enc_movz_w(true, 1, 0x4321, 0),
            enc_stp_ldp(true, 0b001, true, 2, 1, 31, 0), // LDP X0, X1, [SP], #16
            RET,
        ];
        let lbytes: Vec<u8> = fault_ldp.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut rmem = GuestMemory::new();
        rmem.map(CODE, lbytes.len(), Perms::READ_EXECUTE, &lbytes)
            .unwrap();
        rmem.map(DATA, 8, Perms::READ_WRITE, &[0x99; 8]).unwrap();
        let mut dmem = GuestMemory::new();
        dmem.map(CODE, lbytes.len(), Perms::READ_EXECUTE, &lbytes)
            .unwrap();
        dmem.map(DATA, 8, Perms::READ_WRITE, &[0x99; 8]).unwrap();
        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(reg(31, Reg31Role::StackPointer).unwrap(), Width::X64, DATA);
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        assert_eq!(
            engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err(),
            run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err()
        );
        assert_eq!(dcpu, rcpu);
        assert_eq!(
            dcpu.read(reg(0, Reg31Role::Zero).unwrap(), Width::X64),
            0x1234
        );

        // Post-index writeback underflow (base=8, offset=-16) must fault with AddressOverflow
        // without mutating Rt/Rt2/Rn even if [8, 24) is mapped RW!
        let wb_ovf = [
            enc_movz_w(true, 2, 8, 0),
            enc_stp_ldp(true, 0b001, true, -2, 1, 2, 0), // LDP X0, X1, [X2], #-16
            RET,
        ];
        let wbytes: Vec<u8> = wb_ovf.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut rmem = GuestMemory::new();
        rmem.map(CODE, wbytes.len(), Perms::READ_EXECUTE, &wbytes)
            .unwrap();
        rmem.map(8, 16, Perms::READ_WRITE, &[0x11; 16]).unwrap();
        let mut dmem = GuestMemory::new();
        dmem.map(CODE, wbytes.len(), Perms::READ_EXECUTE, &wbytes)
            .unwrap();
        dmem.map(8, 16, Perms::READ_WRITE, &[0x11; 16]).unwrap();
        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        let rerr = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err();
        let derr = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err();
        assert_eq!(derr, rerr);
        assert!(matches!(
            derr,
            MachineError::Memory {
                error: MemError::AddressOverflow,
                ..
            }
        ));
        assert_eq!(dcpu, rcpu);

        // Cross-region 16-byte STP + LDP straddling two adjacent RW mappings (slow pair helpers).
        let cross_pair = [
            enc_movz_w(true, 0, 0x1122, 0),
            enc_movz_w(true, 1, 0x3344, 0),
            enc_stp_ldp(true, 0b010, false, 0, 1, 31, 0), // STP X0, X1, [SP]
            enc_stp_ldp(true, 0b010, true, 0, 3, 31, 2),  // LDP X2, X3, [SP]
            0x8b03_0040,                                  // ADD X0, X2, X3
            RET,
        ];
        let cbytes: Vec<u8> = cross_pair.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut rmem = GuestMemory::new();
        let mut dmem = GuestMemory::new();
        for m in [&mut rmem, &mut dmem] {
            m.map(CODE, cbytes.len(), Perms::READ_EXECUTE, &cbytes)
                .unwrap();
            m.map(0x4_0000, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
            m.map(0x4_0008, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
        }
        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(
            reg(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            0x4_0000,
        );
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap();
        let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap();
        assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
        assert_eq!(d.x0, 0x4466);
        assert_eq!(dcpu, rcpu);
    }

    #[test]
    fn mul_madd_msub_and_ldrh_strh_ldrsw_match_ref() {
        const RET: u32 = 0xd65f_03c0;
        let words = [
            // Setup 64-bit & 32-bit operands
            enc_movz_w(true, 1, 7, 0),
            enc_movz_w(true, 2, 9, 0),
            enc_movz_w(true, 3, 100, 0),
            // X4 = MADD(X1, X2, X3) = 100 + 63 = 163
            enc_madd_sub(true, false, 2, 3, 1, 4),
            // X5 = MSUB(X1, X2, X3) = 100 - 63 = 37
            enc_madd_sub(true, true, 2, 3, 1, 5),
            // X6 = MUL(X4, X5) = 163 * 37 = 6031 (Ra=31)
            enc_madd_sub(true, false, 5, 31, 4, 6),
            // W7 = 0xffff_ffff -> MNEG W7, W1, W2 (Ra=31, sub=true) -> zero-extended 32-bit!
            enc_movz_w(true, 7, 0xbeef, 1),
            enc_madd_sub(false, true, 2, 31, 1, 7),
            // W8 = MADD(W1, W2, W7) (wrapping 32-bit, zero-extended)
            enc_madd_sub(false, false, 2, 7, 1, 8),
            // W9 = MSUB(W1, W2, W8) with aliasing rd==rn
            enc_movz_w(true, 9, 500, 0),
            enc_madd_sub(false, true, 1, 9, 9, 9),
            // STRH / LDRH / LDRSW
            enc_movz_w(true, 10, 0xabcd, 0),
            enc_ldrh_strh(false, 10, 31, 3), // STRH W10, [SP, #6]
            enc_movz_w(true, 11, 0xffff, 1), // upper bits should be cleared by LDRH
            enc_ldrh_strh(true, 11, 31, 3),  // LDRH W11, [SP, #6]
            // Store negative 32-bit value 0x8001_0002 at [SP, #8] using STR W12, then LDRSW X12, [SP, #8]
            0x52a0_002c, // MOVZ W12, #1, LSL #16 -> 0x0001_0000
            enc_movz_w(false, 12, 0x8001, 1),
            0x7280_004c,          // MOVK W12, #2
            0xb900_0bec,          // STR W12, [SP, #8]
            enc_ldrsw(12, 31, 2), // LDRSW X12, [SP, #8] -> 0xffff_ffff_8001_0002
            // Combine all outputs into X0
            0x8b06_0080, // ADD X0, X4, X6
            0x8b07_0000, // ADD X0, X0, X7
            0x8b08_0000, // ADD X0, X0, X8
            0x8b09_0000, // ADD X0, X0, X9
            0x8b0b_0000, // ADD X0, X0, X11
            0x8b0c_0000, // ADD X0, X0, X12
            RET,
        ];
        check_budgets_with_data("mul_half_ldrsw", &words, &[0u8; 128], words.len() as u64);

        // Slow-path LDRSW & LDRH from Perms::READ region (misses RW TLB, tests sign_extend on slow path).
        use crate::guest_mem::Perms;
        const CODE: u64 = 0x1_0000;
        const RO: u64 = 0x4_0000;
        const EXIT: u64 = 0x3_0000;
        let ro_words = [
            enc_movz_w(true, 1, (RO >> 16) as u16, 1),
            enc_ldrsw(0, 1, 0), // LDRSW X0, [X1] -> -2 (0xffff_ffff_ffff_fffe)
            enc_ldrh_strh(true, 2, 1, 2), // LDRH W2, [X1, #4] -> 0xBEEF
            0x8b02_0000,        // ADD X0, X0, X2 -> 0xBEED
            RET,
        ];
        let ro_bytes: Vec<u8> = ro_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut ro_data = Vec::new();
        ro_data.extend_from_slice(&(-2i32).to_le_bytes());
        ro_data.extend_from_slice(&0xBEEFu16.to_le_bytes());
        let mut rmem = GuestMemory::new();
        let mut dmem = GuestMemory::new();
        for m in [&mut rmem, &mut dmem] {
            m.map(CODE, ro_bytes.len(), Perms::READ_EXECUTE, &ro_bytes)
                .unwrap();
            m.map(RO, ro_data.len(), Perms::READ, &ro_data).unwrap();
        }
        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        let mut engine = DbtEngine::new();
        let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap();
        let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap();
        assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
        assert_eq!(d.x0, 0xBEED);
        assert_eq!(dcpu, rcpu);
    }

    #[test]
    fn run_with_traps_handles_brk_and_preserves_run_rejection() {
        use crate::guest_mem::Perms;
        const CODE: u64 = 0x1_0000;
        const EXIT: u64 = 0x3_0000;
        const RET: u32 = 0xd65f_03c0;
        let brk = 0xd420_0000u32 | (0x1234 << 5); // BRK #0x1234

        // decode_dbt and step_dbt MUST continue rejecting BRK #imm16.
        assert_eq!(decode_dbt(brk), Err(DecodeError::Unsupported(brk)));

        let words = [
            enc_movz_w(true, 0, 41, 0),
            0x9100_0400, // ADD X0, X0, #1 -> 42
            brk,         // PC = CODE + 8
            0x9100_1c00, // ADD X0, X0, #7 -> 49 (after resuming past BRK)
            RET,
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut mem = GuestMemory::new();
        mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
            .unwrap();

        // budget=0 -> BudgetExhausted
        let mut engine = DbtEngine::new();
        let mut cpu = CpuState::default();
        cpu.set_pc(CODE).unwrap();
        cpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        assert_eq!(
            engine.run_with_traps(&mut cpu, &mut mem, EXIT, 0),
            Err(MachineError::BudgetExhausted {
                retired: 0,
                pc: CODE
            })
        );

        // budget=2 -> stops before BRK at CODE+8
        assert_eq!(
            engine.run_with_traps(&mut cpu, &mut mem, EXIT, 2),
            Err(MachineError::BudgetExhausted {
                retired: 2,
                pc: CODE + 8
            })
        );
        assert_eq!(cpu.read(reg(0, Reg31Role::Zero).unwrap(), Width::X64), 42);

        // budget=1 at BRK -> Trap costing 1 fuel unit, PC stays at BRK address
        let stop = engine.run_with_traps(&mut cpu, &mut mem, EXIT, 1).unwrap();
        assert!(matches!(
            stop,
            DbtStop::Trap {
                imm: 0x1234,
                pc,
                report,
            } if pc == CODE + 8 && report.instructions == 1 && report.x0 == 42
        ));
        assert_eq!(cpu.pc(), CODE + 8);

        // Full run from CODE with fresh engine: hits Trap at CODE+8 costing 3 fuel units
        let mut cpu2 = CpuState::default();
        cpu2.set_pc(CODE).unwrap();
        cpu2.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let stop2 = engine
            .run_with_traps(&mut cpu2, &mut mem, EXIT, 20)
            .unwrap();
        assert!(matches!(
            stop2,
            DbtStop::Trap {
                imm: 0x1234,
                pc,
                report,
            } if pc == CODE + 8 && report.instructions == 3 && report.x0 == 42
        ));
        assert_eq!(cpu2.pc(), CODE + 8);

        // Resume past BRK -> returns 49
        cpu2.advance_pc(4).unwrap();
        let stop3 = engine
            .run_with_traps(&mut cpu2, &mut mem, EXIT, 20)
            .unwrap();
        assert!(matches!(
            stop3,
            DbtStop::Returned(report) if report.instructions == 2 && report.x0 == 49
        ));

        // Even with the EXIT_TRAP block cached in `engine`, `DbtEngine::run` must still fail
        // with DecodeError::Unsupported at CODE + 8 (matching `run_dbt_ref`).
        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        let mut rmem = GuestMemory::new();
        rmem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
            .unwrap();
        assert_eq!(
            engine.run(&mut dcpu, &mut mem, EXIT, 20).unwrap_err(),
            run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 20).unwrap_err()
        );
        assert_eq!(dcpu, rcpu);

        // Cross-region 16-byte STP + LDP straddling two adjacent RW mappings (slow pair helpers).
        let cross_pair = [
            enc_movz_w(true, 0, 0x1122, 0),
            enc_movz_w(true, 1, 0x3344, 0),
            enc_stp_ldp(true, 0b010, false, 0, 1, 31, 0), // STP X0, X1, [SP]
            enc_stp_ldp(true, 0b010, true, 0, 3, 31, 2),  // LDP X2, X3, [SP]
            0x8b03_0040,                                  // ADD X0, X2, X3
            RET,
        ];
        let cbytes: Vec<u8> = cross_pair.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut rmem = GuestMemory::new();
        let mut dmem = GuestMemory::new();
        for m in [&mut rmem, &mut dmem] {
            m.map(CODE, cbytes.len(), Perms::READ_EXECUTE, &cbytes)
                .unwrap();
            m.map(0x4_0000, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
            m.map(0x4_0008, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
        }
        let mut rcpu = CpuState::default();
        rcpu.set_pc(CODE).unwrap();
        rcpu.write(
            reg(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            0x4_0000,
        );
        rcpu.write(reg(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap();
        let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap();
        assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
        assert_eq!(d.x0, 0x4466);
        assert_eq!(dcpu, rcpu);
    }
}
