//! Stage 2B differential tests for extended AArch64 integer/bitfield/cond-select/div/branch ops.
//! Compares native x86-64 `DbtEngine` execution against the reference `run_dbt_ref` interpreter
//! across registers, NZCV flags, PC, guest memory, and exact per-instruction fuel budgets.

use a64_runtime::{
    guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width},
    guest_dbt::{
        BitOp, CondSelectOp, DbtEngine, DbtOp, FpArithOp, FpCvtKind, FpRegs, FpUnaryOp,
        IndexExtend, LogicOp, PairMode, ShiftKind, VecCmpOp, VecElemSize, VecLogicOp, VecPermuteOp,
        VecPostIndex, VecReduceOp, VecRegs, VecShiftOp, decode_dbt, decode_dbt_ext, run_dbt_ref,
        run_dbt_ref_with_fp, run_dbt_ref_with_vec, run_dbt_ref_with_vec_ext,
    },
    guest_decode::{DecodeError, Instruction as BaseIns},
    guest_machine::MachineError,
    guest_mem::{GuestMemory, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const RET: u32 = 0xd65f_03c0;

fn enc_movz(w64: bool, rd: u32, imm16: u16, hw: u32) -> u32 {
    (u32::from(w64) << 31) | 0x5280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
}
fn enc_movk(w64: bool, rd: u32, imm16: u16, hw: u32) -> u32 {
    (u32::from(w64) << 31) | 0x7280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
}
fn enc_addsub_imm(w64: bool, sub: bool, s: bool, rd: u32, rn: u32, imm12: u32, sh: bool) -> u32 {
    (u32::from(w64) << 31)
        | (u32::from(sub) << 30)
        | (u32::from(s) << 29)
        | 0x1100_0000
        | (u32::from(sh) << 22)
        | (imm12 << 10)
        | (rn << 5)
        | rd
}
fn enc_add_reg(w64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    (u32::from(w64) << 31) | 0x0b00_0000 | (rm << 16) | (rn << 5) | rd
}
fn enc_eor_reg(w64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    (u32::from(w64) << 31) | 0x4a00_0000 | (rm << 16) | (rn << 5) | rd
}
fn enc_ldrb_uimm(rt: u32, rn: u32, imm12: u32) -> u32 {
    0x3940_0000 | (imm12 << 10) | (rn << 5) | rt
}
fn enc_str_uimm(w64: bool, rt: u32, rn: u32, imm12: u32) -> u32 {
    0xb900_0000 | (u32::from(w64) << 30) | (imm12 << 10) | (rn << 5) | rt
}
fn enc_div(w64: bool, signed: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    (u32::from(w64) << 31) | 0x1ac0_0800 | (rm << 16) | (u32::from(signed) << 10) | (rn << 5) | rd
}
fn enc_adr(rd: u32, byte_offset: i32) -> u32 {
    let imm = (byte_offset as u32) & 0x1f_ffff;
    let immlo = imm & 3;
    let immhi = (imm >> 2) & 0x7ffff;
    0x1000_0000 | (immlo << 29) | (immhi << 5) | rd
}
fn enc_adrp(rd: u32, pages: i32) -> u32 {
    let imm = (pages as u32) & 0x1f_ffff;
    let immlo = imm & 3;
    let immhi = (imm >> 2) & 0x7ffff;
    0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
}
fn enc_bfm(w64: bool, opc: u32, n: bool, immr: u32, imms: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(w64) << 31)
        | (opc << 29)
        | 0x1300_0000
        | (u32::from(n) << 22)
        | (immr << 16)
        | (imms << 10)
        | (rn << 5)
        | rd
}
fn enc_ubfm(w64: bool, rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    enc_bfm(w64, 0b10, w64, immr, imms, rn, rd)
}
fn enc_sbfm(w64: bool, rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    enc_bfm(w64, 0b00, w64, immr, imms, rn, rd)
}
fn enc_csel_family(w64: bool, op: bool, o2: bool, cond: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    (u32::from(w64) << 31)
        | (u32::from(op) << 30)
        | 0x1a80_0000
        | (rm << 16)
        | ((cond & 0xf) << 12)
        | (u32::from(o2) << 10)
        | (rn << 5)
        | rd
}
fn enc_tbz(nonzero: bool, rt: u32, bit: u32, words: i32) -> u32 {
    let b5 = (bit >> 5) & 1;
    let b40 = bit & 0x1f;
    (b5 << 31)
        | 0x3600_0000
        | (u32::from(nonzero) << 24)
        | (b40 << 19)
        | (((words as u32) & 0x3fff) << 5)
        | rt
}
fn enc_shift_var(w64: bool, op2: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    (u32::from(w64) << 31) | 0x1ac0_2000 | (rm << 16) | ((op2 & 3) << 10) | (rn << 5) | rd
}
fn enc_extr(w64: bool, rd: u32, rn: u32, rm: u32, lsb: u32) -> u32 {
    (u32::from(w64) << 31)
        | 0x1380_0000
        | (u32::from(w64) << 22)
        | (rm << 16)
        | ((lsb & 0x3f) << 10)
        | (rn << 5)
        | rd
}
fn enc_bit_unary(w64: bool, opc: u32, rd: u32, rn: u32) -> u32 {
    (u32::from(w64) << 31) | 0x5ac0_0000 | ((opc & 0x3f) << 10) | (rn << 5) | rd
}
fn enc_ccmp(
    w64: bool,
    sub: bool,
    is_imm: bool,
    cond: u32,
    nzcv: u32,
    rn: u32,
    rm_or_imm: u32,
) -> u32 {
    (u32::from(w64) << 31)
        | (u32::from(sub) << 30)
        | 0x3a40_0000
        | ((rm_or_imm & 31) << 16)
        | ((cond & 0xf) << 12)
        | (u32::from(is_imm) << 11)
        | (rn << 5)
        | (nzcv & 0xf)
}
fn enc_ldst_unscaled(size_code: u32, opc: u32, imm9: i32, rn: u32, rt: u32) -> u32 {
    ((size_code & 3) << 30)
        | 0x3800_0000
        | ((opc & 3) << 22)
        | (((imm9 as u32) & 0x1ff) << 12)
        | (rn << 5)
        | rt
}
fn enc_ldxr(size_code: u32, rt: u32, rn: u32) -> u32 {
    ((size_code & 3) << 30) | 0x085f_7c00 | (rn << 5) | rt
}
fn enc_stxr(size_code: u32, rs: u32, rt: u32, rn: u32) -> u32 {
    ((size_code & 3) << 30) | 0x0800_7c00 | (rs << 16) | (rn << 5) | rt
}
fn enc_barrier(crm: u32, op2: u32) -> u32 {
    0xd503_301f | ((crm & 0xf) << 8) | ((op2 & 7) << 5)
}
fn enc_ldrs_uimm(half: bool, dst32: bool, imm12: u32, rn: u32, rt: u32) -> u32 {
    0x3980_0000
        | (u32::from(half) << 30)
        | (u32::from(dst32) << 22)
        | ((imm12 & 0xfff) << 10)
        | (rn << 5)
        | rt
}
fn enc_ldst_reg_off(
    size_code: u32,
    opc: u32,
    rm: u32,
    option: u32,
    shift_bit: bool,
    rn: u32,
    rt: u32,
) -> u32 {
    ((size_code & 3) << 30)
        | 0x3820_0800
        | ((opc & 3) << 22)
        | (rm << 16)
        | ((option & 7) << 13)
        | (u32::from(shift_bit) << 12)
        | (rn << 5)
        | rt
}
fn enc_ldaxr(size_code: u32, rt: u32, rn: u32) -> u32 {
    enc_ldxr(size_code, rt, rn) | (1 << 15)
}
fn enc_stlxr(size_code: u32, rs: u32, rt: u32, rn: u32) -> u32 {
    enc_stxr(size_code, rs, rt, rn) | (1 << 15)
}
fn enc_ldar_stlr(size_code: u32, load: bool, rt: u32, rn: u32) -> u32 {
    ((size_code & 3) << 30) | 0x089f_fc00 | (u32::from(load) << 22) | (rn << 5) | rt
}
fn enc_madd_long(unsigned: bool, sub: bool, rm: u32, ra: u32, rn: u32, rd: u32) -> u32 {
    0x9b20_0000
        | (u32::from(unsigned) << 23)
        | (rm << 16)
        | (u32::from(sub) << 15)
        | (ra << 10)
        | (rn << 5)
        | rd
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
fn enc_fmov_reg(double: bool, rd: u32, rn: u32) -> u32 {
    0x1e20_4000 | (u32::from(double) << 22) | (rn << 5) | rd
}
fn enc_fmov_imm(double: bool, rd: u32, imm8: u8) -> u32 {
    0x1e20_1000 | (u32::from(double) << 22) | (u32::from(imm8) << 13) | rd
}
fn enc_fmov_gpr(double: bool, to_gpr: bool, rd: u32, rn: u32) -> u32 {
    (u32::from(double) << 31)
        | 0x1e26_0000
        | (u32::from(double) << 22)
        | (u32::from(!to_gpr) << 16)
        | (rn << 5)
        | rd
}
fn enc_fp_arith(double: bool, opc: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    0x1e20_0800 | (u32::from(double) << 22) | (rm << 16) | ((opc & 0xf) << 12) | (rn << 5) | rd
}
fn enc_fcmp(double: bool, rn: u32, rm: u32, zero: bool) -> u32 {
    0x1e20_2000 | (u32::from(double) << 22) | (rm << 16) | (rn << 5) | (u32::from(zero) << 3)
}
fn enc_fp_cvt(int_w64: bool, double: bool, rmode: u32, opcode: u32, rd: u32, rn: u32) -> u32 {
    (u32::from(int_w64) << 31)
        | 0x1e20_0000
        | (u32::from(double) << 22)
        | ((rmode & 3) << 19)
        | ((opcode & 7) << 16)
        | (rn << 5)
        | rd
}
fn enc_fp_ldst_uimm(double: bool, load: bool, imm12: u32, rn: u32, rt: u32) -> u32 {
    0xbd00_0000
        | (u32::from(double) << 30)
        | (u32::from(load) << 22)
        | ((imm12 & 0xfff) << 10)
        | (rn << 5)
        | rt
}
fn enc_fp_unary(double: bool, opcode: u32, rd: u32, rn: u32) -> u32 {
    0x1e20_4000 | (u32::from(double) << 22) | ((opcode & 0x3f) << 15) | (rn << 5) | rd
}
fn enc_fcsel(double: bool, cond: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    0x1e20_0c00 | (u32::from(double) << 22) | (rm << 16) | ((cond & 0xf) << 12) | (rn << 5) | rd
}
fn enc_fp_fma(double: bool, o1: bool, o0: bool, rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
    0x1f00_0000
        | (u32::from(double) << 22)
        | (u32::from(o1) << 21)
        | (rm << 16)
        | (u32::from(o0) << 15)
        | (ra << 10)
        | (rn << 5)
        | rd
}
fn enc_vec_ldst_q(load: bool, imm12: u32, rn: u32, rt: u32) -> u32 {
    0x3d80_0000 | (u32::from(load) << 22) | ((imm12 & 0xfff) << 10) | (rn << 5) | rt
}
fn enc_vec_movi(q: bool, op: bool, cmode: u32, imm8: u8, rd: u32) -> u32 {
    let abc = u32::from((imm8 >> 5) & 7);
    let defgh = u32::from(imm8 & 0x1f);
    0x0f00_0400
        | (u32::from(q) << 30)
        | (u32::from(op) << 29)
        | (abc << 16)
        | ((cmode & 0xf) << 12)
        | (defgh << 5)
        | rd
}
fn enc_vec_dup_gpr(q: bool, imm5: u32, rd: u32, rn: u32) -> u32 {
    0x0e00_0c00 | (u32::from(q) << 30) | ((imm5 & 0x1f) << 16) | (rn << 5) | rd
}
fn enc_vec_logic(q: bool, u: bool, size: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    0x0e20_1c00
        | (u32::from(q) << 30)
        | (u32::from(u) << 29)
        | ((size & 3) << 22)
        | (rm << 16)
        | (rn << 5)
        | rd
}
fn enc_vec_int_addsub(q: bool, sub: bool, size: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    0x0e20_8400
        | (u32::from(q) << 30)
        | (u32::from(sub) << 29)
        | ((size & 3) << 22)
        | (rm << 16)
        | (rn << 5)
        | rd
}
fn enc_vec_fp_addsub(q: bool, sub: bool, double: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    0x0e20_d400
        | (u32::from(q) << 30)
        | (u32::from(sub) << 23)
        | (u32::from(double) << 22)
        | (rm << 16)
        | (rn << 5)
        | rd
}
fn enc_vec_fp_mul(q: bool, double: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    0x2e20_dc00 | (u32::from(q) << 30) | (u32::from(double) << 22) | (rm << 16) | (rn << 5) | rd
}
fn enc_vec_ldst_unscaled_q(load: bool, imm9: i32, rn: u32, rt: u32) -> u32 {
    0x3c80_0000 | (u32::from(load) << 22) | (((imm9 as u32) & 0x1ff) << 12) | (rn << 5) | rt
}
fn enc_vec_ext(q: bool, index: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    0x2e00_0000 | (u32::from(q) << 30) | (rm << 16) | ((index & 0xf) << 11) | (rn << 5) | rd
}
fn enc_vec_int_cmp(q: bool, op: u32, size: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    let base = match op {
        0 => 0x2e20_8c00u32, // CMEQ
        1 => 0x0e20_3400u32, // CMGT
        _ => 0x0e20_3c00u32, // CMGE
    };
    base | (u32::from(q) << 30) | ((size & 3) << 22) | (rm << 16) | (rn << 5) | rd
}
fn enc_vec_fp_div(q: bool, double: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    0x2e20_fc00 | (u32::from(q) << 30) | (u32::from(double) << 22) | (rm << 16) | (rn << 5) | rd
}
fn enc_vec_fp_sign(q: bool, neg: bool, double: bool, rd: u32, rn: u32) -> u32 {
    0x0ea0_f800
        | (u32::from(q) << 30)
        | (u32::from(neg) << 29)
        | (u32::from(double) << 22)
        | (rn << 5)
        | rd
}

fn push_mov_u64(out: &mut Vec<u32>, rd: u32, val: u64) {
    out.push(enc_movz(true, rd, (val & 0xffff) as u16, 0));
    if (val >> 16) & 0xffff != 0 {
        out.push(enc_movk(true, rd, ((val >> 16) & 0xffff) as u16, 1));
    }
    if (val >> 32) & 0xffff != 0 {
        out.push(enc_movk(true, rd, ((val >> 32) & 0xffff) as u16, 2));
    }
    if (val >> 48) & 0xffff != 0 {
        out.push(enc_movk(true, rd, ((val >> 48) & 0xffff) as u16, 3));
    }
}

fn x(i: u8) -> Reg {
    Reg::new(i, Reg31Role::Zero).unwrap()
}
fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).unwrap()
}

fn setup(words: &[u32], data: &[u8], nzcv: Nzcv) -> (CpuState, GuestMemory) {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut mem = GuestMemory::new();
    mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
        .unwrap();
    mem.map(DATA, data.len().max(128), Perms::READ_WRITE, data)
        .unwrap();
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.write(sp(), Width::X64, DATA);
    cpu.write(x(30), Width::X64, EXIT);
    cpu.nzcv = nzcv;
    (cpu, mem)
}

fn check_all_budgets(
    name: &str,
    words: &[u32],
    data: &[u8],
    nzcv: Nzcv,
    expected_steps: u64,
) -> (CpuState, a64_runtime::guest_dbt::DbtReport) {
    let mut engine = DbtEngine::new();
    let data_len = data.len().max(128);
    let mut final_cpu = None;
    let mut final_rep = None;
    for budget in 0..=expected_steps + 1 {
        let (mut rcpu, mut rmem) = setup(words, data, nzcv);
        let (mut dcpu, mut dmem) = setup(words, data, nzcv);
        let ref_res = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, budget);
        let dbt_res = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
        assert_eq!(
            dbt_res.as_ref().map(|r| (r.instructions, r.x0)),
            ref_res.as_ref().map(|r| (r.instructions, r.x0)),
            "{name} budget={budget}"
        );
        assert_eq!(dcpu, rcpu, "{name} cpu mismatch at budget={budget}");
        let mut rbuf = vec![0u8; data_len];
        let mut dbuf = vec![0u8; data_len];
        rmem.read(DATA, &mut rbuf).unwrap();
        dmem.read(DATA, &mut dbuf).unwrap();
        assert_eq!(dbuf, rbuf, "{name} ram mismatch at budget={budget}");
        if budget == expected_steps {
            final_cpu = Some(dcpu);
            final_rep = Some(dbt_res.unwrap());
        }
    }
    (final_cpu.unwrap(), final_rep.unwrap())
}

#[test]
fn decode_accepts_stage2b_ops_and_rejects_invalid_or_reserved() {
    // UDIV / SDIV valid
    assert_eq!(
        decode_dbt(enc_div(true, false, 0, 1, 2)),
        Ok(DbtOp::Div {
            width: Width::X64,
            rd: 0,
            rn: 1,
            rm: 2,
            signed: false,
        })
    );
    assert_eq!(
        decode_dbt(enc_div(false, true, 3, 4, 5)),
        Ok(DbtOp::Div {
            width: Width::W32,
            rd: 3,
            rn: 4,
            rm: 5,
            signed: true,
        })
    );
    // Data-processing (2 source): variable shifts decode, CRC32 stays Unsupported.
    for (op2, expected) in [
        (0, ShiftKind::Lsl),
        (1, ShiftKind::Lsr),
        (2, ShiftKind::Asr),
        (3, ShiftKind::Ror),
    ] {
        assert_eq!(
            decode_dbt(enc_shift_var(false, op2, 1, 2, 3)),
            Ok(DbtOp::ShiftVar {
                width: Width::W32,
                rd: 1,
                rn: 2,
                rm: 3,
                shift: expected,
            })
        );
    }
    assert_eq!(
        decode_dbt(0x1ac0_4000u32),
        Err(DecodeError::Unsupported(0x1ac0_4000u32))
    );

    // ADR valid vs ADRP base
    assert_eq!(
        decode_dbt(enc_adr(7, 1)),
        Ok(DbtOp::Adr { rd: 7, offset: 1 })
    );
    assert_eq!(
        decode_dbt(enc_adr(7, -(1 << 20))),
        Ok(DbtOp::Adr {
            rd: 7,
            offset: -(1 << 20),
        })
    );
    assert_eq!(
        decode_dbt(enc_adr(7, (1 << 20) - 1)),
        Ok(DbtOp::Adr {
            rd: 7,
            offset: (1 << 20) - 1,
        })
    );
    assert!(matches!(
        decode_dbt(enc_adrp(7, -2)),
        Ok(DbtOp::Base(BaseIns::Adrp {
            rd: 7,
            offset: -8192
        }))
    ));

    // UBFM/SBFM valid
    assert_eq!(
        decode_dbt(enc_ubfm(false, 0, 1, 0, 7)),
        Ok(DbtOp::BitfieldMove {
            width: Width::W32,
            rd: 0,
            rn: 1,
            immr: 0,
            imms: 7,
            signed: false,
        })
    );
    assert_eq!(
        decode_dbt(enc_sbfm(true, 2, 3, 0, 31)),
        Ok(DbtOp::BitfieldMove {
            width: Width::X64,
            rd: 2,
            rn: 3,
            immr: 0,
            imms: 31,
            signed: true,
        })
    );
    // BFM (opc=01) decodes to BitfieldInsert; unallocated (opc=11) stays Unsupported.
    let bfm32 = enc_bfm(false, 0b01, false, 0, 7, 1, 0);
    let bfm64 = enc_bfm(true, 0b01, true, 54, 0, 10, 9);
    let opc11 = enc_bfm(true, 0b11, true, 0, 31, 1, 0);
    assert_eq!(
        decode_dbt(bfm32),
        Ok(DbtOp::BitfieldInsert {
            width: Width::W32,
            rd: 0,
            rn: 1,
            immr: 0,
            imms: 7,
        })
    );
    assert_eq!(
        decode_dbt(bfm64),
        Ok(DbtOp::BitfieldInsert {
            width: Width::X64,
            rd: 9,
            rn: 10,
            immr: 54,
            imms: 0,
        })
    );
    assert_eq!(decode_dbt(opc11), Err(DecodeError::Unsupported(opc11)));
    // Reserved N / immr / imms combinations (including BFM opc=01).
    let bfm_w32_n1 = enc_bfm(false, 0b01, true, 0, 7, 1, 0);
    let bfm_x64_n0 = enc_bfm(true, 0b01, false, 0, 7, 1, 0);
    assert_eq!(
        decode_dbt(bfm_w32_n1),
        Err(DecodeError::ReservedEncoding(bfm_w32_n1))
    );
    assert_eq!(
        decode_dbt(bfm_x64_n0),
        Err(DecodeError::ReservedEncoding(bfm_x64_n0))
    );
    // Reserved N / immr / imms combinations.
    let w32_n1 = enc_bfm(false, 0b10, true, 0, 7, 1, 0);
    let w32_r32 = enc_bfm(false, 0b10, false, 32, 7, 1, 0);
    let w32_s32 = enc_bfm(false, 0b00, false, 0, 32, 1, 0);
    let x64_n0 = enc_bfm(true, 0b00, false, 0, 7, 1, 0);
    for bad in [w32_n1, w32_r32, w32_s32, x64_n0] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }

    // CSEL/CSINC/CSINV/CSNEG valid + reject S=1 / bit11=1.
    for (op, o2, expected) in [
        (false, false, CondSelectOp::Sel),
        (false, true, CondSelectOp::Inc),
        (true, false, CondSelectOp::Inv),
        (true, true, CondSelectOp::Neg),
    ] {
        assert_eq!(
            decode_dbt(enc_csel_family(true, op, o2, 11, 2, 3, 4)),
            Ok(DbtOp::CondSelect {
                width: Width::X64,
                rd: 2,
                rn: 3,
                rm: 4,
                cond: 11,
                op: expected,
            })
        );
    }
    let bad_s = enc_csel_family(true, false, false, 0, 0, 1, 2) | (1 << 29);
    let bad_b11 = enc_csel_family(true, false, false, 0, 0, 1, 2) | (1 << 11);
    assert_eq!(decode_dbt(bad_s), Err(DecodeError::Unsupported(bad_s)));
    assert_eq!(decode_dbt(bad_b11), Err(DecodeError::Unsupported(bad_b11)));

    // TBZ/TBNZ valid
    assert_eq!(
        decode_dbt(enc_tbz(false, 9, 0, 1)),
        Ok(DbtOp::Tbz {
            rt: 9,
            bit: 0,
            offset: 4,
            nonzero: false,
        })
    );
    assert_eq!(
        decode_dbt(enc_tbz(true, 10, 63, -8192)),
        Ok(DbtOp::Tbz {
            rt: 10,
            bit: 63,
            offset: -32768,
            nonzero: true,
        })
    );
}

#[test]
fn udiv_sdiv_edge_cases_and_flag_preservation_match_ref() {
    let sentinel_nzcv = Nzcv {
        n: true,
        z: false,
        c: true,
        v: true,
    };
    let mut words = Vec::new();
    // Prepare operands: X1=u64::MAX, X2=7, X3=i64::MIN, X4=-1, X5=0, W6=i32::MIN, W7=-1, W8=u32::MAX, W9=3
    push_mov_u64(&mut words, 1, u64::MAX);
    push_mov_u64(&mut words, 2, 7);
    push_mov_u64(&mut words, 3, i64::MIN as u64);
    push_mov_u64(&mut words, 4, u64::MAX); // -1
    words.push(enc_movz(true, 5, 0, 0));
    push_mov_u64(&mut words, 6, 0xdead_beef_8000_0000); // W6 = i32::MIN (dirty high bits)
    push_mov_u64(&mut words, 7, 0xcafe_babe_ffff_ffff); // W7 = -1 (dirty high bits)
    push_mov_u64(&mut words, 8, 0x1111_2222_ffff_ffff); // W8 = u32::MAX
    words.push(enc_movz(true, 9, 3, 0));

    // X10 = UDIV(u64::MAX, 7)
    words.push(enc_div(true, false, 10, 1, 2));
    // X11 = UDIV(u64::MAX, 0) -> 0
    words.push(enc_div(true, false, 11, 1, 5));
    // X12 = SDIV(i64::MIN, -1) -> i64::MIN (must NOT trap #DE on x86-64)
    words.push(enc_div(true, true, 12, 3, 4));
    // X13 = SDIV(i64::MIN, 0) -> 0
    words.push(enc_div(true, true, 13, 3, 5));
    // X14 = SDIV(i64::MIN, -2)
    push_mov_u64(&mut words, 14, (-2i64) as u64);
    words.push(enc_div(true, true, 14, 3, 14)); // rd == rm aliasing
    // W15 = SDIV(i32::MIN, -1) -> 0x0000_0000_8000_0000 (zero-ext!)
    push_mov_u64(&mut words, 15, u64::MAX);
    words.push(enc_div(false, true, 15, 6, 7));
    // W16 = UDIV(u32::MAX, 3) -> zero-ext!
    push_mov_u64(&mut words, 16, u64::MAX);
    words.push(enc_div(false, false, 16, 8, 9));
    // W17 = SDIV(W6, 0) -> 0 (via WZR)
    push_mov_u64(&mut words, 17, u64::MAX);
    words.push(enc_div(false, true, 17, 6, 31));
    // X18 = UDIV(XZR, X2) -> 0
    push_mov_u64(&mut words, 18, u64::MAX);
    words.push(enc_div(true, false, 18, 31, 2));
    // X19 = SDIV(X19, X19) -> 1 (rd == rn == rm aliasing)
    words.push(enc_movz(true, 19, 123, 0));
    words.push(enc_div(true, true, 19, 19, 19));
    // UDIV XZR, X1, X2 -> no-op
    words.push(enc_div(true, false, 31, 1, 2));
    // Negative / positive and positive / negative checks
    push_mov_u64(&mut words, 20, (-100i64) as u64);
    words.push(enc_div(true, true, 21, 20, 2)); // -100 / 7 = -14
    push_mov_u64(&mut words, 22, (-7i64) as u64);
    words.push(enc_movz(true, 23, 100, 0));
    words.push(enc_div(true, true, 24, 23, 22)); // 100 / -7 = -14
    words.push(enc_div(true, true, 25, 20, 22)); // -100 / -7 = 14
    // Combine into X0
    words.push(enc_movz(true, 0, 0, 0));
    for r in [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 24, 25] {
        words.push(enc_eor_reg(true, 0, 0, r));
    }
    words.push(RET);

    let (cpu, rep) = check_all_budgets(
        "udiv_sdiv",
        &words,
        &[0u8; 128],
        sentinel_nzcv,
        words.len() as u64,
    );
    assert_eq!(cpu.nzcv, sentinel_nzcv);
    assert_eq!(cpu.read(x(10), Width::X64), u64::MAX / 7);
    assert_eq!(cpu.read(x(11), Width::X64), 0);
    assert_eq!(cpu.read(x(12), Width::X64), i64::MIN as u64);
    assert_eq!(cpu.read(x(13), Width::X64), 0);
    assert_eq!(cpu.read(x(14), Width::X64), (i64::MIN / -2) as u64);
    assert_eq!(cpu.read(x(15), Width::X64), 0x8000_0000);
    assert_eq!(cpu.read(x(16), Width::X64), u64::from(u32::MAX / 3));
    assert_eq!(cpu.read(x(17), Width::X64), 0);
    assert_eq!(cpu.read(x(18), Width::X64), 0);
    assert_eq!(cpu.read(x(19), Width::X64), 1);
    assert_eq!(cpu.read(x(21), Width::X64), (-14i64) as u64);
    assert_eq!(cpu.read(x(24), Width::X64), (-14i64) as u64);
    assert_eq!(cpu.read(x(25), Width::X64), 14);
    assert!(rep.native_entries > 0);
    assert_eq!(rep.interpreter_steps, 0);
}

#[test]
fn adr_pc_relative_aligned_unaligned_and_literal_load_match_ref() {
    let sentinel_nzcv = Nzcv {
        n: false,
        z: true,
        c: true,
        v: false,
    };
    // Layout:
    // 0: ADR X1, #0         -> CODE + 0
    // 1: ADR X2, #17        -> CODE + 4 + 17 = CODE + 21 (unaligned!)
    // 2: ADR X3, #-5        -> CODE + 8 - 5  = CODE + 3  (unaligned negative!)
    // 3: ADR X4, #+(2^20-1) -> CODE + 12 + 0xfffff
    // 4: ADR X5, #-(2^20)   -> CODE + 16 - 0x100000 (wraps below 0x1_0000!)
    // 5: ADR XZR, #42       -> no-op
    // 6: ADR X6, #(table at word 10 = CODE+40; 40 - 24 = 16)
    // 7: LDRB W0, [X6, #2]  -> reads 0xcd from embedded literal table
    // 8: EOR X0, X0, X1
    // 9: RET
    // 10: literal bytes [0xab, 0xbc, 0xcd, 0xde]
    let words = [
        enc_adr(1, 0),
        enc_adr(2, 17),
        enc_adr(3, -5),
        enc_adr(4, (1 << 20) - 1),
        enc_adr(5, -(1 << 20)),
        enc_adr(31, 42),
        enc_adr(6, 16),
        enc_ldrb_uimm(0, 6, 2),
        enc_eor_reg(true, 0, 0, 1),
        RET,
        u32::from_le_bytes([0xab, 0xbc, 0xcd, 0xde]),
    ];
    let (cpu, rep) = check_all_budgets("adr_ops", &words, &[0u8; 128], sentinel_nzcv, 10);
    assert_eq!(cpu.nzcv, sentinel_nzcv);
    assert_eq!(cpu.read(x(1), Width::X64), CODE);
    assert_eq!(cpu.read(x(2), Width::X64), CODE + 21);
    assert_eq!(cpu.read(x(3), Width::X64), CODE + 3);
    assert_eq!(cpu.read(x(4), Width::X64), CODE + 12 + 0x000f_ffff);
    assert_eq!(
        cpu.read(x(5), Width::X64),
        (CODE + 16).wrapping_add_signed(-(1 << 20))
    );
    assert_eq!(cpu.read(x(0), Width::X64), 0xcd ^ CODE);
    assert!(rep.native_entries > 0);
    assert_eq!(rep.interpreter_steps, 0);
}

#[test]
fn ubfm_sbfm_all_aliases_and_general_sweep_match_ref() {
    let sentinel_nzcv = Nzcv {
        n: true,
        z: true,
        c: false,
        v: true,
    };
    let mut words = Vec::new();
    push_mov_u64(&mut words, 1, 0x1234_5678_9abc_def0);
    push_mov_u64(&mut words, 2, 0xffff_ffff_80fe_8080);

    // Pre-poison destination regs to verify W32 always zero-extends upper 32 bits.
    for r in 3..=20 {
        push_mov_u64(&mut words, r, 0xaaaa_bbbb_cccc_dddd);
    }

    // UXTB W3, W2 -> 0x80
    words.push(enc_ubfm(false, 3, 2, 0, 7));
    // UXTH W4, W2 -> 0x8080
    words.push(enc_ubfm(false, 4, 2, 0, 15));
    // SXTB W5, W2 -> 0x0000_0000_ffff_ff80
    words.push(enc_sbfm(false, 5, 2, 0, 7));
    // SXTB X6, W2 -> 0xffff_ffff_ffff_ff80
    words.push(enc_sbfm(true, 6, 2, 0, 7));
    // SXTH W7, W2 -> 0x0000_0000_ffff_8080
    words.push(enc_sbfm(false, 7, 2, 0, 15));
    // SXTH X8, W2 -> 0xffff_ffff_ffff_8080
    words.push(enc_sbfm(true, 8, 2, 0, 15));
    // SXTW X9, W2 -> 0xffff_ffff_80fe_8080
    words.push(enc_sbfm(true, 9, 2, 0, 31));
    // LSL W10, W1, #5  (UBFM W10, W1, #27, #26)
    words.push(enc_ubfm(false, 10, 1, 27, 26));
    // LSL X11, X1, #13 (UBFM X11, X1, #51, #50)
    words.push(enc_ubfm(true, 11, 1, 51, 50));
    // LSL X12, X1, #0  (UBFM X12, X1, #0, #63)
    words.push(enc_ubfm(true, 12, 1, 0, 63));
    // LSR W13, W2, #4  (UBFM W13, W2, #4, #31)
    words.push(enc_ubfm(false, 13, 2, 4, 31));
    // LSR X14, X1, #63 (UBFM X14, X1, #63, #63)
    words.push(enc_ubfm(true, 14, 1, 63, 63));
    // ASR W15, W2, #4  (SBFM W15, W2, #4, #31)
    words.push(enc_sbfm(false, 15, 2, 4, 31));
    // ASR X16, X2, #63 (SBFM X16, X2, #63, #63)
    words.push(enc_sbfm(true, 16, 2, 63, 63));
    // General UBFX/SBFX/UBFIZ/SBFIZ
    words.push(enc_ubfm(true, 17, 1, 12, 23)); // UBFX X17, X1, #12, #12
    words.push(enc_sbfm(true, 18, 1, 12, 19)); // SBFX X18, X1, #12, #8
    words.push(enc_ubfm(false, 19, 1, 24, 3)); // UBFIZ W19, W1, #8, #4
    words.push(enc_sbfm(true, 20, 2, 54, 7)); // SBFIZ X20, X2, #10, #8
    // Aliasing rd == rn, rn == 31, rd == 31
    words.push(enc_sbfm(false, 21, 31, 0, 7));
    words.push(enc_sbfm(true, 31, 2, 0, 31));
    words.push(enc_sbfm(true, 22, 1, 8, 15));
    words.push(enc_sbfm(true, 22, 22, 0, 3));

    words.push(enc_movz(true, 0, 0, 0));
    for r in 3..=22 {
        words.push(enc_eor_reg(true, 0, 0, r));
    }
    words.push(RET);

    let (cpu, rep) = check_all_budgets(
        "bfm_aliases",
        &words,
        &[0u8; 128],
        sentinel_nzcv,
        words.len() as u64,
    );
    assert_eq!(cpu.nzcv, sentinel_nzcv);
    assert_eq!(cpu.read(x(3), Width::X64), 0x80);
    assert_eq!(cpu.read(x(4), Width::X64), 0x8080);
    assert_eq!(cpu.read(x(5), Width::X64), 0xffff_ff80);
    assert_eq!(cpu.read(x(6), Width::X64), 0xffff_ffff_ffff_ff80);
    assert_eq!(cpu.read(x(7), Width::X64), 0xffff_8080);
    assert_eq!(cpu.read(x(8), Width::X64), 0xffff_ffff_ffff_8080);
    assert_eq!(cpu.read(x(9), Width::X64), 0xffff_ffff_80fe_8080);
    assert_eq!(
        cpu.read(x(10), Width::X64),
        u64::from((0x9abc_def0u32) << 5)
    );
    assert_eq!(cpu.read(x(11), Width::X64), 0x1234_5678_9abc_def0u64 << 13);
    assert_eq!(cpu.read(x(12), Width::X64), 0x1234_5678_9abc_def0);
    assert_eq!(cpu.read(x(13), Width::X64), u64::from(0x80fe_8080u32 >> 4));
    assert_eq!(cpu.read(x(14), Width::X64), 0);
    assert_eq!(
        cpu.read(x(15), Width::X64),
        ((0x80fe_8080u32 as i32) >> 4) as u32 as u64
    );
    assert_eq!(cpu.read(x(16), Width::X64), u64::MAX);
    assert_eq!(cpu.read(x(17), Width::X64), 0xbcd);
    assert_eq!(cpu.read(x(18), Width::X64), 0xffff_ffff_ffff_ffcd);
    assert_eq!(cpu.read(x(19), Width::X64), 0);
    assert_eq!(cpu.read(x(20), Width::X64), 0xffff_ffff_fffe_0000);
    assert_eq!(cpu.read(x(21), Width::X64), 0);
    assert!(rep.native_entries > 0);
    assert_eq!(rep.interpreter_steps, 0);

    // Broad deterministic sweep of (immr, imms) across both widths and signed/unsigned.
    let mut sweep_words = Vec::new();
    push_mov_u64(&mut sweep_words, 1, 0xa5c3_96f0_7e12_84bd);
    sweep_words.push(enc_movz(true, 0, 0, 0));
    let mut pairs_tested = 0usize;
    for immr in (0u32..32).step_by(5) {
        for imms in (0u32..32).step_by(6) {
            sweep_words.push(enc_ubfm(false, 2, 1, immr, imms));
            sweep_words.push(enc_eor_reg(true, 0, 0, 2));
            sweep_words.push(enc_sbfm(false, 2, 1, immr, imms));
            sweep_words.push(enc_eor_reg(true, 0, 0, 2));
            pairs_tested += 2;
        }
    }
    for immr in (0u32..64).step_by(11) {
        for imms in (0u32..64).step_by(13) {
            sweep_words.push(enc_ubfm(true, 2, 1, immr, imms));
            sweep_words.push(enc_eor_reg(true, 0, 0, 2));
            sweep_words.push(enc_sbfm(true, 2, 1, immr, imms));
            sweep_words.push(enc_eor_reg(true, 0, 0, 2));
            pairs_tested += 2;
        }
    }
    sweep_words.push(RET);
    assert!(pairs_tested >= 120);
    let mut engine = DbtEngine::new();
    let (mut rcpu, mut rmem) = setup(&sweep_words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&sweep_words, &[0u8; 128], Nzcv::default());
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10_000).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10_000).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu, rcpu);

    // BFM (opc=01): BFI, BFXIL, BFC (rn=31), rd==rn, rd==31, W32 upper-bit zeroing, and sweep.
    let mut bfm_words = Vec::new();
    push_mov_u64(&mut bfm_words, 1, 0x1234_5678_9abc_def1);
    push_mov_u64(&mut bfm_words, 3, 0xffff_ffff_aaaa_5500);
    push_mov_u64(&mut bfm_words, 4, 0x8000_0000_0000_0000);
    push_mov_u64(&mut bfm_words, 5, 0xffff_ffff_ffff_ffff);
    push_mov_u64(&mut bfm_words, 6, 0xfeed_face_cafe_babe);
    // BFXIL W3, W1, #4, #8 (immr=4, imms=11): low 8 bits of W3 become (0x9abcdef1 >> 4) & 0xff = 0xef, upper 32 zeroed!
    bfm_words.push(enc_bfm(false, 0b01, false, 4, 11, 1, 3));
    // BFI X4, X1, #10, #1 (0xb3760149 shape: immr=54, imms=0): inserts bit 0 (1) at bit 10 -> 0x8000_0000_0000_0400
    bfm_words.push(enc_bfm(true, 0b01, true, 54, 0, 1, 4));
    // BFC X5, #8, #16 (BFM X5, XZR, #56, #15): clears bits 8..=23 -> 0xffff_ffff_ff00_00ff
    bfm_words.push(enc_bfm(true, 0b01, true, 56, 15, 31, 5));
    // Self-insert rd==rn and XZR destination no-op
    bfm_words.push(enc_bfm(true, 0b01, true, 0, 63, 6, 6));
    bfm_words.push(enc_bfm(true, 0b01, true, 16, 7, 1, 31));
    for immr in (0u32..32).step_by(7) {
        for imms in (0u32..32).step_by(9) {
            bfm_words.push(enc_bfm(false, 0b01, false, immr, imms, 1, 6));
        }
    }
    for immr in (0u32..64).step_by(13) {
        for imms in (0u32..64).step_by(15) {
            bfm_words.push(enc_bfm(true, 0b01, true, immr, imms, 1, 6));
        }
    }
    bfm_words.push(enc_movz(true, 0, 0, 0));
    for r_idx in 3..=6 {
        bfm_words.push(enc_eor_reg(true, 0, 0, r_idx));
    }
    bfm_words.push(RET);
    let (bcpu, brep) = check_all_budgets(
        "bfm_insert_sweep",
        &bfm_words,
        &[0u8; 128],
        sentinel_nzcv,
        bfm_words.len() as u64,
    );
    assert_eq!(bcpu.nzcv, sentinel_nzcv);
    assert_eq!(bcpu.read(x(3), Width::X64), 0xaaaa_55ef);
    assert_eq!(bcpu.read(x(4), Width::X64), 0x8000_0000_0000_0400);
    assert_eq!(bcpu.read(x(5), Width::X64), 0xffff_ffff_ff00_00ff);
    assert!(brep.native_entries > 0);
    assert_eq!(brep.interpreter_steps, 0);
}

#[test]
fn csel_csinc_csinv_csneg_all_16_conds_and_all_16_nzcv_states_match_ref() {
    let mut engine = DbtEngine::new();
    // Build a block covering all 4 ops x 2 widths x 16 conds = 128 ops, plus WZR/XZR idioms.
    let mut words = Vec::new();
    push_mov_u64(&mut words, 1, 0x1111_2222_3333_4444);
    push_mov_u64(&mut words, 2, 0xaaaa_bbbb_8000_0000); // W2 = i32::MIN for CSNEG wrap check
    words.push(enc_movz(true, 0, 0, 0));
    for w64 in [false, true] {
        for (op, o2) in [(false, false), (false, true), (true, false), (true, true)] {
            for cond in 0u32..16 {
                // Poison dst upper bits first.
                push_mov_u64(&mut words, 3, 0xffff_ffff_ffff_ffff);
                words.push(enc_csel_family(w64, op, o2, cond, 3, 1, 2));
                words.push(enc_eor_reg(true, 0, 0, 3));
            }
        }
    }
    // CSET/CSETM idioms (rm == 31, rn == 31) and rd == 31 no-op.
    push_mov_u64(&mut words, 4, u64::MAX);
    words.push(enc_csel_family(false, false, true, 0, 4, 31, 31)); // CSINC W4, WZR, WZR, EQ -> 0 or 1
    words.push(enc_eor_reg(true, 0, 0, 4));
    push_mov_u64(&mut words, 5, u64::MAX);
    words.push(enc_csel_family(false, true, false, 1, 5, 31, 31)); // CSINV W5, WZR, WZR, NE -> 0 or 0xffff_ffff
    words.push(enc_eor_reg(true, 0, 0, 5));
    words.push(enc_csel_family(true, true, true, 10, 31, 1, 2)); // rd == XZR
    words.push(RET);

    for bits in 0u32..16 {
        let nzcv = Nzcv {
            n: bits & 8 != 0,
            z: bits & 4 != 0,
            c: bits & 2 != 0,
            v: bits & 1 != 0,
        };
        let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], nzcv);
        let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], nzcv);
        let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10_000).unwrap();
        let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10_000).unwrap();
        assert_eq!(
            (d.instructions, d.x0),
            (r.instructions, r.x0),
            "nzcv bits={bits:#x}"
        );
        assert_eq!(dcpu.nzcv, nzcv, "flags must not change");
        assert_eq!(dcpu, rcpu, "cpu mismatch at nzcv bits={bits:#x}");
    }
}

#[test]
fn tbz_tbnz_all_bit_ranges_loop_chaining_and_pc_overflow_match_ref() {
    let sentinel_nzcv = Nzcv {
        n: true,
        z: false,
        c: false,
        v: true,
    };
    // Test bit 0, 31 (W32 MSB), 32 (X64 bit 32), 63 (X64 MSB), XZR, plus a TBZ/TBNZ loop!
    let mut words = Vec::new();
    // X1 = (1 << 63) | (1 << 32) | 1
    push_mov_u64(&mut words, 1, (1u64 << 63) | (1u64 << 32) | 1);
    words.push(enc_movz(true, 0, 0, 0));
    // 0..: TBZ bit 31 (bit 31 is 0 -> taken, skip ADD 100)
    words.push(enc_tbz(false, 1, 31, 2));
    words.push(enc_addsub_imm(true, false, false, 0, 0, 100, false));
    // TBNZ bit 32 (bit 32 is 1 -> taken, skip ADD 200)
    words.push(enc_tbz(true, 1, 32, 2));
    words.push(enc_addsub_imm(true, false, false, 0, 0, 200, false));
    // TBZ bit 63 (bit 63 is 1 -> NOT taken, execute ADD 1)
    words.push(enc_tbz(false, 1, 63, 2));
    words.push(enc_addsub_imm(true, false, false, 0, 0, 1, false));
    // TBNZ bit 0 (bit 0 is 1 -> taken, skip ADD 400)
    words.push(enc_tbz(true, 1, 0, 2));
    words.push(enc_addsub_imm(true, false, false, 0, 0, 400, false));
    // TBNZ XZR, #63 (always 0 -> NOT taken, execute ADD 2)
    words.push(enc_tbz(true, 31, 63, 2));
    words.push(enc_addsub_imm(true, false, false, 0, 0, 2, false));
    // Backward loop using TBNZ on bit 2 of counter X2 (counts 7 -> 6 -> 5 -> 4 -> 3, stops at 3).
    words.push(enc_movz(true, 2, 7, 0));
    // loop head:
    words.push(enc_addsub_imm(true, false, false, 0, 0, 10, false));
    words.push(enc_addsub_imm(true, true, false, 2, 2, 1, false));
    words.push(enc_tbz(true, 2, 2, -2)); // while bit 2 set (4..7)
    words.push(RET);

    let (cpu, rep) = check_all_budgets("tbz_tbnz", &words, &[0u8; 128], sentinel_nzcv, 25);
    assert_eq!(cpu.nzcv, sentinel_nzcv);
    assert_eq!(cpu.read(x(0), Width::X64), 43); // 1 + 2 + 4 * 10
    assert_eq!(cpu.read(x(2), Width::X64), 3);
    assert!(rep.chained_links > 0, "expected intra-slab block chaining");
    assert_eq!(rep.interpreter_steps, 0);

    // PC underflow edge case at pc = 4:
    // - TBZ XZR, #0, #-8 (taken -> 4 - 8 underflows u64 -> InvalidPc)
    // - TBNZ XZR, #0, #-8 (not taken -> falls through to RET at pc = 8)
    for (tbz_word, expect_err) in [
        (enc_tbz(false, 31, 0, -2), true),
        (enc_tbz(true, 31, 0, -2), false),
    ] {
        let mut rmem = GuestMemory::new();
        let mut dmem = GuestMemory::new();
        let mut code = Vec::new();
        code.extend_from_slice(&tbz_word.to_le_bytes());
        code.extend_from_slice(&RET.to_le_bytes());
        for m in [&mut rmem, &mut dmem] {
            m.map(4, code.len(), Perms::READ_EXECUTE, &code).unwrap();
        }
        let mut rcpu = CpuState::default();
        rcpu.set_pc(4).unwrap();
        rcpu.write(x(30), Width::X64, EXIT);
        let mut dcpu = rcpu.clone();
        let mut engine = DbtEngine::new();
        let rres = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 4);
        let dres = engine.run(&mut dcpu, &mut dmem, EXIT, 4);
        if expect_err {
            assert!(matches!(rres, Err(MachineError::InvalidPc { .. })));
            assert_eq!(dres.unwrap_err(), rres.unwrap_err());
        } else {
            assert_eq!(dres.unwrap().instructions, rres.unwrap().instructions);
        }
        assert_eq!(dcpu, rcpu);
    }
}

#[test]
fn mixed_integer_kernel_matches_ref_with_chaining() {
    // Mixed kernel: compute checksum over 16 iterations using ADR, UDIV, SDIV, UBFM, SBFM,
    // CSEL/CSINC/CSINV/CSNEG, STP/LDP, and TBZ/TBNZ.
    let mut words = Vec::new();
    push_mov_u64(&mut words, 1, 0x0123_4567_89ab_cdef);
    words.push(enc_movz(true, 2, 16, 0)); // counter
    words.push(enc_movz(true, 0, 0, 0)); // acc
    let loop_idx = words.len() as i32;
    // Extract byte via UBFM + sign-extend via SBFM (SXTB)
    words.push(enc_ubfm(true, 3, 1, 0, 7));
    words.push(enc_sbfm(true, 4, 3, 0, 7));
    // Divide acc+counter by (byte|1) using UDIV and SDIV
    words.push(enc_addsub_imm(true, false, false, 5, 3, 1, false));
    words.push(enc_div(true, false, 6, 1, 5));
    words.push(enc_div(true, true, 7, 4, 5));
    // Compare & conditional select
    words.push(enc_addsub_imm(true, true, true, 31, 6, 100, false)); // CMP X6, #100
    words.push(enc_csel_family(true, false, false, 8, 8, 6, 7)); // CSEL HI
    words.push(enc_csel_family(true, true, true, 10, 9, 8, 4)); // CSNEG GE
    words.push(enc_csel_family(false, false, true, 0, 10, 3, 5)); // CSINC W EQ
    words.push(enc_csel_family(false, true, false, 1, 11, 5, 3)); // CSINV W NE
    // Mix & store to stack slot
    words.push(enc_eor_reg(true, 0, 0, 9));
    words.push(enc_add_reg(true, 0, 0, 10));
    words.push(enc_eor_reg(true, 0, 0, 11));
    words.push(enc_str_uimm(true, 0, 31, 0));
    // Rotate-ish mix on X1 using UBFM LSL + LSR
    words.push(enc_ubfm(true, 12, 1, 57, 56)); // LSL X12, X1, #7
    words.push(enc_ubfm(true, 13, 1, 57, 63)); // LSR X13, X1, #57
    words.push(enc_eor_reg(true, 1, 12, 13));
    // Decrement counter and branch back while bit 4 is clear (15..0 -> wraps; use TBNZ after sub)
    words.push(enc_addsub_imm(true, true, false, 2, 2, 1, false));
    let cur_idx = words.len() as i32;
    words.push(enc_tbz(false, 2, 63, loop_idx - cur_idx)); // loop while X2 >= 0 (17 iters: 16..0)
    // Fold current PC via ADR
    words.push(enc_adr(14, 0));
    words.push(enc_eor_reg(true, 0, 0, 14));
    words.push(RET);

    let mut engine = DbtEngine::new();
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10_000).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10_000).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu, rcpu);
    assert_eq!(dmem.read_u64(DATA).unwrap(), rmem.read_u64(DATA).unwrap());
    assert!(d.chained_links > 0);
    assert_eq!(d.interpreter_steps, 0);
}

#[test]
fn decode_wave2_ops_and_reject_reserved_or_unsupported() {
    // EXTR valid + reserved encodings.
    assert_eq!(
        decode_dbt(enc_extr(true, 1, 2, 3, 17)),
        Ok(DbtOp::Extr {
            width: Width::X64,
            rd: 1,
            rn: 2,
            rm: 3,
            lsb: 17,
        })
    );
    let extr_w32_n1 = enc_extr(false, 1, 2, 3, 7) | (1 << 22);
    let extr_w32_lsb32 = enc_extr(false, 1, 2, 3, 32);
    let extr_x64_n0 = enc_extr(true, 1, 2, 3, 7) & !(1 << 22);
    for bad in [extr_w32_n1, extr_w32_lsb32, extr_x64_n0] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }

    // Bit/byte unary valid + reject W32 opc=3 and unknown opc=6.
    for (w64, opc, exp) in [
        (false, 0, BitOp::Rbit),
        (true, 0, BitOp::Rbit),
        (false, 1, BitOp::Rev16),
        (true, 1, BitOp::Rev16),
        (false, 2, BitOp::Rev),
        (true, 2, BitOp::Rev32),
        (true, 3, BitOp::Rev),
        (false, 4, BitOp::Clz),
        (true, 4, BitOp::Clz),
        (false, 5, BitOp::Cls),
        (true, 5, BitOp::Cls),
    ] {
        assert_eq!(
            decode_dbt(enc_bit_unary(w64, opc, 4, 5)),
            Ok(DbtOp::BitUnary {
                width: if w64 { Width::X64 } else { Width::W32 },
                rd: 4,
                rn: 5,
                op: exp,
            })
        );
    }
    for bad in [enc_bit_unary(false, 3, 0, 1), enc_bit_unary(true, 6, 0, 1)] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::Unsupported(bad)));
    }

    // CCMP / CCMN valid + reject bit10=1 or bit4=1.
    assert_eq!(
        decode_dbt(enc_ccmp(true, true, true, 1, 5, 2, 19)),
        Ok(DbtOp::CondCmp {
            width: Width::X64,
            rn: 2,
            rm_or_imm: 19,
            cond: 1,
            nzcv: 5,
            sub: true,
            is_imm: true,
        })
    );
    let bad_ccmp_b10 = enc_ccmp(true, true, false, 0, 0, 1, 2) | (1 << 10);
    let bad_ccmp_b4 = enc_ccmp(true, false, true, 0, 0, 1, 2) | (1 << 4);
    assert_eq!(
        decode_dbt(bad_ccmp_b10),
        Err(DecodeError::Unsupported(bad_ccmp_b10))
    );
    assert_eq!(
        decode_dbt(bad_ccmp_b4),
        Err(DecodeError::Unsupported(bad_ccmp_b4))
    );

    // LDUR/STUR/LDURSB/LDURSH variants + reject PRFM and unallocated size=2 opc=3.
    assert_eq!(
        decode_dbt(enc_ldst_unscaled(3, 0, -256, 31, 0)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 0,
            rn: 31,
            offset: -256,
            size: 8,
            load: false,
            sign_extend: false,
            dst_w64: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_ldst_unscaled(2, 2, -4, 31, 1)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 1,
            rn: 31,
            offset: -4,
            size: 4,
            load: true,
            sign_extend: true,
            dst_w64: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_ldst_unscaled(0, 2, -1, 31, 2)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 2,
            rn: 31,
            offset: -1,
            size: 1,
            load: true,
            sign_extend: true,
            dst_w64: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_ldst_unscaled(1, 3, -2, 31, 3)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 3,
            rn: 31,
            offset: -2,
            size: 2,
            load: true,
            sign_extend: true,
            dst_w64: false,
        })
    );
    for bad in [
        enc_ldst_unscaled(2, 3, 0, 31, 0),
        enc_ldst_unscaled(3, 2, 0, 31, 0), // PRFM
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::Unsupported(bad)));
    }

    // LDXR/STXR/LDXRB/STXRB/LDXRH/STXRH & LDAXR/STLXR valid + reject LDXR Rs!=31.
    assert_eq!(
        decode_dbt(enc_ldxr(0, 1, 2)),
        Ok(DbtOp::LoadExclusive {
            rt: 1,
            rn: 2,
            size: 1,
        })
    );
    assert_eq!(
        decode_dbt(enc_ldxr(1, 3, 4)),
        Ok(DbtOp::LoadExclusive {
            rt: 3,
            rn: 4,
            size: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_ldaxr(3, 5, 6)),
        Ok(DbtOp::LoadExclusive {
            rt: 5,
            rn: 6,
            size: 8,
        })
    );
    assert_eq!(
        decode_dbt(enc_stlxr(1, 2, 3, 4)),
        Ok(DbtOp::StoreExclusive {
            rs: 2,
            rt: 3,
            rn: 4,
            size: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_stxr(3, 4, 5, 6)),
        Ok(DbtOp::StoreExclusive {
            rs: 4,
            rt: 5,
            rn: 6,
            size: 8,
        })
    );
    let ldxr_bad_rs = enc_ldxr(3, 0, 1) & !(0x1f << 16);
    assert_eq!(
        decode_dbt(ldxr_bad_rs),
        Err(DecodeError::ReservedEncoding(ldxr_bad_rs))
    );

    // CLREX / DSB / DMB / ISB valid + reject unknown op2.
    assert_eq!(decode_dbt(enc_barrier(15, 2)), Ok(DbtOp::Clrex));
    assert_eq!(decode_dbt(enc_barrier(15, 4)), Ok(DbtOp::Barrier));
    assert_eq!(decode_dbt(enc_barrier(11, 5)), Ok(DbtOp::Barrier));
    assert_eq!(decode_dbt(enc_barrier(15, 6)), Ok(DbtOp::Barrier));
    assert_eq!(
        decode_dbt(enc_barrier(15, 3)),
        Err(DecodeError::Unsupported(enc_barrier(15, 3)))
    );
}

#[test]
fn variable_shifts_extr_and_bit_unary_ops_match_ref() {
    let sentinel_nzcv = Nzcv {
        n: false,
        z: true,
        c: false,
        v: true,
    };
    let mut words = Vec::new();
    push_mov_u64(&mut words, 1, 0x0123_4567_89ab_cdef);
    push_mov_u64(&mut words, 2, 0xfedc_ba98_8001_0080);
    words.push(enc_movz(true, 0, 0, 0));

    // Variable shifts across masking boundaries (0, 1, 31, 32, 33, 63, 64, 65, 255).
    for amt in [0u64, 1, 31, 32, 33, 63, 64, 65, 255] {
        push_mov_u64(&mut words, 3, amt);
        for w64 in [false, true] {
            for op2 in 0u32..4 {
                push_mov_u64(&mut words, 4, u64::MAX);
                words.push(enc_shift_var(w64, op2, 4, 2, 3));
                words.push(enc_eor_reg(true, 0, 0, 4));
            }
        }
    }
    // Aliasing rd == rn == rm and rd == 31.
    words.push(enc_movz(true, 5, 5, 0));
    words.push(enc_shift_var(false, 0, 5, 5, 5)); // 5 << 5 = 160
    words.push(enc_shift_var(true, 3, 31, 1, 3));
    words.push(enc_eor_reg(true, 0, 0, 5));

    // EXTR & ROR immediate alias for W32 and X64 (lsb=0, 1, 7, 16, 31, 32, 63).
    for lsb in [0u32, 1, 7, 16, 31] {
        push_mov_u64(&mut words, 6, u64::MAX);
        words.push(enc_extr(false, 6, 1, 2, lsb));
        words.push(enc_eor_reg(true, 0, 0, 6));
        push_mov_u64(&mut words, 6, u64::MAX);
        words.push(enc_extr(false, 6, 1, 1, lsb)); // ROR W6, W1, #lsb
        words.push(enc_eor_reg(true, 0, 0, 6));
    }
    for lsb in [0u32, 1, 13, 31, 32, 48, 63] {
        words.push(enc_extr(true, 6, 1, 2, lsb));
        words.push(enc_eor_reg(true, 0, 0, 6));
        words.push(enc_extr(true, 6, 2, 2, lsb)); // ROR X6, X2, #lsb
        words.push(enc_eor_reg(true, 0, 0, 6));
    }
    words.push(enc_extr(true, 31, 1, 2, 17));

    // Bit/byte unary ops: RBIT, REV16, REV32, REV, CLZ on boundary inputs.
    for val in [
        0u64,
        1,
        0x8000_0000,
        0x8000_0000_0000_0000,
        0x0102_0304_0506_0708,
        0x1234_5678_9abc_def0,
        u64::MAX,
    ] {
        push_mov_u64(&mut words, 7, val);
        for (w64, opc) in [
            (false, 0),
            (true, 0),
            (false, 1),
            (true, 1),
            (false, 2),
            (true, 2),
            (true, 3),
            (false, 4),
            (true, 4),
        ] {
            push_mov_u64(&mut words, 8, u64::MAX);
            words.push(enc_bit_unary(w64, opc, 8, 7));
            words.push(enc_eor_reg(true, 0, 0, 8));
        }
    }
    words.push(enc_bit_unary(true, 0, 31, 1));
    words.push(enc_bit_unary(false, 4, 9, 31)); // CLZ W9, WZR -> 32
    words.push(enc_bit_unary(true, 4, 10, 31)); // CLZ X10, XZR -> 64
    words.push(enc_eor_reg(true, 0, 0, 9));
    words.push(enc_eor_reg(true, 0, 0, 10));
    words.push(RET);

    let mut engine = DbtEngine::new();
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], sentinel_nzcv);
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], sentinel_nzcv);
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10_000).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10_000).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu.nzcv, sentinel_nzcv);
    assert_eq!(dcpu.read(x(5), Width::X64), 160);
    assert_eq!(dcpu.read(x(9), Width::X64), 32);
    assert_eq!(dcpu.read(x(10), Width::X64), 64);
    assert_eq!(dcpu, rcpu);
    assert_eq!(d.interpreter_steps, 0);
}

#[test]
fn ccmp_ccmn_all_16_conds_and_all_16_nzcv_states_match_ref() {
    let mut engine = DbtEngine::new();
    for init_bits in 0u32..16 {
        let init_nzcv = Nzcv {
            n: init_bits & 8 != 0,
            z: init_bits & 4 != 0,
            c: init_bits & 2 != 0,
            v: init_bits & 1 != 0,
        };
        let mut words = Vec::new();
        push_mov_u64(&mut words, 1, 0x0000_0001_8000_0000);
        push_mov_u64(&mut words, 2, 0x7fff_ffff_0000_0005);
        words.push(enc_movz(true, 0, 0, 0));
        for w64 in [false, true] {
            for sub in [false, true] {
                for is_imm in [false, true] {
                    for cond in 0u32..16 {
                        let nzcv_imm = (cond ^ init_bits) & 0xf;
                        let rm_or_imm = if is_imm { (cond * 2 + 1) & 31 } else { 2 };
                        words.push(enc_ccmp(w64, sub, is_imm, cond, nzcv_imm, 1, rm_or_imm));
                        // Fold resulting NZCV into X0 using CSINC/CSINV/CSNEG probes.
                        words.push(enc_csel_family(false, false, true, 0, 3, 31, 31));
                        words.push(enc_add_reg(true, 0, 0, 3));
                        words.push(enc_csel_family(false, true, false, 2, 3, 31, 31));
                        words.push(enc_eor_reg(true, 0, 0, 3));
                        words.push(enc_csel_family(true, false, true, 4, 3, 31, 31));
                        words.push(enc_add_reg(true, 0, 0, 3));
                        words.push(enc_csel_family(true, true, false, 6, 3, 31, 31));
                        words.push(enc_eor_reg(true, 0, 0, 3));
                    }
                }
            }
        }
        words.push(RET);
        let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], init_nzcv);
        let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], init_nzcv);
        let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10_000).unwrap();
        let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10_000).unwrap();
        assert_eq!(
            (d.instructions, d.x0),
            (r.instructions, r.x0),
            "init_bits={init_bits:#x}"
        );
        assert_eq!(dcpu, rcpu, "cpu mismatch at init_bits={init_bits:#x}");
        assert_eq!(d.interpreter_steps, 0);
    }
}

#[test]
fn ldur_stur_signed_offsets_and_underflow_fault_atomicity_match_ref() {
    let mut words = Vec::new();
    // Base pointer X1 = DATA + 64 so negative offsets land cleanly in DATA[0..128].
    words.push(enc_addsub_imm(true, false, false, 1, 31, 64, false));
    push_mov_u64(&mut words, 2, 0x0102_0304_8506_07f8);
    // STUR X2, [X1, #-16]; LDUR X3, [X1, #-16]
    words.push(enc_ldst_unscaled(3, 0, -16, 1, 2));
    words.push(enc_ldst_unscaled(3, 1, -16, 1, 3));
    // STUR W2, [X1, #-19] (unaligned!); LDUR W4, [X1, #-19] (zero-ext)
    push_mov_u64(&mut words, 4, u64::MAX);
    words.push(enc_ldst_unscaled(2, 0, -19, 1, 2));
    words.push(enc_ldst_unscaled(2, 1, -19, 1, 4));
    // LDURSW X5, [X1, #-19] -> sign-extended negative 32-bit!
    words.push(enc_ldst_unscaled(2, 2, -19, 1, 5));
    // STURB/LDURB at -1 and +1
    words.push(enc_ldst_unscaled(0, 0, -1, 1, 2));
    push_mov_u64(&mut words, 6, u64::MAX);
    words.push(enc_ldst_unscaled(0, 1, -1, 1, 6));
    // STURH/LDURH at +7
    words.push(enc_ldst_unscaled(1, 0, 7, 1, 2));
    push_mov_u64(&mut words, 7, u64::MAX);
    words.push(enc_ldst_unscaled(1, 1, 7, 1, 7));
    // Extreme signed 9-bit offsets: -256 and +255 via X8 = DATA + 256 (wait: DATA is 512B).
    words.push(enc_addsub_imm(true, false, false, 8, 31, 256, false));
    words.push(enc_ldst_unscaled(0, 0, -256, 8, 2));
    words.push(enc_ldst_unscaled(0, 1, -256, 8, 9));
    words.push(enc_ldst_unscaled(0, 0, 255, 8, 2));
    words.push(enc_ldst_unscaled(0, 1, 255, 8, 10));
    words.push(enc_movz(true, 0, 0, 0));
    for r in [3, 4, 5, 6, 7, 9, 10] {
        words.push(enc_eor_reg(true, 0, 0, r));
    }
    words.push(RET);

    let data = [0x33u8; 512];
    let mut engine = DbtEngine::new();
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 1000).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 1000).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu.read(x(3), Width::X64), 0x0102_0304_8506_07f8);
    assert_eq!(dcpu.read(x(4), Width::X64), 0x8506_07f8);
    assert_eq!(dcpu.read(x(5), Width::X64), 0xffff_ffff_8506_07f8);
    assert_eq!(dcpu.read(x(6), Width::X64), 0xf8);
    assert_eq!(dcpu.read(x(7), Width::X64), 0x07f8);
    assert_eq!(dcpu.read(x(9), Width::X64), 0xf8);
    assert_eq!(dcpu.read(x(10), Width::X64), 0xf8);
    assert_eq!(dcpu, rcpu);
    let mut rbuf = vec![0u8; 512];
    let mut dbuf = vec![0u8; 512];
    rmem.read(DATA, &mut rbuf).unwrap();
    dmem.read(DATA, &mut dbuf).unwrap();
    assert_eq!(dbuf, rbuf);
    assert_eq!(d.interpreter_steps, 0);

    // Negative offset underflow (base = 8, offset = -16) must fault with AddressOverflow leaving rt untouched.
    let uf_words = [
        enc_movz(true, 1, 8, 0),
        enc_movz(true, 2, 77, 0),
        enc_ldst_unscaled(3, 1, -16, 1, 2), // LDUR X2, [X1, #-16]
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&uf_words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&uf_words, &[0u8; 128], Nzcv::default());
    let rerr = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err();
    let derr = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err();
    assert_eq!(derr, rerr);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.read(x(2), Width::X64), 77);
}

#[test]
fn exclusive_monitor_ldxr_stxr_clrex_barriers_and_loop_match_ref() {
    let mut data = [0u8; 128];
    data[0..8].copy_from_slice(&40u64.to_le_bytes());
    data[16] = 0x55;
    let words = [
        // 1. Success: LDXR X1, [SP]; DMB; DSB; ISB; ADD X1, #2; STXR W2, X1, [SP] -> W2=0, mem=42
        enc_ldxr(3, 1, 31),
        enc_barrier(11, 5), // DMB ISH
        enc_barrier(15, 4), // DSB SY
        enc_barrier(15, 6), // ISB
        enc_addsub_imm(true, false, false, 1, 1, 2, false),
        enc_stxr(3, 2, 1, 31),
        // 2. Second STXR without LDXR -> W3=1, mem stays 42
        enc_movz(true, 1, 99, 0),
        enc_stxr(3, 3, 1, 31),
        // 3. LDXR + CLREX + STXR -> W4=1, mem stays 42
        enc_ldxr(3, 5, 31),
        enc_barrier(15, 2), // CLREX
        enc_stxr(3, 4, 1, 31),
        // 4. LDXR X + STXRB (size mismatch) -> W6=1
        enc_ldxr(3, 5, 31),
        enc_stxr(0, 6, 1, 31),
        // 5. LDXR [SP] + STXR [SP+16] (addr mismatch) -> W7=1
        enc_addsub_imm(true, false, false, 8, 31, 16, false),
        enc_ldxr(3, 5, 31),
        enc_stxr(3, 7, 1, 8),
        // 6. LDXR [SP] + ordinary STR [SP+16] + STXR [SP] -> W9=1 (store clears monitor)
        enc_ldxr(3, 5, 31),
        enc_str_uimm(true, 1, 8, 0),
        enc_stxr(3, 9, 1, 31),
        // 7. Byte exclusive LDXRB/STXRB at [SP+16] -> W10=0
        enc_ldxr(0, 11, 8),
        enc_addsub_imm(true, false, false, 11, 11, 1, false),
        enc_stxr(0, 10, 11, 8),
        // 8. Aliasing LDXR X12, [X12] where X12 = SP -> STXR W13, X14, [SP] succeeds (W13=0)
        enc_addsub_imm(true, false, false, 12, 31, 0, false),
        enc_ldxr(3, 12, 12),
        enc_movz(true, 14, 777, 0),
        enc_stxr(3, 13, 14, 31),
        // Combine statuses into X0
        enc_movz(true, 0, 0, 0),
        enc_add_reg(true, 0, 0, 2),
        enc_add_reg(true, 0, 0, 3),
        enc_add_reg(true, 0, 0, 4),
        enc_add_reg(true, 0, 0, 6),
        enc_add_reg(true, 0, 0, 7),
        enc_add_reg(true, 0, 0, 9),
        enc_add_reg(true, 0, 0, 10),
        enc_add_reg(true, 0, 0, 13),
        // 9. W32 exclusive loop: increment [SP+32] 5 times via LDXR/ADD/STXR/CBNZ.
        enc_addsub_imm(true, false, false, 15, 31, 32, false),
        enc_movz(true, 16, 5, 0),
        // loop:
        enc_ldxr(2, 17, 15),
        enc_addsub_imm(false, false, false, 17, 17, 3, false),
        enc_stxr(2, 18, 17, 15),
        enc_addsub_imm(true, true, false, 16, 16, 1, false),
        0xb5ff_ff90, // CBNZ X16, -4
        enc_ldxr(2, 19, 15),
        enc_add_reg(true, 0, 0, 19),
        RET,
    ];

    let mut engine = DbtEngine::new();
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 1000).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 1000).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu.read(x(2), Width::X64), 0);
    assert_eq!(dcpu.read(x(3), Width::X64), 1);
    assert_eq!(dcpu.read(x(4), Width::X64), 1);
    assert_eq!(dcpu.read(x(6), Width::X64), 1);
    assert_eq!(dcpu.read(x(7), Width::X64), 1);
    assert_eq!(dcpu.read(x(9), Width::X64), 1);
    assert_eq!(dcpu.read(x(10), Width::X64), 0);
    assert_eq!(dcpu.read(x(12), Width::X64), 42);
    assert_eq!(dcpu.read(x(13), Width::X64), 0);
    assert_eq!(dcpu.read(x(19), Width::X64), 15);
    assert_eq!(dcpu.read(x(0), Width::X64), 20); // 5 failures + 15
    assert_eq!(dmem.read_u64(DATA).unwrap(), 777);
    assert_eq!(dmem.read_u32(DATA + 32).unwrap(), 15);
    let mut rb = [0u8; 1];
    dmem.read(DATA + 16, &mut rb).unwrap();
    assert_eq!(rb[0], 100); // 99 + 1 from byte exclusive
    assert_eq!(dcpu, rcpu);
    assert_eq!(d.interpreter_steps, 0);

    // Fault atomicity: STXR to read-only page after LDXR must fault without modifying status reg.
    let ro_addr = 0x4_0000u64;
    let fault_words = [
        enc_movz(true, 1, (ro_addr >> 16) as u16, 1),
        enc_movz(true, 2, 55, 0),
        enc_ldxr(3, 3, 1),
        enc_stxr(3, 2, 3, 1), // faults on RO write; X2 must stay 55!
        RET,
    ];
    let fbytes: Vec<u8> = fault_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut rmem = GuestMemory::new();
    let mut dmem = GuestMemory::new();
    for m in [&mut rmem, &mut dmem] {
        m.map(CODE, fbytes.len(), Perms::READ_EXECUTE, &fbytes)
            .unwrap();
        m.map(ro_addr, 16, Perms::READ, &[0xaa; 16]).unwrap();
    }
    let mut rcpu = CpuState::default();
    rcpu.set_pc(CODE).unwrap();
    rcpu.write(x(30), Width::X64, EXIT);
    let mut dcpu = rcpu.clone();
    assert_eq!(
        engine.run(&mut dcpu, &mut dmem, EXIT, 20).unwrap_err(),
        run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 20).unwrap_err()
    );
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.read(x(2), Width::X64), 55);
}

#[test]
fn decode_wave3_ops_and_reject_reserved_or_unsupported() {
    // LDRSB/LDRSH unsigned imm
    assert_eq!(
        decode_dbt(enc_ldrs_uimm(false, false, 5, 31, 1)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 1,
            rn: 31,
            offset: 5,
            size: 1,
            load: true,
            sign_extend: true,
            dst_w64: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_ldrs_uimm(true, true, 3, 2, 4)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 4,
            rn: 2,
            offset: 6,
            size: 2,
            load: true,
            sign_extend: true,
            dst_w64: false,
        })
    );
    // Register-offset valid + invalid option encoding
    assert_eq!(
        decode_dbt(enc_ldst_reg_off(3, 1, 2, 0b011, true, 1, 0)),
        Ok(DbtOp::LoadStoreRegOffset {
            rt: 0,
            rn: 1,
            rm: 2,
            extend: IndexExtend::Lsl,
            shift: 3,
            size: 8,
            load: true,
            sign_extend: false,
            dst_w64: true,
        })
    );
    let bad_opt = enc_ldst_reg_off(3, 1, 2, 0b000, false, 1, 0);
    assert_eq!(
        decode_dbt(bad_opt),
        Err(DecodeError::ReservedEncoding(bad_opt))
    );
    // LDAR/STLR valid + reject o0=0
    assert_eq!(
        decode_dbt(enc_ldar_stlr(3, true, 0, 1)),
        Ok(DbtOp::LoadStoreUnscaled {
            rt: 0,
            rn: 1,
            offset: 0,
            size: 8,
            load: true,
            sign_extend: false,
            dst_w64: true,
        })
    );
    let bad_ldar = enc_ldar_stlr(3, true, 0, 1) & !(1 << 15);
    assert_eq!(
        decode_dbt(bad_ldar),
        Err(DecodeError::Unsupported(bad_ldar))
    );
    // SMADDL/UMADDL
    assert_eq!(
        decode_dbt(enc_madd_long(false, false, 2, 31, 1, 0)),
        Ok(DbtOp::MaddLong {
            rd: 0,
            rn: 1,
            rm: 2,
            ra: 31,
            signed: true,
            sub: false,
        })
    );
    assert_eq!(
        decode_dbt(enc_madd_long(true, true, 2, 3, 1, 0)),
        Ok(DbtOp::MaddLong {
            rd: 0,
            rn: 1,
            rm: 2,
            ra: 3,
            signed: false,
            sub: true,
        })
    );
}

#[test]
fn ldrsb_ldrsh_and_reg_offset_load_store_match_ref() {
    let mut data = [0u8; 256];
    data[0] = 0xfe; // -2i8
    data[1] = 0x7f; // +127i8
    data[4..6].copy_from_slice(&(-1234i16).to_le_bytes());
    data[6..8].copy_from_slice(&0x1234u16.to_le_bytes());
    data[16..20].copy_from_slice(&(-42i32).to_le_bytes());
    data[24..32].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    let words = [
        // Unsigned-imm LDRSB/LDRSH (W32 and X64 dest)
        enc_ldrs_uimm(false, false, 0, 31, 1), // LDRSB X1, [SP, #0] -> -2 (64-bit)
        enc_ldrs_uimm(false, true, 0, 31, 2),  // LDRSB W2, [SP, #0] -> 0xffff_fffe (zero-ext)
        enc_ldrs_uimm(false, false, 1, 31, 3), // LDRSB X3, [SP, #1] -> 127
        enc_ldrs_uimm(true, false, 2, 31, 4),  // LDRSH X4, [SP, #4] -> -1234 (64-bit)
        enc_ldrs_uimm(true, true, 2, 31, 5),   // LDRSH W5, [SP, #4] -> -1234 (32-bit zero-ext)
        enc_ldrs_uimm(true, false, 3, 31, 6),  // LDRSH X6, [SP, #6] -> 0x1234
        // Unscaled LDURSB/LDURSH with negative offset from X7 = SP + 16
        enc_addsub_imm(true, false, false, 7, 31, 16, false),
        enc_ldst_unscaled(0, 2, -16, 7, 8), // LDURSB X8, [X7, #-16] -> -2
        enc_ldst_unscaled(1, 3, -12, 7, 9), // LDURSH W9, [X7, #-12] -> -1234 (32-bit)
        // Register-offset loads/stores (UXTW, LSL, SXTW, SXTX with S=0 and S=1)
        enc_movz(true, 10, 4, 0),
        enc_ldst_reg_off(2, 2, 10, 0b010, true, 31, 11), // LDRSW X11, [SP, W10, UXTW #2] -> [SP+16] = -42
        enc_movz(true, 12, 3, 0),
        enc_ldst_reg_off(3, 1, 12, 0b011, true, 31, 13), // LDR X13, [SP, X12, LSL #3] -> [SP+24]
        push_mov_u64_single(14, (-2i64) as u64),         // helper inline below
        enc_ldst_reg_off(3, 0, 14, 0b110, true, 7, 13),  // STR X13, [X7, W14, SXTW #3] -> [SP+0]
        enc_ldst_reg_off(0, 2, 12, 0b111, false, 7, 15), // LDRSB X15, [X7, X12, SXTX #0] -> [SP+19] = 0xff = -1
        enc_ldst_reg_off(1, 1, 12, 0b010, true, 31, 16), // LDRH W16, [SP, W12, UXTW #1] -> [SP+6] = 0x1234
        enc_ldst_reg_off(0, 0, 10, 0b011, false, 7, 13), // STRB W13, [X7, X10] -> [SP+20] = 0x88
        enc_ldst_reg_off(0, 1, 10, 0b011, false, 7, 17), // LDRB W17, [X7, X10] -> 0x88
        enc_movz(true, 0, 0, 0),
        enc_eor_reg(true, 0, 0, 1),
        enc_eor_reg(true, 0, 0, 2),
        enc_eor_reg(true, 0, 0, 3),
        enc_eor_reg(true, 0, 0, 4),
        enc_eor_reg(true, 0, 0, 5),
        enc_eor_reg(true, 0, 0, 6),
        enc_eor_reg(true, 0, 0, 8),
        enc_eor_reg(true, 0, 0, 9),
        enc_eor_reg(true, 0, 0, 11),
        enc_eor_reg(true, 0, 0, 13),
        enc_eor_reg(true, 0, 0, 15),
        enc_eor_reg(true, 0, 0, 16),
        enc_eor_reg(true, 0, 0, 17),
        RET,
    ];
    let (cpu, rep) = check_all_budgets(
        "ldrs_regoff",
        &words,
        &data,
        Nzcv::default(),
        words.len() as u64,
    );
    assert_eq!(cpu.read(x(1), Width::X64), (-2i64) as u64);
    assert_eq!(cpu.read(x(2), Width::X64), (-2i32) as u32 as u64);
    assert_eq!(cpu.read(x(3), Width::X64), 127);
    assert_eq!(cpu.read(x(4), Width::X64), (-1234i64) as u64);
    assert_eq!(cpu.read(x(5), Width::X64), (-1234i32) as u32 as u64);
    assert_eq!(cpu.read(x(6), Width::X64), 0x1234);
    assert_eq!(cpu.read(x(8), Width::X64), (-2i64) as u64);
    assert_eq!(cpu.read(x(9), Width::X64), (-1234i32) as u32 as u64);
    assert_eq!(cpu.read(x(11), Width::X64), (-42i64) as u64);
    assert_eq!(cpu.read(x(13), Width::X64), 0x1122_3344_5566_7788);
    assert_eq!(cpu.read(x(15), Width::X64), (-1i64) as u64);
    assert_eq!(cpu.read(x(16), Width::X64), 0x1122); // upper 16 bits of X13 written to [SP+0..8]
    assert_eq!(cpu.read(x(17), Width::X64), 0x88);
    assert_eq!(rep.interpreter_steps, 0);

    // Slow-path RO LDRSB/LDRSH (hits load_helper sign-extension paths).
    let ro_addr = 0x4_0000u64;
    let ro_words = [
        enc_movz(true, 1, (ro_addr >> 16) as u16, 1),
        enc_ldrs_uimm(false, false, 0, 1, 2), // LDRSB X2, [X1] -> -128
        enc_ldrs_uimm(false, true, 0, 1, 3),  // LDRSB W3, [X1] -> 0xffff_ff80
        enc_ldrs_uimm(true, false, 1, 1, 4),  // LDRSH X4, [X1, #2] -> -32768
        enc_ldrs_uimm(true, true, 1, 1, 5),   // LDRSH W5, [X1, #2] -> 0xffff_8000
        enc_eor_reg(true, 0, 2, 3),
        enc_eor_reg(true, 0, 0, 4),
        enc_eor_reg(true, 0, 0, 5),
        RET,
    ];
    let ro_bytes: Vec<u8> = ro_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let ro_data = [0x80u8, 0x00, 0x00, 0x80];
    let mut rmem = GuestMemory::new();
    let mut dmem = GuestMemory::new();
    for m in [&mut rmem, &mut dmem] {
        m.map(CODE, ro_bytes.len(), Perms::READ_EXECUTE, &ro_bytes)
            .unwrap();
        m.map(ro_addr, ro_data.len(), Perms::READ, &ro_data)
            .unwrap();
    }
    let mut rcpu = CpuState::default();
    rcpu.set_pc(CODE).unwrap();
    rcpu.write(x(30), Width::X64, EXIT);
    let mut dcpu = rcpu.clone();
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 20).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 20).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu.read(x(2), Width::X64), (-128i64) as u64);
    assert_eq!(dcpu.read(x(3), Width::X64), (-128i32) as u32 as u64);
    assert_eq!(dcpu.read(x(4), Width::X64), (-32768i64) as u64);
    assert_eq!(dcpu.read(x(5), Width::X64), (-32768i32) as u32 as u64);
    assert_eq!(dcpu, rcpu);

    // Signed register-offset underflow (base = 8, SXTW index = -4 << 2 = -16) faults atomically.
    let uf_words = [
        enc_movz(true, 1, 8, 0),
        push_mov_u64_single(2, (-4i64) as u64),
        enc_movz(true, 3, 99, 0),
        enc_ldst_reg_off(2, 1, 2, 0b110, true, 1, 3),
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&uf_words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&uf_words, &[0u8; 128], Nzcv::default());
    let rerr = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err();
    let derr = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err();
    assert_eq!(derr, rerr);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.read(x(3), Width::X64), 99);
}

fn push_mov_u64_single(rd: u32, val: u64) -> u32 {
    // MOVN Xd, #(!val & 0xffff) for small negative values (-1..-65536).
    0x9280_0000 | ((((!val) & 0xffff) as u32) << 5) | rd
}

#[test]
fn ldxrh_stxrh_ldaxr_stlxr_ldar_stlr_and_stp_ldp_wb_match_ref() {
    let mut data = [0u8; 128];
    data[64..66].copy_from_slice(&0x1234u16.to_le_bytes());
    let words = [
        // 1. Halfword exclusive: LDXRH/STXRH succeeds (W2=0, mem=0x1235)
        enc_ldxr(1, 1, 31),
        enc_addsub_imm(false, false, false, 1, 1, 1, false),
        enc_stxr(1, 2, 1, 31),
        // 2. LDAXR/STLXR X64 succeeds (W4=0)
        enc_ldaxr(3, 3, 31),
        enc_addsub_imm(true, false, false, 3, 3, 10, false),
        enc_stlxr(3, 4, 3, 31),
        // 3. LDAR preserves monitor; STLR clears monitor -> following STLXR fails (W6=1)
        enc_ldaxr(1, 5, 31),
        enc_ldar_stlr(1, true, 7, 31),  // LDAR does not clear monitor
        enc_ldar_stlr(2, false, 7, 31), // STLR clears monitor
        enc_stlxr(1, 6, 5, 31),
        // 4. Prologue/epilogue STP/LDP pre-index & post-index (W32 & X64) clear monitor
        enc_ldaxr(3, 8, 31),
        enc_stp_ldp(true, 0b011, false, -2, 30, 31, 29), // STP X29, X30, [SP, #-16]!
        enc_stlxr(3, 9, 8, 31),                          // fails because STP cleared monitor (W9=1)
        enc_stp_ldp(false, 0b011, false, -2, 4, 31, 2),  // STP W2, W4, [SP, #-8]!
        enc_stp_ldp(false, 0b001, true, 2, 11, 31, 10),  // LDP W10, W11, [SP], #8
        enc_stp_ldp(true, 0b001, true, 2, 13, 31, 12),   // LDP X12, X13, [SP], #16
        enc_movz(true, 0, 0, 0),
        enc_add_reg(true, 0, 0, 2),
        enc_add_reg(true, 0, 0, 4),
        enc_add_reg(true, 0, 0, 6),
        enc_add_reg(true, 0, 0, 9),
        enc_add_reg(true, 0, 0, 10),
        enc_add_reg(true, 0, 0, 11),
        enc_eor_reg(true, 0, 0, 12),
        enc_eor_reg(true, 0, 0, 13),
        RET,
    ];
    let mut engine = DbtEngine::new();
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    rcpu.write(sp(), Width::X64, DATA + 64);
    dcpu.write(sp(), Width::X64, DATA + 64);
    rcpu.write(x(29), Width::X64, 0xaaaa_bbbb_cccc_dddd);
    dcpu.write(x(29), Width::X64, 0xaaaa_bbbb_cccc_dddd);
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 200).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 200).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu.read(x(2), Width::X64), 0);
    assert_eq!(dcpu.read(x(4), Width::X64), 0);
    assert_eq!(dcpu.read(x(6), Width::X64), 1);
    assert_eq!(dcpu.read(x(9), Width::X64), 1);
    assert_eq!(dcpu.read(x(12), Width::X64), 0xaaaa_bbbb_cccc_dddd);
    assert_eq!(dcpu.read(x(13), Width::X64), EXIT);
    assert_eq!(dcpu.read(sp(), Width::X64), DATA + 64);
    assert_eq!(dcpu, rcpu);
    let mut rbuf = [0u8; 128];
    let mut dbuf = [0u8; 128];
    rmem.read(DATA, &mut rbuf).unwrap();
    dmem.read(DATA, &mut dbuf).unwrap();
    assert_eq!(dbuf, rbuf);
    assert_eq!(d.interpreter_steps, 0);
}

#[test]
fn smull_umull_smaddl_umaddl_mneg_and_cls_match_ref() {
    let sentinel_nzcv = Nzcv {
        n: true,
        z: false,
        c: true,
        v: false,
    };
    let mut words = Vec::new();
    push_mov_u64(&mut words, 1, 0xdead_beef_8000_0000); // W1 = i32::MIN
    push_mov_u64(&mut words, 2, 0xcafe_babe_ffff_ffff); // W2 = -1i32 / u32::MAX
    push_mov_u64(&mut words, 3, 100);
    // SMULL X4, W1, W2 -> +2^31
    words.push(enc_madd_long(false, false, 2, 31, 1, 4));
    // UMULL X5, W2, W2 -> u32::MAX * u32::MAX = 0xffff_fffe_0000_0001
    words.push(enc_madd_long(true, false, 2, 31, 2, 5));
    // SMADDL X6, W1, W2, X3 -> +2^31 + 100
    words.push(enc_madd_long(false, false, 2, 3, 1, 6));
    // UMADDL X7, W2, W2, X3
    words.push(enc_madd_long(true, false, 2, 3, 2, 7));
    // SMSUBL X8, W1, W2, X3 -> 100 - 2^31
    words.push(enc_madd_long(false, true, 2, 3, 1, 8));
    // UMSUBL X9, W2, W2, X3
    words.push(enc_madd_long(true, true, 2, 3, 2, 9));
    // SMNEGL X10, W1, W2 (ra=31, sub=true) -> -2^31
    words.push(enc_madd_long(false, true, 2, 31, 1, 10));
    // MNEG W11, W3, W3 (zero-extended) & MNEG X12, X3, X3
    words.push(enc_madd_sub(false, true, 3, 31, 3, 11));
    words.push(enc_madd_sub(true, true, 3, 31, 3, 12));
    // CLS W32 & X64 across all sign-run boundaries
    words.push(enc_movz(true, 0, 0, 0));
    for v in [
        0u64,
        u64::MAX,
        0x8000_0000,
        0x7fff_ffff,
        0xc000_0000,
        0x0000_0001,
        0xffff_ffff_8000_0000,
        0x8000_0000_0000_0000,
        0xc000_0000_0000_0000,
    ] {
        push_mov_u64(&mut words, 13, v);
        push_mov_u64(&mut words, 14, u64::MAX);
        words.push(enc_bit_unary(false, 5, 14, 13)); // CLS W14, W13
        words.push(enc_eor_reg(true, 0, 0, 14));
        words.push(enc_bit_unary(true, 5, 15, 13)); // CLS X15, X13
        words.push(enc_eor_reg(true, 0, 0, 15));
    }
    for r in 4..=12 {
        words.push(enc_eor_reg(true, 0, 0, r));
    }
    words.push(RET);

    let (cpu, rep) = check_all_budgets(
        "maddl_mneg_cls",
        &words,
        &[0u8; 128],
        sentinel_nzcv,
        words.len() as u64,
    );
    assert_eq!(cpu.nzcv, sentinel_nzcv);
    assert_eq!(cpu.read(x(4), Width::X64), 0x8000_0000);
    assert_eq!(cpu.read(x(5), Width::X64), 0xffff_fffe_0000_0001);
    assert_eq!(cpu.read(x(6), Width::X64), 0x8000_0064);
    assert_eq!(
        cpu.read(x(7), Width::X64),
        0xffff_fffe_0000_0001u64.wrapping_add(100)
    );
    assert_eq!(cpu.read(x(8), Width::X64), 100u64.wrapping_sub(0x8000_0000));
    assert_eq!(
        cpu.read(x(9), Width::X64),
        100u64.wrapping_sub(0xffff_fffe_0000_0001)
    );
    assert_eq!(cpu.read(x(10), Width::X64), (-0x8000_0000i64) as u64);
    assert_eq!(cpu.read(x(11), Width::X64), (-10_000i32) as u32 as u64);
    assert_eq!(cpu.read(x(12), Width::X64), (-10_000i64) as u64);
    assert_eq!(rep.interpreter_steps, 0);
}

#[test]
fn decode_wave4_fp_ops_and_reject_invalid_or_reserved() {
    assert_eq!(
        decode_dbt(enc_fmov_reg(false, 1, 2)),
        Ok(DbtOp::FpMovReg {
            double: false,
            rd: 1,
            rn: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_fmov_imm(false, 0, 0x70)),
        Ok(DbtOp::FpMovImm {
            double: false,
            rd: 0,
            bits: u64::from(1.0f32.to_bits()),
        })
    );
    assert_eq!(
        decode_dbt(enc_fmov_imm(true, 3, 0x80)),
        Ok(DbtOp::FpMovImm {
            double: true,
            rd: 3,
            bits: (-2.0f64).to_bits(),
        })
    );
    assert_eq!(
        decode_dbt(enc_fmov_gpr(true, true, 0, 1)),
        Ok(DbtOp::FpMovGpr {
            double: true,
            rd: 0,
            rn: 1,
            to_gpr: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_fp_arith(true, 2, 0, 1, 2)),
        Ok(DbtOp::FpArith {
            double: true,
            op: FpArithOp::Add,
            rd: 0,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_fcmp(false, 1, 0, true)),
        Ok(DbtOp::FpCmp {
            double: false,
            rn: 1,
            rm: 0,
            zero: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_fp_cvt(true, false, 0b11, 0b001, 2, 3)),
        Ok(DbtOp::FpCvt {
            int_w64: true,
            double: false,
            kind: FpCvtKind::Fcvtzu,
            rd: 2,
            rn: 3,
        })
    );
    assert_eq!(
        decode_dbt(enc_fp_ldst_uimm(true, true, 2, 31, 31)),
        Ok(DbtOp::FpLoadStoreUimm {
            double: true,
            rt: 31,
            rn: 31,
            offset: 16,
            load: true,
        })
    );
    // Rejections: FCMP #0.0 with rm!=0 (Reserved), FCMPE, FNMUL, FMOV Xd,Sn, LDR B.
    let bad_fcmp_rm = enc_fcmp(false, 1, 2, true);
    assert_eq!(
        decode_dbt(bad_fcmp_rm),
        Err(DecodeError::ReservedEncoding(bad_fcmp_rm))
    );
    let fcmpe = enc_fcmp(false, 1, 2, false) | (1 << 4);
    let fnmul = enc_fp_arith(false, 8, 0, 1, 2);
    let fmov_mismatch = (1u32 << 31) | 0x1e26_0020; // FMOV X0, S1
    let ldr_b = 0x3d40_03e0u32; // LDR B0, [SP]
    for bad in [fcmpe, fnmul, fmov_mismatch, ldr_b] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::Unsupported(bad)));
    }
}

#[test]
fn fp_fmov_arith_and_v31_match_ref() {
    let words = [
        // FP imm8 constants: 1.0, -2.0, 0.5, 3.0
        enc_fmov_imm(false, 0, 0x70), // S0 = 1.0f32
        enc_fmov_imm(false, 1, 0x80), // S1 = -2.0f32
        enc_fmov_imm(true, 2, 0x60),  // D2 = 0.5f64
        enc_fmov_imm(true, 3, 0x08),  // D3 = 3.0f64
        // Arithmetic S & D (incl. V31 destination!)
        enc_fp_arith(false, 2, 4, 0, 1),  // S4 = 1.0 + (-2.0) = -1.0
        enc_fp_arith(false, 3, 5, 0, 1),  // S5 = 1.0 - (-2.0) = 3.0
        enc_fp_arith(false, 0, 6, 4, 5),  // S6 = -1.0 * 3.0 = -3.0
        enc_fp_arith(false, 1, 31, 6, 1), // S31 = -3.0 / -2.0 = 1.5
        enc_fp_arith(true, 2, 7, 2, 3),   // D7 = 3.5
        enc_fp_arith(true, 3, 8, 7, 2),   // D8 = 3.0
        enc_fp_arith(true, 0, 9, 7, 8),   // D9 = 10.5
        enc_fp_arith(true, 1, 30, 9, 2),  // D30 = 21.0
        // FMOV reg-to-reg (dirty upper bits of S10 must be cleared!)
        enc_fmov_reg(false, 10, 31), // S10 = S31 (1.5f32)
        enc_fmov_reg(true, 11, 30),  // D11 = D30 (21.0f64)
        // Special IEEE-754 values via GPR -> FP: -0.0, 0/0 -> NaN, 1/0 -> +Inf, -1/0 -> -Inf
        enc_movz(false, 1, 0x8000, 1), // W1 = -0.0f32
        enc_fmov_gpr(false, false, 12, 1),
        enc_fp_arith(false, 1, 13, 12, 12), // S13 = -0.0 / -0.0 = NaN
        enc_fp_arith(false, 1, 14, 0, 12),  // S14 = 1.0 / -0.0 = -Inf
        enc_fp_arith(false, 1, 15, 1, 12),  // S15 = -2.0 / -0.0 = +Inf
        enc_fp_arith(true, 3, 16, 11, 11),  // D16 = 21.0 - 21.0 = +0.0
        // Copy back to GPRs
        enc_fmov_gpr(false, true, 0, 10),
        enc_fmov_gpr(true, true, 2, 11),
        enc_fmov_gpr(false, true, 3, 14),
        enc_fmov_gpr(false, true, 4, 15),
        RET,
    ];
    let mut rfp = FpRegs::default();
    rfp.v[10] = u64::MAX; // dirty high bits on S10
    rfp.v[31] = u64::MAX;
    let mut dfp = rfp;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 200, &mut rfp).unwrap();
    let d = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 200, &mut dfp)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dfp, rfp);
    assert_eq!(dfp.v[10], u64::from(1.5f32.to_bits()));
    assert_eq!(dfp.v[11], 21.0f64.to_bits());
    assert!(f32::from_bits(dfp.v[13] as u32).is_nan());
    assert_eq!(dfp.v[14], u64::from(f32::NEG_INFINITY.to_bits()));
    assert_eq!(dfp.v[15], u64::from(f32::INFINITY.to_bits()));
}

#[test]
fn fp_fcmp_all_orderings_nan_zero_inf_match_ref() {
    let cases_f32: &[(f32, f32, Nzcv)] = &[
        (
            1.0,
            2.0,
            Nzcv {
                n: true,
                z: false,
                c: false,
                v: false,
            },
        ),
        (
            2.0,
            1.0,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: false,
            },
        ),
        (
            0.0,
            -0.0,
            Nzcv {
                n: false,
                z: true,
                c: true,
                v: false,
            },
        ),
        (
            f32::NAN,
            1.0,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: true,
            },
        ),
        (
            1.0,
            f32::NAN,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: true,
            },
        ),
        (
            f32::NAN,
            f32::NAN,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: true,
            },
        ),
        (
            f32::NEG_INFINITY,
            f32::INFINITY,
            Nzcv {
                n: true,
                z: false,
                c: false,
                v: false,
            },
        ),
        (
            f32::INFINITY,
            f32::INFINITY,
            Nzcv {
                n: false,
                z: true,
                c: true,
                v: false,
            },
        ),
    ];
    let mut engine = DbtEngine::new();
    for &(a, b, exp) in cases_f32 {
        for double in [false, true] {
            let words = [enc_fcmp(double, 0, 1, false), RET];
            let mut rfp = FpRegs::default();
            if double {
                rfp.v[0] = f64::from(a).to_bits();
                rfp.v[1] = f64::from(b).to_bits();
            } else {
                rfp.v[0] = u64::from(a.to_bits());
                rfp.v[1] = u64::from(b.to_bits());
            }
            let mut dfp = rfp;
            let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
            let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
            run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 10, &mut rfp).unwrap();
            let d = engine
                .run_with_fp(&mut dcpu, &mut dmem, EXIT, 10, &mut dfp)
                .unwrap();
            assert_eq!(dcpu.nzcv, exp, "a={a} b={b} double={double}");
            assert_eq!(dcpu, rcpu);
            assert_eq!(d.interpreter_steps, 0);
        }
    }
    // FCMP #0.0 (both S and D, incl. NaN and -0.0)
    for (v, exp) in [
        (
            -0.0f32,
            Nzcv {
                n: false,
                z: true,
                c: true,
                v: false,
            },
        ),
        (
            -1.0f32,
            Nzcv {
                n: true,
                z: false,
                c: false,
                v: false,
            },
        ),
        (
            1.0f32,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: false,
            },
        ),
        (
            f32::NAN,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: true,
            },
        ),
    ] {
        for double in [false, true] {
            let words = [enc_fcmp(double, 0, 0, true), RET];
            let mut rfp = FpRegs::default();
            rfp.v[0] = if double {
                f64::from(v).to_bits()
            } else {
                u64::from(v.to_bits())
            };
            let mut dfp = rfp;
            let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
            let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
            run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 10, &mut rfp).unwrap();
            engine
                .run_with_fp(&mut dcpu, &mut dmem, EXIT, 10, &mut dfp)
                .unwrap();
            assert_eq!(dcpu.nzcv, exp);
            assert_eq!(dcpu, rcpu);
        }
    }
}

#[test]
fn fp_conversions_saturation_rtz_and_nan_match_ref() {
    let words = [
        // SCVTF / UCVTF (all 4 width combinations)
        enc_fp_cvt(false, false, 0b00, 0b010, 0, 1), // S0 = SCVTF(W1)
        enc_fp_cvt(false, true, 0b00, 0b010, 1, 1),  // D1 = SCVTF(W1)
        enc_fp_cvt(true, false, 0b00, 0b010, 2, 2),  // S2 = SCVTF(X2)
        enc_fp_cvt(true, true, 0b00, 0b010, 3, 2),   // D3 = SCVTF(X2)
        enc_fp_cvt(false, false, 0b00, 0b011, 4, 1), // S4 = UCVTF(W1)
        enc_fp_cvt(false, true, 0b00, 0b011, 5, 1),  // D5 = UCVTF(W1)
        enc_fp_cvt(true, false, 0b00, 0b011, 6, 3),  // S6 = UCVTF(X3)
        enc_fp_cvt(true, true, 0b00, 0b011, 31, 3),  // D31 = UCVTF(X3) (V31!)
        // FCVTZS / FCVTZU on fractional, negative, NaN, +Inf, -Inf
        enc_fp_cvt(false, false, 0b11, 0b000, 4, 10), // W4 = FCVTZS(S10)
        enc_fp_cvt(false, false, 0b11, 0b001, 5, 10), // W5 = FCVTZU(S10)
        enc_fp_cvt(true, true, 0b11, 0b000, 6, 11),   // X6 = FCVTZS(D11 = NaN -> 0)
        enc_fp_cvt(true, true, 0b11, 0b001, 7, 11),   // X7 = FCVTZU(D11 = NaN -> 0)
        enc_fp_cvt(false, true, 0b11, 0b000, 8, 12),  // W8 = FCVTZS(D12 = +Inf -> i32::MAX)
        enc_fp_cvt(true, true, 0b11, 0b000, 9, 13),   // X9 = FCVTZS(D13 = -Inf -> i64::MIN)
        enc_fp_cvt(true, true, 0b11, 0b001, 10, 12),  // X10 = FCVTZU(D12 = +Inf -> u64::MAX)
        enc_fp_cvt(true, true, 0b11, 0b001, 11, 13),  // X11 = FCVTZU(D13 = -Inf -> 0)
        enc_fp_cvt(false, false, 0b11, 0b000, 31, 10), // WZR discard
        RET,
    ];
    let mut rfp = FpRegs::default();
    rfp.v[10] = u64::from((-1.9f32).to_bits());
    rfp.v[11] = f64::NAN.to_bits();
    rfp.v[12] = f64::INFINITY.to_bits();
    rfp.v[13] = f64::NEG_INFINITY.to_bits();
    let mut dfp = rfp;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    for c in [&mut rcpu, &mut dcpu] {
        c.write(x(1), Width::X64, (-7i32) as u32 as u64);
        c.write(x(2), Width::X64, i64::MIN as u64);
        c.write(x(3), Width::X64, u64::MAX);
    }
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 100, &mut rfp).unwrap();
    let d = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 100, &mut dfp)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dfp, rfp);
    assert_eq!(dcpu.read(x(4), Width::X64), (-1i32) as u32 as u64);
    assert_eq!(dcpu.read(x(5), Width::X64), 0);
    assert_eq!(dcpu.read(x(6), Width::X64), 0);
    assert_eq!(dcpu.read(x(7), Width::X64), 0);
    assert_eq!(dcpu.read(x(8), Width::X64), i32::MAX as u64);
    assert_eq!(dcpu.read(x(9), Width::X64), i64::MIN as u64);
    assert_eq!(dcpu.read(x(10), Width::X64), u64::MAX);
    assert_eq!(dcpu.read(x(11), Width::X64), 0);
    assert_eq!(dfp.v[31], (u64::MAX as f64).to_bits());
}

#[test]
fn fp_ldr_str_s_d_fast_ro_slow_monitor_and_fault_atomicity_match_ref() {
    let words = [
        enc_fmov_imm(false, 31, 0x70), // S31 = 1.0f32 (V31, not zero!)
        enc_fmov_imm(true, 30, 0x80),  // D30 = -2.0f64
        enc_fp_ldst_uimm(false, false, 1, 31, 31), // STR S31, [SP, #4]
        enc_fp_ldst_uimm(true, false, 2, 31, 30), // STR D30, [SP, #16]
        enc_fp_ldst_uimm(false, true, 1, 31, 5), // LDR S5, [SP, #4]
        enc_fp_ldst_uimm(true, true, 2, 31, 6), // LDR D6, [SP, #16]
        // STR S/D must clear exclusive monitor
        enc_ldxr(3, 1, 31),
        enc_fp_ldst_uimm(false, false, 0, 31, 31),
        enc_stxr(3, 0, 1, 31), // X0 must be 1 (failed)
        RET,
    ];
    let mut rfp = FpRegs::default();
    rfp.v[5] = u64::MAX; // verify LDR S zeros high 32 bits
    let mut dfp = rfp;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 100, &mut rfp).unwrap();
    let d = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 100, &mut dfp)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.x0, 1);
    assert_eq!(dfp.v[5], u64::from(1.0f32.to_bits()));
    assert_eq!(dfp.v[6], (-2.0f64).to_bits());
    assert_eq!(dcpu, rcpu);
    assert_eq!(dfp, rfp);
    assert_eq!(d.interpreter_steps, 0);

    // RO slow-path LDR S/D + unmapped fault atomicity leaving FP reg untouched.
    let ro_addr = 0x4_0000u64;
    let ro_words = [
        enc_movz(true, 1, (ro_addr >> 16) as u16, 1),
        enc_fp_ldst_uimm(false, true, 0, 1, 2), // LDR S2, [X1]
        enc_fp_ldst_uimm(true, true, 1, 1, 3),  // LDR D3, [X1, #8]
        enc_movz(true, 4, 0x9999, 0),
        enc_fp_ldst_uimm(true, true, 0, 4, 3), // unmapped fault; D3 stays intact
        RET,
    ];
    let ro_bytes: Vec<u8> = ro_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut ro_data = vec![0u8; 16];
    ro_data[0..4].copy_from_slice(&3.25f32.to_le_bytes());
    ro_data[8..16].copy_from_slice(&(-6.5f64).to_le_bytes());
    let mut rmem = GuestMemory::new();
    let mut dmem = GuestMemory::new();
    for m in [&mut rmem, &mut dmem] {
        m.map(CODE, ro_bytes.len(), Perms::READ_EXECUTE, &ro_bytes)
            .unwrap();
        m.map(ro_addr, ro_data.len(), Perms::READ, &ro_data)
            .unwrap();
    }
    let mut rcpu = CpuState::default();
    rcpu.set_pc(CODE).unwrap();
    rcpu.write(x(30), Width::X64, EXIT);
    let mut dcpu = rcpu.clone();
    let mut rfp = FpRegs::default();
    let mut dfp = rfp;
    let rerr = run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 20, &mut rfp).unwrap_err();
    let derr = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 20, &mut dfp)
        .unwrap_err();
    assert_eq!(derr, rerr);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dfp, rfp);
    assert_eq!(dfp.v[2], u64::from(3.25f32.to_bits()));
    assert_eq!(dfp.v[3], (-6.5f64).to_bits());
}

#[test]
fn decode_wave5_fp_alu_ops_and_reject_unsupported() {
    for (double, opc, exp) in [
        (false, 1, FpUnaryOp::Abs),
        (true, 2, FpUnaryOp::Neg),
        (false, 3, FpUnaryOp::Sqrt),
        (false, 5, FpUnaryOp::CvtPrecision), // S -> D
        (true, 4, FpUnaryOp::CvtPrecision),  // D -> S
        (false, 8, FpUnaryOp::RintN),
        (true, 9, FpUnaryOp::RintP),
        (false, 10, FpUnaryOp::RintM),
        (true, 11, FpUnaryOp::RintZ),
    ] {
        assert_eq!(
            decode_dbt(enc_fp_unary(double, opc, 2, 3)),
            Ok(DbtOp::FpUnary {
                double,
                op: exp,
                rd: 2,
                rn: 3,
            })
        );
    }
    // Reject mismatched FCVT S->S (double=false, opc=4) and D->D (double=true, opc=5).
    for bad in [
        enc_fp_unary(false, 4, 0, 1),
        enc_fp_unary(true, 5, 0, 1),
        enc_fp_unary(false, 12, 0, 1), // FRINTA (not added)
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::Unsupported(bad)));
    }
    assert_eq!(
        decode_dbt(enc_fp_arith(true, 4, 0, 1, 2)),
        Ok(DbtOp::FpArith {
            double: true,
            op: FpArithOp::Max,
            rd: 0,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_fp_arith(false, 5, 0, 1, 2)),
        Ok(DbtOp::FpArith {
            double: false,
            op: FpArithOp::Min,
            rd: 0,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_fcsel(true, 12, 1, 2, 3)),
        Ok(DbtOp::FpCSelect {
            double: true,
            rd: 1,
            rn: 2,
            rm: 3,
            cond: 12,
        })
    );
    for (o1, o0, np, na) in [
        (false, false, false, false), // FMADD
        (false, true, true, false),   // FMSUB
        (true, false, true, true),    // FNMADD
        (true, true, false, true),    // FNMSUB
    ] {
        assert_eq!(
            decode_dbt(enc_fp_fma(true, o1, o0, 0, 1, 2, 3)),
            Ok(DbtOp::FpFma {
                double: true,
                rd: 0,
                rn: 1,
                rm: 2,
                ra: 3,
                neg_prod: np,
                neg_acc: na,
            })
        );
    }
}

#[test]
fn fp_unary_abs_neg_sqrt_cvt_precision_and_rounding_match_ref() {
    let words = [
        // FABS / FNEG / FSQRT / FCVT precision on S & D
        enc_fp_unary(false, 1, 10, 0),  // S10 = |S0| (-3.5 -> 3.5)
        enc_fp_unary(false, 2, 11, 10), // S11 = -S10 (-3.5)
        enc_fp_unary(false, 3, 12, 1),  // S12 = sqrt(S1 = 9.0 -> 3.0)
        enc_fp_unary(false, 5, 13, 2),  // D13 = f64(S2 = 1.5)
        enc_fp_unary(true, 4, 14, 3),   // S14 = f32(D3 = -2.25)
        enc_fp_unary(true, 1, 15, 3),   // D15 = |D3|
        enc_fp_unary(true, 2, 16, 4),   // D16 = -D4 (-0.0 -> +0.0)
        enc_fp_unary(true, 3, 17, 5),   // D17 = sqrt(D5 = 16.0 -> 4.0)
        enc_fp_unary(false, 3, 18, 0),  // S18 = sqrt(-3.5) = NaN
        enc_fp_unary(true, 3, 19, 4),   // D19 = sqrt(-0.0) = -0.0
        // Rounding ties-to-even + ceil + floor + trunc on S & D
        enc_fp_unary(false, 8, 20, 6),  // FRINTN S20, 2.5 -> 2.0
        enc_fp_unary(false, 8, 21, 7),  // FRINTN S21, 3.5 -> 4.0
        enc_fp_unary(false, 9, 22, 8),  // FRINTP S22, -0.5 -> -0.0
        enc_fp_unary(false, 10, 23, 8), // FRINTM S23, -0.5 -> -1.0
        enc_fp_unary(false, 11, 24, 8), // FRINTZ S24, -0.5 -> -0.0
        enc_fp_unary(true, 8, 25, 9),   // FRINTN D25, -2.5 -> -2.0
        enc_fp_unary(true, 9, 26, 9),   // FRINTP D26, -2.5 -> -2.0
        enc_fp_unary(true, 10, 27, 9),  // FRINTM D27, -2.5 -> -3.0
        enc_fp_unary(true, 11, 31, 9),  // FRINTZ D31, -2.5 -> -2.0 (V31!)
        RET,
    ];
    let mut rfp = FpRegs::default();
    rfp.v[0] = u64::from((-3.5f32).to_bits());
    rfp.v[1] = u64::from(9.0f32.to_bits());
    rfp.v[2] = u64::from(1.5f32.to_bits());
    rfp.v[3] = (-2.25f64).to_bits();
    rfp.v[4] = (-0.0f64).to_bits();
    rfp.v[5] = 16.0f64.to_bits();
    rfp.v[6] = u64::from(2.5f32.to_bits());
    rfp.v[7] = u64::from(3.5f32.to_bits());
    rfp.v[8] = u64::from((-0.5f32).to_bits());
    rfp.v[9] = (-2.5f64).to_bits();
    rfp.v[14] = u64::MAX; // dirty high bits on D->S dest
    let mut dfp = rfp;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 100, &mut rfp).unwrap();
    let d = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 100, &mut dfp)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dfp, rfp);
    assert_eq!(dfp.v[10], u64::from(3.5f32.to_bits()));
    assert_eq!(dfp.v[11], u64::from((-3.5f32).to_bits()));
    assert_eq!(dfp.v[12], u64::from(3.0f32.to_bits()));
    assert_eq!(dfp.v[13], 1.5f64.to_bits());
    assert_eq!(dfp.v[14], u64::from((-2.25f32).to_bits()));
    assert_eq!(dfp.v[15], 2.25f64.to_bits());
    assert_eq!(dfp.v[16], 0.0f64.to_bits());
    assert_eq!(dfp.v[17], 4.0f64.to_bits());
    assert!(f32::from_bits(dfp.v[18] as u32).is_nan());
    assert_eq!(dfp.v[19], (-0.0f64).to_bits());
    assert_eq!(dfp.v[20], u64::from(2.0f32.to_bits()));
    assert_eq!(dfp.v[21], u64::from(4.0f32.to_bits()));
    assert_eq!(dfp.v[22], u64::from((-0.0f32).to_bits()));
    assert_eq!(dfp.v[23], u64::from((-1.0f32).to_bits()));
    assert_eq!(dfp.v[24], u64::from((-0.0f32).to_bits()));
    assert_eq!(dfp.v[25], (-2.0f64).to_bits());
    assert_eq!(dfp.v[26], (-2.0f64).to_bits());
    assert_eq!(dfp.v[27], (-3.0f64).to_bits());
    assert_eq!(dfp.v[31], (-2.0f64).to_bits());
}

#[test]
fn fp_fmax_fmin_ieee_nan_signed_zero_and_fcsel_all_16_conds_match_ref() {
    let words = [
        // FMAX/FMIN signed-zero & NaN propagation (S and D)
        enc_fp_arith(false, 4, 10, 0, 1), // FMAX(+0.0, -0.0) -> +0.0
        enc_fp_arith(false, 4, 11, 1, 0), // FMAX(-0.0, +0.0) -> +0.0
        enc_fp_arith(false, 5, 12, 0, 1), // FMIN(+0.0, -0.0) -> -0.0
        enc_fp_arith(false, 5, 13, 1, 0), // FMIN(-0.0, +0.0) -> -0.0
        enc_fp_arith(false, 4, 14, 2, 0), // FMAX(sNaN, +0.0) -> quiet NaN
        enc_fp_arith(true, 4, 15, 3, 4),  // FMAX(+0.0, -0.0) -> +0.0
        enc_fp_arith(true, 5, 16, 4, 3),  // FMIN(-0.0, +0.0) -> -0.0
        enc_fp_arith(true, 5, 17, 3, 5),  // FMIN(+0.0, NaN) -> quiet NaN
        RET,
    ];
    let mut rfp = FpRegs::default();
    rfp.v[0] = u64::from(0.0f32.to_bits());
    rfp.v[1] = u64::from((-0.0f32).to_bits());
    rfp.v[2] = u64::from(0x7f80_0001u32); // sNaN f32
    rfp.v[3] = 0.0f64.to_bits();
    rfp.v[4] = (-0.0f64).to_bits();
    rfp.v[5] = 0x7ff0_0000_0000_0001u64; // sNaN f64
    let mut dfp = rfp;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 100, &mut rfp).unwrap();
    let d = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 100, &mut dfp)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dfp, rfp);
    assert_eq!(dfp.v[10], 0);
    assert_eq!(dfp.v[11], 0);
    assert_eq!(dfp.v[12], 0x8000_0000);
    assert_eq!(dfp.v[13], 0x8000_0000);
    assert_eq!(dfp.v[14], 0x7fc0_0001); // quiet bit set
    assert_eq!(dfp.v[15], 0);
    assert_eq!(dfp.v[16], 0x8000_0000_0000_0000);
    assert_eq!(dfp.v[17], 0x7ff8_0000_0000_0001); // quiet bit set

    // FCSEL across all 16 cond codes & all 16 NZCV states (S and D).
    let mut sel_words = Vec::new();
    for double in [false, true] {
        for cond in 0u32..16 {
            sel_words.push(enc_fcsel(double, cond, cond, 30, 31));
        }
    }
    sel_words.push(RET);
    for bits in 0u32..16 {
        let nzcv = Nzcv {
            n: bits & 8 != 0,
            z: bits & 4 != 0,
            c: bits & 2 != 0,
            v: bits & 1 != 0,
        };
        let mut rfp = FpRegs::default();
        rfp.v[30] = 0x1111_2222_3333_4444;
        rfp.v[31] = 0xaaaa_bbbb_cccc_dddd;
        let mut dfp = rfp;
        let (mut rcpu, mut rmem) = setup(&sel_words, &[0u8; 128], nzcv);
        let (mut dcpu, mut dmem) = setup(&sel_words, &[0u8; 128], nzcv);
        run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 200, &mut rfp).unwrap();
        let d = engine
            .run_with_fp(&mut dcpu, &mut dmem, EXIT, 200, &mut dfp)
            .unwrap();
        assert_eq!(d.interpreter_steps, 0);
        assert_eq!(dcpu.nzcv, nzcv);
        assert_eq!(dfp, rfp);
    }
}

#[test]
fn fp_fma_fmadd_fmsub_fnmadd_fnmsub_single_rounding_match_ref() {
    let words = [
        // Basic S/D checks: rn=2.0, rm=3.0, ra=10.0
        enc_fp_fma(false, false, false, 10, 0, 1, 2), // FMADD:  2*3+10 = 16
        enc_fp_fma(false, false, true, 11, 0, 1, 2),  // FMSUB:  10-2*3 = 4
        enc_fp_fma(false, true, false, 12, 0, 1, 2),  // FNMADD: -(2*3+10) = -16
        enc_fp_fma(false, true, true, 13, 0, 1, 2),   // FNMSUB: 2*3-10 = -4
        enc_fp_fma(true, false, false, 14, 3, 4, 5),  // FMADD D
        enc_fp_fma(true, false, true, 15, 3, 4, 5),   // FMSUB D
        enc_fp_fma(true, true, false, 16, 3, 4, 5),   // FNMADD D
        enc_fp_fma(true, true, true, 17, 3, 4, 5),    // FNMSUB D
        // Single-rounding proof: (1.0 + 2^-27) * (1.0 + 2^-27) - 1.0 = 2^-26 + 2^-54.
        // Double-rounded (mul then sub) loses the 2^-54 term; true FMA keeps it!
        enc_fp_fma(true, true, true, 18, 6, 6, 7),
        // Same for f32: (1.0 + 2^-12) * (1.0 + 2^-12) - 1.0 = 2^-11 + 2^-24.
        enc_fp_fma(false, true, true, 19, 8, 8, 9),
        RET,
    ];
    let mut rfp = FpRegs::default();
    rfp.v[0] = u64::from(2.0f32.to_bits());
    rfp.v[1] = u64::from(3.0f32.to_bits());
    rfp.v[2] = u64::from(10.0f32.to_bits());
    rfp.v[3] = 2.0f64.to_bits();
    rfp.v[4] = 3.0f64.to_bits();
    rfp.v[5] = 10.0f64.to_bits();
    let x64 = 1.0f64 + f64::from_bits(0x3e40_0000_0000_0000); // 2^-27
    rfp.v[6] = x64.to_bits();
    rfp.v[7] = 1.0f64.to_bits();
    let x32 = 1.0f32 + 2.0f32.powi(-12);
    rfp.v[8] = u64::from(x32.to_bits());
    rfp.v[9] = u64::from(1.0f32.to_bits());
    let mut dfp = rfp;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_fp(&mut rcpu, &mut rmem, EXIT, 100, &mut rfp).unwrap();
    let d = engine
        .run_with_fp(&mut dcpu, &mut dmem, EXIT, 100, &mut dfp)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dfp, rfp);
    assert_eq!(dfp.v[10], u64::from(16.0f32.to_bits()));
    assert_eq!(dfp.v[11], u64::from(4.0f32.to_bits()));
    assert_eq!(dfp.v[12], u64::from((-16.0f32).to_bits()));
    assert_eq!(dfp.v[13], u64::from((-4.0f32).to_bits()));
    assert_eq!(dfp.v[14], 16.0f64.to_bits());
    assert_eq!(dfp.v[15], 4.0f64.to_bits());
    assert_eq!(dfp.v[16], (-16.0f64).to_bits());
    assert_eq!(dfp.v[17], (-4.0f64).to_bits());
    assert_eq!(dfp.v[18], x64.mul_add(x64, -1.0).to_bits());
    assert_ne!(dfp.v[18], (std::hint::black_box(x64 * x64) - 1.0).to_bits());
    assert_eq!(dfp.v[19], u64::from(x32.mul_add(x32, -1.0).to_bits()));
    assert_ne!(
        dfp.v[19],
        u64::from((std::hint::black_box(x32 * x32) - 1.0).to_bits())
    );
}

#[test]
fn decode_wave6_neon_ops_and_reject_reserved_or_unsupported() {
    assert_eq!(
        decode_dbt(enc_vec_ldst_q(true, 2, 31, 31)),
        Ok(DbtOp::VecLoadStoreUimm {
            rt: 31,
            rn: 31,
            offset: 32,
            load: true,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_movi(true, false, 0b1110, 0xab, 3)),
        Ok(DbtOp::VecMovi {
            rd: 3,
            lo: 0xabab_abab_abab_abab,
            hi: 0xabab_abab_abab_abab,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_dup_gpr(true, 0b00100, 1, 2)),
        Ok(DbtOp::VecDupGpr {
            q: true,
            elem: VecElemSize::S32,
            rd: 1,
            rn: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_logic(true, false, 1, 0, 1, 2)),
        Ok(DbtOp::VecLogic {
            q: true,
            op: VecLogicOp::Bic,
            rd: 0,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_int_addsub(true, true, 3, 0, 1, 2)),
        Ok(DbtOp::VecIntAddSub {
            q: true,
            elem: VecElemSize::D64,
            sub: true,
            rd: 0,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_mul(true, true, 4, 5, 6)),
        Ok(DbtOp::VecFpArith {
            q: true,
            double: true,
            op: FpArithOp::Mul,
            rd: 4,
            rn: 5,
            rm: 6,
        })
    );
    // Reserved encodings: Q=0 with D64 lanes.
    for bad in [
        enc_vec_dup_gpr(false, 0b01000, 0, 1),
        enc_vec_int_addsub(false, false, 3, 0, 1, 2),
        enc_vec_fp_addsub(false, false, true, 0, 1, 2),
        enc_vec_fp_mul(false, true, 0, 1, 2),
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }
    // Unsupported: ORN (u=0, size=3), MOVI cmode=1000 (halfword).
    for bad in [
        enc_vec_logic(true, false, 3, 0, 1, 2),
        enc_vec_movi(true, false, 0b1000, 1, 0),
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::Unsupported(bad)));
    }
}

#[test]
fn neon_ldr_str_q_fast_ro_slow_cross_region_monitor_and_fault_atomicity() {
    let mut data = [0u8; 128];
    data[0..8].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    data[8..16].copy_from_slice(&0xfedc_ba98_7654_3210u64.to_le_bytes());
    let words = [
        enc_vec_ldst_q(true, 0, 31, 31),  // LDR Q31, [SP]
        enc_vec_ldst_q(false, 1, 31, 31), // STR Q31, [SP, #16]
        enc_vec_ldst_q(true, 1, 31, 2),   // LDR Q2, [SP, #16]
        // STR Q must clear exclusive monitor
        enc_ldxr(3, 1, 31),
        enc_vec_ldst_q(false, 2, 31, 2),
        enc_stxr(3, 0, 1, 31), // X0 == 1
        RET,
    ];
    let mut rvec = VecRegs::default();
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.x0, 1);
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[2], 0x0123_4567_89ab_cdef);
    assert_eq!(dvec.hi[2], 0xfedc_ba98_7654_3210);
    let mut rbuf = [0u8; 128];
    let mut dbuf = [0u8; 128];
    rmem.read(DATA, &mut rbuf).unwrap();
    dmem.read(DATA, &mut dbuf).unwrap();
    assert_eq!(dbuf, rbuf);

    // Cross-region 16-byte LDR Q / STR Q straddling two adjacent RW mappings (slow pair helper)
    // + fault atomicity on partially mapped tail.
    let cross_words = [
        enc_vec_ldst_q(true, 0, 31, 0),
        enc_vec_ldst_q(false, 0, 1, 0),
        enc_vec_ldst_q(true, 0, 1, 3),
        RET,
    ];
    let cbytes: Vec<u8> = cross_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut rmem = GuestMemory::new();
    let mut dmem = GuestMemory::new();
    for m in [&mut rmem, &mut dmem] {
        m.map(CODE, cbytes.len(), Perms::READ_EXECUTE, &cbytes)
            .unwrap();
        m.map(
            0x4_0000,
            8,
            Perms::READ_WRITE,
            &0x1111_2222_3333_4444u64.to_le_bytes(),
        )
        .unwrap();
        m.map(
            0x4_0008,
            8,
            Perms::READ_WRITE,
            &0x5555_6666_7777_8888u64.to_le_bytes(),
        )
        .unwrap();
        m.map(0x5_0000, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
        m.map(0x5_0008, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
    }
    let mut rcpu = CpuState::default();
    rcpu.set_pc(CODE).unwrap();
    rcpu.write(sp(), Width::X64, 0x4_0000);
    rcpu.write(x(1), Width::X64, 0x5_0000);
    rcpu.write(x(30), Width::X64, EXIT);
    let mut dcpu = rcpu.clone();
    let mut rvec = VecRegs::default();
    let mut dvec = rvec;
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 20, &mut rvec).unwrap();
    engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 20, &mut dvec)
        .unwrap();
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[3], 0x1111_2222_3333_4444);
    assert_eq!(dvec.hi[3], 0x5555_6666_7777_8888);

    // Fault atomicity: STR Q into 8-byte mapped / 8-byte unmapped leaves first 8 bytes intact.
    let fault_words = [enc_vec_ldst_q(false, 0, 1, 0), RET];
    let fbytes: Vec<u8> = fault_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut rmem = GuestMemory::new();
    let mut dmem = GuestMemory::new();
    for m in [&mut rmem, &mut dmem] {
        m.map(CODE, fbytes.len(), Perms::READ_EXECUTE, &fbytes)
            .unwrap();
        m.map(0x6_0000, 8, Perms::READ_WRITE, &[0x77; 8]).unwrap();
    }
    let mut rcpu = CpuState::default();
    rcpu.set_pc(CODE).unwrap();
    rcpu.write(x(1), Width::X64, 0x6_0000);
    rcpu.write(x(30), Width::X64, EXIT);
    let mut dcpu = rcpu.clone();
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0xaaaa_bbbb_cccc_dddd;
    let mut dvec = rvec;
    assert_eq!(
        engine
            .run_with_vec(&mut dcpu, &mut dmem, EXIT, 10, &mut dvec)
            .unwrap_err(),
        run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 10, &mut rvec).unwrap_err()
    );
    assert_eq!(dmem.read_u64(0x6_0000).unwrap(), 0x7777_7777_7777_7777);
}

#[test]
fn neon_movi_dup_and_bitwise_and_orr_eor_bic_match_ref() {
    let words = [
        // MOVI byte/word(shifted)/dword (Q=1 and Q=0 zero-ext hi)
        enc_vec_movi(true, false, 0b1110, 0xaa, 0), // V0.16B = 0xaa..
        enc_vec_movi(false, false, 0b1110, 0x55, 1), // V1.8B = 0x55.. (hi = 0)
        enc_vec_movi(true, false, 0b0100, 0x12, 2), // V2.4S = 0x0012_0000..
        enc_vec_movi(true, true, 0b1110, 0b1010_0101, 3), // V3.2D = 0xff00_ff00_00ff_00ff
        // DUP GPR -> 16B / 8H / 4S / 2D / 2S (Q=0)
        enc_movz(true, 1, 0x1234, 0),
        enc_movk(true, 1, 0x5678, 1),
        enc_movk(true, 1, 0x9abc, 2),
        enc_movk(true, 1, 0xdef0, 3),
        enc_vec_dup_gpr(true, 0b00001, 4, 1),   // 16B of 0x34
        enc_vec_dup_gpr(true, 0b00010, 5, 1),   // 8H of 0x1234
        enc_vec_dup_gpr(true, 0b00100, 6, 1),   // 4S of 0x5678_1234
        enc_vec_dup_gpr(true, 0b01000, 7, 1),   // 2D of X1
        enc_vec_dup_gpr(false, 0b00100, 8, 31), // 2S of WZR = 0 (hi = 0)
        // Vector bitwise: AND / ORR / EOR / BIC (16B & 8B)
        enc_vec_logic(true, false, 0, 10, 0, 3), // AND 16B
        enc_vec_logic(true, false, 2, 11, 2, 3), // ORR 16B
        enc_vec_logic(true, true, 0, 12, 0, 7),  // EOR 16B
        enc_vec_logic(true, false, 1, 13, 0, 3), // BIC 16B (V0 & !V3)
        enc_vec_logic(false, true, 0, 14, 0, 7), // EOR 8B (hi must be 0!)
        // Scalar FP write must clear upper 64 bits of V10!
        enc_fmov_imm(false, 10, 0x70),
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.hi[1] = u64::MAX;
    rvec.hi[8] = u64::MAX;
    rvec.hi[14] = u64::MAX;
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[0], 0xaaaa_aaaa_aaaa_aaaa);
    assert_eq!(dvec.hi[1], 0);
    assert_eq!(dvec.lo[2], 0x0012_0000_0012_0000);
    assert_eq!(dvec.lo[3], 0xff00_ff00_00ff_00ff);
    assert_eq!(dvec.hi[3], 0xff00_ff00_00ff_00ff);
    assert_eq!(dvec.lo[4], 0x3434_3434_3434_3434);
    assert_eq!(dvec.lo[5], 0x1234_1234_1234_1234);
    assert_eq!(dvec.lo[6], 0x5678_1234_5678_1234);
    assert_eq!(dvec.hi[7], 0xdef0_9abc_5678_1234);
    assert_eq!(dvec.hi[8], 0);
    assert_eq!(dvec.lo[10], u64::from(1.0f32.to_bits()));
    assert_eq!(dvec.hi[10], 0); // cleared by scalar FP write
    assert_eq!(dvec.lo[13], 0xaaaa_aaaa_aaaa_aaaa & !0xff00_ff00_00ff_00ff);
    assert_eq!(dvec.hi[14], 0);
}

#[test]
fn neon_int_add_sub_16b_8h_4s_2d_and_fp_fadd_fsub_fmul_4s_2d_match_ref() {
    let words = [
        // Integer ADD/SUB across all lane widths + wrapping overflow
        enc_vec_int_addsub(true, false, 0, 10, 0, 1), // ADD 16B
        enc_vec_int_addsub(true, true, 0, 11, 0, 1),  // SUB 16B
        enc_vec_int_addsub(true, false, 1, 12, 0, 1), // ADD 8H
        enc_vec_int_addsub(true, true, 1, 13, 0, 1),  // SUB 8H
        enc_vec_int_addsub(true, false, 2, 14, 0, 1), // ADD 4S
        enc_vec_int_addsub(true, true, 2, 15, 0, 1),  // SUB 4S
        enc_vec_int_addsub(true, false, 3, 16, 0, 1), // ADD 2D
        enc_vec_int_addsub(true, true, 3, 17, 0, 1),  // SUB 2D
        enc_vec_int_addsub(false, false, 2, 18, 0, 1), // ADD 2S (hi = 0)
        // FP vector FADD/FSUB/FMUL (4S, 2D, 2S)
        enc_vec_fp_addsub(true, false, false, 20, 2, 3), // FADD 4S
        enc_vec_fp_addsub(true, true, false, 21, 2, 3),  // FSUB 4S
        enc_vec_fp_mul(true, false, 22, 2, 3),           // FMUL 4S
        enc_vec_fp_addsub(true, false, true, 23, 4, 5),  // FADD 2D
        enc_vec_fp_addsub(true, true, true, 24, 4, 5),   // FSUB 2D
        enc_vec_fp_mul(true, true, 25, 4, 5),            // FMUL 2D
        enc_vec_fp_addsub(false, false, false, 26, 2, 3), // FADD 2S (hi = 0)
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x00ff_7fff_8000_0001;
    rvec.hi[0] = 0xffff_ffff_0000_0002;
    rvec.lo[1] = 0x0101_0002_0001_ffff;
    rvec.hi[1] = 0x0000_0001_ffff_fffe;
    rvec.lo[2] = u64::from(1.5f32.to_bits()) | (u64::from((-2.5f32).to_bits()) << 32);
    rvec.hi[2] = u64::from(0.0f32.to_bits()) | (u64::from(f32::INFINITY.to_bits()) << 32);
    rvec.lo[3] = u64::from(2.0f32.to_bits()) | (u64::from(4.0f32.to_bits()) << 32);
    rvec.hi[3] = u64::from((-0.0f32).to_bits()) | (u64::from(2.0f32.to_bits()) << 32);
    rvec.lo[4] = 3.25f64.to_bits();
    rvec.hi[4] = (-1.5f64).to_bits();
    rvec.lo[5] = 0.75f64.to_bits();
    rvec.hi[5] = 4.0f64.to_bits();
    rvec.hi[18] = u64::MAX;
    rvec.hi[26] = u64::MAX;
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[18], 0);
    assert_eq!(dvec.hi[26], 0);
    assert_eq!(dvec.lo[23], 4.0f64.to_bits());
    assert_eq!(dvec.hi[25], (-6.0f64).to_bits());
}

#[test]
fn decode_wave7_neon_ops_and_reject_reserved_or_unsupported() {
    assert_eq!(
        decode_dbt(enc_vec_ldst_unscaled_q(false, -16, 31, 31)),
        Ok(DbtOp::VecLoadStoreUimm {
            rt: 31,
            rn: 31,
            offset: -16,
            load: false,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_ext(true, 13, 0, 1, 2)),
        Ok(DbtOp::VecExt {
            q: true,
            rd: 0,
            rn: 1,
            rm: 2,
            index: 13,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_ext(false, 8, 0, 1, 2)),
        Err(DecodeError::ReservedEncoding(enc_vec_ext(
            false, 8, 0, 1, 2
        )))
    );
    for (size, exp) in [
        (1, VecLogicOp::Bsl),
        (2, VecLogicOp::Bit),
        (3, VecLogicOp::Bif),
    ] {
        assert_eq!(
            decode_dbt(enc_vec_logic(true, true, size, 0, 1, 2)),
            Ok(DbtOp::VecLogic {
                q: true,
                op: exp,
                rd: 0,
                rn: 1,
                rm: 2,
            })
        );
    }
    for (op, exp) in [(0, VecCmpOp::Eq), (1, VecCmpOp::Gt), (2, VecCmpOp::Ge)] {
        assert_eq!(
            decode_dbt(enc_vec_int_cmp(true, op, 2, 0, 1, 2)),
            Ok(DbtOp::VecIntCmp {
                q: true,
                elem: VecElemSize::S32,
                op: exp,
                rd: 0,
                rn: 1,
                rm: 2,
            })
        );
    }
    assert_eq!(
        decode_dbt(enc_vec_int_cmp(true, 0, 3, 0, 1, 2)),
        Err(DecodeError::Unsupported(enc_vec_int_cmp(
            true, 0, 3, 0, 1, 2
        )))
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_div(true, true, 0, 1, 2)),
        Ok(DbtOp::VecFpArith {
            q: true,
            double: true,
            op: FpArithOp::Div,
            rd: 0,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_sign(true, true, false, 3, 4)),
        Ok(DbtOp::VecFpSign {
            q: true,
            double: false,
            neg: true,
            rd: 3,
            rn: 4,
        })
    );
    for bad in [
        enc_vec_fp_div(false, true, 0, 1, 2),
        enc_vec_fp_sign(false, false, true, 0, 1),
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }
}

#[test]
fn neon_ldur_stur_q_signed_offsets_and_underflow_fault_atomicity() {
    let words = [
        enc_addsub_imm(true, false, false, 1, 31, 256, false),
        enc_vec_ldst_unscaled_q(false, -19, 1, 0), // unaligned negative STUR Q0, [X1, #-19]
        enc_vec_ldst_unscaled_q(true, -19, 1, 2),  // LDUR Q2, [X1, #-19]
        enc_vec_ldst_unscaled_q(false, 255, 1, 0), // max positive imm9=+255
        enc_vec_ldst_unscaled_q(true, 255, 1, 3),
        // STUR Q must clear exclusive monitor
        enc_ldxr(3, 4, 31),
        enc_vec_ldst_unscaled_q(false, -256, 1, 0), // min negative imm9=-256
        enc_stxr(3, 0, 4, 31),                      // X0 == 1
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x0102_0304_0506_0708;
    rvec.hi[0] = 0x1112_1314_1516_1718;
    let mut dvec = rvec;
    let data = [0u8; 544];
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    let mut engine = DbtEngine::new();
    let r = run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.x0, 1);
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[2], rvec.lo[0]);
    assert_eq!(dvec.hi[2], rvec.hi[0]);
    assert_eq!(dvec.lo[3], rvec.lo[0]);
    assert_eq!(dvec.hi[3], rvec.hi[0]);

    // Negative underflow fault at base = 8, offset = -16 leaves Q5 intact.
    let uf_words = [
        enc_movz(true, 1, 8, 0),
        enc_vec_ldst_unscaled_q(true, -16, 1, 5),
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&uf_words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&uf_words, &[0u8; 128], Nzcv::default());
    let mut rvec = VecRegs::default();
    rvec.lo[5] = 0xdead_beef_cafe_babe;
    let mut dvec = rvec;
    assert_eq!(
        engine
            .run_with_vec(&mut dcpu, &mut dmem, EXIT, 10, &mut dvec)
            .unwrap_err(),
        run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 10, &mut rvec).unwrap_err()
    );
    assert_eq!(dvec.lo[5], 0xdead_beef_cafe_babe);
}

#[test]
fn neon_ext_bsl_bit_bif_match_ref() {
    let words = [
        // EXT 16B: idx 0, 1, 5, 15; EXT 8B: idx 0, 3, 7
        enc_vec_ext(true, 0, 10, 0, 1),
        enc_vec_ext(true, 1, 11, 0, 1),
        enc_vec_ext(true, 5, 12, 0, 1),
        enc_vec_ext(true, 15, 13, 0, 1),
        enc_vec_ext(false, 0, 14, 0, 1),
        enc_vec_ext(false, 3, 15, 0, 1),
        enc_vec_ext(false, 7, 16, 0, 1),
        // BSL / BIT / BIF (16B and 8B, incl. aliasing)
        enc_vec_logic(true, true, 1, 20, 0, 1), // BSL V20, V0, V1
        enc_vec_logic(true, true, 2, 21, 0, 1), // BIT V21, V0, V1
        enc_vec_logic(true, true, 3, 22, 0, 1), // BIF V22, V0, V1
        enc_vec_logic(false, true, 1, 23, 0, 1), // BSL 8B (hi = 0)
        enc_vec_logic(false, true, 2, 24, 0, 1), // BIT 8B (hi = 0)
        enc_vec_logic(false, true, 3, 25, 0, 1), // BIF 8B (hi = 0)
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x0706_0504_0302_0100;
    rvec.hi[0] = 0x0f0e_0d0c_0b0a_0908;
    rvec.lo[1] = 0x1716_1514_1312_1110;
    rvec.hi[1] = 0x1f1e_1d1c_1b1a_1918;
    for r in [20, 21, 22, 23, 24, 25] {
        rvec.lo[r] = 0x00ff_0f0f_55aa_33cc;
        rvec.hi[r] = 0xff00_f0f0_aa55_cc33;
    }
    for r in [14, 15, 16] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[12], 0x0c0b_0a09_0807_0605);
    assert_eq!(dvec.hi[12], 0x1413_1211_100f_0e0d);
    assert_eq!(dvec.hi[14], 0);
    assert_eq!(dvec.hi[15], 0);
    assert_eq!(dvec.hi[16], 0);
    assert_eq!(dvec.hi[23], 0);
    assert_eq!(dvec.hi[24], 0);
    assert_eq!(dvec.hi[25], 0);
}

#[test]
fn neon_int_cmp_cmeq_cmgt_cmge_and_fp_fdiv_fabs_fneg_match_ref() {
    let words = [
        // Integer compare CMEQ/CMGT/CMGE across 16B/8H/4S and 8B
        enc_vec_int_cmp(true, 0, 0, 10, 0, 1),  // CMEQ 16B
        enc_vec_int_cmp(true, 1, 0, 11, 0, 1),  // CMGT 16B (signed!)
        enc_vec_int_cmp(true, 2, 0, 12, 0, 1),  // CMGE 16B (signed!)
        enc_vec_int_cmp(true, 0, 1, 13, 0, 1),  // CMEQ 8H
        enc_vec_int_cmp(true, 1, 1, 14, 0, 1),  // CMGT 8H
        enc_vec_int_cmp(true, 2, 1, 15, 0, 1),  // CMGE 8H
        enc_vec_int_cmp(true, 0, 2, 16, 0, 1),  // CMEQ 4S
        enc_vec_int_cmp(true, 1, 2, 17, 0, 1),  // CMGT 4S
        enc_vec_int_cmp(true, 2, 2, 18, 0, 1),  // CMGE 4S
        enc_vec_int_cmp(false, 2, 2, 19, 0, 1), // CMGE 2S (hi = 0)
        // Vector FP FDIV, FABS, FNEG (4S, 2D, 2S)
        enc_vec_fp_div(true, false, 20, 2, 3),      // FDIV 4S
        enc_vec_fp_div(true, true, 21, 4, 5),       // FDIV 2D
        enc_vec_fp_div(false, false, 22, 2, 3),     // FDIV 2S (hi = 0)
        enc_vec_fp_sign(true, false, false, 23, 2), // FABS 4S
        enc_vec_fp_sign(true, true, false, 24, 2),  // FNEG 4S
        enc_vec_fp_sign(true, false, true, 25, 4),  // FABS 2D
        enc_vec_fp_sign(true, true, true, 26, 4),   // FNEG 2D
        enc_vec_fp_sign(false, true, false, 27, 2), // FNEG 2S (hi = 0)
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x807f_0000_8000_0001;
    rvec.hi[0] = 0xffff_fffe_7fff_ffff;
    rvec.lo[1] = 0x7f80_0000_7fff_0001;
    rvec.hi[1] = 0xffff_ffff_8000_0000;
    rvec.lo[2] = u64::from((-9.0f32).to_bits()) | (u64::from(0.0f32.to_bits()) << 32);
    rvec.hi[2] = u64::from((-0.0f32).to_bits()) | (u64::from(f32::NEG_INFINITY.to_bits()) << 32);
    rvec.lo[3] = u64::from(3.0f32.to_bits()) | (u64::from((-2.0f32).to_bits()) << 32);
    rvec.hi[3] = u64::from(0.0f32.to_bits()) | (u64::from(2.0f32.to_bits()) << 32);
    rvec.lo[4] = (-12.5f64).to_bits();
    rvec.hi[4] = (-0.0f64).to_bits();
    rvec.lo[5] = 2.5f64.to_bits();
    rvec.hi[5] = 0.0f64.to_bits();
    for r in [19, 22, 27] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 128], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[19], 0);
    assert_eq!(dvec.hi[22], 0);
    assert_eq!(dvec.hi[27], 0);
    assert_eq!(dvec.lo[20] as u32, (-3.0f32).to_bits());
    assert_eq!(dvec.lo[21], (-5.0f64).to_bits());
    assert_eq!(dvec.lo[25], 12.5f64.to_bits());
    assert_eq!(dvec.hi[26], 0.0f64.to_bits());
}

fn enc_vec_shift_imm(q: bool, u: bool, immh: u32, immb: u32, opcode: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30)
        | (u32::from(u) << 29)
        | 0x0f00_0400
        | (immh << 19)
        | (immb << 16)
        | (opcode << 11)
        | (rn << 5)
        | rd
}

fn enc_vec_mul(q: bool, size: u32, rm: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e20_9c00 | (size << 22) | (rm << 16) | (rn << 5) | rd
}

fn enc_vec_dup_elem(q: bool, imm5: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e00_0400 | (imm5 << 16) | (rn << 5) | rd
}

fn enc_vec_umov(q: bool, imm5: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e00_3c00 | (imm5 << 16) | (rn << 5) | rd
}

fn enc_vec_ins_gpr(imm5: u32, rn: u32, rd: u32) -> u32 {
    0x4e00_1c00 | (imm5 << 16) | (rn << 5) | rd
}

fn enc_fmov_d1(to_gpr: bool, rn: u32, rd: u32) -> u32 {
    (if to_gpr { 0x9eae_0000 } else { 0x9eaf_0000 }) | (rn << 5) | rd
}

fn enc_vec_ld1_st1(q: bool, load: bool, post: bool, rm: u32, size: u32, rn: u32, rt: u32) -> u32 {
    (u32::from(q) << 30)
        | 0x0c00_7000
        | (u32::from(post) << 23)
        | (u32::from(load) << 22)
        | (if post { rm << 16 } else { 0 })
        | (size << 10)
        | (rn << 5)
        | rt
}

#[test]
fn decode_wave8_neon_ops_and_reject_reserved_or_unsupported() {
    // SHL / SSHR / USHR
    assert_eq!(
        decode_dbt(enc_vec_shift_imm(true, false, 1, 0, 0b01010, 2, 3)),
        Ok(DbtOp::VecShiftImm {
            q: true,
            elem: VecElemSize::B8,
            op: VecShiftOp::Shl,
            shift: 0,
            rd: 3,
            rn: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_shift_imm(true, true, 1, 0, 0b00000, 2, 3)),
        Ok(DbtOp::VecShiftImm {
            q: true,
            elem: VecElemSize::B8,
            op: VecShiftOp::Ushr,
            shift: 8,
            rd: 3,
            rn: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_shift_imm(true, false, 8, 0, 0b00000, 4, 5)),
        Ok(DbtOp::VecShiftImm {
            q: true,
            elem: VecElemSize::D64,
            op: VecShiftOp::Sshr,
            shift: 64,
            rd: 5,
            rn: 4,
        })
    );
    let bad_shift_q0_d64 = enc_vec_shift_imm(false, false, 8, 1, 0b01010, 0, 1);
    assert_eq!(
        decode_dbt(bad_shift_q0_d64),
        Err(DecodeError::ReservedEncoding(bad_shift_q0_d64))
    );
    let bad_shift_opc = enc_vec_shift_imm(true, false, 1, 1, 0b11111, 0, 1);
    assert_eq!(
        decode_dbt(bad_shift_opc),
        Err(DecodeError::Unsupported(bad_shift_opc))
    );
    // MOVI (immh == 0) still decodes cleanly.
    assert!(matches!(decode_dbt(0x4f00_e400), Ok(DbtOp::VecMovi { .. })));

    // MUL
    assert_eq!(
        decode_dbt(enc_vec_mul(true, 2, 3, 4, 5)),
        Ok(DbtOp::VecIntMul {
            q: true,
            elem: VecElemSize::S32,
            rd: 5,
            rn: 4,
            rm: 3,
        })
    );
    let bad_mul_d64 = enc_vec_mul(true, 3, 0, 1, 2);
    assert_eq!(
        decode_dbt(bad_mul_d64),
        Err(DecodeError::ReservedEncoding(bad_mul_d64))
    );
    let pmul = enc_vec_mul(true, 0, 0, 1, 2) | (1 << 29);
    assert_eq!(decode_dbt(pmul), Err(DecodeError::Unsupported(pmul)));

    // DUP element, UMOV, INS, FMOV D[1]
    assert_eq!(
        decode_dbt(enc_vec_dup_elem(false, (15 << 1) | 1, 31, 4)),
        Ok(DbtOp::VecDupElem {
            q: false,
            elem: VecElemSize::B8,
            index: 15,
            rd: 4,
            rn: 31,
        })
    );
    for bad in [
        enc_vec_dup_elem(false, 8, 0, 1),
        enc_vec_dup_elem(true, 0, 0, 1),
        enc_vec_umov(true, 1, 0, 1),
        enc_vec_umov(false, 8, 0, 1),
        enc_vec_ins_gpr(0, 0, 1),
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }
    let bad_ins_q0 = enc_vec_ins_gpr(1, 0, 1) & !(1 << 30);
    assert_eq!(
        decode_dbt(bad_ins_q0),
        Err(DecodeError::Unsupported(bad_ins_q0))
    );
    assert_eq!(
        decode_dbt(enc_vec_umov(true, 0b11000, 3, 4)),
        Ok(DbtOp::VecUmov {
            elem: VecElemSize::D64,
            index: 1,
            rd: 4,
            rn: 3,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_ins_gpr(0b11000, 4, 3)),
        Ok(DbtOp::VecInsGpr {
            elem: VecElemSize::D64,
            index: 1,
            rd: 3,
            rn: 4,
        })
    );
    assert_eq!(
        decode_dbt(enc_fmov_d1(true, 7, 8)),
        Ok(DbtOp::VecUmov {
            elem: VecElemSize::D64,
            index: 1,
            rd: 8,
            rn: 7,
        })
    );
    assert_eq!(
        decode_dbt(enc_fmov_d1(false, 8, 7)),
        Ok(DbtOp::VecInsGpr {
            elem: VecElemSize::D64,
            index: 1,
            rd: 7,
            rn: 8,
        })
    );

    // LD1 / ST1
    assert_eq!(
        decode_dbt(enc_vec_ld1_st1(true, true, false, 0, 0, 5, 6)),
        Ok(DbtOp::VecLd1St1 {
            q: true,
            load: true,
            rt: 6,
            rn: 5,
            post: VecPostIndex::None,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_ld1_st1(false, false, true, 31, 0, 5, 6)),
        Ok(DbtOp::VecLd1St1 {
            q: false,
            load: false,
            rt: 6,
            rn: 5,
            post: VecPostIndex::Imm,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_ld1_st1(true, true, true, 9, 2, 5, 6)),
        Ok(DbtOp::VecLd1St1 {
            q: true,
            load: true,
            rt: 6,
            rn: 5,
            post: VecPostIndex::Reg(9),
        })
    );
    // 2-register LD1 (opcode 0b1010) stays Unsupported.
    let ld1_2reg = (enc_vec_ld1_st1(true, true, false, 0, 0, 5, 6) & !0xf000) | 0xa000;
    assert_eq!(
        decode_dbt(ld1_2reg),
        Err(DecodeError::Unsupported(ld1_2reg))
    );
}

#[test]
fn neon_shifts_shl_ushr_sshr_match_ref() {
    let words = [
        // SHL: 16B (#0,#1,#3,#7), 8H (#5,#15), 4S (#17,#31), 2D (#33,#63), Q=0
        enc_vec_shift_imm(true, false, 1, 0, 0b01010, 0, 1), // SHL 16B #0
        enc_vec_shift_imm(true, false, 1, 1, 0b01010, 0, 2), // SHL 16B #1
        enc_vec_shift_imm(true, false, 1, 3, 0b01010, 0, 3), // SHL 16B #3
        enc_vec_shift_imm(true, false, 1, 7, 0b01010, 0, 4), // SHL 16B #7
        enc_vec_shift_imm(true, false, 2, 5, 0b01010, 0, 5), // SHL 8H #5
        enc_vec_shift_imm(true, false, 3, 7, 0b01010, 0, 6), // SHL 8H #15
        enc_vec_shift_imm(true, false, 6, 1, 0b01010, 0, 7), // SHL 4S #17
        enc_vec_shift_imm(true, false, 7, 7, 0b01010, 0, 8), // SHL 4S #31
        enc_vec_shift_imm(true, false, 12, 1, 0b01010, 0, 9), // SHL 2D #33
        enc_vec_shift_imm(true, false, 15, 7, 0b01010, 0, 10), // SHL 2D #63
        enc_vec_shift_imm(false, false, 1, 3, 0b01010, 0, 11), // SHL 8B #3 (hi=0)
        // USHR: 16B (#1,#5,#8), 8H (#9,#16), 4S (#19,#32), 2D (#37,#64), Q=0
        enc_vec_shift_imm(true, true, 1, 7, 0b00000, 0, 12), // USHR 16B #1
        enc_vec_shift_imm(true, true, 1, 3, 0b00000, 0, 13), // USHR 16B #5
        enc_vec_shift_imm(true, true, 1, 0, 0b00000, 0, 14), // USHR 16B #8 -> 0
        enc_vec_shift_imm(true, true, 2, 7, 0b00000, 0, 15), // USHR 8H #9
        enc_vec_shift_imm(true, true, 2, 0, 0b00000, 0, 16), // USHR 8H #16 -> 0
        enc_vec_shift_imm(true, true, 5, 5, 0b00000, 0, 17), // USHR 4S #19
        enc_vec_shift_imm(true, true, 4, 0, 0b00000, 0, 18), // USHR 4S #32 -> 0
        enc_vec_shift_imm(true, true, 11, 3, 0b00000, 0, 19), // USHR 2D #37
        enc_vec_shift_imm(true, true, 8, 0, 0b00000, 0, 20), // USHR 2D #64 -> 0
        enc_vec_shift_imm(false, true, 2, 3, 0b00000, 0, 21), // USHR 4H #13 (hi=0)
        // SSHR: 16B (#1,#4,#7,#8), 8H (#9,#16), 4S (#19,#32), 2D (#37,#64), Q=0 + V31
        enc_vec_shift_imm(true, false, 1, 7, 0b00000, 0, 22), // SSHR 16B #1
        enc_vec_shift_imm(true, false, 1, 4, 0b00000, 0, 23), // SSHR 16B #4
        enc_vec_shift_imm(true, false, 1, 1, 0b00000, 0, 24), // SSHR 16B #7
        enc_vec_shift_imm(true, false, 1, 0, 0b00000, 0, 25), // SSHR 16B #8
        enc_vec_shift_imm(true, false, 2, 7, 0b00000, 0, 26), // SSHR 8H #9
        enc_vec_shift_imm(true, false, 2, 0, 0b00000, 0, 27), // SSHR 8H #16
        enc_vec_shift_imm(true, false, 5, 5, 0b00000, 0, 28), // SSHR 4S #19
        enc_vec_shift_imm(true, false, 4, 0, 0b00000, 0, 29), // SSHR 4S #32
        enc_vec_shift_imm(true, false, 11, 3, 0b00000, 0, 30), // SSHR 2D #37
        enc_vec_shift_imm(true, false, 8, 0, 0b00000, 0, 31), // SSHR 2D #64 (V31)
        enc_vec_shift_imm(false, false, 4, 5, 0b00000, 0, 14), // SSHR 2S #27 (hi=0)
        // In-place aliasing rd == rn (SSHR 16B #2)
        enc_vec_shift_imm(true, false, 1, 6, 0b00000, 0, 0),
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x8081_feff_0001_7f03;
    rvec.hi[0] = 0x7f80_01ff_857a_9c12;
    for r in [11, 14, 21] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[11], 0);
    assert_eq!(dvec.hi[14], 0);
    assert_eq!(dvec.hi[21], 0);
    assert_eq!(dvec.lo[16], 0);
    assert_eq!(dvec.hi[16], 0);
    assert_eq!(dvec.lo[18], 0);
    assert_eq!(dvec.lo[20], 0);
    assert_eq!(dvec.lo[31], u64::MAX); // negative sign fill
    assert_eq!(dvec.hi[31], 0); // positive sign fill
}

#[test]
fn neon_int_mul_match_ref() {
    let words = [
        enc_vec_mul(true, 0, 1, 0, 10),  // MUL 16B
        enc_vec_mul(true, 1, 1, 0, 11),  // MUL 8H
        enc_vec_mul(true, 2, 1, 0, 12),  // MUL 4S
        enc_vec_mul(false, 0, 1, 0, 13), // MUL 8B (hi=0)
        enc_vec_mul(false, 1, 1, 0, 14), // MUL 4H (hi=0)
        enc_vec_mul(false, 2, 1, 0, 15), // MUL 2S (hi=0)
        enc_vec_mul(true, 2, 1, 0, 31),  // MUL 4S -> V31
        enc_vec_mul(true, 0, 0, 0, 0),   // MUL 16B aliasing V0*V0 -> V0
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x80ff_7f03_dead_beef;
    rvec.hi[0] = 0x1234_5678_9abc_def1;
    rvec.lo[1] = 0xfd02_817f_0102_0304;
    rvec.hi[1] = 0xffff_fffe_8000_0003;
    for r in [13, 14, 15] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[13], 0);
    assert_eq!(dvec.hi[14], 0);
    assert_eq!(dvec.hi[15], 0);
}

#[test]
fn neon_dup_elem_umov_ins_fmov_lane_match_ref() {
    let words = [
        // DUP element
        enc_vec_dup_elem(true, (15 << 1) | 1, 0, 10), // DUP V10.16B, V0.B[15]
        enc_vec_dup_elem(false, (15 << 1) | 1, 0, 11), // DUP V11.8B, V0.B[15] (hi=0)
        enc_vec_dup_elem(true, (7 << 2) | 2, 0, 12),  // DUP V12.8H, V0.H[7]
        enc_vec_dup_elem(false, (5 << 2) | 2, 0, 13), // DUP V13.4H, V0.H[5] (hi=0)
        enc_vec_dup_elem(true, (3 << 3) | 4, 0, 14),  // DUP V14.4S, V0.S[3]
        enc_vec_dup_elem(false, (2 << 3) | 4, 0, 15), // DUP V15.2S, V0.S[2] (hi=0)
        enc_vec_dup_elem(true, (1 << 4) | 8, 0, 16),  // DUP V16.2D, V0.D[1]
        enc_vec_dup_elem(true, (1 << 2) | 2, 16, 16), // Aliasing rd == rn
        // UMOV GPR <- lane
        enc_vec_umov(false, (14 << 1) | 1, 0, 1), // UMOV W1, V0.B[14]
        enc_vec_umov(false, (7 << 2) | 2, 0, 2),  // UMOV W2, V0.H[7]
        enc_vec_umov(false, (2 << 3) | 4, 0, 3),  // UMOV W3, V0.S[2]
        enc_vec_umov(true, (1 << 4) | 8, 0, 4),   // UMOV X4, V0.D[1]
        enc_vec_umov(true, 8, 31, 5),             // UMOV X5, V31.D[0]
        enc_vec_umov(true, 8, 0, 31),             // UMOV XZR, V0.D[0] (discard)
        // INS lane <- GPR (preserves all other lanes)
        enc_vec_ins_gpr((13 << 1) | 1, 6, 20), // INS V20.B[13], W6
        enc_vec_ins_gpr((2 << 2) | 2, 6, 20),  // INS V20.H[2], W6
        enc_vec_ins_gpr((3 << 3) | 4, 6, 20),  // INS V20.S[3], W6
        enc_vec_ins_gpr(8, 31, 20),            // INS V20.D[0], XZR
        enc_vec_ins_gpr((1 << 4) | 8, 7, 31),  // INS V31.D[1], X7
        // FMOV D[1] <-> X
        enc_fmov_d1(true, 20, 8),  // FMOV X8, V20.D[1]
        enc_fmov_d1(false, 7, 21), // FMOV V21.D[1], X7 (preserves D[0])
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x1122_3344_5566_7788;
    rvec.hi[0] = 0x99aa_bbcc_ddee_ff01;
    rvec.lo[20] = 0x0102_0304_0506_0708;
    rvec.hi[20] = 0x090a_0b0c_0d0e_0f10;
    rvec.lo[21] = 0xcafe_babe_dead_beef;
    rvec.hi[21] = 0x1111_2222_3333_4444;
    rvec.lo[31] = 0xfeed_face_1234_5678;
    for r in [11, 13, 15] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64], Nzcv::default());
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(6), Width::X64, 0xffff_ffff_abcd_ef99);
        cpu.write(x(7), Width::X64, 0x1357_9bdf_2468_ace0);
        for r in [1, 2, 3] {
            cpu.write(x(r), Width::X64, u64::MAX);
        }
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec.hi[11], 0);
    assert_eq!(dvec.hi[13], 0);
    assert_eq!(dvec.hi[15], 0);
    assert_eq!(dcpu.read(x(1), Width::X64), 0xaa);
    assert_eq!(dcpu.read(x(2), Width::X64), 0x99aa);
    assert_eq!(dcpu.read(x(3), Width::X64), 0xddee_ff01);
    assert_eq!(dcpu.read(x(4), Width::X64), 0x99aa_bbcc_ddee_ff01);
    assert_eq!(dcpu.read(x(5), Width::X64), 0xfeed_face_1234_5678);
    assert_eq!(dvec.lo[21], 0xcafe_babe_dead_beef);
    assert_eq!(dvec.hi[21], 0x1357_9bdf_2468_ace0);
}

#[test]
fn neon_ld1_st1_post_index_and_fault_atomicity_match_ref() {
    let words = [
        enc_vec_ld1_st1(true, true, false, 0, 0, 0, 10), // LD1 {V10.16B}, [X0]
        enc_vec_ld1_st1(true, true, true, 31, 0, 0, 11), // LD1 {V11.16B}, [X0], #16
        enc_vec_ld1_st1(false, true, true, 31, 0, 0, 12), // LD1 {V12.8B}, [X0], #8 (hi=0)
        enc_vec_ld1_st1(true, true, true, 2, 2, 0, 31),  // LD1 {V31.4S}, [X0], X2
        enc_vec_ld1_st1(true, false, true, 31, 0, 1, 10), // ST1 {V10.16B}, [X1], #16
        enc_vec_ld1_st1(false, false, true, 31, 0, 1, 12), // ST1 {V12.8B}, [X1], #8
        enc_vec_ld1_st1(true, false, true, 2, 0, 1, 31), // ST1 {V31.16B}, [X1], X2
        // Base == SP post-index
        enc_vec_ld1_st1(false, true, true, 31, 3, 31, 13), // LD1 {V13.1D}, [SP], #8
        // ST1 clears exclusive monitor: LDXR -> ST1 -> STXR must fail (status = 1).
        enc_ldxr(3, 5, 3),
        enc_vec_ld1_st1(false, false, false, 0, 0, 3, 13), // ST1 {V13.8B}, [X3]
        enc_stxr(3, 6, 5, 3),
        // Post-index self-increment (rm == rn)
        enc_vec_ld1_st1(true, true, true, 4, 0, 4, 14), // LD1 {V14.16B}, [X4], X4
        RET,
    ];
    let mut data = [0u8; 128];
    for (i, b) in data.iter_mut().take(64).enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    let mut rvec = VecRegs::default();
    rvec.hi[12] = u64::MAX;
    rvec.hi[13] = u64::MAX;
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(0), Width::X64, DATA);
        cpu.write(x(1), Width::X64, DATA + 64);
        cpu.write(x(2), Width::X64, 24);
        cpu.write(x(3), Width::X64, DATA + 112);
        cpu.write(x(4), Width::X64, DATA);
        cpu.write(sp(), Width::X64, DATA);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec.hi[12], 0);
    assert_eq!(dvec.hi[13], 0);
    assert_eq!(dcpu.read(x(6), Width::X64), 1); // STXR failed after ST1
    assert_eq!(dcpu.read(x(4), Width::X64), DATA.wrapping_add(DATA));
    let mut rb = [0u8; 128];
    let mut db = [0u8; 128];
    rmem.read(DATA, &mut rb).unwrap();
    dmem.read(DATA, &mut db).unwrap();
    assert_eq!(db, rb);
    assert_eq!(dcpu.read(x(0), Width::X64), DATA + 16 + 8 + 24);
    assert_eq!(dcpu.read(x(1), Width::X64), DATA + 64 + 16 + 8 + 24);
    assert_eq!(dcpu.read(sp(), Width::X64), DATA + 8);

    // Fault atomicity on post-index LD1: Vt and X0 remain unchanged.
    let fault_words = [
        enc_vec_ld1_st1(true, true, true, 31, 0, 0, 10), // LD1 {V10.16B}, [X0], #16 -> fault
        RET,
    ];
    let mut rf = VecRegs::default();
    rf.lo[10] = 0x1122_3344_5566_7788;
    rf.hi[10] = 0x99aa_bbcc_ddee_ff00;
    let mut df = rf;
    let (mut rcpu_f, mut rmem_f) = setup(&fault_words, &[0u8; 32], Nzcv::default());
    let (mut dcpu_f, mut dmem_f) = setup(&fault_words, &[0u8; 32], Nzcv::default());
    for cpu in [&mut rcpu_f, &mut dcpu_f] {
        cpu.write(x(0), Width::X64, 0x9_0000);
    }
    let mut eng_f = DbtEngine::new();
    let rerr = run_dbt_ref_with_vec(&mut rcpu_f, &mut rmem_f, EXIT, 20, &mut rf).unwrap_err();
    let derr = eng_f
        .run_with_vec(&mut dcpu_f, &mut dmem_f, EXIT, 20, &mut df)
        .unwrap_err();
    assert!(matches!(rerr, MachineError::Memory { .. }));
    assert!(matches!(derr, MachineError::Memory { .. }));
    assert_eq!(df, rf);
    assert_eq!(dcpu_f.read(x(0), Width::X64), 0x9_0000);
}
fn enc_vec_permute(q: bool, size: u32, rm: u32, opcode: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e00_0800 | (size << 22) | (rm << 16) | (opcode << 12) | (rn << 5) | rd
}

fn enc_vec_fp_fma(q: bool, sub: bool, double: bool, rm: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30)
        | (u32::from(sub) << 23)
        | (u32::from(double) << 22)
        | 0x0e20_cc00
        | (rm << 16)
        | (rn << 5)
        | rd
}

fn enc_vec_fp_cvt(q: bool, unsigned: bool, to_int: bool, double: bool, rn: u32, rd: u32) -> u32 {
    let base = if to_int { 0x0ea1_b800 } else { 0x0e21_d800 };
    (u32::from(q) << 30)
        | (u32::from(unsigned) << 29)
        | (u32::from(double) << 22)
        | base
        | (rn << 5)
        | rd
}

fn enc_vec_addv(q: bool, size: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e31_b800 | (size << 22) | (rn << 5) | rd
}

fn enc_vec_minmaxv(q: bool, unsigned: bool, min: bool, size: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30)
        | (u32::from(unsigned) << 29)
        | 0x0e30_a800
        | (size << 22)
        | (u32::from(min) << 16)
        | (rn << 5)
        | rd
}

#[test]
fn decode_wave9_neon_ops_and_reject_reserved_or_unsupported() {
    assert_eq!(
        decode_dbt(enc_vec_permute(true, 0, 2, 3, 1, 3)),
        Ok(DbtOp::VecPermute {
            q: true,
            elem: VecElemSize::B8,
            op: VecPermuteOp::Zip1,
            rd: 3,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_permute(true, 3, 2, 6, 1, 3)),
        Ok(DbtOp::VecPermute {
            q: true,
            elem: VecElemSize::D64,
            op: VecPermuteOp::Trn2,
            rd: 3,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_permute(false, 3, 0, 3, 1, 2)),
        Err(DecodeError::ReservedEncoding(enc_vec_permute(
            false, 3, 0, 3, 1, 2
        )))
    );
    assert_eq!(
        decode_dbt(enc_vec_permute(true, 0, 0, 0, 1, 2)),
        Err(DecodeError::Unsupported(enc_vec_permute(
            true, 0, 0, 0, 1, 2
        )))
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_fma(true, true, true, 2, 1, 3)),
        Ok(DbtOp::VecFpFma {
            q: true,
            double: true,
            sub: true,
            rd: 3,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_cvt(true, true, true, false, 1, 2)),
        Ok(DbtOp::VecFpCvt {
            q: true,
            double: false,
            kind: FpCvtKind::Fcvtzu,
            rd: 2,
            rn: 1,
        })
    );
    for bad in [
        enc_vec_fp_fma(false, false, true, 0, 1, 2),
        enc_vec_fp_cvt(false, false, false, true, 1, 2),
        enc_vec_fp_cvt(false, true, true, true, 1, 2),
        enc_vec_addv(false, 2, 1, 2),
        enc_vec_addv(true, 3, 1, 2),
        enc_vec_minmaxv(false, false, false, 2, 1, 2),
        enc_vec_minmaxv(true, true, true, 3, 1, 2),
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }
    assert_eq!(
        decode_dbt(enc_vec_addv(true, 1, 4, 5)),
        Ok(DbtOp::VecReduce {
            q: true,
            elem: VecElemSize::H16,
            op: VecReduceOp::Addv,
            rd: 5,
            rn: 4,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_minmaxv(false, true, true, 0, 4, 5)),
        Ok(DbtOp::VecReduce {
            q: false,
            elem: VecElemSize::B8,
            op: VecReduceOp::Uminv,
            rd: 5,
            rn: 4,
        })
    );
}

#[test]
fn neon_permutes_zip_uzp_trn_match_ref() {
    let mut words = Vec::new();
    let mut expected_zero_hi = Vec::new();
    let mut dst = 2u32;
    for &op in &[1u32, 2, 3, 5, 6, 7] {
        for &size in &[0u32, 1, 2, 3] {
            for &q in &[true, false] {
                if !q && size == 3 {
                    continue;
                }
                let rd = if dst == 30 { 31 } else { dst };
                words.push(enc_vec_permute(q, size, 1, op, 0, rd));
                if !q {
                    expected_zero_hi.push(rd as usize);
                }
                dst = (dst + 1) % 28 + 2;
            }
        }
    }
    // Note: use fresh dst regs across one sweep (2..=31? we have 42 combos -> split into 2 batches).
    // Verify batch 1 directly in one sequential stream; aliasing rd==rn tested at end.
    words.push(enc_vec_permute(true, 0, 1, 3, 0, 0)); // ZIP1 V0.16B, V0, V1 (in-place)
    words.push(RET);

    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x0706_0504_0302_0100;
    rvec.hi[0] = 0x0f0e_0d0c_0b0a_0908;
    rvec.lo[1] = 0x1716_1514_1312_1110;
    rvec.hi[1] = 0x1f1e_1d1c_1b1a_1918;
    rvec.hi[2..32].fill(u64::MAX);
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 200, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 200, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    // Run every permute op+size+q individually with fresh dst so no combo is overwritten.
    for &op in &[1u32, 2, 3, 5, 6, 7] {
        for &size in &[0u32, 1, 2, 3] {
            for &q in &[true, false] {
                if !q && size == 3 {
                    continue;
                }
                let prog = [enc_vec_permute(q, size, 1, op, 0, 31), RET];
                let mut rv = VecRegs::default();
                rv.lo[0] = 0x8776_6554_4332_2110;
                rv.hi[0] = 0xf7e6_d5c4_b3a2_9180;
                rv.lo[1] = 0x0f1e_2d3c_4b5a_6978;
                rv.hi[1] = 0x8f9e_adbc_cbda_e9f8;
                rv.hi[31] = u64::MAX;
                let mut dv = rv;
                let (mut rc, mut rm) = setup(&prog, &[0u8; 32], Nzcv::default());
                let (mut dc, mut dm) = setup(&prog, &[0u8; 32], Nzcv::default());
                run_dbt_ref_with_vec(&mut rc, &mut rm, EXIT, 20, &mut rv).unwrap();
                let rep = engine
                    .run_with_vec(&mut dc, &mut dm, EXIT, 20, &mut dv)
                    .unwrap();
                assert_eq!(rep.interpreter_steps, 0);
                assert_eq!(dv, rv, "mismatch op={op} size={size} q={q}");
                if !q {
                    assert_eq!(dv.hi[31], 0, "hi not zeroed op={op} size={size}");
                }
            }
        }
    }
    let _ = expected_zero_hi;
}

#[test]
fn neon_fp_fmla_fmls_single_rounding_match_ref() {
    // (1 + 2^-12)^2 - 1 != mul - 1 for f32; (1 + 2^-27)^2 - 1 != mul - 1 for f64.
    let x32 = std::hint::black_box(1.0f32 + f32::from_bits(0x3980_0000)); // 2^-12
    let x64 = std::hint::black_box(1.0f64 + f64::from_bits(0x3e40_0000_0000_0000)); // 2^-27
    let words = [
        enc_vec_fp_fma(true, false, false, 1, 0, 10),  // FMLA 4S
        enc_vec_fp_fma(true, true, false, 1, 0, 11),   // FMLS 4S
        enc_vec_fp_fma(false, false, false, 1, 0, 12), // FMLA 2S (hi=0)
        enc_vec_fp_fma(true, false, true, 3, 2, 13),   // FMLA 2D
        enc_vec_fp_fma(true, true, true, 3, 2, 14),    // FMLS 2D
        enc_vec_fp_fma(true, false, false, 1, 0, 0),   // FMLA 4S aliasing rd == rn
        enc_vec_fp_fma(true, true, true, 3, 2, 31),    // FMLS 2D -> V31
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = u64::from(x32.to_bits()) | (u64::from(2.5f32.to_bits()) << 32);
    rvec.hi[0] = u64::from((-0.0f32).to_bits()) | (u64::from(f32::NAN.to_bits()) << 32);
    rvec.lo[1] = u64::from(x32.to_bits()) | (u64::from((-3.0f32).to_bits()) << 32);
    rvec.hi[1] = u64::from(4.0f32.to_bits()) | (u64::from(2.0f32.to_bits()) << 32);
    rvec.lo[10] = u64::from((-1.0f32).to_bits()) | (u64::from(1.25f32.to_bits()) << 32);
    rvec.hi[10] = u64::from(0.0f32.to_bits()) | (u64::from(1.0f32.to_bits()) << 32);
    rvec.lo[11] = u64::from(1.0f32.to_bits()) | (u64::from(2.0f32.to_bits()) << 32);
    rvec.hi[11] = u64::from((-0.0f32).to_bits()) | (u64::from(1.0f32.to_bits()) << 32);
    rvec.lo[12] = u64::from((-1.0f32).to_bits()) | (u64::from(0.5f32.to_bits()) << 32);
    rvec.hi[12] = u64::MAX;
    rvec.lo[2] = x64.to_bits();
    rvec.hi[2] = (-4.5f64).to_bits();
    rvec.lo[3] = x64.to_bits();
    rvec.hi[3] = 3.25f64.to_bits();
    rvec.lo[13] = (-1.0f64).to_bits();
    rvec.hi[13] = 0.5f64.to_bits();
    rvec.lo[14] = 1.0f64.to_bits();
    rvec.hi[14] = (-2.0f64).to_bits();
    rvec.lo[31] = 1.0f64.to_bits();
    rvec.hi[31] = 10.0f64.to_bits();
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[12], 0);
    // Prove true single rounding (non-fused mul - 1.0 drops the low-order bit).
    assert_eq!(dvec.lo[10] as u32, x32.mul_add(x32, -1.0).to_bits());
    assert_ne!(dvec.lo[10] as u32, (x32 * x32 - 1.0).to_bits());
    assert_eq!(dvec.lo[13], x64.mul_add(x64, -1.0).to_bits());
    assert_ne!(dvec.lo[13], (x64 * x64 - 1.0).to_bits());
}

#[test]
fn neon_fp_cvt_vector_saturation_rtz_and_nan_match_ref() {
    let words = [
        enc_vec_fp_cvt(true, false, false, false, 0, 10), // SCVTF 4S
        enc_vec_fp_cvt(true, true, false, false, 0, 11),  // UCVTF 4S
        enc_vec_fp_cvt(false, false, false, false, 0, 12), // SCVTF 2S (hi=0)
        enc_vec_fp_cvt(true, false, true, false, 1, 13),  // FCVTZS 4S
        enc_vec_fp_cvt(true, true, true, false, 1, 14),   // FCVTZU 4S
        enc_vec_fp_cvt(false, true, true, false, 1, 15),  // FCVTZU 2S (hi=0)
        enc_vec_fp_cvt(true, false, false, true, 2, 16),  // SCVTF 2D
        enc_vec_fp_cvt(true, true, false, true, 2, 17),   // UCVTF 2D
        enc_vec_fp_cvt(true, false, true, true, 3, 18),   // FCVTZS 2D
        enc_vec_fp_cvt(true, true, true, true, 3, 19),    // FCVTZU 2D
        enc_vec_fp_cvt(true, false, true, false, 1, 1),   // Aliasing rd == rn
        enc_vec_fp_cvt(true, false, false, true, 2, 31),  // V31
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = u64::from((-42i32) as u32) | (u64::from(0u32) << 32);
    rvec.hi[0] = u64::from(12345u32) | (u64::from(i32::MIN as u32) << 32);
    rvec.lo[1] = u64::from((-2.9f32).to_bits()) | (u64::from(f32::NAN.to_bits()) << 32);
    rvec.hi[1] = u64::from(1e20f32.to_bits()) | (u64::from(f32::NEG_INFINITY.to_bits()) << 32);
    rvec.lo[2] = (-999_999i64) as u64;
    rvec.hi[2] = u64::MAX;
    rvec.lo[3] = (-7.9f64).to_bits();
    rvec.hi[3] = f64::NAN.to_bits();
    for r in [12, 15] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[12], 0);
    assert_eq!(dvec.hi[15], 0);
    assert_eq!(dvec.lo[13] as u32, (-2i32) as u32); // RTZ
    assert_eq!((dvec.lo[13] >> 32) as u32, 0); // NaN -> 0
    assert_eq!(dvec.hi[13] as u32, i32::MAX as u32); // saturate +
    assert_eq!((dvec.hi[13] >> 32) as u32, i32::MIN as u32); // saturate -
    assert_eq!(dvec.lo[14] as u32, 0); // negative -> 0
    assert_eq!(dvec.hi[14] as u32, u32::MAX); // saturate unsigned
    assert_eq!(dvec.lo[18], (-7i64) as u64);
    assert_eq!(dvec.hi[18], 0); // NaN -> 0
}

#[test]
fn neon_reduce_addv_smaxv_umaxv_sminv_uminv_match_ref() {
    let mut engine = DbtEngine::new();
    for &size in &[0u32, 1, 2] {
        for &q in &[true, false] {
            if !q && size == 2 {
                continue;
            }
            let ops = [
                enc_vec_addv(q, size, 0, 31),
                enc_vec_minmaxv(q, false, false, size, 0, 31),
                enc_vec_minmaxv(q, true, false, size, 0, 31),
                enc_vec_minmaxv(q, false, true, size, 0, 31),
                enc_vec_minmaxv(q, true, true, size, 0, 31),
                enc_vec_minmaxv(q, false, true, size, 0, 0), // aliasing rd == rn
            ];
            for (oi, &enc) in ops.iter().enumerate() {
                let prog = [enc, RET];
                let mut rv = VecRegs::default();
                rv.lo[0] = 0x80ff_7f01_fe81_0005;
                rv.hi[0] = 0x0003_8000_ffff_7ffe;
                rv.lo[31] = u64::MAX;
                rv.hi[31] = u64::MAX;
                let mut dv = rv;
                let (mut rc, mut rm) = setup(&prog, &[0u8; 32], Nzcv::default());
                let (mut dc, mut dm) = setup(&prog, &[0u8; 32], Nzcv::default());
                run_dbt_ref_with_vec(&mut rc, &mut rm, EXIT, 20, &mut rv).unwrap();
                let rep = engine
                    .run_with_vec(&mut dc, &mut dm, EXIT, 20, &mut dv)
                    .unwrap();
                assert_eq!(rep.interpreter_steps, 0);
                assert_eq!(dv, rv, "mismatch size={size} q={q} oi={oi}");
                let dst = if oi == 5 { 0 } else { 31 };
                assert_eq!(dv.hi[dst], 0);
                match size {
                    0 => assert_eq!(dv.lo[dst] & !0xff, 0),
                    1 => assert_eq!(dv.lo[dst] & !0xffff, 0),
                    _ => assert_eq!(dv.lo[dst] & !0xffff_ffff, 0),
                }
            }
        }
    }
}

fn enc_vec_fp_cmp(q: bool, u: bool, b23: bool, double: bool, rm: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30)
        | (u32::from(u) << 29)
        | (u32::from(b23) << 23)
        | (u32::from(double) << 22)
        | 0x0e20_e400
        | (rm << 16)
        | (rn << 5)
        | rd
}

fn enc_vec_fp_minmax(q: bool, is_min: bool, double: bool, rm: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30)
        | (u32::from(is_min) << 23)
        | (u32::from(double) << 22)
        | 0x0e20_f400
        | (rm << 16)
        | (rn << 5)
        | rd
}

fn enc_vec_addp(q: bool, size: u32, rm: u32, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e20_bc00 | (size << 22) | (rm << 16) | (rn << 5) | rd
}

fn enc_vec_cnt(q: bool, rn: u32, rd: u32) -> u32 {
    (u32::from(q) << 30) | 0x0e20_5800 | (rn << 5) | rd
}

fn enc_vec_ld1r(q: bool, post: bool, rm: u32, size: u32, rn: u32, rt: u32) -> u32 {
    (u32::from(q) << 30)
        | 0x0d40_c000
        | (u32::from(post) << 23)
        | (if post { rm << 16 } else { 0 })
        | (size << 10)
        | (rn << 5)
        | rt
}

#[test]
fn decode_wave10_neon_ops_and_reject_reserved_or_unsupported() {
    assert_eq!(
        decode_dbt(enc_vec_fp_cmp(true, false, false, false, 2, 1, 3)),
        Ok(DbtOp::VecFpCmp {
            q: true,
            double: false,
            op: VecCmpOp::Eq,
            rd: 3,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_cmp(true, true, true, true, 2, 1, 3)),
        Ok(DbtOp::VecFpCmp {
            q: true,
            double: true,
            op: VecCmpOp::Gt,
            rd: 3,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_fp_cmp(true, false, true, false, 2, 1, 3)),
        Err(DecodeError::Unsupported(enc_vec_fp_cmp(
            true, false, true, false, 2, 1, 3
        )))
    );
    for bad in [
        enc_vec_fp_cmp(false, false, false, true, 0, 1, 2),
        enc_vec_fp_minmax(false, false, true, 0, 1, 2),
        enc_vec_fp_minmax(false, true, true, 0, 1, 2),
        enc_vec_addp(false, 3, 0, 1, 2),
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }
    assert_eq!(
        decode_dbt(enc_vec_fp_minmax(true, true, true, 2, 1, 3)),
        Ok(DbtOp::VecFpArith {
            q: true,
            double: true,
            op: FpArithOp::Min,
            rd: 3,
            rn: 1,
            rm: 2,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_addp(true, 3, 4, 5, 6)),
        Ok(DbtOp::VecIntAddp {
            q: true,
            elem: VecElemSize::D64,
            rd: 6,
            rn: 5,
            rm: 4,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_cnt(true, 4, 5)),
        Ok(DbtOp::VecCnt {
            q: true,
            rd: 5,
            rn: 4,
        })
    );
    let bad_cnt = enc_vec_cnt(true, 4, 5) | (1 << 22);
    assert_eq!(decode_dbt(bad_cnt), Err(DecodeError::Unsupported(bad_cnt)));
    assert_eq!(
        decode_dbt(enc_vec_ld1r(true, true, 31, 2, 5, 6)),
        Ok(DbtOp::VecLd1r {
            q: true,
            elem: VecElemSize::S32,
            rt: 6,
            rn: 5,
            post: VecPostIndex::Imm,
        })
    );
    assert_eq!(
        decode_dbt(enc_vec_ld1r(false, true, 9, 1, 5, 6)),
        Ok(DbtOp::VecLd1r {
            q: false,
            elem: VecElemSize::H16,
            rt: 6,
            rn: 5,
            post: VecPostIndex::Reg(9),
        })
    );
}

#[test]
fn neon_fp_cmp_fcmeq_fcmgt_fcmge_and_fmax_fmin_match_ref() {
    let words = [
        enc_vec_fp_cmp(true, false, false, false, 1, 0, 10), // FCMEQ 4S
        enc_vec_fp_cmp(true, true, false, false, 1, 0, 11),  // FCMGE 4S
        enc_vec_fp_cmp(true, true, true, false, 1, 0, 12),   // FCMGT 4S
        enc_vec_fp_cmp(false, false, false, false, 1, 0, 13), // FCMEQ 2S (hi=0)
        enc_vec_fp_cmp(true, false, false, true, 3, 2, 14),  // FCMEQ 2D
        enc_vec_fp_cmp(true, true, false, true, 3, 2, 15),   // FCMGE 2D
        enc_vec_fp_cmp(true, true, true, true, 3, 2, 16),    // FCMGT 2D
        enc_vec_fp_minmax(true, false, false, 1, 0, 17),     // FMAX 4S
        enc_vec_fp_minmax(true, true, false, 1, 0, 18),      // FMIN 4S
        enc_vec_fp_minmax(false, false, false, 1, 0, 19),    // FMAX 2S (hi=0)
        enc_vec_fp_minmax(true, false, true, 3, 2, 20),      // FMAX 2D
        enc_vec_fp_minmax(true, true, true, 3, 2, 21),       // FMIN 2D
        enc_vec_fp_minmax(true, true, false, 1, 0, 0),       // FMIN 4S aliasing rd == rn
        enc_vec_fp_cmp(true, true, true, true, 3, 2, 31),    // FCMGT 2D -> V31
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = u64::from((-0.0f32).to_bits()) | (u64::from(f32::NAN.to_bits()) << 32);
    rvec.hi[0] = u64::from(3.5f32.to_bits()) | (u64::from(f32::NEG_INFINITY.to_bits()) << 32);
    rvec.lo[1] = u64::from(0.0f32.to_bits()) | (u64::from(1.0f32.to_bits()) << 32);
    rvec.hi[1] = u64::from((-2.0f32).to_bits()) | (u64::from(f32::NEG_INFINITY.to_bits()) << 32);
    rvec.lo[2] = (-0.0f64).to_bits();
    rvec.hi[2] = f64::NAN.to_bits();
    rvec.lo[3] = 0.0f64.to_bits();
    rvec.hi[3] = 42.0f64.to_bits();
    for r in [13, 19] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[13], 0);
    assert_eq!(dvec.hi[19], 0);
    // -0.0 == +0.0 => all 1s; NaN => all 0s.
    assert_eq!(dvec.lo[10] as u32, u32::MAX);
    assert_eq!((dvec.lo[10] >> 32) as u32, 0);
    assert_eq!(dvec.lo[14], u64::MAX);
    assert_eq!(dvec.hi[14], 0);
    // Signed zero ordering per ARMv8: FMAX(-0.0, +0.0) = +0.0, FMIN(-0.0, +0.0) = -0.0.
    assert_eq!(dvec.lo[20], 0.0f64.to_bits());
    assert_eq!(dvec.lo[21], (-0.0f64).to_bits());
    assert!(f64::from_bits(dvec.hi[20]).is_nan());
    assert!(f64::from_bits(dvec.hi[21]).is_nan());
}

#[test]
fn neon_addp_and_cnt_match_ref() {
    let mut engine = DbtEngine::new();
    for &size in &[0u32, 1, 2, 3] {
        for &q in &[true, false] {
            if !q && size == 3 {
                continue;
            }
            for &rd in &[31u32, 0u32] {
                let prog = [enc_vec_addp(q, size, 1, 0, rd), RET];
                let mut rv = VecRegs::default();
                rv.lo[0] = 0x80ff_7f03_fe81_0005;
                rv.hi[0] = 0x0003_8000_ffff_7ffe;
                rv.lo[1] = 0x1234_5678_9abc_def1;
                rv.hi[1] = 0xfedc_ba98_7654_3210;
                rv.hi[31] = u64::MAX;
                let mut dv = rv;
                let (mut rc, mut rm) = setup(&prog, &[0u8; 32], Nzcv::default());
                let (mut dc, mut dm) = setup(&prog, &[0u8; 32], Nzcv::default());
                run_dbt_ref_with_vec(&mut rc, &mut rm, EXIT, 20, &mut rv).unwrap();
                let rep = engine
                    .run_with_vec(&mut dc, &mut dm, EXIT, 20, &mut dv)
                    .unwrap();
                assert_eq!(rep.interpreter_steps, 0);
                assert_eq!(dv, rv, "ADDP mismatch size={size} q={q} rd={rd}");
                if !q {
                    assert_eq!(dv.hi[rd as usize], 0);
                }
            }
        }
    }

    let cnt_words = [
        enc_vec_cnt(true, 0, 10),  // CNT 16B
        enc_vec_cnt(false, 0, 11), // CNT 8B (hi=0)
        enc_vec_cnt(true, 0, 0),   // CNT 16B aliasing rd == rn
        enc_vec_cnt(true, 1, 31),  // CNT 16B -> V31
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x00ff_55aa_817f_010f;
    rvec.hi[0] = 0xf0e1_d2c3_b4a5_9687;
    rvec.lo[1] = 0x1122_3344_5566_7788;
    rvec.hi[1] = 0x99aa_bbcc_ddee_ff00;
    rvec.hi[11] = u64::MAX;
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&cnt_words, &[0u8; 32], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&cnt_words, &[0u8; 32], Nzcv::default());
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 40, &mut rvec).unwrap();
    let rep = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 40, &mut dvec)
        .unwrap();
    assert_eq!(rep.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[11], 0);
    assert_eq!(dvec.lo[10], 0x0008_0404_0207_0104);
}

#[test]
fn neon_ld1r_post_index_and_fault_atomicity_match_ref() {
    let words = [
        enc_vec_ld1r(true, false, 0, 0, 0, 10), // LD1R {V10.16B}, [X0]
        enc_vec_ld1r(false, true, 31, 0, 0, 11), // LD1R {V11.8B}, [X0], #1 (hi=0)
        enc_vec_ld1r(true, true, 31, 1, 0, 12), // LD1R {V12.8H}, [X0], #2
        enc_vec_ld1r(false, true, 31, 2, 0, 13), // LD1R {V13.2S}, [X0], #4 (hi=0)
        enc_vec_ld1r(true, true, 2, 3, 0, 31),  // LD1R {V31.2D}, [X0], X2
        enc_vec_ld1r(false, true, 31, 3, 31, 14), // LD1R {V14.1D}, [SP], #8 (hi=0)
        enc_vec_ld1r(true, true, 3, 1, 3, 15),  // Self-increment rm == rn
        RET,
    ];
    let data: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let mut rvec = VecRegs::default();
    for r in [11, 13, 14] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(0), Width::X64, DATA);
        cpu.write(x(2), Width::X64, 5);
        cpu.write(x(3), Width::X64, DATA + 4);
        cpu.write(sp(), Width::X64, DATA + 8);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 60, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 60, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec.hi[11], 0);
    assert_eq!(dvec.hi[13], 0);
    assert_eq!(dvec.hi[14], 0);
    assert_eq!(dcpu.read(x(0), Width::X64), DATA + 1 + 2 + 4 + 5);
    assert_eq!(dcpu.read(sp(), Width::X64), DATA + 16);

    // Fault atomicity: post-index LD1R on unmapped address leaves Vt and X0 untouched.
    let fault_words = [enc_vec_ld1r(true, true, 31, 2, 0, 10), RET];
    let mut rf = VecRegs::default();
    rf.lo[10] = 0xaaaa_bbbb_cccc_dddd;
    rf.hi[10] = 0x1111_2222_3333_4444;
    let mut df = rf;
    let (mut rcpu_f, mut rmem_f) = setup(&fault_words, &[0u8; 16], Nzcv::default());
    let (mut dcpu_f, mut dmem_f) = setup(&fault_words, &[0u8; 16], Nzcv::default());
    for cpu in [&mut rcpu_f, &mut dcpu_f] {
        cpu.write(x(0), Width::X64, 0x9_0000);
    }
    let rerr = run_dbt_ref_with_vec(&mut rcpu_f, &mut rmem_f, EXIT, 20, &mut rf).unwrap_err();
    let derr = engine
        .run_with_vec(&mut dcpu_f, &mut dmem_f, EXIT, 20, &mut df)
        .unwrap_err();
    assert!(matches!(rerr, MachineError::Memory { .. }));
    assert!(matches!(derr, MachineError::Memory { .. }));
    assert_eq!(df, rf);
    assert_eq!(dcpu_f.read(x(0), Width::X64), 0x9_0000);
}

#[test]
fn guest_mem_128mib_sparse_multi_segment_rw_tlb_and_fault_boundary() {
    use a64_runtime::guest_mem::{MAX_MAPPED_BYTES, MemError};

    const MIB: usize = 1024 * 1024;
    const RX_BASE: u64 = 0x1000_0000;
    const RX_LEN: usize = 104 * MIB; // single contiguous region > 100.53 MiB libroblox.so RX PT_LOAD
    const RW_BASE: u64 = 0x2000_0000; // sparse gap above RX
    const RW_LEN: usize = 24 * MIB; // 128 MiB total mapped (> old 64 MiB cap)
    const HIGH_SENTINEL: u64 = 0x3000_0000;

    assert_eq!(MAX_MAPPED_BYTES, 256 * MIB);

    // Exercise RW TLB base and tail (RW_BASE + RW_LEN - 16) from a 104 MiB RX mapping.
    let prog = [
        enc_vec_ld1_st1(true, true, false, 0, 0, 0, 10), // LD1 {V10.16B}, [X0] (RW base)
        enc_vec_ld1_st1(true, false, false, 0, 0, 1, 10), // ST1 {V10.16B}, [X1] (RW top - 16)
        enc_vec_ld1_st1(true, true, false, 0, 0, 1, 11), // LD1 {V11.16B}, [X1]
        RET,
    ];
    let mut code_bytes = Vec::with_capacity(prog.len() * 4);
    for w in prog {
        code_bytes.extend_from_slice(&w.to_le_bytes());
    }

    let seed = [
        0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01,
    ];
    let make_mem = || {
        let mut mem = GuestMemory::new();
        mem.map(RX_BASE, RX_LEN, Perms::READ_EXECUTE, &code_bytes)
            .unwrap();
        mem.map(RW_BASE, RW_LEN, Perms::READ_WRITE, &seed).unwrap();
        mem.map(HIGH_SENTINEL, 4, Perms::READ_EXECUTE, &RET.to_le_bytes())
            .unwrap();
        assert_eq!(mem.mapped_bytes(), 128 * MIB + 4);
        // W^X and bounded 256 MiB cap remain strictly enforced.
        assert_eq!(
            Perms::from_flags(true, true, true),
            Err(MemError::WriteExecuteConflict)
        );
        assert_eq!(
            mem.map(0x4000_0000, 128 * MIB, Perms::READ, &[]),
            Err(MemError::MemoryLimit)
        );
        mem
    };

    let rw_tail = RW_BASE + RW_LEN as u64 - 16;
    let mut rcpu = CpuState::default();
    let mut dcpu = CpuState::default();
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.set_pc(RX_BASE).unwrap();
        cpu.write(x(30), Width::X64, HIGH_SENTINEL);
        cpu.write(x(0), Width::X64, RW_BASE);
        cpu.write(x(1), Width::X64, rw_tail);
    }
    let mut rvec = VecRegs::default();
    let mut dvec = VecRegs::default();
    {
        let mut rmem = make_mem();
        run_dbt_ref_with_vec(&mut rcpu, &mut rmem, HIGH_SENTINEL, 20, &mut rvec).unwrap();
    }
    let mut dmem = make_mem();
    let mut engine = DbtEngine::new();
    let rep = engine
        .run_with_vec(&mut dcpu, &mut dmem, HIGH_SENTINEL, 20, &mut dvec)
        .unwrap();
    assert_eq!(rep.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    let mut out = [0u8; 16];
    dmem.read(rw_tail, &mut out).unwrap();
    assert_eq!(out, seed);

    // Fault boundary: 16-byte post-index LD1 straddling RW_BASE + RW_LEN - 8 faults atomically.
    let fault_prog = [enc_vec_ld1_st1(true, true, true, 31, 0, 1, 12), RET];
    let mut fault_bytes = Vec::new();
    for w in fault_prog {
        fault_bytes.extend_from_slice(&w.to_le_bytes());
    }
    dmem.map(0x5000_0000, 4096, Perms::READ_EXECUTE, &fault_bytes)
        .unwrap();
    let mut fcpu = CpuState::default();
    fcpu.set_pc(0x5000_0000).unwrap();
    fcpu.write(x(30), Width::X64, HIGH_SENTINEL);
    fcpu.write(x(1), Width::X64, RW_BASE + RW_LEN as u64 - 8);
    let mut fvec = VecRegs::default();
    fvec.lo[12] = 0xdead_beef_cafe_babe;
    fvec.hi[12] = 0x0123_4567_89ab_cdef;
    let err = engine
        .run_with_vec(&mut fcpu, &mut dmem, HIGH_SENTINEL, 20, &mut fvec)
        .unwrap_err();
    assert!(matches!(
        err,
        MachineError::Memory {
            error: MemError::Unmapped { .. },
            ..
        }
    ));
    assert_eq!(fvec.lo[12], 0xdead_beef_cafe_babe);
    assert_eq!(fvec.hi[12], 0x0123_4567_89ab_cdef);
    assert_eq!(fcpu.read(x(1), Width::X64), RW_BASE + RW_LEN as u64 - 8);
}

#[test]
fn probe_libroblox_in_memory_inflate_map_and_static_decode() {
    use a64_runtime::{deflate::inflate_raw, elf_dynlink::audit_dso};
    use std::collections::BTreeMap;

    const APK_PATH: &str = r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk";
    const TARGET: &[u8] = b"lib/arm64-v8a/libroblox.so";
    let apk = match std::fs::read(APK_PATH) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: {APK_PATH} not present");
            return;
        }
        Err(e) => panic!("read APK failed: {e}"),
    };

    // Minimal read-only ZIP central directory lookup for TARGET.
    let min_eocd = apk.len().saturating_sub(22 + 65535);
    let eocd_off = (min_eocd..=apk.len() - 22)
        .rev()
        .find(|&i| &apk[i..i + 4] == b"PK\x05\x06")
        .expect("EOCD not found");
    let cd_size =
        u32::from_le_bytes(apk[eocd_off + 12..eocd_off + 16].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(apk[eocd_off + 16..eocd_off + 20].try_into().unwrap()) as usize;
    let mut cur = cd_off;
    let cd_end = cd_off + cd_size;
    let (method, comp_sz, uncomp_sz, lfh_off) = loop {
        assert!(cur + 46 <= cd_end, "libroblox.so not found in APK");
        assert_eq!(&apk[cur..cur + 4], b"PK\x01\x02");
        let method = u16::from_le_bytes(apk[cur + 10..cur + 12].try_into().unwrap());
        let comp = u32::from_le_bytes(apk[cur + 20..cur + 24].try_into().unwrap()) as usize;
        let uncomp = u32::from_le_bytes(apk[cur + 24..cur + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(apk[cur + 28..cur + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(apk[cur + 30..cur + 32].try_into().unwrap()) as usize;
        let comm_len = u16::from_le_bytes(apk[cur + 32..cur + 34].try_into().unwrap()) as usize;
        let lfh = u32::from_le_bytes(apk[cur + 42..cur + 46].try_into().unwrap()) as usize;
        let name = &apk[cur + 46..cur + 46 + name_len];
        if name == TARGET {
            break (method, comp, uncomp, lfh);
        }
        cur += 46 + name_len + extra_len + comm_len;
    };
    assert_eq!(&apk[lfh_off..lfh_off + 4], b"PK\x03\x04");
    let lfh_name_len =
        u16::from_le_bytes(apk[lfh_off + 26..lfh_off + 28].try_into().unwrap()) as usize;
    let lfh_extra_len =
        u16::from_le_bytes(apk[lfh_off + 28..lfh_off + 30].try_into().unwrap()) as usize;
    let payload_off = lfh_off + 30 + lfh_name_len + lfh_extra_len;
    let payload = &apk[payload_off..payload_off + comp_sz];
    let so = match method {
        0 => payload.to_vec(),
        8 => inflate_raw(payload, uncomp_sz).expect("deflate::inflate_raw failed"),
        other => panic!("unexpected ZIP method {other}"),
    };
    drop(apk);
    assert_eq!(so.len(), uncomp_sz);

    let audit = audit_dso("libroblox.so", &so, &BTreeMap::new()).expect("audit_dso failed");
    println!(
        "libroblox.so inflate OK: comp={comp_sz} B -> uncomp={} B | needed={} syms={} android_rela={} rela={}",
        so.len(),
        audit.needed.len(),
        audit.symbol_count,
        audit.android_rela_count,
        audit.rela_count
    );

    // Parse ELF64 program headers and map PT_LOAD segments into GuestMemory (zero execution).
    let read_u16 = |o: usize| u16::from_le_bytes(so[o..o + 2].try_into().unwrap());
    let read_u32 = |o: usize| u32::from_le_bytes(so[o..o + 4].try_into().unwrap());
    let read_u64 = |o: usize| u64::from_le_bytes(so[o..o + 8].try_into().unwrap());
    let e_phoff = read_u64(32) as usize;
    let e_phentsize = read_u16(54) as usize;
    let e_phnum = read_u16(56) as usize;
    let mut mem = GuestMemory::new();
    let mut loads = Vec::new();
    let mut dyn_off = 0usize;
    let mut dyn_sz = 0usize;
    for i in 0..e_phnum {
        let p = e_phoff + i * e_phentsize;
        let p_type = read_u32(p);
        let p_flags = read_u32(p + 4);
        let p_off = read_u64(p + 8) as usize;
        let p_vaddr = read_u64(p + 16);
        let p_filesz = read_u64(p + 32) as usize;
        let p_memsz = read_u64(p + 40) as usize;
        if p_type == 1 {
            let align = 0x4000u64;
            let lo = p_vaddr & !(align - 1);
            let hi = (p_vaddr + p_memsz as u64 + align - 1) & !(align - 1);
            let perms =
                Perms::from_flags(p_flags & 4 != 0, p_flags & 2 != 0, p_flags & 1 != 0).unwrap();
            let dst_off = (p_vaddr - lo) as usize;
            if dst_off == 0 && p_filesz <= (hi - lo) as usize {
                mem.map(lo, (hi - lo) as usize, perms, &so[p_off..p_off + p_filesz])
                    .expect("PT_LOAD map failed");
            } else {
                let mut seg = vec![0u8; (hi - lo) as usize];
                seg[dst_off..dst_off + p_filesz].copy_from_slice(&so[p_off..p_off + p_filesz]);
                mem.map(lo, seg.len(), perms, &seg)
                    .expect("PT_LOAD map failed");
            }
            loads.push((p_vaddr, p_filesz, p_off));
        } else if p_type == 2 {
            dyn_off = p_off;
            dyn_sz = p_filesz;
        }
    }
    let v2o = |va: u64| -> Option<usize> {
        loads
            .iter()
            .find(|&&(v, f, _)| va >= v && va < v + f as u64)
            .map(|&(v, _, o)| o + (va - v) as usize)
    };
    let mut symtab_va = 0u64;
    let mut strtab_va = 0u64;
    let mut init_array_va = 0u64;
    let mut init_array_sz = 0u64;
    let mut android_rela_va = 0u64;
    let mut android_rela_sz = 0u64;
    for off in (dyn_off..dyn_off + dyn_sz).step_by(16) {
        let tag = read_u64(off) as i64;
        let val = read_u64(off + 8);
        match tag {
            0 => break,
            5 => strtab_va = val,
            6 => symtab_va = val,
            25 => init_array_va = val,
            27 => init_array_sz = val,
            0x6000_0011 => android_rela_va = val,
            0x6000_0012 => android_rela_sz = val,
            _ => {}
        }
    }
    // Extract R_AARCH64_RELATIVE (1027) addends for ALL DT_INIT_ARRAY constructors read-only from APS2.
    let want_init = (init_array_sz / 8) as usize;
    let mut init_targets = vec![0u64; want_init];
    if want_init > 0 && android_rela_va != 0 && android_rela_sz >= 4 {
        let aoff = v2o(android_rela_va).expect("DT_ANDROID_RELA");
        let abytes = &so[aoff..aoff + android_rela_sz as usize];
        if &abytes[..4] == b"APS2" {
            let mut pos = 4usize;
            let read_sleb = |p: &mut usize| -> i64 {
                let mut val = 0i64;
                let mut shift = 0u32;
                loop {
                    let b = abytes[*p];
                    *p += 1;
                    val |= i64::from(b & 0x7f) << shift;
                    shift += 7;
                    if b & 0x80 == 0 {
                        if shift < 64 && b & 0x40 != 0 {
                            val |= !0i64 << shift;
                        }
                        return val;
                    }
                }
            };
            let mut remaining = read_sleb(&mut pos) as usize;
            let mut r_offset = read_sleb(&mut pos) as u64;
            let mut r_info = 0u64;
            let mut r_addend = 0i64;
            let mut found = 0usize;
            while remaining > 0 && found < want_init {
                let gsize = read_sleb(&mut pos) as usize;
                let gflags = read_sleb(&mut pos) as u64;
                let g_off_delta = if gflags & 2 != 0 {
                    read_sleb(&mut pos)
                } else {
                    0
                };
                if gflags & 1 != 0 {
                    r_info = read_sleb(&mut pos) as u64;
                }
                if gflags & 8 != 0 && gflags & 4 != 0 {
                    r_addend = r_addend.wrapping_add(read_sleb(&mut pos));
                } else if gflags & 8 == 0 {
                    r_addend = 0;
                }
                for _ in 0..gsize {
                    let d = if gflags & 2 != 0 {
                        g_off_delta
                    } else {
                        read_sleb(&mut pos)
                    };
                    r_offset = r_offset.wrapping_add(d as u64);
                    if gflags & 1 == 0 {
                        r_info = read_sleb(&mut pos) as u64;
                    }
                    if gflags & 8 != 0 && gflags & 4 == 0 {
                        r_addend = r_addend.wrapping_add(read_sleb(&mut pos));
                    }
                    if (r_info & 0xffff_ffff) == 1027
                        && r_offset >= init_array_va
                        && r_offset < init_array_va + (want_init as u64) * 8
                        && (r_offset - init_array_va).is_multiple_of(8)
                    {
                        let idx = ((r_offset - init_array_va) / 8) as usize;
                        if init_targets[idx] == 0 {
                            init_targets[idx] = r_addend as u64;
                            found += 1;
                        }
                    }
                }
                remaining -= gsize;
            }
        }
    }
    let sym_off = v2o(symtab_va).expect("DT_SYMTAB");
    let str_off = v2o(strtab_va).expect("DT_STRTAB");
    let mut jni_onload = None;
    for i in 0..audit.symbol_count {
        let s = sym_off + i * 24;
        let st_name = read_u32(s) as usize;
        let end = so[str_off + st_name..]
            .iter()
            .position(|&b| b == 0)
            .unwrap();
        if &so[str_off + st_name..str_off + st_name + end] == b"JNI_OnLoad" {
            jni_onload = Some((read_u64(s + 8), read_u64(s + 16)));
            break;
        }
    }
    let (jni_va, jni_sz) = jni_onload.expect("JNI_OnLoad symbol");
    println!(
        "GuestMemory mapped {} bytes | JNI_OnLoad va={jni_va:#x} size={jni_sz}",
        mem.mapped_bytes()
    );
    drop(so);

    // Pure static decode of all instructions in JNI_OnLoad (never executed!).
    let mut ok = 0usize;
    let mut unsupported: BTreeMap<u32, (usize, u32)> = BTreeMap::new();
    let mut reserved = 0usize;
    for off in (0..jni_sz).step_by(4) {
        let word = mem.fetch_u32(jni_va + off).expect("fetch JNI_OnLoad");
        match decode_dbt(word) {
            Ok(_) => ok += 1,
            Err(DecodeError::ReservedEncoding(_)) => reserved += 1,
            Err(DecodeError::Unsupported(_)) => {
                let bucket = word & 0xffe0_0000;
                let e = unsupported.entry(bucket).or_insert((0, word));
                e.0 += 1;
            }
        }
    }
    let mut top: Vec<(u32, usize, u32)> = unsupported
        .into_iter()
        .map(|(b, (c, s))| (b, c, s))
        .collect();
    top.sort_by_key(|a| std::cmp::Reverse(a.1));
    println!(
        "JNI_OnLoad static decode: total={} ok={ok} reserved={reserved} unsupported_buckets={}",
        jni_sz / 4,
        top.len()
    );
    for (bucket, count, sample) in top.iter().take(20) {
        println!("  bucket={bucket:#010x} count={count} sample={sample:#010x}");
    }
    assert_eq!(ok, (jni_sz / 4) as usize, "JNI_OnLoad must decode 100%");
    assert_eq!(reserved, 0);
    assert!(top.is_empty());

    // Pure static decode of ALL DT_INIT_ARRAY constructors (up to 128 insts each, zero host exec).
    let mut init10_ok = 0usize;
    let mut init10_total = 0usize;
    let mut init10_res = 0usize;
    let mut init100_ok = 0usize;
    let mut init100_brk = 0usize;
    let mut init100_total = 0usize;
    let mut init100_res = 0usize;
    let mut init_ok = 0usize;
    let mut init_brk = 0usize;
    let mut init_total = 0usize;
    let mut init_res = 0usize;
    let mut init_unsup: BTreeMap<u32, (usize, u32)> = BTreeMap::new();
    for (idx, &va) in init_targets[..want_init].iter().enumerate() {
        if va == 0 {
            continue;
        }
        if idx < 10 {
            println!("DT_INIT_ARRAY[{idx}] target={va:#x}");
        }
        for off in (0..128u64 * 4).step_by(4) {
            let Ok(word) = mem.fetch_u32(va + off) else {
                break;
            };
            init_total += 1;
            if idx < 100 {
                init100_total += 1;
            }
            if idx < 10 {
                init10_total += 1;
            }
            if word & 0xffe0_001f == 0xd420_0000 {
                // BRK #imm16 is handled by DbtEngine::run_with_traps (decode_dbt keeps it Unsupported).
                init_brk += 1;
                if idx < 100 {
                    init100_brk += 1;
                }
            } else {
                match decode_dbt(word) {
                    Ok(_) => {
                        init_ok += 1;
                        if idx < 100 {
                            init100_ok += 1;
                        }
                        if idx < 10 {
                            init10_ok += 1;
                        }
                    }
                    Err(DecodeError::ReservedEncoding(_)) => {
                        init_res += 1;
                        if idx < 100 {
                            init100_res += 1;
                        }
                        if idx < 10 {
                            init10_res += 1;
                        }
                    }
                    Err(DecodeError::Unsupported(_)) => {
                        let bucket = word & 0xffe0_0000;
                        let e = init_unsup.entry(bucket).or_insert((0, word));
                        e.0 += 1;
                    }
                }
            }
            if word == RET {
                break;
            }
        }
    }
    let mut init_top: Vec<(u32, usize, u32)> = init_unsup
        .into_iter()
        .map(|(b, (c, s))| (b, c, s))
        .collect();
    init_top.sort_by_key(|a| std::cmp::Reverse(a.1));
    println!(
        "DT_INIT_ARRAY[0..10] static decode: total={init10_total} ok={init10_ok} reserved={init10_res}"
    );
    println!(
        "DT_INIT_ARRAY[0..100] static decode: total={init100_total} ok={init100_ok} brk={init100_brk} reserved={init100_res}"
    );
    println!(
        "DT_INIT_ARRAY[0..{want_init}] static decode: total={init_total} ok={init_ok} brk={init_brk} reserved={init_res} unsupported_buckets={}",
        init_top.len()
    );
    for (bucket, count, sample) in init_top.iter().take(20) {
        println!("  init bucket={bucket:#010x} count={count} sample={sample:#010x}");
    }
    assert_eq!(
        init10_ok, init10_total,
        "DT_INIT_ARRAY[0..10] must decode 100%"
    );
    assert_eq!(init10_res, 0);
    assert_eq!(
        init100_ok + init100_brk,
        init100_total,
        "DT_INIT_ARRAY[0..100] must decode 100% (incl. BRK via run_with_traps)"
    );
    assert_eq!(init100_res, 0);
}

fn enc_fp_stp_ldp(opc: u32, mode: u32, load: bool, imm7: i32, rt2: u32, rn: u32, rt: u32) -> u32 {
    (opc << 30)
        | 0x2c00_0000
        | (mode << 23)
        | (u32::from(load) << 22)
        | (((imm7 as u32) & 0x7f) << 15)
        | (rt2 << 10)
        | (rn << 5)
        | rt
}

#[test]
fn decode_wave14_jni_onload_ops_and_reject_reserved() {
    // HINT family (NOP, YIELD, WFE, WFI, SEV, SEVL)
    for op2 in 0..=5u32 {
        assert_eq!(decode_dbt(0xd503_201f | (op2 << 5)), Ok(DbtOp::Barrier));
    }
    assert!(matches!(
        decode_dbt(0xd503_201f | (1 << 11)), // non-zero CRm stays unsupported
        Err(DecodeError::Unsupported(_))
    ));

    // Exact JNI_OnLoad logical-imm samples
    assert_eq!(
        decode_dbt(0x7200_1c1f),
        Ok(DbtOp::LogicalImm {
            width: Width::W32,
            rd: 31,
            rn: 0,
            imm: 0xff,
            op: LogicOp::And,
            set_flags: true,
        })
    );
    assert_eq!(
        decode_dbt(0x927d_f908),
        Ok(DbtOp::LogicalImm {
            width: Width::X64,
            rd: 8,
            rn: 8,
            imm: !4u64,
            op: LogicOp::And,
            set_flags: false,
        })
    );
    // Reserved logical imm (W32 with N=1, and all-ones imms=63)
    assert!(matches!(
        decode_dbt(0x1240_0000),
        Err(DecodeError::ReservedEncoding(_))
    ));
    assert!(matches!(
        decode_dbt(0x9240_fc00),
        Err(DecodeError::ReservedEncoding(_))
    ));

    // Exact JNI_OnLoad FP STP/LDP samples: STP/LDP D9, D8, [SP, #0x30]
    assert_eq!(
        decode_dbt(0x6d03_23e9),
        Ok(DbtOp::FpLoadStorePair {
            elem_size: 8,
            mode: PairMode::SignedOffset,
            rt: 9,
            rt2: 8,
            rn: 31,
            offset: 0x30,
            load: false,
        })
    );
    assert_eq!(
        decode_dbt(0x6d43_23e9),
        Ok(DbtOp::FpLoadStorePair {
            elem_size: 8,
            mode: PairMode::SignedOffset,
            rt: 9,
            rt2: 8,
            rn: 31,
            offset: 0x30,
            load: true,
        })
    );
    assert!(matches!(
        decode_dbt(enc_fp_stp_ldp(3, 2, false, 0, 1, 31, 0)),
        Err(DecodeError::ReservedEncoding(_))
    ));
    assert!(matches!(
        decode_dbt(enc_fp_stp_ldp(1, 0, false, 0, 1, 31, 0)), // STNP
        Err(DecodeError::Unsupported(_))
    ));
    assert!(matches!(
        decode_dbt(enc_fp_stp_ldp(1, 2, true, 0, 5, 31, 5)), // LDP rt == rt2
        Err(DecodeError::Unsupported(_))
    ));
}

#[test]
fn hint_logical_imm_and_fp_ldp_stp_match_ref() {
    let words = [
        // HINT preserves exclusive monitor: LDXR -> NOP -> YIELD -> STXR succeeds (status=0).
        enc_ldxr(3, 1, 0),
        0xd503_201f, // NOP
        0xd503_203f, // YIELD
        0xd503_205f, // WFE
        0xd503_207f, // WFI
        0xd503_209f, // SEV
        0xd503_20bf, // SEVL
        enc_stxr(3, 2, 1, 0),
        // Logical immediate (exact JNI_OnLoad samples + ORR/EOR + SP write + TST flags)
        0x927d_f908, // AND X8, X8, #!4
        0x7200_1c1f, // TST W0, #0xff (clears C/V, sets N/Z)
        0xb240_0109, // ORR X9, X8, #1
        0xd240_012a, // EOR X10, X9, #1
        // FP/SIMD STP/LDP S, D, Q (signed offset, pre-index, post-index, SP, V31)
        enc_fp_stp_ldp(0, 2, false, 0, 1, 3, 0), // STP S0, S1, [X3]
        enc_fp_stp_ldp(0, 2, true, 0, 11, 3, 10), // LDP S10, S11, [X3] (hi=0)
        0x6d03_23e9,                             // STP D9, D8, [SP, #0x30]
        0x6d43_23e9,                             // LDP D9, D8, [SP, #0x30]
        0x927c_ed1f, // AND SP, X8, #!0xf (non-flag logical imm writes SP)
        enc_fp_stp_ldp(1, 3, false, 2, 31, 4, 8), // STP D8, D31, [X4, #16]! (pre-index)
        enc_fp_stp_ldp(1, 1, true, -2, 13, 4, 12), // LDP D12, D13, [X4], #-16 (post-index)
        enc_fp_stp_ldp(2, 2, false, 2, 5, 5, 4), // STP Q4, Q5, [X5, #32]
        enc_fp_stp_ldp(2, 2, true, 2, 15, 5, 14), // LDP Q14, Q15, [X5, #32]
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0xdead_beef_1234_5678;
    rvec.lo[1] = 0xfeed_face_9abc_def0;
    rvec.lo[4] = 0x0102_0304_0506_0708;
    rvec.hi[4] = 0x090a_0b0c_0d0e_0f10;
    rvec.lo[5] = 0x1112_1314_1516_1718;
    rvec.hi[5] = 0x191a_1b1c_1d1e_1f20;
    rvec.lo[8] = 0x3ff0_0000_0000_0000;
    rvec.lo[9] = 0x4000_0000_0000_0000;
    rvec.lo[31] = 0x4010_0000_0000_0000;
    for r in [8, 9, 10, 11, 12, 13] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let init_nzcv = Nzcv {
        n: false,
        z: false,
        c: true,
        v: true,
    };
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 256], init_nzcv);
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 256], init_nzcv);
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(0), Width::X64, DATA);
        cpu.write(x(3), Width::X64, DATA + 16);
        cpu.write(x(4), Width::X64, DATA + 32);
        cpu.write(x(5), Width::X64, DATA + 64);
        cpu.write(x(8), Width::X64, 0x00ff);
        cpu.write(sp(), Width::X64, DATA + 128 + 8);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.nzcv, rcpu.nzcv);
    assert_eq!(dcpu.read(x(2), Width::X64), 0); // STXR succeeded across HINTs
    assert_eq!(dcpu.read(x(8), Width::X64), 0x00fb); // cleared bit 2
    assert_eq!(dcpu.read(sp(), Width::X64), 0x00f0); // 0x00fb & !0xf -> SP
    assert!(!dcpu.nzcv.c && !dcpu.nzcv.v);
    for r in [8, 9, 10, 11, 12, 13] {
        assert_eq!(dvec.hi[r], 0);
    }
    let mut rb = [0u8; 256];
    let mut db = [0u8; 256];
    rmem.read(DATA, &mut rb).unwrap();
    dmem.read(DATA, &mut db).unwrap();
    assert_eq!(db, rb);

    // Fault atomicity: pre-index LDP Q on unmapped address leaves Vt, Vt2, and X5 untouched.
    let fault_words = [enc_fp_stp_ldp(2, 3, true, 1, 15, 5, 14), RET];
    let mut rf = VecRegs::default();
    rf.lo[14] = 0xaaaa_1111_2222_3333;
    rf.lo[15] = 0xbbbb_4444_5555_6666;
    let mut df = rf;
    let (mut rcpu_f, mut rmem_f) = setup(&fault_words, &[0u8; 32], Nzcv::default());
    let (mut dcpu_f, mut dmem_f) = setup(&fault_words, &[0u8; 32], Nzcv::default());
    for cpu in [&mut rcpu_f, &mut dcpu_f] {
        cpu.write(x(5), Width::X64, 0x9_0000);
    }
    let rerr = run_dbt_ref_with_vec(&mut rcpu_f, &mut rmem_f, EXIT, 20, &mut rf).unwrap_err();
    let derr = engine
        .run_with_vec(&mut dcpu_f, &mut dmem_f, EXIT, 20, &mut df)
        .unwrap_err();
    assert!(matches!(rerr, MachineError::Memory { .. }));
    assert!(matches!(derr, MachineError::Memory { .. }));
    assert_eq!(df, rf);
    assert_eq!(dcpu_f.read(x(5), Width::X64), 0x9_0000);
}

#[test]
fn armv83_armv85_pauth_bti_hint_nops_match_ref_and_preserve_monitor() {
    let hints = [
        0xd503_20ff, // XPACLRI
        0xd503_233f, // PACIASP
        0xd503_237f, // PACIBSP
        0xd503_23bf, // AUTIASP
        0xd503_23ff, // AUTIBSP
        0xd503_241f, // BTI
        0xd503_245f, // BTI c
        0xd503_249f, // BTI j
        0xd503_24df, // BTI jc
    ];
    for &w in &hints {
        assert_eq!(decode_dbt(w), Ok(DbtOp::Barrier), "hint={w:#010x}");
    }
    for &bad in &[0xd503_20df, 0xd503_231f, 0xd503_243f, 0xd503_281f] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::Unsupported(bad)));
    }
    let mut words = vec![enc_ldxr(3, 1, 0)];
    words.extend_from_slice(&hints);
    words.push(enc_stxr(3, 2, 1, 0));
    words.push(RET);
    let nzcv = Nzcv {
        n: true,
        z: false,
        c: true,
        v: false,
    };
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 32], nzcv);
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 32], nzcv);
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(0), Width::X64, DATA);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 40).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 40).unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.nzcv, nzcv);
    assert_eq!(dcpu.read(x(2), Width::X64), 0);
}

fn enc_gpr_ldst_idx(size_code: u32, opc: u32, imm9: i32, pre: bool, rn: u32, rt: u32) -> u32 {
    (size_code << 30)
        | 0x3800_0400
        | (opc << 22)
        | (((imm9 as u32) & 0x1ff) << 12)
        | (u32::from(pre) << 11)
        | (rn << 5)
        | rt
}

fn enc_vec_ldst_idx(size_code: u32, opc: u32, imm9: i32, pre: bool, rn: u32, rt: u32) -> u32 {
    (size_code << 30)
        | 0x3c00_0400
        | (opc << 22)
        | (((imm9 as u32) & 0x1ff) << 12)
        | (u32::from(pre) << 11)
        | (rn << 5)
        | rt
}

#[test]
fn decode_wave16_dt_init_array_ops_and_reject_invalid() {
    // Exact DT_INIT_ARRAY[0..100] samples
    assert_eq!(
        decode_dbt(0x3c88_8f41), // STR Q1, [X26, #0x88]!
        Ok(DbtOp::VecLoadStoreIdx {
            rt: 1,
            rn: 26,
            offset: 0x88,
            elem_size: 16,
            load: false,
            pre_index: true,
        })
    );
    assert_eq!(
        decode_dbt(0xf802_0ee8), // STR X8, [X23, #0x20]!
        Ok(DbtOp::LoadStoreIdx {
            rt: 8,
            rn: 23,
            offset: 0x20,
            size: 8,
            load: false,
            sign_extend: false,
            dst_w64: true,
            pre_index: true,
        })
    );
    assert_eq!(
        decode_dbt(0x3800_1668), // STRB W8, [X19], #1
        Ok(DbtOp::LoadStoreIdx {
            rt: 8,
            rn: 19,
            offset: 1,
            size: 1,
            load: false,
            sign_extend: false,
            dst_w64: false,
            pre_index: false,
        })
    );
    assert_eq!(
        decode_dbt(0xf842_07f3), // LDR X19, [SP], #0x20
        Ok(DbtOp::LoadStoreIdx {
            rt: 19,
            rn: 31,
            offset: 0x20,
            size: 8,
            load: true,
            sign_extend: false,
            dst_w64: true,
            pre_index: false,
        })
    );
    assert_eq!(
        decode_dbt(0x2f04_4400), // MVNI V0.2S, #0x80, LSL #16
        Ok(DbtOp::VecMovi {
            rd: 0,
            lo: 0xff7f_ffff_ff7f_ffff,
            hi: 0,
        })
    );
    // BRK #1 stays Unsupported in standalone decode_dbt (handled by run_with_traps).
    assert_eq!(
        decode_dbt(0xd420_0020),
        Err(DecodeError::Unsupported(0xd420_0020))
    );
    // Unpredictable rt == rn on non-SP GPR pre/post-index stays rejected.
    let bad_wb = enc_gpr_ldst_idx(3, 1, 8, true, 5, 5);
    assert_eq!(decode_dbt(bad_wb), Err(DecodeError::Unsupported(bad_wb)));
}

#[test]
fn pre_post_index_gpr_and_fp_ldst_and_mvni_match_ref() {
    let words = [
        // GPR pre/post-index: exact DT_INIT_ARRAY samples + signed/half/word
        enc_gpr_ldst_idx(3, 0, 16, true, 0, 8), // STR X8, [X0, #16]!
        enc_gpr_ldst_idx(0, 0, 1, false, 1, 8), // STRB W8, [X1], #1
        enc_gpr_ldst_idx(0, 2, -1, true, 1, 9), // LDRSB X9, [X1, #-1]!
        enc_gpr_ldst_idx(1, 0, 2, false, 2, 8), // STRH W8, [X2], #2
        enc_gpr_ldst_idx(1, 3, -2, true, 2, 10), // LDRSH W10, [X2, #-2]!
        enc_gpr_ldst_idx(2, 0, 4, false, 3, 8), // STR W8, [X3], #4
        enc_gpr_ldst_idx(2, 2, -4, true, 3, 11), // LDRSW X11, [X3, #-4]!
        0xf842_07f3,                            // LDR X19, [SP], #0x20
        // FP/SIMD pre/post-index: Q128, D64, S32 + V31 + monitor clear
        enc_vec_ldst_idx(0, 2, 32, true, 4, 1), // STR Q1, [X4, #32]!
        enc_vec_ldst_idx(0, 3, -32, false, 4, 31), // LDR Q31, [X4], #-32
        enc_vec_ldst_idx(3, 0, 8, true, 5, 1),  // STR D1, [X5, #8]!
        enc_vec_ldst_idx(3, 1, -8, false, 5, 10), // LDR D10, [X5], #-8 (hi=0)
        enc_vec_ldst_idx(2, 0, 4, true, 6, 1),  // STR S1, [X6, #4]!
        enc_vec_ldst_idx(2, 1, -4, false, 6, 11), // LDR S11, [X6], #-4 (hi=0)
        // MVNI 32-bit shifted (exact sample + Q=1)
        0x2f04_4400, // MVNI V0.2S, #0x80, LSL #16 (hi=0)
        0x6f04_4402, // MVNI V2.4S, #0x80, LSL #16
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[1] = 0x1122_3344_5566_7788;
    rvec.hi[1] = 0x99aa_bbcc_ddee_ff00;
    rvec.hi[0] = u64::MAX;
    rvec.hi[10] = u64::MAX;
    rvec.hi[11] = u64::MAX;
    let mut dvec = rvec;
    let mut data = [0u8; 256];
    data[128..136].copy_from_slice(&0xcafe_babe_dead_beefu64.to_le_bytes());
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(0), Width::X64, DATA);
        cpu.write(x(1), Width::X64, DATA + 32);
        cpu.write(x(2), Width::X64, DATA + 40);
        cpu.write(x(3), Width::X64, DATA + 48);
        cpu.write(x(4), Width::X64, DATA + 64);
        cpu.write(x(5), Width::X64, DATA + 160);
        cpu.write(x(6), Width::X64, DATA + 192);
        cpu.write(x(8), Width::X64, 0x8123_4567_89ab_cdef);
        cpu.write(sp(), Width::X64, DATA + 128);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.read(x(19), Width::X64), 0xcafe_babe_dead_beef);
    assert_eq!(dcpu.read(sp(), Width::X64), DATA + 160);
    assert_eq!(dvec.lo[0], 0xff7f_ffff_ff7f_ffff);
    assert_eq!(dvec.hi[0], 0);
    assert_eq!(dvec.lo[2], 0xff7f_ffff_ff7f_ffff);
    assert_eq!(dvec.hi[2], 0xff7f_ffff_ff7f_ffff);
    assert_eq!(dvec.hi[10], 0);
    assert_eq!(dvec.hi[11], 0);
    let mut rb = [0u8; 256];
    let mut db = [0u8; 256];
    rmem.read(DATA, &mut rb).unwrap();
    dmem.read(DATA, &mut db).unwrap();
    assert_eq!(db, rb);

    // Fault atomicity: pre-index LDR Q on unmapped address leaves V14 and X5 untouched.
    let fault_words = [enc_vec_ldst_idx(0, 3, 16, true, 5, 14), RET];
    let mut rf = VecRegs::default();
    rf.lo[14] = 0x1111_2222_3333_4444;
    rf.hi[14] = 0x5555_6666_7777_8888;
    let mut df = rf;
    let (mut rcpu_f, mut rmem_f) = setup(&fault_words, &[0u8; 32], Nzcv::default());
    let (mut dcpu_f, mut dmem_f) = setup(&fault_words, &[0u8; 32], Nzcv::default());
    for cpu in [&mut rcpu_f, &mut dcpu_f] {
        cpu.write(x(5), Width::X64, 0x9_0000);
    }
    let rerr = run_dbt_ref_with_vec(&mut rcpu_f, &mut rmem_f, EXIT, 20, &mut rf).unwrap_err();
    let derr = engine
        .run_with_vec(&mut dcpu_f, &mut dmem_f, EXIT, 20, &mut df)
        .unwrap_err();
    assert!(matches!(rerr, MachineError::Memory { .. }));
    assert!(matches!(derr, MachineError::Memory { .. }));
    assert_eq!(df, rf);
    assert_eq!(dcpu_f.read(x(5), Width::X64), 0x9_0000);
}

#[test]
fn decode_wave17_dt_init_array_full_ops_and_reject_reserved() {
    // Exact top-10 sample words from ALL 2,376 DT_INIT_ARRAY constructors of libroblox.so
    assert_eq!(
        decode_dbt(0xfc0f_c2a0), // STUR D0, [X21, #0xfc]
        Ok(DbtOp::FpLoadStoreUnscaled {
            double: true,
            rt: 0,
            rn: 21,
            offset: 0xfc,
            load: false,
        })
    );
    assert_eq!(
        decode_dbt(0xbc0c_1301), // STUR S1, [X24, #0xc1]
        Ok(DbtOp::FpLoadStoreUnscaled {
            double: false,
            rt: 1,
            rn: 24,
            offset: 0xc1,
            load: false,
        })
    );
    assert_eq!(
        decode_dbt(0x2e30_3800), // UADDLV H0, V0.8B
        Ok(DbtOp::VecAddlv {
            q: false,
            elem: VecElemSize::B8,
            unsigned: true,
            rd: 0,
            rn: 0,
        })
    );
    assert_eq!(
        decode_dbt(0x0f83_9045), // FMUL V5.2S, V2.2S, V3.S[0]
        Ok(DbtOp::VecFmulElem {
            q: false,
            double: false,
            index: 0,
            rd: 5,
            rn: 2,
            rm: 3,
        })
    );
    assert_eq!(
        decode_dbt(0x9e29_0009), // FCVTPU X9, S0
        Ok(DbtOp::FpCvtRound {
            int_w64: true,
            double: false,
            unsigned: true,
            rmode: 1,
            rd: 9,
            rn: 0,
        })
    );
    assert_eq!(
        decode_dbt(0x0ea0_08a5), // REV64 V5.2S, V5.2S
        Ok(DbtOp::VecRev64 {
            q: false,
            elem: VecElemSize::S32,
            rd: 5,
            rn: 5,
        })
    );
    assert_eq!(
        decode_dbt(0x6e23_d462), // FADDP V2.4S, V3.4S, V3.4S
        Ok(DbtOp::VecFaddp {
            q: true,
            double: false,
            rd: 2,
            rn: 3,
            rm: 3,
        })
    );
    assert_eq!(
        decode_dbt(0x6e0c_0461), // INS V1.S[1], V3.S[0]
        Ok(DbtOp::VecInsElem {
            elem: VecElemSize::S32,
            dst_idx: 1,
            src_idx: 0,
            rd: 1,
            rn: 3,
        })
    );
    assert_eq!(
        decode_dbt(0x4d40_86c0), // LD1 {V0.D}[1], [X22]
        Ok(DbtOp::VecLd1Single {
            elem: VecElemSize::D64,
            index: 1,
            rt: 0,
            rn: 22,
        })
    );
    assert_eq!(
        decode_dbt(0x6ee7_34b3), // CMHI V19.2D, V5.2D, V7.2D
        Ok(DbtOp::VecIntCmpU {
            q: true,
            elem: VecElemSize::D64,
            ge: false,
            rd: 19,
            rn: 5,
            rm: 7,
        })
    );
    // Reserved encodings stay rejected.
    for bad in [
        0x2ee0_3400u32, // CMHI Q=0 D64
        0x0eb0_3800u32, // SADDLV Q=0 S32
        0x0fc0_9000u32, // FMUL elem Q=0 D64
        0x0ee0_0800u32, // REV64 D64 (U=0, size=3)
        0x2e60_d400u32, // FADDP Q=0 D64
        0x6e00_0400u32, // INS elem imm5=0
    ] {
        assert_eq!(decode_dbt(bad), Err(DecodeError::ReservedEncoding(bad)));
    }
}

#[test]
fn wave17_fp_ldur_stur_cvt_round_and_neon_addlv_fmul_rev64_faddp_ins_ld1_cmhi() {
    let words = [
        // Scalar FP STUR/LDUR S & D
        0xfc00_8000, // STUR D0, [X0, #8]
        0xfc40_800a, // LDUR D10, [X0, #8] (hi=0)
        0xbc01_0001, // STUR S1, [X0, #16]
        0xbc41_000b, // LDUR S11, [X0, #16] (hi=0)
        // FCVT{N,P,M}{S,U} scalar rounding conversions
        0x9e29_0009, // FCVTPU X9, S0
        0x1e28_002a, // FCVTPS W10, S1
        0x9e70_004b, // FCVTMS X11, D2
        0x9e61_004c, // FCVTNU X12, D2
        // SADDLV / UADDLV
        0x2e30_380c, // UADDLV H12, V0.8B
        0x4e30_380d, // SADDLV H13, V0.16B
        0x4e70_380e, // SADDLV S14, V0.8H
        0x6eb0_380f, // UADDLV D15, V0.4S
        // FMUL by element (2S, 4S, 2D)
        0x0f83_9045, // FMUL V5.2S, V2.2S, V3.S[2]
        0x4f83_9046, // FMUL V6.4S, V2.4S, V3.S[2]
        0x4fc3_9850, // FMUL V16.2D, V2.2D, V3.D[1]
        // REV64 (16B, 8H, 4S, 2S)
        0x4e20_0811, // REV64 V17.16B, V0.16B
        0x4e60_0812, // REV64 V18.8H, V0.8H
        0x4ea0_0813, // REV64 V19.4S, V0.4S
        0x0ea0_08a5, // REV64 V5.2S, V5.2S (in-place, hi=0)
        // FADDP (4S, 2S, 2D)
        0x6e23_d444, // FADDP V4.4S, V2.4S, V3.4S
        0x2e23_d454, // FADDP V20.2S, V2.2S, V3.2S (hi=0)
        0x6e63_d455, // FADDP V21.2D, V2.2D, V3.2D
        // INS element (B, H, S, D)
        0x6e0c_0461, // INS V1.S[1], V3.S[0]
        0x6e18_0476, // INS V22.D[1], V3.D[0]
        // LD1 single element (B, H, S, D) preserving other lanes
        0x4d40_8417, // LD1 {V23.D}[1], [X0]
        0x0d40_8018, // LD1 {V24.S}[0], [X0]
        // CMHI / CMHS (16B, 8H, 4S, 2D, 8B)
        0x6e21_3419, // CMHI V25.16B, V0.16B, V1.16B
        0x6e61_3c1a, // CMHS V26.8H, V0.8H, V1.8H
        0x2ea1_341b, // CMHI V27.2S, V0.2S, V1.2S (hi=0)
        0x6ee1_341c, // CMHI V28.2D, V0.2D, V1.2D
        0x6ee1_3c1d, // CMHS V29.2D, V0.2D, V1.2D
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 0x80ff_7f01_fe81_0005;
    rvec.hi[0] = 0x0003_8000_ffff_7ffe;
    rvec.lo[1] = 0x7f80_0001_0181_ff04;
    rvec.hi[1] = 0x0003_8000_fffe_8000;
    // Set f32/f64 values for FCVT, FMUL, FADDP
    rvec.lo[2] = u64::from((2.5f32).to_bits()) | (u64::from((-3.0f32).to_bits()) << 32);
    rvec.hi[2] = u64::from((4.0f32).to_bits()) | (u64::from((-1.5f32).to_bits()) << 32);
    rvec.lo[3] = u64::from((1.5f32).to_bits()) | (u64::from((2.0f32).to_bits()) << 32);
    rvec.hi[3] = u64::from((-4.0f32).to_bits()) | (u64::from((0.5f32).to_bits()) << 32);
    rvec.lo[23] = 0xaaaa_bbbb_cccc_dddd;
    rvec.hi[23] = 0x1111_2222_3333_4444;
    rvec.lo[24] = 0x9999_8888_7777_6666;
    rvec.hi[24] = 0x5555_4444_3333_2222;
    for r in [5, 10, 11, 20, 27] {
        rvec.hi[r] = u64::MAX;
    }
    // Overwrite V0.lo low 32 bits? Wait: keep V0 integer pattern, put float in V1/V2!
    rvec.lo[0] = (rvec.lo[0] & !0xffff_ffff) | u64::from(2.25f32.to_bits());
    rvec.lo[2] = (-3.25f64).to_bits();
    let mut dvec = rvec;
    let mut data = [0u8; 64];
    data[0..8].copy_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
    let (mut rcpu, mut rmem) = setup(&words, &data, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &data, Nzcv::default());
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(0), Width::X64, DATA);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 100, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 100, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    for r in [5, 10, 11, 20, 27] {
        assert_eq!(dvec.hi[r], 0, "hi not zeroed for V{r}");
    }
    assert_eq!(dvec.lo[23], 0xaaaa_bbbb_cccc_dddd); // lane 0 preserved
    assert_eq!(dvec.hi[23], 0xdead_beef_cafe_babe); // lane 1 loaded
    assert_eq!(dvec.lo[24], 0x9999_8888_cafe_babe); // lane 0 loaded, lane 1 preserved
    assert_eq!(dvec.hi[24], 0x5555_4444_3333_2222); // upper 64 bits preserved
    assert_eq!(dcpu.read(x(9), Width::X64), 3); // ceil(2.25)
    assert_eq!(dcpu.read(x(11), Width::X64), (-4i64) as u64); // floor(-3.25)
}

#[test]
fn wave18_smulh_umulh_and_neon_ushl_sshl_match_ref() {
    // Exact live DT_INIT_ARRAY[1] (0x6ee0_4440) and DT_INIT_ARRAY[4] (0x9b49_7d08) blockers.
    assert_eq!(
        decode_dbt(0x6ee0_4440), // USHL V0.2D, V2.2D, V0.2D
        Ok(DbtOp::VecShiftReg {
            q: true,
            elem: VecElemSize::D64,
            unsigned: true,
            rd: 0,
            rn: 2,
            rm: 0,
        })
    );
    assert_eq!(
        decode_dbt(0x9b49_7d08), // SMULH X8, X8, X9
        Ok(DbtOp::MulHigh {
            rd: 8,
            rn: 8,
            rm: 9,
            signed: true,
        })
    );
    assert_eq!(
        decode_dbt(0x2ee0_4400),
        Err(DecodeError::ReservedEncoding(0x2ee0_4400))
    );

    let words = [
        0x9b49_7d08, // SMULH X8, X8, X9 (aliasing rd == rn)
        0x9bca_7d0b, // UMULH X11, X8, X10
        0x9bc9_7d1f, // UMULH XZR, X8, X9 (discard)
        0x4ee0_4443, // SSHL V3.2D, V2.2D, V0.2D (before USHL overwrites V0)
        0x6ee0_4440, // USHL V0.2D, V2.2D, V0.2D (aliasing rd == rm)
        0x6ea1_4444, // USHL V4.4S, V2.4S, V1.4S
        0x4ea1_4445, // SSHL V5.4S, V2.4S, V1.4S
        0x2e61_4446, // USHL V6.4H, V2.4H, V1.4H (hi=0)
        0x0e61_4447, // SSHL V7.4H, V2.4H, V1.4H (hi=0)
        0x6e21_4448, // USHL V8.16B, V2.16B, V1.16B
        0x4e21_445f, // SSHL V31.16B, V2.16B, V1.16B (V31)
        RET,
    ];
    let mut rvec = VecRegs::default();
    rvec.lo[0] = 3; // +3 left shift
    rvec.hi[0] = (-64i8) as u8 as u64; // -64 right shift -> 0 for USHL
    rvec.lo[1] = 0x80ff_7f01_f900_c004; // includes -128, -1, 127, 1, -7, 0, -64, 4
    rvec.hi[1] = 0xc000_07f8_f03f_8002; // includes -64, 0, 7, -8, -16, 63, -128, 2
    rvec.lo[2] = 0x80ff_7f03_dead_beef;
    rvec.hi[2] = 0xfedc_ba98_7654_3210;
    for r in [6, 7] {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 32], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 32], Nzcv::default());
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(8), Width::X64, (-0x1234_5678_9abc_def1i64) as u64);
        cpu.write(x(9), Width::X64, 0x0fed_cba9_8765_4321);
        cpu.write(x(10), Width::X64, u64::MAX);
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 60, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 60, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec.hi[0], 0);
    assert_eq!(dvec.hi[6], 0);
    assert_eq!(dvec.hi[7], 0);
    assert_eq!(dvec.hi[3], u64::MAX); // negative i64 >> 64 == -1
}

#[test]
fn wave21_vec_load_store_reg_offset_parity_and_reserved_rejection() {
    // Reject reserved option=000 and unallocated (size != 0, opc >= 2).
    assert!(matches!(
        decode_dbt(0x3ce9_0940),
        Err(DecodeError::ReservedEncoding(_))
    ));
    assert!(matches!(
        decode_dbt(0x7ce9_6940),
        Err(DecodeError::ReservedEncoding(_))
    ));

    // Exact BoringSSL ChaCha20 sample 0x3ce9_6940 (LDR Q0, [X10, X9]) + STR Q, LDR/STR D/S/H/B
    // with LSL, UXTW, SXTW (negative index!), and SXTX.
    let words = [
        0x3ce9_6940, // LDR Q0, [X10, X9]             (16B, LSL #0)
        0x3ca8_7940, // STR Q0, [X10, X8, LSL #4]     (16B, LSL #4 -> +16)
        0xfc6b_d981, // LDR D1, [X12, W11, SXTW #3]   (8B, SXTW #3, W11=-1 -> X12-8)
        0xbc69_5942, // LDR S2, [X10, W9, UXTW #2]    (4B, UXTW #2)
        0x7c69_7943, // LDR H3, [X10, X9, LSL #1]     (2B, LSL #1)
        0x3c69_6944, // LDR B4, [X10, X9]             (1B, LSL #0)
        0xbc28_7942, // STR S2, [X10, X8, LSL #2]     (4B store)
        RET,
    ];
    let mut init_mem = [0u8; 64];
    for (i, slot) in init_mem.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(7).wrapping_add(0x21);
    }
    let mut rvec = VecRegs::default();
    for r in 1..=4 {
        rvec.hi[r] = u64::MAX; // must be zeroed on B/H/S/D loads!
    }
    let mut dvec = rvec;
    let (mut rcpu, mut rmem) = setup(&words, &init_mem, Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &init_mem, Nzcv::default());

    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(10), Width::X64, DATA);
        cpu.write(x(12), Width::X64, DATA + 24);
        cpu.write(x(8), Width::X64, 1);
        cpu.write(x(9), Width::X64, 3);
        cpu.write(
            x(11),
            Width::X64,
            0x1_0000_0000u64 | ((-1i32 as u32) as u64),
        );
    }
    let mut engine = DbtEngine::new();
    run_dbt_ref_with_vec(&mut rcpu, &mut rmem, EXIT, 32, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 32, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dvec, rvec);
    assert_eq!(dcpu, rcpu);
    for r in 1..=4 {
        assert_eq!(
            dvec.hi[r], 0,
            "high 64 bits of V{r} must zero on sub-128b load"
        );
    }
    let mut r_out = [0u8; 64];
    let mut d_out = [0u8; 64];
    rmem.read(DATA, &mut r_out).unwrap();
    dmem.read(DATA, &mut d_out).unwrap();
    assert_eq!(d_out, r_out);
}

#[test]
fn wave21_add_sub_ext_and_prfm_parity_and_reserved_rejection() {
    // Default strict decode_dbt preserves wave2/wave50/wave52 negative controls, while
    // decode_dbt_ext enables general ADD/ADDS/SUB/SUBS (extended register) and PRFUM.
    assert_eq!(
        decode_dbt(0xcb28_c128),
        Err(DecodeError::Unsupported(0xcb28_c128))
    );
    assert_eq!(
        decode_dbt(0xf880_0120),
        Err(DecodeError::Unsupported(0xf880_0120))
    );
    assert!(decode_dbt_ext(0xcb28_c128).is_ok());
    assert!(decode_dbt_ext(0xf880_0120).is_ok());
    // Reject opt != 00 and imm3 > 4 on ADD/SUB (extended register), plus invalid PRFM reg option.
    assert!(matches!(
        decode_dbt_ext(0x8b68_c128),
        Err(DecodeError::ReservedEncoding(_))
    ));
    assert!(matches!(
        decode_dbt_ext(0xcb28_d528),
        Err(DecodeError::ReservedEncoding(_))
    ));
    assert!(matches!(
        decode_dbt_ext(0xf8a8_0940),
        Err(DecodeError::ReservedEncoding(_))
    ));

    let enc_add_sub_ext =
        |w64: bool, sub: bool, s: bool, rm: u32, opt: u32, amt: u32, rn: u32, rd: u32| -> u32 {
            ((w64 as u32) << 31)
                | ((sub as u32) << 30)
                | ((s as u32) << 29)
                | 0x0b20_0000
                | (rm << 16)
                | (opt << 13)
                | (amt << 10)
                | (rn << 5)
                | rd
        };

    let words = [
        0xcb28_c128, // SUB X8, X9, W8, SXTW #0 (BoringSSL sample)
        enc_add_sub_ext(true, false, false, 1, 0, 2, 9, 2), // ADD X2, X9, W1, UXTB #2
        enc_add_sub_ext(true, true, false, 1, 1, 3, 9, 3), // SUB X3, X9, W1, UXTH #3
        enc_add_sub_ext(true, false, true, 1, 4, 1, 9, 4), // ADDS X4, X9, W1, SXTB #1
        enc_add_sub_ext(true, true, true, 1, 5, 4, 9, 5), // SUBS X5, X9, W1, SXTH #4
        enc_add_sub_ext(true, true, true, 8, 6, 0, 8, 31), // CMP X8, W8, SXTW #0 (Rd=31 -> XZR, SP untouched!)
        enc_add_sub_ext(true, false, false, 1, 2, 4, 31, 31), // ADD SP, SP, W1, UXTW #4 (Rn=31, Rd=31 -> SP)
        enc_add_sub_ext(false, false, false, 1, 4, 2, 9, 6),  // ADD W6, W9, W1, SXTB #2
        enc_add_sub_ext(false, true, true, 1, 0, 1, 9, 7),    // SUBS W7, W9, W1, UXTB #1
        enc_add_sub_ext(true, false, false, 31, 6, 3, 9, 10), // ADD X10, X9, WZR, SXTW #3 (Rm=31 -> ZR)
        0xf980_0120,                                          // PRFM PLDL1KEEP, [X9]
        0xf880_0120,                                          // PRFUM PLDL1KEEP, [X9]
        0xf8a8_6920,                                          // PRFM PLDL1KEEP, [X9, X8]
        0xd800_0000,                                          // PRFM PLDL1KEEP, #0
        0xd53b_e00b,                                          // MRS X11, CNTFRQ_EL0
        0xd53b_e04c,                                          // MRS X12, CNTVCT_EL0 (+1000)
        0xd53b_e05f, // MRS XZR, CNTVCT_EL0 (+1000, discard)
        0xd53b_e04d, // MRS X13, CNTVCT_EL0 (+1000 -> 3000)
        0xd53b_002e, // MRS X14, CTR_EL0
        0x5e61_d841, // SCVTF D1, D2 (jemalloc sample)
        0x7e61_d842, // UCVTF D2, D2
        0x5e21_d863, // SCVTF S3, S3
        0x5ee1_b824, // FCVTZS D4, D1
        0x7ea1_b865, // FCVTZU S5, S3
        0x9e64_00c1, // FCVTAS X1, D6 (-2.5 -> -3)
        0x9e65_00e2, // FCVTAU X2, D7 (2.5 -> 3)
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64], Nzcv::default());
    let mut rvec = VecRegs::default();
    rvec.lo[2] = (-42i64) as u64;
    rvec.lo[3] = 0xdead_beef_0000_0019;
    rvec.lo[6] = (-2.5f64).to_bits();
    rvec.lo[7] = (2.5f64).to_bits();
    for r in 1..=5 {
        rvec.hi[r] = u64::MAX;
    }
    let mut dvec = rvec;
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(1), Width::X64, 0xdead_beef_ffff_ff85); // dl=-123 (0x85), dx=-123, edx=-123
        cpu.write(x(8), Width::X64, 0x7777_7777_ffff_fff0); // W8 = -16
        cpu.write(x(9), Width::X64, 0x0000_0001_0000_0100);
        cpu.write(
            Reg::new(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            DATA + 32,
        );
    }
    let mut engine = DbtEngine::new();
    engine.set_extended_isa(true);
    run_dbt_ref_with_vec_ext(&mut rcpu, &mut rmem, EXIT, 64, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 64, &mut dvec)
        .unwrap();
    assert_eq!(d.interpreter_steps, 0);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[1], (-42.0f64).to_bits());
    assert_eq!(dvec.lo[4], (-42i64) as u64);
    assert_eq!(dvec.lo[5], 25);
    assert_eq!(dcpu.read(x(1), Width::X64), (-3i64) as u64);
    assert_eq!(dcpu.read(x(2), Width::X64), 3);
    for r in 1..=5 {
        assert_eq!(dvec.hi[r], 0);
    }
    // SUB X8, 0x1_0000_0100, (-16) == 0x1_0000_0110
    assert_eq!(dcpu.read(x(8), Width::X64), 0x0000_0001_0000_0110);
    assert_eq!(dcpu.read(x(11), Width::X64), 1_000_000_000);
    assert_eq!(dcpu.read(x(12), Width::X64), 1_000);
    assert_eq!(dcpu.read(x(13), Width::X64), 3_000);
    assert_eq!(dcpu.read(x(14), Width::X64), 0x8444_c004);
}

#[test]
fn wave22_ext_simd_struct_lane_fp16_parity_and_reserved_rejection() {
    // Strict decode_dbt preserves existing Unsupported negative controls.
    assert_eq!(
        decode_dbt(0x4c40_0160),
        Err(DecodeError::Unsupported(0x4c40_0160))
    );
    assert_eq!(
        decode_dbt(0x0d00_9104),
        Err(DecodeError::Unsupported(0x0d00_9104))
    );
    assert_eq!(
        decode_dbt(0x3d40_0020),
        Err(DecodeError::Unsupported(0x3d40_0020))
    );

    // Reserved encodings rejected under decode_dbt_ext:
    for bad in [
        0x2f03_f600u32, // FMOV Vd.1D (Q=0, op=1, cmode=1111)
        0x2f40_a400,    // SSHLL with immh=8 (64->128 unallocated)
        0x1e21_9800,    // Scalar FP 2-source unallocated opcode=9
        0x0c00_4d40,    // ST3 with Q=0, size=11
        0x4c00_1000,    // Multi-struct unallocated opcode=0001
        0x4c01_a800,    // Multi-struct P=0 with Rm != 0
        0x0d00_c000,    // ST1 single-lane with opcode=110
        0x5e00_0400,    // Scalar DUP element with imm5=0
        0x1fa1_927c,    // Scalar FMUL by element with Q=0
        0x5fe1_9000,    // Scalar FMUL by element double with L=1
        0x0ee1_2800,    // XTN with size=3
        0x2ee1_3800,    // SHLL with size=3
    ] {
        assert_eq!(
            decode_dbt_ext(bad),
            Err(DecodeError::ReservedEncoding(bad)),
            "expected ReservedEncoding for {bad:#010x}"
        );
    }

    // Exact libroblox.so DT_INIT_ARRAY samples + FP16 / multi-struct / lane / rounding / FMINNM / FCCMP:
    let words = [
        0x4c40_0120, // LD4 {V0.16B - V3.16B}, [X9]              (ctor 258/2029)
        0x2f08_a404, // UXTL V4.8H, V0.8B                        (ctor 258/2029)
        0x6f08_a425, // UXTL2 V5.8H, V1.16B                      (ctor 258/2029)
        0x2e61_3886, // SHLL V6.4S, V4.4H, #16                   (ctor 258/2029)
        0x6e61_38a7, // SHLL2 V7.4S, V5.8H, #16                  (ctor 258/2029)
        0x6f3c_14c6, // USRA V6.4S, V6.4S, #4                    (ctor 1295)
        0x0ea1_28e8, // XTN V8.2S, V7.2D                         (ctor 1295)
        0x4ea1_28c8, // XTN2 V8.4S, V6.2D                        (ctor 1295)
        0x4f03_f609, // FMOV V9.4S, #1.0                         (ctor 1399)
        0x4fa9_10e9, // FMLA V9.4S, V7.4S, V9.S[1]               (ctor 1445)
        0x5fa9_912a, // FMUL S10, S9, V9.S[1]                    (ctor 333)
        0x5e0c_050b, // DUP S11, V8.S[1]                         (ctor 333/2024)
        0x5e18_050c, // DUP D12, V8.D[1]                         (ctor 2105)
        0x0e21_692d, // FCVTN V13.4H, V9.4S   (FP32 -> FP16!)
        0x0e21_79ae, // FCVTL V14.4S, V13.4H  (FP16 -> FP32!)
        0x0e61_69ef, // FCVTN V15.2S, V15.2D                     (ctor 2105)
        0x4e61_69ef, // FCVTN2 V15.4S, V15.2D                    (ctor 2105)
        0x1e23_c150, // FCVT H16, S10         (scalar FP32 -> FP16)
        0x1ee2_4211, // FCVT S17, H16         (scalar FP16 -> FP32)
        0x1e26_4272, // FRINTA S18, S19       (-2.5 -> -3.0)     (ctor 1392)
        0x1e34_8933, // FNMUL S19, S9, S20                       (ctor 1388)
        0x1e35_7954, // FMINNM S20, S10, S21  (qNaN vs num!)     (ctor 2105)
        0x1e34_0544, // FCCMP S10, S20, #4, EQ                   (ctor 340)
        0x4c00_4d40, // ST3 {V0.2D, V1.2D, V2.2D}, [X10]         (ctor 183)
        0x0d00_912b, // ST1 {V11.S}[0], [X9]  (wait: S=1 -> [1]) (ctor 1281)
        0x4d00_8148, // ST1 {V8.S}[2], [X10]                     (ctor 1295/1445)
        0x4cdf_a976, // LD1 {V22.4S, V23.4S}, [X11], #32         (ctor 1445)
        0x4c9f_a996, // ST1 {V22.4S, V23.4S}, [X12], #32         (ctor 1445)
        0x3d40_0538, // LDR B24, [X9, #1]                        (ctor 2275)
        0x7d40_0539, // LDR H25, [X9, #2]
        RET,
    ];

    let mut init_mem = [0u8; 192];
    for (i, slot) in init_mem.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(13).wrapping_add(5);
    }
    let (mut rcpu, mut rmem) = setup(
        &words,
        &init_mem,
        Nzcv {
            n: false,
            z: true,
            c: false,
            v: false,
        },
    );
    let (mut dcpu, mut dmem) = setup(
        &words,
        &init_mem,
        Nzcv {
            n: false,
            z: true,
            c: false,
            v: false,
        },
    );
    let mut rvec = VecRegs::default();
    rvec.lo[15] = (1.5f64).to_bits();
    rvec.hi[15] = (-2.25f64).to_bits();
    rvec.lo[19] = (-2.5f32).to_bits() as u64;
    rvec.lo[20] = (3.0f32).to_bits() as u64;
    rvec.lo[21] = 0x7fc0_0000; // quiet NaN -> FMINNM must pick S10!
    rvec.hi[24] = u64::MAX;
    rvec.hi[25] = u64::MAX;
    let mut dvec = rvec;

    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(9), Width::X64, DATA);
        cpu.write(x(10), Width::X64, DATA + 64);
        cpu.write(x(11), Width::X64, DATA);
        cpu.write(x(12), Width::X64, DATA + 128);
    }

    let mut engine = DbtEngine::new();
    engine.set_extended_isa(true);
    run_dbt_ref_with_vec_ext(&mut rcpu, &mut rmem, EXIT, 128, &mut rvec).unwrap();
    let d = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 128, &mut dvec)
        .unwrap();
    assert_eq!(
        d.interpreter_steps, 0,
        "all Wave 22 SIMD/FP16 ops must JIT-compile"
    );
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.lo[18] as u32, (-3.0f32).to_bits());
    assert_eq!(
        dvec.lo[14], dvec.lo[9],
        "FP32 -> FP16 -> FP32 exact roundtrip"
    );
    assert_eq!(dvec.hi[14], dvec.hi[9]);
    assert_eq!(
        dvec.lo[17] as u32, dvec.lo[10] as u32,
        "scalar H16 <-> S32 roundtrip"
    );
    assert_eq!(
        dvec.lo[20] as u32, dvec.lo[10] as u32,
        "FMINNM must ignore qNaN"
    );
    assert_eq!(dvec.hi[24], 0, "LDR B must zero high 120 bits");
    assert_eq!(dvec.hi[25], 0, "LDR H must zero high 112 bits");
    assert_eq!(dcpu.read(x(11), Width::X64), DATA + 32);
    assert_eq!(dcpu.read(x(12), Width::X64), DATA + 160);

    let mut r_out = [0u8; 192];
    let mut d_out = [0u8; 192];
    rmem.read(DATA, &mut r_out).unwrap();
    dmem.read(DATA, &mut d_out).unwrap();
    assert_eq!(d_out, r_out);
}

#[test]
fn wave22_review_ld1r_to_ld4r_post_index_page_fault_atomicity_and_fp16_3src_decode() {
    // Valid ARMv8.2-FP16 3-source scalar FMADD Hd, Hn, Hm, Ha must be Unsupported, not ReservedEncoding.
    assert_eq!(
        decode_dbt_ext(0x1fc2_0020),
        Err(DecodeError::Unsupported(0x1fc2_0020))
    );
    // LD1R with S=1 (0x4d40_d800) or L=0 (0x4d00_c800) must be ReservedEncoding.
    assert_eq!(
        decode_dbt_ext(0x4d40_d800),
        Err(DecodeError::ReservedEncoding(0x4d40_d800))
    );
    assert_eq!(
        decode_dbt_ext(0x4d00_c800),
        Err(DecodeError::ReservedEncoding(0x4d00_c800))
    );

    // 1) LD1R..LD4R replicate (non-post, #imm post-index Rm==31, and Xm post-index Rm!=31)
    //    plus LD3/LD2 lane post-index interpreter vs Win64 JIT parity:
    let words = [
        0x4d40_c920, // LD1R {V0.4S}, [X9]
        0x0dff_c121, // LD2R {V1.8B, V2.8B}, [X9], #2
        0x0de8_c523, // LD3R {V3.4H, V4.4H, V5.4H}, [X9], X8
        0x4dff_ed26, // LD4R {V6.2D - V9.2D}, [X9], #32
        0x4de8_914a, // LD2  {V10.S, V11.S}[2], [X10], X8
        RET,
    ];
    let mut init_mem = [0u8; 128];
    for (i, slot) in init_mem.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(17).wrapping_add(0x21);
    }
    let nzcv = Nzcv {
        n: false,
        z: false,
        c: true,
        v: false,
    };
    let (mut rcpu, mut rmem) = setup(&words, &init_mem, nzcv);
    let (mut dcpu, mut dmem) = setup(&words, &init_mem, nzcv);
    let mut rvec = VecRegs::default();
    rvec.hi[1] = u64::MAX;
    rvec.hi[2] = u64::MAX;
    rvec.lo[10] = 0x1111_2222_3333_4444;
    rvec.hi[10] = 0x5555_6666_7777_8888;
    rvec.lo[11] = 0x9999_aaaa_bbbb_cccc;
    rvec.hi[11] = 0xdddd_eeee_ffff_0123;
    let mut dvec = rvec;
    for cpu in [&mut rcpu, &mut dcpu] {
        cpu.write(x(8), Width::X64, 12);
        cpu.write(x(9), Width::X64, DATA);
        cpu.write(x(10), Width::X64, DATA + 48);
    }
    let mut engine = DbtEngine::new();
    engine.set_extended_isa(true);
    run_dbt_ref_with_vec_ext(&mut rcpu, &mut rmem, EXIT, 32, &mut rvec).unwrap();
    let rep = engine
        .run_with_vec(&mut dcpu, &mut dmem, EXIT, 32, &mut dvec)
        .unwrap();
    assert_eq!(rep.interpreter_steps, 0);
    assert_eq!(dcpu, rcpu);
    assert_eq!(dvec, rvec);
    assert_eq!(dvec.hi[1], 0, "LD2R 8B must zero upper 64 bits");
    assert_eq!(dvec.hi[2], 0, "LD2R 8B must zero upper 64 bits");
    assert_eq!(dcpu.read(x(9), Width::X64), DATA + 2 + 12 + 32);
    assert_eq!(dcpu.read(x(10), Width::X64), DATA + 48 + 12);
    let s0 = u32::from_le_bytes(init_mem[0..4].try_into().unwrap());
    let expected_s0 = u64::from(s0) | (u64::from(s0) << 32);
    assert_eq!(dvec.lo[0], expected_s0);
    assert_eq!(dvec.hi[0], expected_s0);

    // 2) Fault-atomicity across page permission boundary (RW page followed by read-only page):
    //    - LD3 {V0.16B-V2.16B}, [X9], #48 straddling RW -> unmapped boundary must not update V0..V2 or X9.
    //    - ST3 {V0.16B-V2.16B}, [X9], X8 straddling RW -> RO boundary must not write prefix bytes or update X9.
    for (fault_word, base_addr) in [
        (0x4cdf_4120u32, 0x30_1fd8u64), // LD3 {V0.16B-V2.16B}, [X9], #48 (40B in RW+RO, 8B unmapped)
        (0x4c88_4120u32, 0x30_0ff0u64), // ST3 {V0.16B-V2.16B}, [X9], X8  (16B in RW, 32B in RO)
    ] {
        let code_bytes: Vec<u8> = [fault_word, RET]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let rw_init = [0x5au8; 0x1000];
        let ro_init = [0xa5u8; 0x1000];
        let make_mem = || {
            let mut m = GuestMemory::new();
            m.map(CODE, 0x1000, Perms::READ_EXECUTE, &code_bytes)
                .unwrap();
            m.map(0x30_0000, 0x1000, Perms::READ_WRITE, &rw_init)
                .unwrap();
            m.map(0x30_1000, 0x1000, Perms::READ, &ro_init).unwrap();
            m
        };
        let mut r_m = make_mem();
        let mut d_m = make_mem();

        let mut r_c = CpuState::default();
        r_c.set_pc(CODE).unwrap();
        r_c.write(x(30), Width::X64, EXIT);
        r_c.write(x(8), Width::X64, 64);
        r_c.write(x(9), Width::X64, base_addr);
        let mut d_c = r_c.clone();

        let mut r_v = VecRegs::default();
        for idx in 0..3 {
            r_v.lo[idx] = 0xdead_beef_cafe_0000 + idx as u64;
            r_v.hi[idx] = 0x1234_5678_9abc_0000 + idx as u64;
        }
        let orig_v = r_v;
        let mut d_v = r_v;

        let r_err = run_dbt_ref_with_vec_ext(&mut r_c, &mut r_m, EXIT, 8, &mut r_v).unwrap_err();
        let mut eng = DbtEngine::new();
        eng.set_extended_isa(true);
        let d_err = eng
            .run_with_vec(&mut d_c, &mut d_m, EXIT, 8, &mut d_v)
            .unwrap_err();
        assert_eq!(d_err, r_err);
        assert_eq!(d_c.read(x(9), Width::X64), base_addr);
        assert_eq!(r_c.read(x(9), Width::X64), base_addr);
        assert_eq!(d_v, orig_v);
        assert_eq!(r_v, orig_v);
        let mut rw_after_r = [0u8; 0x1000];
        let mut rw_after_d = [0u8; 0x1000];
        r_m.read(0x30_0000, &mut rw_after_r).unwrap();
        d_m.read(0x30_0000, &mut rw_after_d).unwrap();
        assert_eq!(rw_after_r, rw_init);
        assert_eq!(rw_after_d, rw_init);
    }
}
