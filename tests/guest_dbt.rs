//! Exhaustive differential tests for the expanded AArch64 -> x86-64 DBT engine.
use a64_runtime::{
    guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width},
    guest_dbt::{DbtEngine, decode_dbt, run_dbt_ref},
    guest_machine::{self, MachineError},
    guest_mem::{GuestMemory, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const RET: u32 = 0xd65f_03c0;

fn enc_movz(w64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
    ((w64 as u32) << 31) | 0x5280_0000 | (hw << 21) | (imm16 << 5) | rd
}
fn enc_movn(w64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
    ((w64 as u32) << 31) | 0x1280_0000 | (hw << 21) | (imm16 << 5) | rd
}
fn enc_movk(w64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
    ((w64 as u32) << 31) | 0x7280_0000 | (hw << 21) | (imm16 << 5) | rd
}
fn enc_addsub_imm(w64: bool, sub: bool, s: bool, rd: u32, rn: u32, imm12: u32, sh: bool) -> u32 {
    ((w64 as u32) << 31)
        | ((sub as u32) << 30)
        | ((s as u32) << 29)
        | 0x1100_0000
        | ((sh as u32) << 22)
        | (imm12 << 10)
        | (rn << 5)
        | rd
}
#[allow(clippy::too_many_arguments)]
fn enc_addsub_reg(
    w64: bool,
    sub: bool,
    s: bool,
    shift: u32,
    rm: u32,
    imm6: u32,
    rn: u32,
    rd: u32,
) -> u32 {
    ((w64 as u32) << 31)
        | ((sub as u32) << 30)
        | ((s as u32) << 29)
        | 0x0b00_0000
        | (shift << 22)
        | (rm << 16)
        | (imm6 << 10)
        | (rn << 5)
        | rd
}
#[allow(clippy::too_many_arguments)]
fn enc_log_reg(
    w64: bool,
    opc: u32,
    shift: u32,
    inv: bool,
    rm: u32,
    imm6: u32,
    rn: u32,
    rd: u32,
) -> u32 {
    ((w64 as u32) << 31)
        | (opc << 29)
        | 0x0a00_0000
        | (shift << 22)
        | ((inv as u32) << 21)
        | (rm << 16)
        | (imm6 << 10)
        | (rn << 5)
        | rd
}
fn enc_ldst_uimm(w64: bool, load: bool, rt: u32, rn: u32, imm12: u32) -> u32 {
    0xb900_0000 | ((w64 as u32) << 30) | ((load as u32) << 22) | (imm12 << 10) | (rn << 5) | rt
}
fn enc_ldstb_uimm(load: bool, rt: u32, rn: u32, imm12: u32) -> u32 {
    0x3900_0000 | ((load as u32) << 22) | (imm12 << 10) | (rn << 5) | rt
}
fn enc_b(words: i32) -> u32 {
    0x1400_0000 | ((words as u32) & 0x03ff_ffff)
}
fn enc_bl(words: i32) -> u32 {
    0x9400_0000 | ((words as u32) & 0x03ff_ffff)
}
fn enc_bcond(cond: u32, words: i32) -> u32 {
    0x5400_0000 | (((words as u32) & 0x7ffff) << 5) | (cond & 0xf)
}
fn enc_cbnz(w64: bool, nonzero: bool, rt: u32, words: i32) -> u32 {
    ((w64 as u32) << 31)
        | 0x3400_0000
        | ((nonzero as u32) << 24)
        | (((words as u32) & 0x7ffff) << 5)
        | rt
}
fn enc_br(rn: u32) -> u32 {
    0xd61f_0000 | (rn << 5)
}
fn enc_blr(rn: u32) -> u32 {
    0xd63f_0000 | (rn << 5)
}
fn enc_adrp(rd: u32, pages: i32) -> u32 {
    let imm = (pages as u32) & 0x1f_ffff;
    let immlo = imm & 3;
    let immhi = (imm >> 2) & 0x7ffff;
    0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
}
fn enc_mrs_tpidr(rt: u32) -> u32 {
    0xd53b_d040 | rt
}

fn x(i: u8) -> Reg {
    Reg::new(i, Reg31Role::Zero).unwrap()
}
fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).unwrap()
}

fn setup(words: &[u32], data: &[u8]) -> (CpuState, GuestMemory) {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut mem = GuestMemory::new();
    mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
        .unwrap();
    mem.map(DATA, data.len().max(64), Perms::READ_WRITE, data)
        .unwrap();
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.write(sp(), Width::X64, DATA);
    cpu.write(x(30), Width::X64, EXIT);
    cpu.set_thread_pointer(0xdead_beef_cafe_babe);
    (cpu, mem)
}

fn read_data(mem: &GuestMemory, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    mem.read(DATA, &mut out).unwrap();
    out
}

fn check_all_budgets(name: &str, words: &[u32], data: &[u8], expected_steps: u64) {
    let mut engine = DbtEngine::new();
    for budget in 0..=expected_steps + 1 {
        let (mut rcpu, mut rmem) = setup(words, data);
        let (mut dcpu, mut dmem) = setup(words, data);
        let ref_res = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, budget);
        let dbt_res = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
        assert_eq!(
            dbt_res.map(|r| (r.instructions, r.x0)),
            ref_res.map(|r| (r.instructions, r.x0)),
            "{name} budget={budget}"
        );
        assert_eq!(dcpu, rcpu, "{name} cpu mismatch at budget={budget}");
        assert_eq!(
            read_data(&dmem, data.len().max(64)),
            read_data(&rmem, data.len().max(64)),
            "{name} ram mismatch at budget={budget}"
        );
    }
}

#[test]
fn arithmetic_bitwise_shifts_movn_movk_and_flags_match_ref() {
    let words = [
        enc_movz(true, 0, 0x1234, 0),
        enc_movk(true, 0, 0x5678, 1),
        enc_movk(true, 0, 0x9abc, 2),
        enc_movk(true, 0, 0xdef0, 3),
        enc_movn(false, 1, 0, 0),      // W1 = 0xffff_ffff (zero-ext!)
        enc_movk(false, 1, 0x1234, 1), // W1 = 0x1234_ffff
        enc_movn(true, 2, 0x55aa, 3),  // X2 = !(0x55aa << 48)
        enc_addsub_reg(true, false, true, 0, 1, 4, 0, 3), // ADDS X3, X0, X1, LSL #4
        enc_addsub_reg(false, true, true, 1, 3, 3, 1, 4), // SUBS W4, W1, W3, LSR #3
        enc_addsub_reg(true, false, false, 2, 2, 7, 3, 5), // ADD X5, X3, X2, ASR #7
        enc_log_reg(true, 0, 0, false, 2, 1, 0, 6), // AND X6, X0, X2, LSL #1
        enc_log_reg(true, 1, 3, false, 0, 13, 31, 7), // ORR X7, XZR, X0, ROR #13
        enc_log_reg(true, 2, 2, true, 5, 5, 6, 8), // EON X8, X6, X5, ASR #5
        enc_log_reg(false, 3, 1, true, 4, 2, 1, 9), // BICS W9, W1, W4, LSR #2
        enc_log_reg(true, 1, 0, false, 9, 0, 31, 0), // MOV X0, X9
        enc_addsub_reg(true, false, false, 0, 8, 0, 0, 0), // ADD X0, X0, X8
        enc_adrp(10, -2),
        enc_mrs_tpidr(11),
        enc_log_reg(true, 2, 0, false, 10, 0, 0, 0), // EOR X0, X0, X10
        enc_log_reg(true, 2, 0, false, 11, 0, 0, 0), // EOR X0, X0, X11
        RET,
    ];
    check_all_budgets("alu_flags_mov", &words, &[0u8; 64], words.len() as u64);
}

#[test]
fn word_wrap_flags_and_store_have_independent_expected_results() {
    let words = [
        enc_movn(true, 0, 0, 0), // X0 = all ones
        enc_addsub_imm(false, false, true, 0, 0, 1, false), // ADDS W0, W0, #1
        enc_ldst_uimm(false, false, 0, 31, 1), // STR W0, [SP, #4]
        enc_ldst_uimm(true, true, 1, 31, 0), // LDR X1, [SP]
        RET,
    ];
    let data = [0x5a; 16];
    check_all_budgets("word wrap and store", &words, &data, words.len() as u64);

    // The portable engine delegates to the reference interpreter, so a
    // comparison alone cannot catch a shared interpretation error.
    let (mut cpu, mut mem) = setup(&words, &data);
    let report = DbtEngine::new()
        .run(&mut cpu, &mut mem, EXIT, words.len() as u64)
        .unwrap();
    assert_eq!(report.instructions, words.len() as u64);
    assert_eq!(report.x0, 0);
    assert_eq!(
        cpu.nzcv,
        Nzcv {
            n: false,
            z: true,
            c: true,
            v: false,
        }
    );
    assert_eq!(cpu.read(x(1), Width::X64), 0x0000_0000_5a5a_5a5a);
    assert_eq!(
        read_data(&mem, data.len()),
        [
            0x5a, 0x5a, 0x5a, 0x5a, 0, 0, 0, 0, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        ]
    );
}

#[test]
fn self_loop_multi_block_chaining_and_memory_ops_match_ref() {
    // sum bytes[0..8], store u32 + u64 to stack, loop with SUBS + B.NE.
    let mut data = [0u8; 64];
    for (i, b) in data[..8].iter_mut().enumerate() {
        *b = (i as u8) * 10 + 3;
    }
    let words = [
        enc_movz(true, 1, 0, 0),                             // X1 = idx = 0
        enc_movz(true, 0, 0, 0),                             // X0 = sum = 0
        enc_addsub_imm(true, false, false, 2, 31, 0, false), // X2 = SP
        // loop (idx 3):
        enc_addsub_reg(true, false, false, 0, 1, 0, 2, 3), // X3 = SP + idx
        enc_ldstb_uimm(true, 4, 3, 0),                     // LDRB W4, [X3]
        enc_addsub_reg(true, false, false, 0, 4, 0, 0, 0), // ADD X0, X0, X4
        enc_ldstb_uimm(false, 4, 2, 32),                   // STRB W4, [X2, #32]
        enc_addsub_imm(true, false, false, 1, 1, 1, false), // X1 += 1
        enc_addsub_imm(true, true, true, 31, 1, 8, false), // CMP X1, #8
        enc_bcond(1, -6),                                  // B.NE loop (idx 9 -> idx 3)
        enc_ldst_uimm(false, false, 0, 31, 4),             // STR W0, [SP, #16]
        enc_ldst_uimm(true, false, 0, 31, 3),              // STR X0, [SP, #24]
        enc_ldst_uimm(true, true, 5, 31, 3),               // LDR X5, [SP, #24]
        enc_ldst_uimm(false, true, 6, 31, 4),              // LDR W6, [SP, #16]
        enc_addsub_reg(true, false, false, 0, 6, 0, 5, 0), // X0 = X5 + X6
        RET,
    ];
    let mut rcpu = setup(&words, &data);
    let mut dcpu = setup(&words, &data);
    let r = run_dbt_ref(&mut rcpu.0, &mut rcpu.1, EXIT, 200).unwrap();
    let mut engine = DbtEngine::new();
    let d = engine.run(&mut dcpu.0, &mut dcpu.1, EXIT, 200).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu.0, rcpu.0);
    assert_eq!(read_data(&dcpu.1, 64), read_data(&rcpu.1, 64));
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    assert!(d.chained_links > 0, "expected direct block chaining: {d:?}");

    check_all_budgets("loop_mem_chain", &words, &data, r.instructions);
}

#[test]
fn all_16_bcond_codes_match_reference() {
    for n in [false, true] {
        for z in [false, true] {
            for c in [false, true] {
                for v in [false, true] {
                    for cond in 0u32..16 {
                        let words = [
                            enc_bcond(cond, 3),       // idx 0 -> idx 3
                            enc_movz(true, 0, 11, 0), // idx 1
                            enc_b(2),                 // idx 2 -> idx 4
                            enc_movz(true, 0, 22, 0), // idx 3
                            RET,                      // idx 4
                        ];
                        let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64]);
                        let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64]);
                        let flags = Nzcv { n, z, c, v };
                        rcpu.nzcv = flags;
                        dcpu.nzcv = flags;
                        let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap();
                        let mut engine = DbtEngine::new();
                        let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap();
                        assert_eq!(
                            (d.instructions, d.x0, dcpu.nzcv),
                            (r.instructions, r.x0, rcpu.nzcv),
                            "cond={cond} flags={flags:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn bl_br_blr_x30_cbnz_and_code_gen_invalidation() {
    let words = [
        enc_cbnz(false, false, 0, 2), // CBZ W0, +8 -> idx 2 (taken when X0==0)
        enc_movz(true, 0, 99, 0),     // skipped
        enc_bl(2),                    // idx 2 -> idx 4, X30 = CODE + 12
        RET,                          // idx 3
        // callee (idx 4):
        enc_addsub_imm(true, false, false, 0, 0, 42, false),
        enc_addsub_imm(true, false, false, 1, 30, 0, false), // save LR in X1
        enc_bl(2),                                           // idx 6 -> idx 8, X30 = CODE + 28
        enc_br(1),                                           // idx 7 -> returns to idx 3 via X1
        // inner (idx 8):
        enc_addsub_imm(true, false, false, 0, 0, 7, false),
        RET, // returns to idx 7
    ];
    check_all_budgets("calls_cbnz", &words, &[0u8; 64], 9);

    // BLR X30 must use incoming LR before overwriting X30.
    let blr_words = [
        enc_movz(true, 0, 5, 0),
        enc_blr(30), // jumps to CODE+12 with X30=CODE+8
    ];
    let mut blr_prog = blr_words.to_vec();
    blr_prog.push(enc_movz(true, 0, 1, 0)); // unreachable
    blr_prog.push(enc_addsub_imm(true, false, false, 0, 0, 10, false));
    blr_prog.push(RET);
    // BLR X30 must read incoming LR (CODE+12) before overwriting X30 (CODE+8).
    // At CODE+16, RET jumps to the new X30 (CODE+8), matching sentinel = CODE+8.
    let (mut rcpu, mut rmem) = setup(&blr_prog, &[0u8; 64]);
    let (mut dcpu, mut dmem) = setup(&blr_prog, &[0u8; 64]);
    rcpu.write(x(30), Width::X64, CODE + 12);
    dcpu.write(x(30), Width::X64, CODE + 12);
    let r = run_dbt_ref(&mut rcpu, &mut rmem, CODE + 8, 10).unwrap();
    let mut engine = DbtEngine::new();
    let d = engine.run(&mut dcpu, &mut dmem, CODE + 8, 10).unwrap();
    assert_eq!((d.instructions, d.x0), (4, 15));
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(dcpu, rcpu);

    // Mapping an additional executable region bumps code_generation() and invalidates cache.
    let prog_a = [enc_movz(true, 0, 11, 0), RET];
    let prog_b = [enc_movz(true, 0, 77, 0), RET];
    let (mut cpu, mut mem) = setup(&prog_a, &[0u8; 64]);
    assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 11);
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    assert!(engine.cached_block_count() > 0);
    let g0 = mem.code_generation();
    let b_bytes: Vec<u8> = prog_b.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.map(CODE + 0x1000, b_bytes.len(), Perms::READ_EXECUTE, &b_bytes)
        .unwrap();
    assert_ne!(mem.code_generation(), g0);
    cpu.set_pc(CODE + 0x1000).unwrap();
    assert_eq!(engine.run(&mut cpu, &mut mem, EXIT, 10).unwrap().x0, 77);
}

#[test]
fn memory_fault_and_pc_fault_match_reference_precisely() {
    // Store at SP (ok), then load from unmapped 0x9000_0000 (fault at idx 2).
    let words = [
        enc_movz(true, 0, 0x9000, 1),
        enc_ldst_uimm(true, false, 0, 31, 0),
        enc_ldst_uimm(true, true, 1, 0, 0),
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&words, &[0u8; 64]);
    let (mut dcpu, mut dmem) = setup(&words, &[0u8; 64]);
    let rerr = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err();
    let mut engine = DbtEngine::new();
    let derr = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err();
    assert_eq!(derr, rerr);
    assert_eq!(dcpu, rcpu);
    assert_eq!(read_data(&dmem, 64), read_data(&rmem, 64));

    // Unaligned BR target must fault cleanly at the BR instruction.
    let bad_br = [enc_movz(true, 1, 0x1002, 0), enc_br(1)];
    let (mut rcpu, mut rmem) = setup(&bad_br, &[0u8; 64]);
    let (mut dcpu, mut dmem) = setup(&bad_br, &[0u8; 64]);
    let rerr = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err();
    let derr = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err();
    assert_eq!(derr, rerr);
    assert!(matches!(derr, MachineError::InvalidPc { .. }));
    assert_eq!(dcpu, rcpu);

    // Reserved encodings stay rejected by decode_dbt.
    assert!(decode_dbt(0x12c0_0000).is_err()); // MOVN W0 with hw=2
    assert!(decode_dbt(0x72e0_0000).is_err()); // MOVK W0 with hw=3
    assert!(decode_dbt(0x0bc1_0000).is_err()); // ADD shifted reg with shift=3
}

#[test]
fn existing_llvm_fixtures_match_guest_machine_exactly() {
    let loop_bin = include_bytes!("../fixtures/arm_state/loop_stack.bin");
    let flags_bin = include_bytes!("../fixtures/arm_state/flags_stack.bin");
    let init = [0u8, 0, 0, 0, 0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut engine = DbtEngine::new();
    for (name, bin, steps) in [
        ("loop_stack", &loop_bin[..], 18u64),
        ("flags_stack", &flags_bin[..], 11u64),
    ] {
        for budget in 0..=steps + 1 {
            let mut rmem = GuestMemory::new();
            rmem.map(CODE, bin.len(), Perms::READ_EXECUTE, bin).unwrap();
            rmem.map(DATA, init.len(), Perms::READ_WRITE, &init)
                .unwrap();
            let mut dmem = GuestMemory::new();
            dmem.map(CODE, bin.len(), Perms::READ_EXECUTE, bin).unwrap();
            dmem.map(DATA, init.len(), Perms::READ_WRITE, &init)
                .unwrap();
            let mut rcpu = CpuState::default();
            rcpu.set_pc(CODE).unwrap();
            rcpu.write(sp(), Width::X64, DATA);
            rcpu.write(x(30), Width::X64, EXIT);
            let mut dcpu = rcpu.clone();
            let r = guest_machine::run(&mut rcpu, &mut rmem, EXIT, budget);
            let d = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
            assert_eq!(
                d.map(|x| (x.instructions, x.x0)),
                r.map(|x| (x.instructions, x.x0)),
                "{name} budget={budget}"
            );
            assert_eq!(dcpu, rcpu, "{name} cpu at budget={budget}");
            assert_eq!(read_data(&dmem, 16), read_data(&rmem, 16), "{name} ram");
        }
    }
}

#[test]
fn pc_overflow_mem_offset_overflow_byte_faults_and_cross_region_rw() {
    let mut engine = DbtEngine::new();
    // 1. Fetch boundary at u64::MAX - 3 after executing MOVZ X0, #1 at u64::MAX - 7.
    // GuestMemory leaves byte u64::MAX unmappable, so fetch_u32(u64::MAX - 3) returns AddressOverflow.
    let top = u64::MAX - 7;
    let top_bytes = enc_movz(true, 0, 1, 0).to_le_bytes();
    let mut rmem = GuestMemory::new();
    rmem.map(top, 4, Perms::READ_EXECUTE, &top_bytes).unwrap();
    let mut dmem = GuestMemory::new();
    dmem.map(top, 4, Perms::READ_EXECUTE, &top_bytes).unwrap();
    let mut rcpu = CpuState::default();
    rcpu.set_pc(top).unwrap();
    let mut dcpu = rcpu.clone();
    assert_eq!(
        engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err(),
        run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err()
    );
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.read(x(0), Width::X64), 1);

    // 2. B.cond target underflow below 0 when taken; falls through to RET when not taken.
    let underflow_words = [
        enc_bcond(0, -2), // B.EQ -8 at PC=4 -> AddressOverflow if taken
        RET,
    ];
    let uf_bytes: Vec<u8> = underflow_words
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    for eq in [true, false] {
        let mut rmem = GuestMemory::new();
        rmem.map(4, uf_bytes.len(), Perms::READ_EXECUTE, &uf_bytes)
            .unwrap();
        let mut dmem = GuestMemory::new();
        dmem.map(4, uf_bytes.len(), Perms::READ_EXECUTE, &uf_bytes)
            .unwrap();
        let mut rcpu = CpuState::default();
        rcpu.set_pc(4).unwrap();
        rcpu.write(x(30), Width::X64, EXIT);
        rcpu.nzcv.z = eq;
        let mut dcpu = rcpu.clone();
        let rres = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10);
        let dres = engine.run(&mut dcpu, &mut dmem, EXIT, 10);
        assert_eq!(
            dres.map(|r| (r.instructions, r.x0)),
            rres.map(|r| (r.instructions, r.x0)),
            "eq={eq}"
        );
        assert_eq!(dcpu, rcpu, "eq={eq}");
    }

    // 3. Memory offset overflow (base = u64::MAX - 3, offset = 8) must leave rt intact.
    let ovf_words = [enc_movz(true, 1, 77, 0), enc_ldst_uimm(true, true, 1, 0, 1)];
    let (mut rcpu, mut rmem) = setup(&ovf_words, &[0u8; 64]);
    let (mut dcpu, mut dmem) = setup(&ovf_words, &[0u8; 64]);
    rcpu.write(x(0), Width::X64, u64::MAX - 3);
    dcpu.write(x(0), Width::X64, u64::MAX - 3);
    assert_eq!(
        engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err(),
        run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err()
    );
    assert_eq!(dcpu, rcpu);
    assert_eq!(dcpu.read(x(1), Width::X64), 77);

    // 4. LDRB/STRB faults (unmapped load + RO store) and WZR discard/store-zero.
    let ro_base = 0x4_0000;
    let byte_words = [
        enc_ldstb_uimm(false, 31, 31, 0), // STRB WZR, [SP]
        enc_ldstb_uimm(true, 31, 31, 0),  // LDRB WZR, [SP]
        enc_ldstb_uimm(false, 0, 1, 0),   // STRB W0, [X1] (RO -> fault)
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&byte_words, &[0xff; 64]);
    let (mut dcpu, mut dmem) = setup(&byte_words, &[0xff; 64]);
    rmem.map(ro_base, 16, Perms::READ, &[0xaa; 16]).unwrap();
    dmem.map(ro_base, 16, Perms::READ, &[0xaa; 16]).unwrap();
    rcpu.write(x(1), Width::X64, ro_base);
    dcpu.write(x(1), Width::X64, ro_base);
    rcpu.write(x(0), Width::X64, 0x55);
    dcpu.write(x(0), Width::X64, 0x55);
    assert_eq!(
        engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap_err(),
        run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap_err()
    );
    assert_eq!(dcpu, rcpu);
    assert_eq!(read_data(&dmem, 1), vec![0]);

    // 5. Cross-region 8-byte STR/LDR straddling two adjacent RW mappings.
    let straddle_words = [
        enc_ldst_uimm(true, false, 0, 1, 0), // STR X0, [X1] across 0x5_0004
        enc_ldst_uimm(true, true, 2, 1, 0),  // LDR X2, [X1] across 0x5_0004
        enc_log_reg(true, 1, 0, false, 2, 0, 31, 0),
        RET,
    ];
    let (mut rcpu, mut rmem) = setup(&straddle_words, &[0u8; 64]);
    let (mut dcpu, mut dmem) = setup(&straddle_words, &[0u8; 64]);
    for m in [&mut rmem, &mut dmem] {
        m.map(0x5_0000, 4, Perms::READ_WRITE, &[0; 4]).unwrap();
        m.map(0x5_0004, 8, Perms::READ_WRITE, &[0; 8]).unwrap();
    }
    let val = 0x1122_3344_5566_7788u64;
    for c in [&mut rcpu, &mut dcpu] {
        c.write(x(0), Width::X64, val);
        c.write(x(1), Width::X64, 0x5_0001);
    }
    let r = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, 10).unwrap();
    let d = engine.run(&mut dcpu, &mut dmem, EXIT, 10).unwrap();
    assert_eq!((d.instructions, d.x0), (r.instructions, r.x0));
    assert_eq!(d.x0, val);
    assert_eq!(dcpu, rcpu);
}

#[test]
fn cli_elf_dbt_matches_guest_machine_on_real_elf_fixtures() {
    use a64_runtime::guest_loader;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    struct TempFile(PathBuf);
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn parse_field(stdout: &str, key: &str) -> u64 {
        let marker = format!("{key}=");
        let start = stdout
            .find(&marker)
            .unwrap_or_else(|| panic!("missing {key} in {stdout:?}"))
            + marker.len();
        let rest = &stdout[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse::<u64>().unwrap()
    }

    fn run_ref_elf(bytes: &[u8], fuel: u64) -> guest_machine::RunReport {
        let mut mapped = guest_loader::map_static_exec(bytes).unwrap();
        let mut cpu = CpuState::default();
        cpu.set_pc(mapped.entry).unwrap();
        cpu.write(x(30), Width::X64, EXIT);
        guest_machine::run(&mut cpu, &mut mapped.memory, EXIT, fuel).unwrap()
    }

    let bin = env!("CARGO_BIN_EXE_a64_runtime");
    let countdown_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/native/countdown.elf");
    let countdown_bytes = std::fs::read(&countdown_path).unwrap();
    let expected = run_ref_elf(&countdown_bytes, 4096);
    assert_eq!((expected.x0, expected.instructions), (42, 13));

    for args in [
        vec![countdown_path.to_str().unwrap()],
        vec![countdown_path.to_str().unwrap(), "13"],
    ] {
        let out = Command::new(bin)
            .arg("elf-dbt")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "elf-dbt {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(parse_field(&stdout, "X0"), expected.x0);
        assert_eq!(parse_field(&stdout, "instructions"), expected.instructions);
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            assert!(parse_field(&stdout, "compiled_blocks") > 0, "{stdout}");
            assert!(parse_field(&stdout, "native_entries") > 0, "{stdout}");
        }
    }

    // Budget boundary and invalid fuel rejections.
    for bad_fuel in ["0", "12", "+13", "013", "abc", "1000001"] {
        let out = Command::new(bin)
            .args(["elf-dbt", countdown_path.to_str().unwrap(), bad_fuel])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected failure for fuel={bad_fuel}"
        );
    }

    // Second static ARM64 ELF payload (9-iteration loop returning 100 in 21 instructions)
    // proving elf-dbt does not hardcode countdown.elf's X0=42 or instructions=13.
    let mut alt_elf = countdown_bytes.clone();
    let alt_words = [
        enc_movz(true, 0, 9, 0),
        enc_addsub_imm(true, true, false, 0, 0, 1, false),
        enc_cbnz(true, true, 0, -1),
        enc_addsub_imm(true, false, false, 0, 0, 100, false),
        RET,
    ];
    let alt_code: Vec<u8> = alt_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    alt_elf[4096..4096 + alt_code.len()].copy_from_slice(&alt_code);
    let alt_expected = run_ref_elf(&alt_elf, 4096);
    assert_eq!((alt_expected.x0, alt_expected.instructions), (100, 21));

    let tmp = TempFile(std::env::temp_dir().join(format!(
        "a64_runtime_elf_dbt_alt_{}.elf",
        std::process::id()
    )));
    std::fs::write(&tmp.0, &alt_elf).unwrap();
    let out = Command::new(bin)
        .args(["elf-dbt", tmp.0.to_str().unwrap(), "21"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "alt elf-dbt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(parse_field(&stdout, "X0"), alt_expected.x0);
    assert_eq!(
        parse_field(&stdout, "instructions"),
        alt_expected.instructions
    );
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        assert!(parse_field(&stdout, "compiled_blocks") > 0, "{stdout}");
        assert!(parse_field(&stdout, "native_entries") > 0, "{stdout}");
        assert!(parse_field(&stdout, "chained_links") > 0, "{stdout}");
    }

    // Third static ARM64 ELF with an RW PT_LOAD segment, ADRP, STR/LDR, and BL/BR/RET.
    let mut rw_elf = countdown_bytes;
    let pad = (4096 - (rw_elf.len() % 4096)) % 4096;
    rw_elf.resize(rw_elf.len() + pad, 0);
    let data_off = rw_elf.len() as u64;
    rw_elf.extend_from_slice(&123u32.to_le_bytes());
    rw_elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
    let ph = &mut rw_elf[120..176];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    ph[8..16].copy_from_slice(&data_off.to_le_bytes());
    ph[16..24].copy_from_slice(&0x80_0000u64.to_le_bytes());
    ph[24..32].copy_from_slice(&0x80_0000u64.to_le_bytes());
    ph[32..40].copy_from_slice(&4u64.to_le_bytes());
    ph[40..48].copy_from_slice(&64u64.to_le_bytes());
    ph[48..56].copy_from_slice(&4096u64.to_le_bytes());
    let rx_words = [
        enc_addsub_imm(true, false, false, 2, 30, 0, false), // X2 = EXIT
        enc_adrp(1, 0x400),                                  // X1 = 0x80_0000
        enc_ldst_uimm(false, true, 0, 1, 0),                 // LDR W0, [X1] (123)
        enc_bl(2),                                           // idx 3 -> idx 5
        0xd65f_0040,                                         // RET X2
        enc_ldst_uimm(false, false, 0, 1, 1),                // STR W0, [X1, #4]
        enc_movz(true, 0, 0, 0),                             // X0 = 0
        enc_ldst_uimm(false, true, 0, 1, 1),                 // LDR W0, [X1, #4] (123)
        enc_addsub_imm(true, false, false, 0, 0, 7, false),  // X0 = 130
        enc_addsub_imm(true, false, false, 4, 30, 0, false), // X4 = LR (idx 4)
        enc_br(4),                                           // BR X4 -> idx 4
    ];
    let rx_code: Vec<u8> = rx_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let rx_len = rx_code.len() as u64;
    rw_elf[64 + 32..64 + 40].copy_from_slice(&rx_len.to_le_bytes());
    rw_elf[64 + 40..64 + 48].copy_from_slice(&rx_len.to_le_bytes());
    rw_elf[4096..4096 + rx_code.len()].copy_from_slice(&rx_code);
    let rw_expected = run_ref_elf(&rw_elf, 4096);
    assert_eq!((rw_expected.x0, rw_expected.instructions), (130, 11));

    let rw_tmp = TempFile(
        std::env::temp_dir().join(format!("a64_runtime_elf_dbt_rw_{}.elf", std::process::id())),
    );
    std::fs::write(&rw_tmp.0, &rw_elf).unwrap();
    let out = Command::new(bin)
        .args(["elf-dbt", rw_tmp.0.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rw elf-dbt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(parse_field(&stdout, "X0"), rw_expected.x0);
    assert_eq!(
        parse_field(&stdout, "instructions"),
        rw_expected.instructions
    );
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        assert!(parse_field(&stdout, "compiled_blocks") > 0, "{stdout}");
        assert!(parse_field(&stdout, "native_entries") > 0, "{stdout}");
    }
}
