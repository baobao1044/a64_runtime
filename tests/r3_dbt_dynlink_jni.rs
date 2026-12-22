use a64_runtime::{
    bionic_jni_bridge::{BionicJniBridge, JNI_ENV_ADDR},
    elf_dynlink::{self, DynlinkError},
    guest_cpu::{CpuState, Reg, Reg31Role, Width},
    guest_dbt::{DbtEngine, DbtStop, decode_dbt, run_dbt_ref},
    guest_decode::DecodeError,
    guest_gles_bridge::{DrawMode, GlesError, GuestGlesContext, ShaderKind},
    guest_machine::MachineError,
    guest_mem::{Access, GuestMemory, MemError, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const RET: u32 = 0xd65f_03c0;

fn enc_movz(w64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
    ((w64 as u32) << 31) | 0x5280_0000 | (hw << 21) | (imm16 << 5) | rd
}

fn enc_addsub_imm(w64: bool, sub: bool, s: bool, rd: u32, rn: u32, imm12: u32) -> u32 {
    ((w64 as u32) << 31)
        | ((sub as u32) << 30)
        | ((s as u32) << 29)
        | 0x1100_0000
        | ((imm12 & 0xfff) << 10)
        | (rn << 5)
        | rd
}

fn enc_add_reg_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8b00_0000 | (rm << 16) | (rn << 5) | rd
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
    0x7900_0000 | (u32::from(load) << 22) | ((imm12 & 0xfff) << 10) | (rn << 5) | rt
}

fn enc_ldrsw(rt: u32, rn: u32, imm12: u32) -> u32 {
    0xb980_0000 | ((imm12 & 0xfff) << 10) | (rn << 5) | rt
}

fn enc_brk(imm16: u16) -> u32 {
    0xd420_0000 | (u32::from(imm16) << 5)
}

fn enc_adrp(pc_va: u64, target_va: u64, rd: u32) -> u32 {
    let pages = ((target_va as i64 & !0xfff) - (pc_va as i64 & !0xfff)) >> 12;
    let immlo = (pages as u32) & 3;
    let immhi = ((pages as u32) >> 2) & 0x7_ffff;
    0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
}

fn enc_bl(pc_va: u64, target_va: u64) -> u32 {
    let imm26 = (((target_va as i64) - (pc_va as i64)) >> 2) as u32 & 0x03ff_ffff;
    0x9400_0000 | imm26
}

fn x(i: u8) -> Reg {
    Reg::new(i, Reg31Role::Zero).unwrap()
}

fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).unwrap()
}

fn setup_dbt(words: &[u32], data: &[u8]) -> (CpuState, GuestMemory) {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut mem = GuestMemory::new();
    mem.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes)
        .unwrap();
    mem.map(DATA, data.len().max(128), Perms::READ_WRITE, data)
        .unwrap();
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.write(sp(), Width::X64, DATA + 64);
    cpu.write(x(30), Width::X64, EXIT);
    (cpu, mem)
}

fn read_data(mem: &GuestMemory, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    mem.read(DATA, &mut out).unwrap();
    out
}

fn assert_budgets_match_ref(name: &str, words: &[u32], data: &[u8], expected_steps: u64) {
    let mut engine = DbtEngine::new();
    for budget in 0..=expected_steps + 1 {
        let (mut rcpu, mut rmem) = setup_dbt(words, data);
        let (mut dcpu, mut dmem) = setup_dbt(words, data);
        let ref_res = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, budget);
        let dbt_res = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
        assert_eq!(
            dbt_res.map(|r| (r.instructions, r.x0)),
            ref_res.map(|r| (r.instructions, r.x0)),
            "{name} result mismatch at budget={budget}"
        );
        assert_eq!(dcpu, rcpu, "{name} cpu mismatch at budget={budget}");
        assert_eq!(
            read_data(&dmem, data.len().max(128)),
            read_data(&rmem, data.len().max(128)),
            "{name} ram mismatch at budget={budget}"
        );
    }
}

#[test]
fn dbt_stp_ldp_mul_madd_msub_ldrh_strh_ldrsw_match_ref_across_all_budgets() {
    let mut data = vec![0u8; 128];
    // Pre-seed positive and negative 32-bit words at DATA + 96 / + 100 for LDRSW.
    data[96..100].copy_from_slice(&0x7fff_1234u32.to_le_bytes());
    data[100..104].copy_from_slice(&0x8000_0042u32.to_le_bytes());

    let words = [
        // 1) STP/LDP (X64 pre-index, signed-offset, post-index, XZR, W32)
        enc_movz(true, 0, 0x1111, 0),
        enc_movz(true, 1, 0x2222, 0),
        enc_movz(true, 2, 0x3333, 0),
        enc_movz(true, 3, 0x4444, 0),
        // STP X0, X1, [SP, #-32]! (mode=0b011, imm7=-4)
        enc_stp_ldp(true, 0b011, false, -4, 1, 31, 0),
        // STP XZR, X2, [SP, #16] (mode=0b010, imm7=2)
        enc_stp_ldp(true, 0b010, false, 2, 2, 31, 31),
        // STP W2, W3, [SP, #-8]! (W32 pre-index, imm7=-2)
        enc_stp_ldp(false, 0b011, false, -2, 3, 31, 2),
        // LDP W4, W5, [SP], #8 (W32 post-index, imm7=2)
        enc_stp_ldp(false, 0b001, true, 2, 5, 31, 4),
        // LDP X6, X7, [SP, #16] -> X6=0, X7=0x3333
        enc_stp_ldp(true, 0b010, true, 2, 7, 31, 6),
        // LDP X0, X1, [SP], #32 (X64 post-index, imm7=4)
        enc_stp_ldp(true, 0b001, true, 4, 1, 31, 0),
        // Aliasing base overwrite: X8 = SP; STP X2, X3, [X8, #16]; LDP X8, X9, [X8, #16]
        enc_addsub_imm(true, false, false, 8, 31, 0),
        enc_stp_ldp(true, 0b010, false, 2, 3, 8, 2),
        enc_stp_ldp(true, 0b010, true, 2, 9, 8, 8),
        // 2) MUL / MADD / MSUB (W32 zero-extended & X64)
        // W10 = 7 * 9 + 5 = 68 (also verifies upper 32 bits cleared on W32)
        enc_movz(true, 10, 0xffff, 3),
        enc_movz(false, 11, 7, 0),
        enc_movz(false, 12, 9, 0),
        enc_movz(false, 13, 5, 0),
        enc_madd_sub(false, false, 12, 13, 11, 10), // MADD W10, W11, W12, W13
        enc_madd_sub(true, false, 12, 31, 11, 14),  // MUL X14, X11, X12 = 63
        enc_madd_sub(true, true, 12, 14, 11, 15),   // MSUB X15, X11, X12, X14 = 0
        // 3) STRH / LDRH / LDRSW (positive & negative sign extension)
        enc_addsub_imm(true, false, false, 16, 31, 32), // X16 = DATA + 96
        enc_movz(false, 17, 0xabcd, 0),
        enc_ldrh_strh(false, 17, 16, 8), // STRH W17, [X16, #16]
        enc_ldrh_strh(true, 18, 16, 8),  // LDRH W18, [X16, #16] -> 0xabcd
        enc_ldrsw(19, 16, 0),            // LDRSW X19, [X16, #0] -> +0x7fff_1234
        enc_ldrsw(20, 16, 1),            // LDRSW X20, [X16, #4] -> 0xffff_ffff_8000_0042
        // Combine into X0
        enc_add_reg_x(0, 0, 4),
        enc_add_reg_x(0, 0, 5),
        enc_add_reg_x(0, 0, 7),
        enc_add_reg_x(0, 0, 8),
        enc_add_reg_x(0, 0, 9),
        enc_add_reg_x(0, 0, 10),
        enc_add_reg_x(0, 0, 14),
        enc_add_reg_x(0, 0, 15),
        enc_add_reg_x(0, 0, 18),
        enc_add_reg_x(0, 0, 19),
        enc_add_reg_x(0, 0, 20),
        RET,
    ];

    assert_budgets_match_ref("isa_expansion", &words, &data, words.len() as u64);

    // Fault atomicity: 2nd slot of STP/LDP crosses past end of DATA (DATA + 128).
    let stp_fault = [
        enc_movz(true, 0, 0xaaaa, 0),
        enc_movz(true, 1, 0xbbbb, 0),
        enc_addsub_imm(true, false, false, 31, 31, 56), // SP = DATA + 120 (only 8 bytes left)
        enc_stp_ldp(true, 0b010, false, 0, 1, 31, 0), // STP X0, X1, [SP, #0] -> must fault atomically
        RET,
    ];
    let mut engine = DbtEngine::new();
    for budget in 0..=stp_fault.len() as u64 {
        let (mut rcpu, mut rmem) = setup_dbt(&stp_fault, &data);
        let (mut dcpu, mut dmem) = setup_dbt(&stp_fault, &data);
        let ref_res = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, budget);
        let dbt_res = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
        assert_eq!(dbt_res.is_err(), ref_res.is_err(), "budget={budget}");
        assert_eq!(dcpu, rcpu, "fault cpu mismatch at budget={budget}");
        assert_eq!(read_data(&dmem, 128), read_data(&rmem, 128));
    }

    let ldp_fault = [
        enc_movz(true, 0, 0x1111, 0),
        enc_movz(true, 1, 0x2222, 0),
        enc_addsub_imm(true, false, false, 2, 31, 56), // X2 = DATA + 120
        enc_stp_ldp(true, 0b010, true, 0, 1, 2, 0), // LDP X0, X1, [X2, #0] -> faults without clobbering X0/X1
        RET,
    ];
    for budget in 0..=ldp_fault.len() as u64 {
        let (mut rcpu, mut rmem) = setup_dbt(&ldp_fault, &data);
        let (mut dcpu, mut dmem) = setup_dbt(&ldp_fault, &data);
        let ref_res = run_dbt_ref(&mut rcpu, &mut rmem, EXIT, budget);
        let dbt_res = engine.run(&mut dcpu, &mut dmem, EXIT, budget);
        assert_eq!(dbt_res.is_err(), ref_res.is_err(), "budget={budget}");
        assert_eq!(dcpu, rcpu);
    }
}

#[test]
fn dbt_run_with_traps_handles_brk_while_run_still_rejects_it() {
    let words = [
        enc_movz(true, 0, 41, 0),
        enc_brk(0x42),
        enc_addsub_imm(true, false, false, 0, 0, 1),
        RET,
    ];
    assert!(matches!(
        decode_dbt(enc_brk(0x42)),
        Err(DecodeError::Unsupported(_))
    ));

    let (mut cpu, mut mem) = setup_dbt(&words, &[0u8; 64]);
    let mut engine = DbtEngine::new();
    match engine.run_with_traps(&mut cpu, &mut mem, EXIT, 10).unwrap() {
        DbtStop::Trap { imm, pc, report } => {
            assert_eq!(imm, 0x42);
            assert_eq!(pc, CODE + 4);
            assert_eq!(cpu.pc(), CODE + 4);
            assert_eq!(report.instructions, 2); // MOVZ + BRK (1 fuel unit)
        }
        other => panic!("expected Trap, got {other:?}"),
    }

    // Resume past BRK to completion.
    cpu.set_pc(CODE + 8).unwrap();
    match engine.run_with_traps(&mut cpu, &mut mem, EXIT, 10).unwrap() {
        DbtStop::Returned(rep) => {
            assert_eq!(rep.x0, 42);
            assert_eq!(rep.instructions, 2);
        }
        other => panic!("expected Returned, got {other:?}"),
    }

    // Even after block caching, DbtEngine::run still rejects BRK with DecodeError::Unsupported.
    let (mut cpu2, mut mem2) = setup_dbt(&words, &[0u8; 64]);
    let err = engine.run(&mut cpu2, &mut mem2, EXIT, 10).unwrap_err();
    assert!(matches!(
        err,
        MachineError::Decode {
            pc,
            error: DecodeError::Unsupported(_)
        } if pc == CODE + 4
    ));
}

// --- ELF64 DSO builder helpers ---

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    b: &mut [u8],
    idx: usize,
    ty: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    let p = 64 + idx * 56;
    put32(b, p, ty);
    put32(b, p + 4, flags);
    put64(b, p + 8, offset);
    put64(b, p + 16, vaddr);
    put64(b, p + 24, vaddr);
    put64(b, p + 32, filesz);
    put64(b, p + 40, memsz);
    put64(b, p + 48, align);
}

#[allow(clippy::too_many_arguments)]
fn write_sym(
    b: &mut [u8],
    off: usize,
    name: u32,
    bind: u8,
    sym_type: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    put32(b, off, name);
    b[off + 4] = (bind << 4) | (sym_type & 0xf);
    b[off + 5] = 0;
    put16(b, off + 6, shndx);
    put64(b, off + 8, value);
    put64(b, off + 16, size);
}

fn write_rela(b: &mut [u8], off: usize, r_offset: u64, r_sym: u32, r_type: u32, addend: i64) {
    put64(b, off, r_offset);
    let r_info = (u64::from(r_sym) << 32) | u64::from(r_type);
    put64(b, off + 8, r_info);
    put64(b, off + 16, addend as u64);
}

fn build_two_dsos() -> (Vec<u8>, Vec<u8>) {
    // 1. libhelper.so (4 pages: 0x0000 RO, 0x1000 RX, 0x2000..0x3000 RELRO, 0x3000..0x4000 RW)
    let mut helper = vec![0u8; 0x4000];
    helper[..4].copy_from_slice(b"\x7fELF");
    helper[4] = 2;
    helper[5] = 1;
    helper[6] = 1;
    put16(&mut helper, 16, 3); // ET_DYN
    put16(&mut helper, 18, 183); // EM_AARCH64
    put32(&mut helper, 20, 1);
    put64(&mut helper, 32, 64);
    put16(&mut helper, 52, 64);
    put16(&mut helper, 54, 56);
    put16(&mut helper, 56, 6); // 3x LOAD, DYNAMIC, TLS, GNU_RELRO

    write_phdr(&mut helper, 0, 1, 4, 0x0000, 0x0000, 0x0800, 0x0800, 0x1000);
    write_phdr(&mut helper, 1, 1, 5, 0x1000, 0x1000, 0x0100, 0x0100, 0x1000);
    write_phdr(&mut helper, 2, 1, 6, 0x2000, 0x2000, 0x2000, 0x2000, 0x1000);
    put32(&mut helper, 0x0600, 10); // TLS init template = 10
    write_phdr(&mut helper, 4, 7, 4, 0x0600, 0x0600, 4, 8, 32); // PT_TLS
    write_phdr(
        &mut helper,
        5,
        0x6474_e552,
        4,
        0x2000,
        0x2000,
        0x1000,
        0x1000,
        1,
    ); // PT_GNU_RELRO

    let h_str = b"\0libhelper.so\0helper_compute\0";
    helper[0x0300..0x0300 + h_str.len()].copy_from_slice(h_str);
    write_sym(&mut helper, 0x0200 + 24, 14, 1, 2, 2, 0x1000, 40);
    put32(&mut helper, 0x0400, 1);
    put32(&mut helper, 0x0404, 2);
    put32(&mut helper, 0x0408, 1);

    // DT_INIT_ARRAY slot at 0x2100 relocated by R_AARCH64_RELATIVE (+0x1040)
    write_rela(&mut helper, 0x0500, 0x2100, 0, 1027, 0x1040);

    // helper_compute(a, b) at 0x1000 -> a * b + tls_u32(10) + init_flag_u32(7)
    let h_code: [u32; 9] = [
        0x9b01_7c00,                 // MUL X0, X0, X1
        0xd53b_d048,                 // MRS X8, TPIDR_EL0
        0x9100_8108,                 // ADD X8, X8, #32
        0xb940_0109,                 // LDR W9, [X8]
        0x8b09_0000,                 // ADD X0, X0, X9
        enc_adrp(0x1014, 0x3000, 8), // ADRP X8, 0x3000
        0xb940_0109,                 // LDR W9, [X8]
        0x8b09_0000,                 // ADD X0, X0, X9
        RET,
    ];
    for (i, w) in h_code.iter().enumerate() {
        put32(&mut helper, 0x1000 + i * 4, *w);
    }

    // init_fn() at 0x1040: writes 7 to [0x3000]
    let init_code: [u32; 4] = [
        enc_adrp(0x1040, 0x3000, 8),
        enc_movz(false, 9, 7, 0),
        0xb900_0109, // STR W9, [X8]
        RET,
    ];
    for (i, w) in init_code.iter().enumerate() {
        put32(&mut helper, 0x1040 + i * 4, *w);
    }

    let h_dyn = [
        (14u64, 1u64), // DT_SONAME
        (5, 0x0300),   // DT_STRTAB
        (10, h_str.len() as u64),
        (6, 0x0200),  // DT_SYMTAB
        (11, 24),     // DT_SYMENT
        (4, 0x0400),  // DT_HASH
        (7, 0x0500),  // DT_RELA
        (8, 24),      // DT_RELASZ
        (9, 24),      // DT_RELAENT
        (25, 0x2100), // DT_INIT_ARRAY
        (27, 8),      // DT_INIT_ARRAYSZ
        (0, 0),
    ];
    write_phdr(
        &mut helper,
        3,
        2,
        6,
        0x2000,
        0x2000,
        (h_dyn.len() * 16) as u64,
        (h_dyn.len() * 16) as u64,
        8,
    );
    for (i, (t, v)) in h_dyn.iter().enumerate() {
        put64(&mut helper, 0x2000 + i * 16, *t);
        put64(&mut helper, 0x2000 + i * 16 + 8, *v);
    }

    // 2. libapp.so (imports helper_compute, malloc, memcpy, free; RELRO 0x2000..0x3000; RW 0x3000..0x4000)
    let mut app = vec![0u8; 0x4000];
    app[..4].copy_from_slice(b"\x7fELF");
    app[4] = 2;
    app[5] = 1;
    app[6] = 1;
    put16(&mut app, 16, 3);
    put16(&mut app, 18, 183);
    put32(&mut app, 20, 1);
    put64(&mut app, 32, 64);
    put16(&mut app, 52, 64);
    put16(&mut app, 54, 56);
    put16(&mut app, 56, 5); // 3x LOAD, DYNAMIC, GNU_RELRO

    write_phdr(&mut app, 0, 1, 4, 0x0000, 0x0000, 0x0800, 0x0800, 0x1000);
    write_phdr(&mut app, 1, 1, 5, 0x1000, 0x1000, 0x0400, 0x0400, 0x1000);
    write_phdr(&mut app, 2, 1, 6, 0x2000, 0x2000, 0x2000, 0x2000, 0x1000);
    write_phdr(
        &mut app,
        4,
        0x6474_e552,
        4,
        0x2000,
        0x2000,
        0x1000,
        0x1000,
        1,
    );

    app[0x0700..0x0704].copy_from_slice(b"Hi!\0");
    let a_str = b"\0libapp.so\0libhelper.so\0run_jni_demo\0helper_compute\0malloc\0memcpy\0free\0";
    app[0x0300..0x0300 + a_str.len()].copy_from_slice(a_str);
    // Symbols: 1=run_jni_demo, 2=helper_compute(UND), 3=malloc(UND), 4=memcpy(UND), 5=free(UND)
    write_sym(&mut app, 0x0200 + 24, 24, 1, 2, 2, 0x1000, 192);
    write_sym(&mut app, 0x0200 + 48, 37, 1, 2, 0, 0, 0);
    write_sym(&mut app, 0x0200 + 72, 52, 1, 2, 0, 0, 0);
    write_sym(&mut app, 0x0200 + 96, 59, 1, 2, 0, 0, 0);
    write_sym(&mut app, 0x0200 + 120, 66, 1, 2, 0, 0, 0);
    put32(&mut app, 0x0400, 1);
    put32(&mut app, 0x0404, 6);
    put32(&mut app, 0x0408, 1);

    // DT_RELA at 0x0480 (3 entries):
    // 0: 0x2100 R_AARCH64_RELATIVE (1027) -> app_bias + 0x0700 ("Hi!")
    // 1: 0x2108 R_AARCH64_ABS64    (257)  -> helper_compute + 4
    // 2: 0x2110 R_AARCH64_GLOB_DAT (1025) -> helper_compute
    write_rela(&mut app, 0x0480, 0x2100, 0, 1027, 0x0700);
    write_rela(&mut app, 0x0480 + 24, 0x2108, 2, 257, 4);
    write_rela(&mut app, 0x0480 + 48, 0x2110, 2, 1025, 0);

    // PLT stubs at 0x1200..0x1230 & DT_JMPREL at 0x0500 (4x R_AARCH64_JUMP_SLOT = 1026)
    for idx in 0..4 {
        let stub_va = 0x1200u64 + idx as u64 * 16;
        let got_va = 0x2200u64 + idx as u64 * 8;
        let stub_off = stub_va as usize;
        put32(&mut app, stub_off, enc_adrp(stub_va, got_va, 16));
        put32(
            &mut app,
            stub_off + 4,
            0xf940_0211 | (((((got_va & 0xfff) >> 3) as u32) & 0xfff) << 10),
        );
        put32(&mut app, stub_off + 8, 0xd61f_0220); // BR X17
        write_rela(
            &mut app,
            0x0500 + idx * 24,
            got_va,
            (idx + 2) as u32,
            1026,
            0,
        );
    }

    // run_jni_demo(JNIEnv *env) at 0x1000 -> 59 + 72 ('H') + 6 (JNI 1.6 minor) = 137
    let mut c = Vec::new();
    c.push(enc_stp_ldp(true, 0b011, false, -8, 30, 31, 29)); // STP X29, X30, [SP, #-64]!
    c.push(enc_stp_ldp(true, 0b010, false, 2, 20, 31, 19)); // STP X19, X20, [SP, #16]
    c.push(enc_stp_ldp(true, 0b010, false, 4, 22, 31, 21)); // STP X21, X22, [SP, #32]
    c.push(enc_stp_ldp(true, 0b010, false, 6, 24, 31, 23)); // STP X23, X24, [SP, #48]
    c.push(enc_addsub_imm(true, false, false, 24, 0, 0)); // X24 = env
    c.push(enc_movz(true, 0, 6, 0));
    c.push(enc_movz(true, 1, 7, 0));
    c.push(enc_bl(0x1000 + c.len() as u64 * 4, 0x1200)); // helper_compute(6, 7) -> 59
    c.push(enc_addsub_imm(true, false, false, 19, 0, 0)); // X19 = 59
    c.push(enc_movz(true, 0, 16, 0));
    c.push(enc_bl(0x1000 + c.len() as u64 * 4, 0x1210)); // malloc(16)
    c.push(enc_addsub_imm(true, false, false, 20, 0, 0)); // X20 = buf
    // Load "Hi!" pointer from R_AARCH64_RELATIVE slot at 0x2100
    c.push(enc_adrp(0x1000 + c.len() as u64 * 4, 0x2100, 1));
    c.push(0xf940_0021 | ((0x100u32 >> 3) << 10)); // LDR X1, [X1, #0x100]
    c.push(enc_movz(true, 2, 4, 0));
    c.push(enc_addsub_imm(true, false, false, 0, 20, 0));
    c.push(enc_bl(0x1000 + c.len() as u64 * 4, 0x1220)); // memcpy(buf, "Hi!", 4)
    c.push(enc_addsub_imm(true, false, false, 0, 24, 0)); // env
    c.push(enc_addsub_imm(true, false, false, 1, 20, 0)); // buf
    c.push(0xf940_0309); // LDR X9, [X24]
    c.push(0xf940_0129 | (167 << 10)); // NewStringUTF
    c.push(0xd63f_0120); // BLR X9
    c.push(enc_addsub_imm(true, false, false, 21, 0, 0)); // X21 = jstr
    c.push(enc_addsub_imm(true, false, false, 0, 24, 0)); // env
    c.push(enc_addsub_imm(true, false, false, 1, 21, 0)); // jstr
    c.push(enc_movz(true, 2, 0, 0)); // NULL
    c.push(0xf940_0309);
    c.push(0xf940_0129 | (169 << 10)); // GetStringUTFChars
    c.push(0xd63f_0120);
    c.push(enc_addsub_imm(true, false, false, 22, 0, 0)); // X22 = utf_chars
    c.push(0x3940_02d7); // LDRB W23, [X22] -> 'H' (72)
    c.push(enc_addsub_imm(true, false, false, 0, 24, 0));
    c.push(enc_addsub_imm(true, false, false, 1, 21, 0));
    c.push(enc_addsub_imm(true, false, false, 2, 22, 0));
    c.push(0xf940_0309);
    c.push(0xf940_0129 | (170 << 10)); // ReleaseStringUTFChars
    c.push(0xd63f_0120);
    c.push(enc_addsub_imm(true, false, false, 0, 20, 0));
    c.push(enc_bl(0x1000 + c.len() as u64 * 4, 0x1230)); // free(buf)
    c.push(enc_addsub_imm(true, false, false, 0, 24, 0));
    c.push(0xf940_0309);
    c.push(0xf940_0129 | (4 << 10)); // GetVersion -> 0x10006
    c.push(0xd63f_0120);
    c.push(enc_movz(true, 9, 0xff, 0));
    c.push(0x8a09_0000); // AND X0, X0, X9 -> 6
    c.push(enc_add_reg_x(0, 0, 19)); // 6 + 59 = 65
    c.push(enc_add_reg_x(0, 0, 23)); // 65 + 72 = 137
    c.push(enc_stp_ldp(true, 0b010, true, 6, 24, 31, 23)); // LDP X23, X24, [SP, #48]
    c.push(enc_stp_ldp(true, 0b010, true, 4, 22, 31, 21)); // LDP X21, X22, [SP, #32]
    c.push(enc_stp_ldp(true, 0b010, true, 2, 20, 31, 19)); // LDP X19, X20, [SP, #16]
    c.push(enc_stp_ldp(true, 0b001, true, 8, 30, 31, 29)); // LDP X29, X30, [SP], #64
    c.push(RET);
    for (i, w) in c.iter().enumerate() {
        put32(&mut app, 0x1000 + i * 4, *w);
    }

    let a_dyn = [
        (14u64, 1u64), // DT_SONAME
        (1, 11),       // DT_NEEDED ("libhelper.so")
        (5, 0x0300),   // DT_STRTAB
        (10, a_str.len() as u64),
        (6, 0x0200),  // DT_SYMTAB
        (11, 24),     // DT_SYMENT
        (4, 0x0400),  // DT_HASH
        (7, 0x0480),  // DT_RELA
        (8, 72),      // DT_RELASZ (3 * 24)
        (9, 24),      // DT_RELAENT
        (23, 0x0500), // DT_JMPREL
        (2, 96),      // DT_PLTRELSZ (4 * 24)
        (20, 7),      // DT_PLTREL (DT_RELA)
        (0, 0),
    ];
    write_phdr(
        &mut app,
        3,
        2,
        6,
        0x2000,
        0x2000,
        (a_dyn.len() * 16) as u64,
        (a_dyn.len() * 16) as u64,
        8,
    );
    for (i, (t, v)) in a_dyn.iter().enumerate() {
        put64(&mut app, 0x2000 + i * 16, *t);
        put64(&mut app, 0x2000 + i * 16 + 8, *v);
    }

    (helper, app)
}

#[test]
fn multi_dso_dynlink_relro_tls_init_array_and_bionic_jni_bridge_execution() {
    let (helper, app) = build_two_dsos();
    let imports = BionicJniBridge::bionic_imports();
    let image = elf_dynlink::link_dsos(&[("libhelper.so", &helper), ("libapp.so", &app)], &imports)
        .expect("link two DSOs");

    assert_eq!(image.dsos.len(), 2);
    assert!(image.thread_pointer().is_some());
    assert_eq!(image.init_array_entries().len(), 1);
    let helper_bias = image.dsos[0].load_bias;
    let app_bias = image.dsos[1].load_bias;
    let helper_compute = image.lookup_symbol("helper_compute").unwrap();
    assert_eq!(helper_compute, helper_bias + 0x1000);
    assert_eq!(
        image.memory.read_u64(app_bias + 0x2100).unwrap(),
        app_bias + 0x0700
    );
    assert_eq!(
        image.memory.read_u64(app_bias + 0x2108).unwrap(),
        helper_compute + 4
    );
    assert_eq!(
        image.memory.read_u64(app_bias + 0x2110).unwrap(),
        helper_compute
    );

    let mut bridge = BionicJniBridge::from_linked(image).expect("from_linked");
    // PT_GNU_RELRO sealed 0x2000..0x3000 read-only: writing to GOT/relro slot must fail.
    assert_eq!(
        bridge.memory_mut().write_u64(app_bias + 0x2100, 0),
        Err(MemError::PermissionDenied {
            address: app_bias + 0x2100,
            access: Access::Write,
        })
    );

    // Run DT_INIT_ARRAY constructor (writes 7 into libhelper.so RW page 0x3000).
    let init_insns = bridge.run_init_arrays(1000).expect("run_init_arrays");
    assert!(init_insns > 0);
    assert_eq!(bridge.memory().read_u32(helper_bias + 0x3000).unwrap(), 7);

    let entry = bridge.lookup_symbol("run_jni_demo").unwrap();
    let outcome = bridge
        .call(entry, &[JNI_ENV_ADDR], 10_000)
        .expect("run_jni_demo");
    assert_eq!(outcome.x0, 137);
    assert_eq!(outcome.live_alloc_count, 0);
    assert_eq!(outcome.live_alloc_bytes, 0);
    assert_eq!(bridge.live_alloc_count(), 0);
    assert_eq!(bridge.live_alloc_bytes(), 0);
    assert!(outcome.trap_calls >= 7);
}

#[test]
fn dynlink_negative_controls_reject_wx_unaligned_relro_and_bad_reloc() {
    let (helper, _) = build_two_dsos();
    let imports = BionicJniBridge::bionic_imports();

    // 1. W^X segment rejected.
    let mut wx = helper.clone();
    put32(&mut wx, 64 + 56 + 4, 7); // PF_R | PF_W | PF_X on PT_LOAD[1]
    assert!(matches!(
        elf_dynlink::link_dsos(&[("libwx.so", &wx)], &imports),
        Err(DynlinkError::Elf(_) | DynlinkError::Memory(MemError::WriteExecuteConflict))
    ));

    // 2. Non-page-aligned partial PT_GNU_RELRO rejected.
    let mut bad_relro = helper.clone();
    put64(&mut bad_relro, 64 + 5 * 56 + 40, 0x180); // memsz = 0x180 inside 0x2000..0x4000
    assert!(matches!(
        elf_dynlink::link_dsos(&[("libbadrelro.so", &bad_relro)], &imports),
        Err(DynlinkError::InvalidRelro(_))
    ));

    // 3. Unsupported relocation type rejected.
    let mut bad_reloc = helper;
    write_rela(&mut bad_reloc, 0x0500, 0x2100, 0, 999, 0);
    assert!(matches!(
        elf_dynlink::link_dsos(&[("libbadreloc.so", &bad_reloc)], &imports),
        Err(DynlinkError::UnsupportedRelocation { r_type: 999, .. })
    ));
}

#[test]
fn guest_gles_bridge_renders_and_reads_back_rgba8_pixels_and_enforces_bounds() {
    let mut mem = GuestMemory::new();
    let vs_src =
        b"#version 300 es\nlayout(location=0) in vec2 p;\nvoid main(){ gl_Position=vec4(p,0.0,1.0); }\n";
    let fs_src =
        b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o;\nvoid main(){ o=u_color; }\n";
    let verts: [f32; 6] = [0.0, 0.0, 1.0, 0.0, 0.0, 1.0];
    let vbytes: Vec<u8> = verts.iter().flat_map(|f| f.to_le_bytes()).collect();
    let tex_rgba = [
        200u8, 100, 50, 255, // (0,0)
        100, 200, 50, 255, // (1,0)
        50, 100, 200, 255, // (0,1)
        255, 255, 255, 255, // (1,1)
    ];

    mem.map(0x1_0000, vs_src.len(), Perms::READ, vs_src)
        .unwrap();
    mem.map(0x1_1000, fs_src.len(), Perms::READ, fs_src)
        .unwrap();
    mem.map(0x1_2000, vbytes.len(), Perms::READ, &vbytes)
        .unwrap();
    mem.map(0x1_3000, tex_rgba.len(), Perms::READ, &tex_rgba)
        .unwrap();
    mem.map(0x1_4000, 16, Perms::READ, b"not glsl es 300!")
        .unwrap();
    mem.map(0x1_5000, 4, Perms::READ, &[0xff, 0xfe, 0xfd, 0xfc])
        .unwrap();
    mem.map(0x2_0000, 4 * 4 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let mut gl = GuestGlesContext::new();
    assert_eq!(
        gl.create_surface(0, 4),
        Err(GlesError::InvalidViewport {
            width: 0,
            height: 4
        })
    );
    assert_eq!(
        gl.create_surface(513, 4),
        Err(GlesError::InvalidViewport {
            width: 513,
            height: 4
        })
    );

    gl.create_surface(4, 4).unwrap();
    let vs = gl
        .compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, vs_src.len())
        .unwrap();
    let fs = gl
        .compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, fs_src.len())
        .unwrap();
    let prog = gl.create_program(vs, fs).unwrap();
    gl.use_program(prog).unwrap();
    let vbo = gl.upload_buffer(&mem, 0x1_2000, vbytes.len(), 8).unwrap();
    gl.bind_buffer(vbo).unwrap();

    // Clear + solid sub-viewport draw + textured modulated draw
    gl.clear_color(0.0, 0.5, 1.0, 1.0);
    gl.clear().unwrap();
    gl.viewport(1, 1, 2, 2).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

    let mut fb = [0u8; 64];
    gl.read_pixels_rgba8(&mut mem, 0x2_0000, 4, 4).unwrap();
    mem.read(0x2_0000, &mut fb).unwrap();
    assert_eq!(&fb[0..4], &[0, 128, 255, 255]);
    assert_eq!(&fb[(4 + 1) * 4..(4 + 2) * 4], &[255, 0, 0, 255]);

    gl.viewport(0, 0, 4, 4).unwrap();
    let tex = gl.upload_texture_rgba8(&mem, 0x1_3000, 2, 2).unwrap();
    gl.bind_texture(Some(tex)).unwrap();
    gl.set_uniform_4f("u_color", [0.5, 1.0, 1.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    gl.read_pixels_rgba8(&mut mem, 0x2_0000, 4, 4).unwrap();
    mem.read(0x2_0000, &mut fb).unwrap();
    assert_eq!(&fb[0..4], &[100, 100, 50, 255]);

    // Negative controls
    assert_eq!(
        gl.compile_shader(&mem, ShaderKind::Vertex, 0x1_4000, 16),
        Err(GlesError::InvalidShaderVersion)
    );
    assert_eq!(
        gl.compile_shader(&mem, ShaderKind::Fragment, 0x1_5000, 4),
        Err(GlesError::InvalidShaderUtf8)
    );
    assert_eq!(
        gl.read_pixels_rgba8(&mut mem, 0x1_0000, 4, 4),
        Err(GlesError::Memory(MemError::PermissionDenied {
            address: 0x1_0000,
            access: Access::Write
        }))
    );
    assert_eq!(
        gl.read_pixels_rgba8(&mut mem, 0x9_0000, 4, 4),
        Err(GlesError::Memory(MemError::Unmapped { address: 0x9_0000 }))
    );
    assert_eq!(
        gl.read_pixels_rgba8(&mut mem, 0x2_0000, 2, 4),
        Err(GlesError::InvalidDimensions {
            width: 2,
            height: 4
        })
    );
}

#[test]
fn bionic_direct_stub_call_and_tail_call_return_cleanly() {
    let (helper, app) = build_two_dsos();
    let imports = BionicJniBridge::bionic_imports();
    let malloc_stub = imports["malloc"];
    let image = elf_dynlink::link_dsos(&[("libhelper.so", &helper), ("libapp.so", &app)], &imports)
        .expect("link two DSOs");
    let free_plt_stub = image.dsos[1].load_bias + 0x1230;
    let mut bridge = BionicJniBridge::from_linked(image).expect("from_linked");

    // 1. Direct call to Bionic trap stub with LR == RETURN_SENTINEL.
    let alloc = bridge
        .call(malloc_stub, &[16], 100)
        .expect("direct malloc stub call");
    assert_ne!(alloc.x0, 0);
    assert_eq!(alloc.trap_calls, 1);
    assert_eq!(alloc.live_alloc_count, 1);
    assert_eq!(alloc.live_alloc_bytes, 16);

    // 2. Guest tail-call (PLT BR X17 into free trap stub) with LR == RETURN_SENTINEL.
    let freed = bridge
        .call(free_plt_stub, &[alloc.x0], 100)
        .expect("tail-call free PLT stub");
    assert_eq!(freed.x0, 0);
    assert_eq!(freed.trap_calls, 1);
    assert_eq!(freed.live_alloc_count, 0);
    assert_eq!(freed.live_alloc_bytes, 0);
    assert_eq!(bridge.live_alloc_count(), 0);
    assert_eq!(bridge.live_alloc_bytes(), 0);
}

#[test]
fn cooperative_guest_pthreads_get_fresh_elf_tls_and_preserve_parent() {
    // build_two_dsos() supplies an ELF PT_TLS whose first u32 is 10 and
    // whose next u32 is .tbss (zero), at TP+32 by the fixture's alignment.
    // This invokes real guest ARM64 threads through the existing bounded,
    // synchronous pthread bridge, not host threads or pthread-key TSD.
    const TLS_OFFSET: u64 = 32;
    const DATA: u64 = 0x5000_0000;
    const CODE: u64 = 0x5001_0000;
    const PARENT_MARKER: u64 = 0x0000_00a1_0000_0011;
    const FIRST_MARKER: u64 = 0x0000_00b2_0000_0022;
    const SECOND_MARKER: u64 = 0x0000_00c3_0000_0033;
    const OUTER_MARKER: u64 = 0x0000_00d4_0000_0044;
    const INNER_MARKER: u64 = 0x0000_00e5_0000_0055;
    let (helper, app) = build_two_dsos();
    let mut bridge = BionicJniBridge::link(&[("libhelper.so", &helper), ("libapp.so", &app)])
        .expect("owned ELF with PT_TLS template");
    let imports = BionicJniBridge::bionic_imports();
    let parent_tid = bridge.tid();
    let parent_tp = bridge.thread_pointer().expect("parent PT_TLS installed");
    let accounting = (
        bridge.live_alloc_count(),
        bridge.live_alloc_bytes(),
        bridge.active_thread_count(),
    );
    bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();

    // Input record [pthread_self address, packed .tdata/.tbss marker].
    // Output record [observed TP, original TLS, post-write TLS, guest TID].
    // AAPCS64 stack frame preserves the input pointer and LR over BLR.
    let load = |rt: u32, rn: u32, bytes: u32| 0xf940_0000 | ((bytes / 8) << 10) | (rn << 5) | rt;
    let store = |rt: u32, rn: u32, bytes: u32| 0xf900_0000 | ((bytes / 8) << 10) | (rn << 5) | rt;
    let words = [
        0xd53b_d048, // MRS X8, TPIDR_EL0
        store(8, 0, 16),
        enc_addsub_imm(true, false, false, 8, 8, TLS_OFFSET as u32),
        load(9, 8, 0),
        store(9, 0, 24),
        load(9, 0, 8),
        store(9, 8, 0),
        load(10, 8, 0),
        store(10, 0, 32),
        enc_stp_ldp(true, 3, false, -2, 30, 31, 0),
        load(16, 0, 0),
        0xd63f_0200, // BLR X16 -> guest pthread_self trap
        enc_addsub_imm(true, false, false, 9, 0, 0),
        enc_stp_ldp(true, 1, true, 2, 30, 31, 8),
        store(9, 8, 40),
        load(0, 8, 8), // return the packed two-word marker
        RET,
        0xd53b_d040, // parent read-only helper: MRS X0, TPIDR_EL0
        RET,
        // Nested entry: mutate outer TLS, then call real pthread_create from
        // guest code and verify the suspended outer CPU's TLS on return.
        0xd53b_d048, // MRS X8, TPIDR_EL0
        store(8, 0, 32),
        enc_addsub_imm(true, false, false, 8, 8, TLS_OFFSET as u32),
        load(9, 8, 0),
        store(9, 0, 48),
        load(9, 0, 64),
        store(9, 8, 0),
        enc_stp_ldp(true, 3, false, -2, 30, 31, 0),
        load(16, 0, 0), // pthread_create pointer
        load(2, 0, 16), // inner entry
        load(3, 0, 24), // inner argument
        enc_addsub_imm(true, false, false, 0, 0, 8), // inner TID slot
        enc_movz(true, 1, 0, 0), // default attributes
        0xd63f_0200, // BLR X16
        enc_stp_ldp(true, 1, true, 2, 30, 31, 8),
        store(0, 8, 80), // pthread_create status
        0xd53b_d049, // MRS X9, TPIDR_EL0
        store(9, 8, 40),
        enc_addsub_imm(true, false, false, 9, 9, TLS_OFFSET as u32),
        load(10, 9, 0),
        store(10, 8, 56),
        load(0, 8, 64),
        RET,
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    bridge.memory_mut().map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes).unwrap();
    let parent_readback = CODE + 17 * 4;
    let nested_entry = CODE + 19 * 4;
    let memory_accounting = (bridge.memory().mapped_bytes(), bridge.memory().region_count());
    let args = [DATA, DATA + 0x40, DATA + 0x80];
    for (&arg, marker) in args.iter().zip([PARENT_MARKER, FIRST_MARKER, SECOND_MARKER]) {
        bridge.memory_mut().write_u64(arg, imports["pthread_self"]).unwrap();
        bridge.memory_mut().write_u64(arg + 8, marker).unwrap();
    }

    let parent = bridge.call(CODE, &[args[0]], 128).unwrap();
    assert_eq!(parent.x0, PARENT_MARKER);
    assert!(parent.instructions > 0);
    assert_eq!(parent.trap_calls, 1);
    assert_eq!(bridge.memory().read_u64(args[0] + 16).unwrap(), parent_tp);
    assert_eq!(bridge.memory().read_u64(args[0] + 24).unwrap(), 10);
    assert_eq!(bridge.memory().read_u64(args[0] + 40).unwrap(), parent_tid);

    let mut tids = Vec::new();
    let mut child_tps = Vec::new();
    let mut child_values = Vec::new();
    let mut sibling_instructions = Vec::new();
    for (slot, marker) in [FIRST_MARKER, SECOND_MARKER].into_iter().enumerate() {
        let arg = args[slot + 1];
        let tid_cell = DATA + 0xc0 + slot as u64 * 8;
        let result_cell = DATA + 0xe0 + slot as u64 * 8;
        let create = bridge.call(imports["pthread_create"], &[tid_cell, 0, CODE, arg], 128).unwrap();
        assert_eq!(create.x0, 0);
        assert!(create.instructions > 0);
        sibling_instructions.push(create.instructions);
        assert_eq!(create.trap_calls, 2); // create itself and the child's pthread_self
        let tid = bridge.memory().read_u64(tid_cell).unwrap();
        assert_ne!(tid, parent_tid);
        assert!(!tids.contains(&tid));
        tids.push(tid);
        assert_eq!(bridge.memory().read_u64(arg + 40).unwrap(), tid);
        let child_tp = bridge.memory().read_u64(arg + 16).unwrap();
        assert_ne!(child_tp, 0);
        assert_ne!(child_tp, parent_tp);
        assert!(!child_tps.contains(&child_tp));
        child_tps.push(child_tp);
        assert_eq!((bridge.memory().mapped_bytes(), bridge.memory().region_count()), memory_accounting);
        assert_eq!(bridge.memory().read_u64(arg + 24).unwrap(), 10);
        assert_eq!(bridge.memory().read_u64(arg + 32).unwrap(), marker);
        assert_eq!(bridge.tid(), parent_tid);
        assert_eq!(bridge.call(parent_readback, &[], 16).unwrap().x0, parent_tp);
        assert_eq!(bridge.memory().read_u64(parent_tp + TLS_OFFSET).unwrap(), PARENT_MARKER);
        assert_eq!(bridge.call(imports["pthread_join"], &[tid, result_cell], 64).unwrap().x0, 0);
        let observed = bridge.memory().read_u64(result_cell).unwrap();
        assert_eq!(observed, marker);
        child_values.push([observed as u32, (observed >> 32) as u32]);
        assert_eq!(
            (bridge.live_alloc_count(), bridge.live_alloc_bytes(), bridge.active_thread_count()),
            accounting,
        );
    }

    let outer_tid_cell = DATA + 0x100;
    let outer = DATA + 0x140;
    let inner = DATA + 0x200;
    for (address, value) in [
        (outer, imports["pthread_create"]),
        (outer + 16, CODE),
        (outer + 24, inner),
        (outer + 64, OUTER_MARKER),
        (inner, imports["pthread_self"]),
        (inner + 8, INNER_MARKER),
    ] {
        bridge.memory_mut().write_u64(address, value).unwrap();
    }
    let nested = bridge.call(imports["pthread_create"], &[outer_tid_cell, 0, nested_entry, outer], 256).unwrap();
    assert_eq!(nested.x0, 0);
    assert!(nested.instructions > 0);
    assert_eq!(nested.trap_calls, 3);
    assert_eq!(bridge.memory().read_u64(outer + 80).unwrap(), 0);
    let outer_tp = bridge.memory().read_u64(outer + 32).unwrap();
    let inner_tp = bridge.memory().read_u64(inner + 16).unwrap();
    assert_eq!(bridge.memory().read_u64(outer + 40).unwrap(), outer_tp);
    assert_eq!(bridge.memory().read_u64(outer + 48).unwrap(), 10);
    assert_eq!(bridge.memory().read_u64(outer + 56).unwrap(), OUTER_MARKER);
    assert_eq!(bridge.memory().read_u64(inner + 24).unwrap(), 10);
    assert_eq!(bridge.memory().read_u64(inner + 32).unwrap(), INNER_MARKER);
    for tp in [outer_tp, inner_tp] {
        assert_ne!(tp, 0);
        assert_ne!(tp, parent_tp);
        assert!(!child_tps.contains(&tp));
        child_tps.push(tp);
    }
    assert_eq!((bridge.memory().mapped_bytes(), bridge.memory().region_count()), memory_accounting);
    let outer_tid = bridge.memory().read_u64(outer_tid_cell).unwrap();
    let inner_tid = bridge.memory().read_u64(outer + 8).unwrap();
    assert_eq!(bridge.memory().read_u64(inner + 40).unwrap(), inner_tid);
    let mut nested_values = Vec::new();
    for (tid, marker) in [(inner_tid, INNER_MARKER), (outer_tid, OUTER_MARKER)] {
        assert_ne!(tid, parent_tid);
        assert!(!tids.contains(&tid));
        tids.push(tid);
        let result_cell = DATA + 0x108;
        assert_eq!(bridge.call(imports["pthread_join"], &[tid, result_cell], 64).unwrap().x0, 0);
        let observed = bridge.memory().read_u64(result_cell).unwrap();
        assert_eq!(observed, marker);
        nested_values.push([observed as u32, (observed >> 32) as u32]);
    }
    assert_eq!(bridge.tid(), parent_tid);
    assert_eq!(bridge.call(parent_readback, &[], 16).unwrap().x0, parent_tp);
    assert_eq!(bridge.memory().read_u64(parent_tp + TLS_OFFSET).unwrap(), PARENT_MARKER);
    assert_eq!(
        (bridge.live_alloc_count(), bridge.live_alloc_bytes(), bridge.active_thread_count()),
        accounting,
    );
    let parent_data = bridge.memory().read_u64(parent_tp + TLS_OFFSET).unwrap();
    println!(
        concat!(
            "\nTLS_WAVE22_GUEST {{\"parent\":[{},{}],\"siblings\":{:?},",
            "\"nested_inner_outer\":{:?},\"distinct_child_tps\":{},",
            "\"sibling_instructions\":{:?},\"nested_instructions\":{},",
            "\"mapped_bytes_restored\":true,\"parent_tids_restored\":true}}"
        ),
        parent_data as u32,
        (parent_data >> 32) as u32,
        child_values,
        nested_values,
        child_tps.len(),
        sibling_instructions,
        nested.instructions,
    );

}
