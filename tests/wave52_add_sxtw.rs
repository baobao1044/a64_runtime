use a64_runtime::elf_dynlink::link_dsos;
use a64_runtime::guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width};
use a64_runtime::guest_dbt::{DbtEngine, DbtReport, decode_dbt, run_dbt_ref};
use a64_runtime::guest_decode::DecodeError;
use a64_runtime::guest_machine::MachineError;
use a64_runtime::guest_mem::{GuestMemory, Perms};
use std::collections::BTreeMap;

const ORIGINAL: u32 = 0x8b29_cd14;
const RET: u32 = 0xd65f_03c0;
const CODE: u64 = 0x10000;
const DATA: u64 = 0x5000_0000;
const EXIT: u64 = 0x7000_0000;
const FLAGS: Nzcv = Nzcv { n: true, z: false, c: true, v: true };
const START: [u64; 5] = [0x1122, 0x3344, 0x5566, 0x7788, 0x99aa];

fn x(n: u8) -> Reg {
    Reg::new(n, Reg31Role::Zero).unwrap()
}

fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).unwrap()
}

fn cpu_at(pc: u64) -> CpuState {
    let mut c = CpuState::default();
    c.nzcv = FLAGS;
    c.set_pc(pc).unwrap();
    c.write(x(30), Width::X64, EXIT);
    c.write(sp(), Width::X64, DATA);
    c
}

fn bench(word: u32) -> GuestMemory {
    let code: Vec<_> = [word, RET].into_iter().flat_map(u32::to_le_bytes).collect();
    let mut m = GuestMemory::new();
    m.map(CODE, code.len(), Perms::READ_EXECUTE, &code).unwrap();
    m
}

fn backend(rep: DbtReport) {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        assert!(rep.compiled_blocks > 0 && rep.native_entries > 0);
        assert_eq!(rep.interpreter_steps, 0);
    } else {
        assert_eq!((rep.compiled_blocks, rep.native_entries), (0, 0));
        assert_eq!(rep.interpreter_steps, rep.instructions);
    }
}

fn encode(rd: u8, rn: u8, rm: u8, shift: u8) -> u32 {
    0x8b20_c000 | (u32::from(rm) << 16) | (u32::from(shift) << 10)
        | (u32::from(rn) << 5) | u32::from(rd)
}

#[test]
fn sxtw_decode_scope_distinguishes_valid_reserved_and_unsupported() {
    for shift in 0..5 {
        assert!(decode_dbt(encode(20, 8, 9, shift)).is_ok());
    }
    for shift in 5..8 {
        let word = encode(20, 8, 9, shift);
        assert_eq!(decode_dbt(word), Err(DecodeError::ReservedEncoding(word)));
    }
    for word in [0x0b29_cd14, 0xab29_cd14, 0xcb29_cd14, 0x8b29_ad14, 0x8b29_ed14] {
        assert_eq!(decode_dbt(word), Err(DecodeError::Unsupported(word)));
    }
}

#[test]
fn sxtw_word_sign_sp_wzr_wrap_and_flags_match_both_engines() {
    let cases = [
        (ORIGINAL, x(20), 0xffff_fffc_0000_0038),
        (encode(20, 31, 9, 0), x(20), 0xffff_ffff_d000_0001),
        (encode(31, 8, 11, 4), sp(), 0x20),
        (encode(31, 31, 31, 4), sp(), DATA),
        (encode(20, 8, 31, 2), x(20), 0x30),
        (encode(8, 8, 11, 1), x(8), 0x2e),
        (encode(9, 8, 9, 0), x(9), 0xffff_ffff_8000_0031),
        (encode(20, 10, 11, 3), x(20), u64::MAX - 4),
    ];
    for (word, dst, value) in cases {
        let mut a = cpu_at(CODE);
        a.write(x(8), Width::X64, 0x30);
        a.write(x(9), Width::X64, 0xfedc_ba98_8000_0001);
        a.write(x(10), Width::X64, 3);
        a.write(x(11), Width::X64, 0x1111_2222_ffff_ffff);
        let mut b = a.clone();
        let mut expected = a.clone();
        expected.write(dst, Width::X64, value);
        expected.set_pc(EXIT).unwrap();
        let ra = run_dbt_ref(&mut a, &mut bench(word), EXIT, 2).unwrap();
        let rb = DbtEngine::new().run(&mut b, &mut bench(word), EXIT, 2).unwrap();
        backend(rb);
        assert_eq!((ra.instructions, rb.instructions), (2, 2));
        assert_eq!(a, expected, "reference {word:08x}");
        assert_eq!(b, expected, "engine {word:08x}");
    }
}

#[test]
fn signed_address_add_does_not_change_guest_fuel_prefix_accounting() {
    let mut a = cpu_at(CODE);
    a.write(x(8), Width::X64, 19);
    a.write(x(9), Width::X64, 0x1111_2222_ffff_ffff);
    let mut b = a.clone();
    let mut engine = DbtEngine::new();
    let mut bm = bench(ORIGINAL);
    for err in [
        run_dbt_ref(&mut a, &mut bench(ORIGINAL), EXIT, 1).unwrap_err(),
        engine.run(&mut b, &mut bm, EXIT, 1).unwrap_err(),
    ] {
        assert!(matches!(err, MachineError::BudgetExhausted { retired: 1, pc } if pc == CODE + 4));
    }
    assert_eq!(a, b);
    assert_eq!((b.read(x(20), Width::X64), b.nzcv), (11, FLAGS));
    assert_eq!(engine.run(&mut b, &mut bm, EXIT, 1).unwrap().instructions, 1);
    assert_eq!(b.pc(), EXIT);
}

fn load(elf: &[u8]) -> (GuestMemory, u64, u64) {
    let mut src = link_dsos(&[("libowned_sxtw.so", elf)], &BTreeMap::new()).unwrap();
    let addr = src.lookup_symbol("owned_sxtw_address").unwrap();
    let replace = src.lookup_symbol("owned_sxtw_replace").unwrap();
    src.memory.map(DATA, 40, Perms::READ_WRITE, &[]).unwrap();
    for (i, v) in START.into_iter().enumerate() {
        src.memory.write_u64(DATA + 8 * i as u64, v).unwrap();
    }
    (src.into_memory(), addr, replace)
}

fn table(m: &GuestMemory) -> [u64; 5] {
    [0, 1, 2, 3, 4].map(|i| m.read_u64(DATA + 8 * i).unwrap())
}

#[test]
#[ignore = "requires owned Clang linked AArch64 ELF; replay fixtures/arm_add_sxtw/probe.py"]
fn owned_clang_signed_address_and_inbounds_interior_index() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_SXTW_ELF").unwrap()).unwrap();
    let mode = std::env::var("A64_OWNED_SXTW_MODE").unwrap();
    let accept = match mode.as_str() {
        "before" => false,
        "after" => true,
        _ => panic!("expected before or after"),
    };
    let m = |index, target: usize| (DATA + 16, index, START[target], Some(target));
    // Extreme numeric pointer values never reach the actual C pointer path.
    let cases = [
        (0x1234_5678_9abc_def0, 0xfee1_dead_0000_0000, 0x1234_5678_9abc_def0, None),
        (0x1234_5678_9abc_def0, 0x7654_3210_ffff_ffff, 0x1234_5678_9abc_dee8, None),
        (0, 0xfedc_ba98_8000_0000, 0xffff_fffc_0000_0000, None),
        (0, 0x0123_4567_7fff_ffff, 0x0000_0003_ffff_fff8, None),
        (3, 0x1111_2222_ffff_ffff, u64::MAX - 4, None),
        (u64::MAX - 7, 0xffff_ffff_0000_0001, 0, None),
        m(0x7788_99aa_ffff_fffe, 0), // index -2 from actual element 2
        m(0x8899_aa88_0000_0000, 2),
        m(0x99aa_8899_0000_0002, 4),
    ];
    let mut results = Vec::new();
    let mut changed = Vec::new();
    let mut rejected = Vec::new();
    let (mut retired, mut native, mut fallback, mut compiled) = (0, 0, 0, 0);
    for (base, index, result, target) in cases {
        let replacement = 0x0123_4567_89ab_cdef;
        let (mut ma, address, replace) = load(&elf);
        let (mut mb, _, _) = load(&elf);
        let pc = if target.is_some() { replace } else { address };
        let mut a = cpu_at(pc);
        for (r, val) in [base, index, replacement].into_iter().enumerate() {
            a.write(x(r as u8), Width::X64, val);
        }
        let mut b = a.clone();
        let original = a.clone();
        let ra = run_dbt_ref(&mut a, &mut ma, EXIT, 128);
        let rb = DbtEngine::new().run(&mut b, &mut mb, EXIT, 128);
        if accept {
            let (ra, rb) = (ra.unwrap(), rb.unwrap());
            backend(rb);
            assert_eq!((ra.x0, rb.x0), (result, result));
            assert_eq!(ra.instructions, rb.instructions);
            assert_eq!(a, b);
            assert_eq!((a.pc(), a.nzcv), (EXIT, FLAGS));
            let mut expected = START;
            if let Some(slot) = target {
                expected[slot] = replacement;
                changed.push(slot);
            }
            assert_eq!(table(&ma), expected);
            assert_eq!(table(&mb), expected);
            results.push(result);
            retired += rb.instructions;
            native += rb.native_entries;
            fallback += rb.interpreter_steps;
            compiled += rb.compiled_blocks;
        } else {
            let word = ma.fetch_u32(pc).unwrap();
            assert_eq!(word & 0xffe0_fc00, 0x8b20_cc00);
            for err in [ra.unwrap_err(), rb.unwrap_err()] {
                assert!(matches!(err, MachineError::Decode { pc: p, error: DecodeError::Unsupported(w) } if p == pc && w == word));
            }
            assert_eq!(a, original);
            assert_eq!(b, original);
            assert_eq!(table(&ma), START);
            assert_eq!(table(&mb), START);
            rejected.push(word);
        }
    }
    println!(
        "OWNED_SXTW_PROOF {{\"mode\":\"{mode}\",\"results\":{results:?},\"changed_slots\":{changed:?},\"rejected_words\":{rejected:?},\"retired\":{retired},\"native_entries\":{native},\"interpreter_steps\":{fallback},\"compiled_blocks\":{compiled}}}"
    );
}
