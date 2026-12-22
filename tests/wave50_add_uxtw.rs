use a64_runtime::elf_dynlink::link_dsos;
use a64_runtime::guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width};
use a64_runtime::guest_dbt::{DbtEngine, DbtReport, decode_dbt, run_dbt_ref};
use a64_runtime::guest_decode::DecodeError;
use a64_runtime::guest_machine::MachineError;
use a64_runtime::guest_mem::{GuestMemory, Perms};
use std::collections::BTreeMap;

const ORIGINAL: u32 = 0x8b29_4d14;
const RET: u32 = 0xd65f_03c0;
const CODE: u64 = 0x10000;
const DATA: u64 = 0x5000_0000;
const EXIT: u64 = 0x7000_0000;
const FLAGS: Nzcv = Nzcv { n: true, z: false, c: true, v: true };

fn reg(n: u8, role: Reg31Role) -> Reg {
    Reg::new(n, role).unwrap()
}

fn x(n: u8) -> Reg {
    reg(n, Reg31Role::Zero)
}

fn sp() -> Reg {
    reg(31, Reg31Role::StackPointer)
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
    let mut mem = GuestMemory::new();
    mem.map(CODE, code.len(), Perms::READ_EXECUTE, &code).unwrap();
    mem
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

#[test]
fn uxtw_decode_scope_excludes_other_widths_flags_and_nonword_extensions() {
    let shift_base = ORIGINAL & !(7 << 10);
    for shift in 0..5 {
        assert!(decode_dbt(shift_base | shift << 10).is_ok());
    }
    for shift in 5..8 {
        let word = shift_base | shift << 10;
        assert_eq!(decode_dbt(word), Err(DecodeError::ReservedEncoding(word)));
    }
    for word in [0x0b29_4d14, 0xab29_4d14, 0xcb29_4d14, 0x8b29_0d14, 0x8b29_6d14] {
        assert_eq!(decode_dbt(word), Err(DecodeError::Unsupported(word)));
    }
    let word = 0x8b09_0d14; // Existing ADD X20, X8, X9, LSL #3.
    let mut c = cpu_at(CODE);
    c.write(x(8), Width::X64, 1);
    c.write(x(9), Width::X64, 0x0000_0001_0000_0000);
    let report = DbtEngine::new().run(&mut c, &mut bench(word), EXIT, 2).unwrap();
    backend(report);
    assert_eq!(c.read(x(20), Width::X64), 0x0000_0008_0000_0001);
    assert_eq!(c.nzcv, FLAGS);
}

fn encode(rd: u8, rn: u8, rm: u8, shift: u8) -> u32 {
    0x8b20_4000 | (u32::from(rm) << 16) | (u32::from(shift) << 10)
        | (u32::from(rn) << 5) | u32::from(rd)
}

#[test]
fn add_uxtw_x64_preserves_flags_supports_sp_and_wzr_and_wraps() {
    // X9's high half is deliberate poison. Its W9 has bit 31 set.
    const POISON: u64 = 0xfedc_ba98_8000_0001;
    let mut cases = vec![
        (ORIGINAL, x(20), 0x0000_0004_0000_03f8),
        (encode(20, 31, 9, 0), x(20), 0x0000_0000_d000_0001),
        (encode(31, 8, 9, 4), sp(), 0x0000_0008_0000_0400),
        (encode(31, 31, 31, 4), sp(), DATA),
        (encode(20, 8, 31, 2), x(20), 0x3f0),
        (encode(8, 8, 9, 1), x(8), 0x0000_0001_0000_03f2),
        (encode(9, 8, 9, 0), x(9), 0x0000_0000_8000_03f1),
    ];
    cases.push((encode(20, 10, 11, 3), x(20), 0)); // u64::MAX - 7 + 8.
    for (word, dst, value) in cases {
        let mut a = cpu_at(CODE);
        a.write(x(8), Width::X64, 0x3f0);
        a.write(x(9), Width::X64, POISON);
        a.write(x(10), Width::X64, u64::MAX - 7);
        a.write(x(11), Width::X64, 0xffff_ffff_0000_0001);
        let mut b = a.clone();
        let mut expected = a.clone();
        expected.write(dst, Width::X64, value);
        expected.set_pc(EXIT).unwrap();
        let reference = run_dbt_ref(&mut a, &mut bench(word), EXIT, 2).unwrap();
        let native = DbtEngine::new().run(&mut b, &mut bench(word), EXIT, 2).unwrap();
        backend(native);
        assert_eq!((reference.instructions, native.instructions), (2, 2));
        assert_eq!(a, expected, "reference {word:08x}");
        assert_eq!(b, expected, "engine {word:08x}");
    }
}

#[test]
fn fuel_exhaustion_retains_only_the_retired_guest_prefix() {
    let mut a = cpu_at(CODE);
    a.write(x(8), Width::X64, 3);
    a.write(x(9), Width::X64, 0xffff_ffff_0000_0002);
    let mut b = a.clone();
    let mut engine = DbtEngine::new();
    let mut bmem = bench(ORIGINAL);
    for err in [
        run_dbt_ref(&mut a, &mut bench(ORIGINAL), EXIT, 1).unwrap_err(),
        engine.run(&mut b, &mut bmem, EXIT, 1).unwrap_err(),
    ] {
        assert!(matches!(err, MachineError::BudgetExhausted { retired: 1, pc } if pc == CODE + 4));
    }
    assert_eq!(a, b);
    assert_eq!((b.read(x(20), Width::X64), b.nzcv), (19, FLAGS));
    assert_eq!(engine.run(&mut b, &mut bmem, EXIT, 1).unwrap().instructions, 1);
    assert_eq!(b.pc(), EXIT);
}

const START: [u64; 4] = [0x1122, 0x3344, 0x5566, 0x7788];

fn load(elf: &[u8]) -> (GuestMemory, u64, u64) {
    let mut linkage = link_dsos(&[("libowned_uxtw.so", elf)], &BTreeMap::new()).unwrap();
    let address = linkage.lookup_symbol("owned_uxtw_address").unwrap();
    let replace = linkage.lookup_symbol("owned_uxtw_replace").unwrap();
    linkage.memory.map(DATA, 32, Perms::READ_WRITE, &[]).unwrap();
    for (i, v) in START.into_iter().enumerate() {
        linkage.memory.write_u64(DATA + 8 * i as u64, v).unwrap();
    }
    (linkage.into_memory(), address, replace)
}

fn table(m: &GuestMemory) -> [u64; 4] {
    [0, 1, 2, 3].map(|i| m.read_u64(DATA + 8 * i).unwrap())
}

#[test]
#[ignore = "requires owned Clang linked AArch64 ELF; replay fixtures/arm_add_uxtw/probe.py"]
fn owned_clang_linked_address_and_array_replace() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_UXTW_ELF").unwrap()).unwrap();
    let mode = std::env::var("A64_OWNED_UXTW_MODE").unwrap();
    let accept = match mode.as_str() {
        "before" => false,
        "after" => true,
        _ => panic!("expected before or after"),
    };
    let address_cases = [
        (0x1234_5678_9abc_def0, 0xfee1_dead_0000_0000, 0x1234_5678_9abc_def0),
        (0x1234_5678_9abc_def0, 0x8765_4321_0000_0001, 0x1234_5678_9abc_def8),
        (0, 0xfedc_ba98_8000_0000, 0x0000_0004_0000_0000),
        (0, 0x0123_4567_ffff_ffff, 0x0000_0007_ffff_fff8),
        (u64::MAX - 7, 0xffff_ffff_0000_0001, 0),
    ];
    let mut results = Vec::new();
    let mut rejected = Vec::new();
    let mut retired = 0;
    let mut native = 0;
    let mut fallback = 0;
    let mut compiled = 0;

    for (slot, (base, index, expected)) in address_cases.into_iter().enumerate()
        .chain(std::iter::once((address_cases.len(), (DATA, 0xbeef_ffff_0000_0002, 0x5566))))
    {
        let is_store = slot == address_cases.len();
        let replacement = 0x0123_4567_89ab_cdef;
        let (mut ma, addr, replace) = load(&elf);
        let (mut mb, _, _) = load(&elf);
        let pc = if is_store { replace } else { addr };
        let mut a = cpu_at(pc);
        a.write(x(0), Width::X64, base);
        a.write(x(1), Width::X64, index);
        a.write(x(2), Width::X64, replacement);
        let mut b = a.clone();
        let original = a.clone();
        let ra = run_dbt_ref(&mut a, &mut ma, EXIT, 128);
        let rb = DbtEngine::new().run(&mut b, &mut mb, EXIT, 128);
        if accept {
            let (ra, rb) = (ra.unwrap(), rb.unwrap());
            backend(rb);
            assert_eq!((ra.x0, rb.x0), (expected, expected));
            assert_eq!(ra.instructions, rb.instructions);
            assert_eq!(a, b);
            assert_eq!((a.pc(), a.nzcv), (EXIT, FLAGS));
            let mut cells = START;
            if is_store { cells[2] = replacement; }
            assert_eq!(table(&ma), cells);
            assert_eq!(table(&mb), cells);
            results.push(expected);
            retired += rb.instructions;
            native += rb.native_entries;
            fallback += rb.interpreter_steps;
            compiled += rb.compiled_blocks;
        } else {
            let word = ma.fetch_u32(pc).unwrap();
            assert_eq!(word & 0xffe0_fc00, 0x8b20_4c00);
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
        "OWNED_UXTW_PROOF {{\"mode\":\"{mode}\",\"results\":{results:?},\"rejected_words\":{rejected:?},\"retired\":{retired},\"native_entries\":{native},\"interpreter_steps\":{fallback},\"compiled_blocks\":{compiled}}}"
    );
}
