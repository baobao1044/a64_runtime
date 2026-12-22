//! This module is included only as a tls_exec unit test. It uses the real
//! validated PT_TLS mapping, not a second loader or a pthread implementation.
use super::*;
use crate::guest_dbt::{DbtEngine, DbtReport, DbtStop};

const A: u64 = 0x1_5000_0040;
const B: u64 = 0x2_6000_0080;
const C: u64 = 0x3_7000_00c0;
const CODE: u64 = 0x490000;
const YIELD: u64 = CODE + 5 * 4;
const TEMPLATE: u64 = 0x440000;
// Words for fixtures/arm_tls_contexts/update.S. The BRK is recognized only by
// DbtEngine::run_with_traps; the harness advances that PC over the known BRK.
const WRITE_WORDS: [u32; 10] = [
    0xd53b_d048, 0xb940_2109, 0xb940_310a, 0x0b00_0129, 0x0b01_014a,
    0xd420_0540, 0xb900_2109, 0xb900_310a, 0x2a09_03e0, 0xd65f_03c0,
];
const NATIVE: bool = cfg!(all(windows, target_arch = "x86_64"));

fn cpu(pc: u64, tp: u64) -> CpuState {
    let mut cpu = CpuState::default();
    cpu.set_pc(pc).unwrap();
    cpu.set_thread_pointer(tp);
    cpu.write(x(30), Width::X64, RETURN_PC);
    cpu
}

#[derive(Default)]
struct Counters {
    instructions: u64,
    native_entries: u64,
    interpreter_steps: u64,
}

impl Counters {
    fn observe(&mut self, r: DbtReport, steps: u64, want: u64) {
        assert_eq!(r.x0, want);
        assert_eq!(r.instructions, steps);
        if NATIVE {
            assert!(r.native_entries > 0, "expected entry into a sealed Win64 emitted block");
            assert_eq!(r.interpreter_steps, 0, "unexpected interpreter fallback");
        } else {
            assert_eq!((r.compiled_blocks, r.native_entries), (0, 0));
            assert_eq!(r.interpreter_steps, steps);
        }
        self.instructions += r.instructions;
        self.native_entries += r.native_entries;
        self.interpreter_steps += r.interpreter_steps;
    }
}

fn read_pair(
    engine: &mut DbtEngine,
    memory: &mut GuestMemory,
    entry: u64,
    tp: u64,
    expected: [u32; 2],
    count: &mut Counters,
) -> [u32; 2] {
    let mut actual = [0; 2];
    for (i, leaf) in [TlsLeaf::Initialized, TlsLeaf::ZeroFill].into_iter().enumerate() {
        let mut g = cpu(entry + leaf.pc_offset(), tp);
        g.write(x(0), Width::X64, 0xfeed_face_7654_3210);
        let report = engine.run(&mut g, memory, RETURN_PC, LEAF_STEPS).unwrap();
        count.observe(report, LEAF_STEPS, u64::from(expected[i]));
        assert_eq!(g.read(x(8), Width::X64), tp + leaf.tprel());
        assert_eq!((g.pc(), g.thread_pointer()), (RETURN_PC, tp));
        actual[i] = u32::try_from(report.x0).unwrap();
    }
    actual
}

fn pause(
    engine: &mut DbtEngine,
    memory: &mut GuestMemory,
    g: &mut CpuState,
    delta: [u32; 2],
    initial: u32,
    count: &mut Counters,
) {
    let tp = g.thread_pointer();
    g.write(x(0), Width::W32, u64::from(delta[0]));
    g.write(x(1), Width::W32, u64::from(delta[1]));
    let DbtStop::Trap { imm, pc, report } = engine
        .run_with_traps(g, memory, RETURN_PC, 6)
        .unwrap()
    else {
        panic!("writer did not reach its owned yield marker");
    };
    assert_eq!((imm, pc, g.pc(), g.thread_pointer()), (0x2a, YIELD, YIELD, tp));
    assert_eq!(g.read(x(8), Width::X64), tp);
    assert_eq!(g.read(x(9), Width::X64), u64::from(initial + delta[0]));
    assert_eq!(g.read(x(10), Width::X64), u64::from(delta[1]));
    count.observe(report, 6, u64::from(delta[0]));
}

fn finish(
    engine: &mut DbtEngine,
    memory: &mut GuestMemory,
    g: &mut CpuState,
    tp: u64,
    want: u32,
    count: &mut Counters,
) {
    assert_eq!((g.pc(), g.thread_pointer()), (YIELD, tp));
    // This deliberately resumes only the known test-owned yield site. There is
    // no OS dispatch or implementation of scheduling for arbitrary BRKs.
    g.advance_pc(4).unwrap();
    count.observe(
        engine.run(g, memory, RETURN_PC, 4).unwrap(),
        4,
        u64::from(want),
    );
    assert_eq!((g.pc(), g.thread_pointer()), (RETURN_PC, tp));
}

#[test]
fn owned_two_context_pt_tls_switches() {
    const INPUTS: [(&str, &[u8], u32); 2] = [
        ("tls42", include_bytes!("../arm_pt_tls/tls42.elf"), 42),
        ("tls99", include_bytes!("../arm_pt_tls/tls99.elf"), 99),
    ];
    let writer: Vec<_> = WRITE_WORDS.into_iter().flat_map(u32::to_le_bytes).collect();
    for (fixture, bytes, initializer) in INPUTS {
        let (mut memory, entry) = prepare(bytes, A).unwrap();
        let plan = inspect_static_tls(bytes).unwrap();
        install_thread_block(&mut memory, B, plan).unwrap();
        memory.map(CODE, writer.len(), Perms::READ_EXECUTE, &writer).unwrap();

        let mut engine = DbtEngine::new();
        let mut writer_count = Counters::default();
        let mut reader_count = Counters::default();
        let mut a = cpu(CODE, A);
        let mut b = cpu(CODE, B);
        let zero = [initializer, 0];
        let want_a = [initializer + 5, 101];
        let want_b = [initializer + 9, 202];

        let first_a = read_pair(&mut engine, &mut memory, entry, A, zero, &mut reader_count);
        let first_b = read_pair(&mut engine, &mut memory, entry, B, zero, &mut reader_count);
        pause(&mut engine, &mut memory, &mut a, [5, 101], initializer, &mut writer_count);
        let a_suspended = a.clone();
        pause(&mut engine, &mut memory, &mut b, [9, 202], initializer, &mut writer_count);
        let before_resume_a = read_pair(&mut engine, &mut memory, entry, A, zero, &mut reader_count);
        let before_resume_b = read_pair(&mut engine, &mut memory, entry, B, zero, &mut reader_count);
        assert_eq!(a, a_suspended);

        finish(&mut engine, &mut memory, &mut b, B, want_b[0], &mut writer_count);
        let a_while_b_wrote = read_pair(&mut engine, &mut memory, entry, A, zero, &mut reader_count);
        let b_wrote = read_pair(&mut engine, &mut memory, entry, B, want_b, &mut reader_count);
        assert_eq!(a, a_suspended);
        finish(&mut engine, &mut memory, &mut a, A, want_a[0], &mut writer_count);
        let a_wrote = read_pair(&mut engine, &mut memory, entry, A, want_a, &mut reader_count);
        let b_after_a = read_pair(&mut engine, &mut memory, entry, B, want_b, &mut reader_count);

        // A third, freshly installed TLS block does not inherit either mutation.
        install_thread_block(&mut memory, C, plan).unwrap();
        let cold = read_pair(&mut engine, &mut memory, entry, C, zero, &mut reader_count);
        assert_eq!(memory.read_u32(TEMPLATE), Ok(initializer));
        assert_eq!(memory.read_u32(TEMPLATE + 16), Ok(0));

        let mut short = cpu(entry, A);
        assert_eq!(
            engine.run(&mut short, &mut memory, RETURN_PC, 4),
            Err(MachineError::BudgetExhausted { retired: 4, pc: entry + 16 })
        );
        assert_eq!((short.read(x(0), Width::X64), short.thread_pointer()), (u64::from(want_a[0]), A));

        println!(
            concat!(
                "\nTLS_WAVE21_EVIDENCE {{\"fixture\":\"{}\",\"initial\":[{:?},{:?}],",
                "\"before_either_resumes\":[{:?},{:?}],\"after_b_resumes\":[{:?},{:?}],",
                "\"after_a_resumes\":[{:?},{:?}],\"cold\":{:?},",
                "\"retired\":[{},{}],\"native_entries\":[{},{}],\"interpreter_steps\":[{},{}],",
                "\"ops\":\"writer_then_exact_elf_reader\",\"pthread_tested\":false}}"
            ),
            fixture, first_a, first_b, before_resume_a, before_resume_b,
            a_while_b_wrote, b_wrote, a_wrote, b_after_a, cold,
            writer_count.instructions, reader_count.instructions,
            writer_count.native_entries, reader_count.native_entries,
            writer_count.interpreter_steps, reader_count.interpreter_steps,
        );
    }
}
