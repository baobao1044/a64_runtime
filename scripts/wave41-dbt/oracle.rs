// A standalone oracle linked against each exact public Release library.
// Timing uses the original unmodified examples/block_bench.rs, not this file.
use a64_runtime::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use a64_runtime::guest_dbt::{DbtEngine, run_dbt_ref};
use a64_runtime::guest_mem::{GuestMemory, Perms};

const CODE: u64 = 0x10000;
const STACK: u64 = 0x20000;
const RETURN: u64 = 0x30000;

// Same 200-trip arithmetic/load/store loop as the benchmark.
const WORDS: [u32; 9] = [
    0xd280_0000, 0xd280_1901, 0xf900_03e0, 0xf940_03e2, 0xca01_0042, 0x8b02_0000,
    0xf100_0421, 0x54ff_ff61, 0xd65f_03c0,
];
const RESULT: u64 = 0x54a4_aa54_aa52_5529;
const FINAL_STORE: u64 = 0xaa52_552a_5529_2a94;
const RETIRED: u64 = 2 + 200 * 6 + 1;

fn fixture() -> (CpuState, GuestMemory) {
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.write(Reg::new(31, Reg31Role::StackPointer).unwrap(), Width::X64, STACK);
    cpu.write(Reg::new(30, Reg31Role::Zero).unwrap(), Width::X64, RETURN);
    let bytes: Vec<_> = WORDS.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut memory = GuestMemory::new();
    memory.map(CODE, bytes.len(), Perms::READ_EXECUTE, &bytes).unwrap();
    memory.map(STACK, 64, Perms::READ_WRITE, &[0u8; 64]).unwrap();
    (cpu, memory)
}

fn assert_result(cpu: &CpuState, memory: &GuestMemory, result: u64, retired: u64) {
    assert_eq!(result, RESULT);
    assert_eq!(retired, RETIRED);
    assert_eq!(cpu.pc(), RETURN);
    assert_eq!(cpu.read(Reg::new(1, Reg31Role::Zero).unwrap(), Width::X64), 0);
    assert_eq!(memory.read_u64(STACK).unwrap(), FINAL_STORE);
    assert_eq!(memory.read_u64(STACK + 8).unwrap(), 0);
}

fn main() {
    // Independent specification: start from zero, store the prior sum each
    // iteration, then add its XOR with the descending counter modulo 2^64.
    let (mut result, mut last_store) = (0u64, 0u64);
    for i in (1..=200).rev() {
        last_store = result;
        result = result.wrapping_add(result ^ i);
    }
    assert_eq!((result, last_store), (RESULT, FINAL_STORE));

    let (mut cpu, mut memory) = fixture();
    let reference = run_dbt_ref(&mut cpu, &mut memory, RETURN, 5000).unwrap();
    assert_result(&cpu, &memory, reference.x0, reference.instructions);

    // Reuse the same map and engine separately within each run so warm
    // translation is the only cache state intentionally carried forward.
    let (mut cold_cpu, mut dbt_memory) = fixture();
    let (mut warm_cpu, _) = fixture();
    let mut engine = DbtEngine::new();
    let cold = engine.run(&mut cold_cpu, &mut dbt_memory, RETURN, 5000).unwrap();
    assert_result(&cold_cpu, &dbt_memory, cold.x0, cold.instructions);
    let warm = engine.run(&mut warm_cpu, &mut dbt_memory, RETURN, 5000).unwrap();
    assert_result(&warm_cpu, &dbt_memory, warm.x0, warm.instructions);
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        assert!(cold.native_entries > 0 && warm.native_entries > 0);
        assert!(cold.compiled_blocks > 0 && cold.chained_links > 0);
        assert_eq!(cold.interpreter_steps, 0);
        assert_eq!(warm.interpreter_steps, 0);
    } else {
        assert_eq!(cold.native_entries + warm.native_entries, 0);
        assert_eq!(cold.interpreter_steps, RETIRED);
        assert_eq!(warm.interpreter_steps, RETIRED);
    }
    println!("retired={RETIRED} x0=0x{RESULT:016x} stack=0x{FINAL_STORE:016x} pc=0x{RETURN:x}");
    println!("cold={cold:?}");
    println!("warm={warm:?}");
}
