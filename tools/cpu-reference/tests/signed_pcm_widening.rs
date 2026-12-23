//! Two fixed signed PCM widening reductions for the Linux reference interpreter.
use a64_cpu_reference_checks::{
    guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width},
    guest_dbt::{ExclusiveMonitor, VecRegs, step_dbt_with_vec},
    guest_machine::StepOutcome,
    guest_mem::{GuestMemory, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const WORDS: [u32; 2] = [
    0x0e70_3804, // SADDLV S4, V0.4H
    0x4e70_3800, // SADDLV S0, V0.8H (overwrites its input after reading all lanes)
];
const PCM: [i16; 8] = [32767, 32767, -1, 2, -32768, -32768, -32768, -32768];

fn lane_bytes(vector: &VecRegs, index: usize) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&vector.lo[index].to_le_bytes());
    bytes[8..].copy_from_slice(&vector.hi[index].to_le_bytes());
    bytes
}

#[test]
fn signed_pcm_saddlv_widens_and_clears_each_scalar_destination() {
    let code: Vec<u8> = WORDS.iter().flat_map(|w| w.to_le_bytes()).collect();
    let input: Vec<u8> = PCM.iter().flat_map(|s| s.to_le_bytes()).collect();
    let guard: [u8; 24] = std::array::from_fn(|i| 0xa5 ^ i as u8);
    let mut mem = GuestMemory::new();
    mem.map(CODE, code.len(), Perms::READ_EXECUTE, &code).unwrap();
    mem.map(DATA, guard.len(), Perms::READ_WRITE, &guard).unwrap();

    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.set_thread_pointer(0x4100);
    cpu.nzcv = Nzcv {
        n: true,
        z: false,
        c: true,
        v: true,
    };
    for i in 0u8..31 {
        let reg = Reg::new(i, Reg31Role::Zero).unwrap();
        cpu.write(reg, Width::X64, 0x5a00 + u64::from(i));
    }
    let sp = Reg::new(31, Reg31Role::StackPointer).unwrap();
    cpu.write(sp, Width::X64, DATA);
    let initial_cpu = cpu.clone();
    let original_monitor = ExclusiveMonitor {
        valid: true,
        addr: DATA + 4,
        size: 4,
    };
    let mut monitor = original_monitor;

    let mut vecs = VecRegs {
        lo: std::array::from_fn(|i| 0x05aa_1234_5678_0000 + i as u64),
        hi: std::array::from_fn(|i| 0xf00d_9876_5432_0000 + i as u64),
    };
    vecs.lo[0] = u64::from_le_bytes(input[..8].try_into().unwrap());
    vecs.hi[0] = u64::from_le_bytes(input[8..].try_into().unwrap());
    let initial_vectors = vecs;
    let mut expected_vectors = initial_vectors;
    let mut expected_cpu = initial_cpu.clone();

    // Literal independent sums: +65535 (first 4) and -65537 (all 8).
    let expected_scalars = [
        (4, [0xff, 0xff, 0x00, 0x00]),
        (0, [0xff, 0xff, 0xfe, 0xff]),
    ];
    for (step, (dst, scalar)) in expected_scalars.into_iter().enumerate() {
        assert_eq!(
            step_dbt_with_vec(&mut cpu, &mut mem, EXIT, &mut monitor, &mut vecs).unwrap(),
            StepOutcome::Continue
        );
        let mut expected_bytes = [0; 16];
        expected_bytes[..4].copy_from_slice(&scalar);
        assert_eq!(
            lane_bytes(&vecs, dst),
            expected_bytes,
            "V{dst}, step {step}, instruction {:#010x}",
            WORDS[step]
        );
        if step == 0 {
            assert_eq!(lane_bytes(&vecs, 0).as_slice(), input.as_slice());
        }
        expected_vectors.lo[dst] = u64::from(u32::from_le_bytes(scalar));
        expected_vectors.hi[dst] = 0;
        assert_eq!(vecs, expected_vectors, "vector bank, step {step}");
        expected_cpu.set_pc(CODE + 4 * (step as u64 + 1)).unwrap();
        assert_eq!(cpu, expected_cpu, "CPU, step {step}");
        assert_eq!(monitor, original_monitor);
        let mut actual_code = [0; 8];
        let mut actual_guard = [0; 24];
        mem.read(CODE, &mut actual_code).unwrap();
        mem.read(DATA, &mut actual_guard).unwrap();
        assert_eq!(actual_code.as_slice(), code.as_slice());
        assert_eq!(actual_guard, guard);
        println!(
            "S{dst}: signed {} LE {:02x?}; upper bytes zero, PC 0x{:x}",
            i32::from_le_bytes(scalar),
            &lane_bytes(&vecs, dst)[..4],
            cpu.pc()
        );
    }
}
