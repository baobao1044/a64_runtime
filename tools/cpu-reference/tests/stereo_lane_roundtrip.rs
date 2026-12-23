//! A five-instruction reference-interpreter test for packing signed stereo samples.
//! Literal intermediate lanes prevent matching ZIP/UZP mistakes from cancelling out.

use a64_cpu_reference_checks::{
    guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width},
    guest_dbt::{VecRegs, run_dbt_ref_with_vec},
    guest_machine::MachineError,
    guest_mem::{GuestMemory, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const WORDS: [u32; 5] = [
    0x0e41_7802, // ZIP2 V2.4H, V0.4H, V1.4H
    0x0e41_3801, // ZIP1 V1.4H, V0.4H, V1.4H (overwrite the second source)
    0x0e42_1823, // UZP1 V3.4H, V1.4H, V2.4H
    0x0e42_5824, // UZP2 V4.4H, V1.4H, V2.4H
    0xd65f_03c0, // RET
];

fn lanes(samples: [i16; 4]) -> u64 {
    samples.into_iter().enumerate().fold(0, |bits, (i, s)| {
        bits | (u64::from(s as u16) << (16 * i))
    })
}

#[test]
fn stereo_lane_roundtrip_matches_each_literal_prefix() {
    let code: Vec<u8> = WORDS.iter().flat_map(|w| w.to_le_bytes()).collect();
    let data: [u8; 32] = std::array::from_fn(|i| 0xa5 ^ i as u8);
    let left = [-32768, -1, 0, 32767];
    let right = [13, -7, 256, -1024];
    let writes = [
        (2, lanes([0, 256, 32767, -1024])),
        (1, lanes([-32768, 13, -1, -7])),
        (3, lanes(left)),
        (4, lanes(right)),
    ];
    let mut initial_vec = VecRegs {
        lo: std::array::from_fn(|i| 0x1234_5678_0000_f000 + i as u64),
        hi: std::array::from_fn(|i| 0xabcd_ef01_0000_f000 + i as u64),
    };
    initial_vec.lo[0] = lanes(left);
    initial_vec.lo[1] = lanes(right);
    let mut initial_cpu = CpuState::default();
    for i in 0u8..31 {
        let reg = Reg::new(i, Reg31Role::Zero).unwrap();
        initial_cpu.write(reg, Width::X64, if i == 30 { EXIT } else { 0xf000 + u64::from(i) });
    }
    initial_cpu.write(Reg::new(31, Reg31Role::StackPointer).unwrap(), Width::X64, DATA);
    initial_cpu.nzcv = Nzcv { n: true, z: false, c: true, v: false };
    initial_cpu.set_pc(CODE).unwrap();

    for budget in 0..=5 {
        let mut mem = GuestMemory::new();
        mem.map(CODE, code.len(), Perms::READ_EXECUTE, &code).unwrap();
        mem.map(DATA, data.len(), Perms::READ_WRITE, &data).unwrap();
        let mut cpu = initial_cpu.clone();
        let mut vecs = initial_vec;
        let result = run_dbt_ref_with_vec(&mut cpu, &mut mem, EXIT, budget, &mut vecs);
        let pc = if budget == 5 { EXIT } else { CODE + budget * 4 };
        if budget == 5 {
            let report = result.unwrap();
            assert_eq!((report.instructions, report.x0), (5, 0xf000));
        } else {
            assert_eq!(result, Err(MachineError::BudgetExhausted { retired: budget, pc }));
        }
        let mut expected_cpu = initial_cpu.clone();
        expected_cpu.set_pc(pc).unwrap();
        assert_eq!(cpu, expected_cpu, "CPU after {budget} instructions");
        let mut expected_vec = initial_vec;
        for &(dst, value) in writes.iter().take(budget as usize) {
            expected_vec.lo[dst] = value;
            expected_vec.hi[dst] = 0; // All four operations use the 64-bit arrangement.
        }
        assert_eq!(vecs, expected_vec, "vector lanes after {budget} instructions");
        let mut actual_code = [0; 20];
        let mut actual_data = [0; 32];
        mem.read(CODE, &mut actual_code).unwrap();
        mem.read(DATA, &mut actual_data).unwrap();
        assert_eq!(actual_code.as_slice(), code.as_slice());
        assert_eq!(actual_data, data);
    }
}
