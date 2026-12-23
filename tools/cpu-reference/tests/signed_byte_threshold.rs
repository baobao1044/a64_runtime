//! Count signed byte lanes strictly above a threshold using the reference interpreter.
//! Literal intermediate vectors catch lane errors that could leave the final count unchanged.

use a64_cpu_reference_checks::{
    guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width},
    guest_dbt::{VecRegs, run_dbt_ref_with_vec},
    guest_machine::MachineError,
    guest_mem::{GuestMemory, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const WORDS_8B: [u32; 5] = [
    0x0e21_3402, // CMGT V2.8B, V0.8B, V1.8B
    0x2f09_0443, // USHR V3.8B, V2.8B, #7
    0x0e31_b864, // ADDV B4, V3.8B
    0x0e01_3c85, // UMOV W5, V4.B[0]
    0xd65f_03c0, // RET
];
const SAMPLES: [i8; 16] = [-128, -1, 0, 1, 2, 3, 4, 127, -4, -3, -2, -1, 0, 1, 2, 3];

struct Case {
    lanes: u8,
    threshold: i8,
    mask: [u64; 2], // [low 64 bits, high 64 bits]
    bits: [u64; 2],
    count: u64,
}

const CASES: [Case; 6] = [
    Case {
        lanes: 8,
        threshold: 0,
        mask: [0xffff_ffff_ff00_0000, 0],
        bits: [0x0101_0101_0100_0000, 0],
        count: 5,
    },
    Case {
        lanes: 16,
        threshold: 0,
        mask: [0xffff_ffff_ff00_0000, 0xffff_ff00_0000_0000],
        bits: [0x0101_0101_0100_0000, 0x0101_0100_0000_0000],
        count: 8,
    },
    Case {
        lanes: 8,
        threshold: -128,
        mask: [0xffff_ffff_ffff_ff00, 0],
        bits: [0x0101_0101_0101_0100, 0],
        count: 7,
    },
    Case {
        lanes: 16,
        threshold: -128,
        mask: [0xffff_ffff_ffff_ff00, 0xffff_ffff_ffff_ffff],
        bits: [0x0101_0101_0101_0100, 0x0101_0101_0101_0101],
        count: 15,
    },
    Case {
        lanes: 8,
        threshold: 127,
        mask: [0, 0],
        bits: [0, 0],
        count: 0,
    },
    Case {
        lanes: 16,
        threshold: 127,
        mask: [0, 0],
        bits: [0, 0],
        count: 0,
    },
];

#[test]
fn signed_byte_threshold_matches_each_literal_prefix() {
    let samples = SAMPLES.map(|sample| sample as u8);
    let data: [u8; 32] = std::array::from_fn(|i| 0xa5 ^ i as u8);
    let output = Reg::new(5, Reg31Role::Zero).unwrap();
    let mut initial_cpu = CpuState::default();
    for i in 0u8..31 {
        let reg = Reg::new(i, Reg31Role::Zero).unwrap();
        let seed = 0xaffe_b00b_0000_f000 + u64::from(i);
        initial_cpu.write(reg, Width::X64, if i == 30 { EXIT } else { seed });
    }
    initial_cpu.write(
        Reg::new(31, Reg31Role::StackPointer).unwrap(),
        Width::X64,
        DATA,
    );
    initial_cpu.nzcv = Nzcv {
        n: true,
        z: false,
        c: true,
        v: false,
    };
    initial_cpu.set_pc(CODE).unwrap();

    for case in CASES {
        let mut words = WORDS_8B;
        if case.lanes == 16 {
            for word in &mut words[..3] {
                *word |= 1 << 30; // Q: change CMGT, USHR and ADDV to .16B.
            }
        }
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut initial_vec = VecRegs {
            lo: std::array::from_fn(|i| 0x1234_5678_0000_f000 + i as u64),
            hi: std::array::from_fn(|i| 0xabcd_ef01_0000_f000 + i as u64),
        };
        initial_vec.lo[0] = u64::from_le_bytes(samples[..8].try_into().unwrap());
        initial_vec.hi[0] = u64::from_le_bytes(samples[8..].try_into().unwrap());
        let threshold = u64::from_le_bytes([case.threshold as u8; 8]);
        initial_vec.lo[1] = threshold;
        initial_vec.hi[1] = threshold;
        let writes = [(2, case.mask), (3, case.bits), (4, [case.count, 0])];

        for budget in 0..=5 {
            let context = (case.lanes, case.threshold, budget);
            let mut mem = GuestMemory::new();
            mem.map(CODE, code.len(), Perms::READ_EXECUTE, &code)
                .unwrap();
            mem.map(DATA, data.len(), Perms::READ_WRITE, &data)
                .unwrap();
            let mut cpu = initial_cpu.clone();
            let mut vecs = initial_vec;
            let result = run_dbt_ref_with_vec(&mut cpu, &mut mem, EXIT, budget, &mut vecs);
            let pc = if budget == 5 {
                EXIT
            } else {
                CODE + budget * 4
            };
            if budget == 5 {
                let report = result.unwrap_or_else(|error| panic!("{context:?}: {error:?}"));
                assert_eq!(
                    (report.instructions, report.x0),
                    (5, 0xaffe_b00b_0000_f000),
                    "{context:?}"
                );
            } else {
                assert_eq!(
                    result,
                    Err(MachineError::BudgetExhausted {
                        retired: budget,
                        pc,
                    }),
                    "{context:?}"
                );
            }

            let mut expected_cpu = initial_cpu.clone();
            expected_cpu.set_pc(pc).unwrap();
            if budget >= 4 {
                // UMOV W5 must zero-extend the result across the entire X5 register.
                expected_cpu.write(output, Width::X64, case.count);
            }
            assert_eq!(cpu, expected_cpu, "CPU at {context:?}");
            let mut expected_vec = initial_vec;
            for &(dst, [lo, hi]) in writes.iter().take(budget as usize) {
                expected_vec.lo[dst] = lo;
                expected_vec.hi[dst] = hi;
            }
            assert_eq!(vecs, expected_vec, "vectors at {context:?}");

            let mut actual_code = [0; 20];
            let mut actual_data = [0; 32];
            mem.read(CODE, &mut actual_code).unwrap();
            mem.read(DATA, &mut actual_data).unwrap();
            assert_eq!(actual_code.as_slice(), code.as_slice(), "code at {context:?}");
            assert_eq!(actual_data, data, "data at {context:?}");
        }
    }
}
