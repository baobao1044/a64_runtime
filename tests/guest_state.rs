//! End-to-end checks for the register/memory interpreter, not the restricted x86 JIT.
//! Both A64 binaries and the tabular complete state are independently generated
//! by fixtures/arm_state/verify.py with LLVM + Unicorn. Normal Cargo tests are offline.
use a64_runtime::guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width};
use a64_runtime::guest_machine::{MachineError, RunReport, run};
use a64_runtime::guest_mem::{Access, GuestMemory, MemError, Perms};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const INITIAL: [u8; 16] = [0, 0, 0, 0, 0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 0, 0, 0, 0, 0];
const LOOP: &[u8] = include_bytes!("../fixtures/arm_state/loop_stack.bin");
const FLAGS: &[u8] = include_bytes!("../fixtures/arm_state/flags_stack.bin");
const ORACLE: &str = include_str!("../fixtures/arm_state/oracle.tsv");

struct Expected {
    instructions: u64,
    pc: u64,
    sp: u64,
    nzcv: u64,
    data: [u8; 16],
    x: [u64; 31],
}

fn oracle(name: &str) -> Expected {
    // Reject changes to the oracle format, omissions, and duplicate rows.
    let mut rows = ORACLE.lines();
    let header: Vec<_> = rows.next().unwrap().split('\t').collect();
    assert_eq!(
        &header[..6],
        ["name", "retired", "pc", "sp", "nzcv", "datahex"]
    );
    assert_eq!(header.len(), 37);
    for (i, field) in header[6..].iter().enumerate() {
        assert_eq!(*field, format!("x{i}"));
    }
    let mut matching = rows
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|row| row[0] == name);
    let row = matching.next().expect("fixture missing from oracle");
    assert!(matching.next().is_none(), "duplicate case: {name}");
    assert_eq!(row.len(), header.len());
    let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
    let bytes = row[5].as_bytes();
    assert_eq!(bytes.len(), 32);
    let data = std::array::from_fn(|i| {
        u8::from_str_radix(std::str::from_utf8(&bytes[2 * i..2 * i + 2]).unwrap(), 16).unwrap()
    });
    Expected {
        instructions: row[1].parse().unwrap(),
        pc: hex(row[2]),
        sp: hex(row[3]),
        nzcv: hex(row[4]),
        data,
        x: std::array::from_fn(|i| hex(row[i + 6])),
    }
}

fn x(index: u8) -> Reg {
    Reg::new(index, Reg31Role::Zero).unwrap()
}
fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).unwrap()
}
fn nzcv_bits(f: Nzcv) -> u64 {
    (u64::from(f.n) << 31)
        | (u64::from(f.z) << 30)
        | (u64::from(f.c) << 29)
        | (u64::from(f.v) << 28)
}
fn setup(code: &[u8], data: Option<Perms>) -> (CpuState, GuestMemory) {
    let mut mem = GuestMemory::new();
    mem.map(CODE, code.len(), Perms::READ_EXECUTE, code)
        .unwrap();
    if let Some(p) = data {
        mem.map(DATA, INITIAL.len(), p, &INITIAL).unwrap();
    }
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.write(sp(), Width::X64, DATA);
    cpu.write(x(30), Width::X64, EXIT);
    (cpu, mem)
}

fn check_state(c: &CpuState, m: &GuestMemory, g: &Expected) {
    assert_eq!(c.pc(), g.pc, "PC");
    assert_eq!(c.read(sp(), Width::X64), g.sp, "SP");
    assert_eq!(nzcv_bits(c.nzcv), g.nzcv, "NZCV");
    for (n, &expected) in g.x.iter().enumerate() {
        assert_eq!(c.read(x(n as u8), Width::X64), expected, "X{n}");
        assert_eq!(
            c.read(x(n as u8), Width::W32),
            expected & u64::from(u32::MAX),
            "W{n}"
        );
    }
    let mut bytes = [0; 16];
    m.read(DATA, &mut bytes).unwrap();
    assert_eq!(bytes, g.data, "guest data");
}
fn verify_exact(name: &str, code: &[u8]) {
    let g = oracle(name);
    let (mut c, mut m) = setup(code, Some(Perms::READ_WRITE));
    assert_eq!(
        run(&mut c, &mut m, EXIT, g.instructions),
        Ok(RunReport {
            instructions: g.instructions,
            x0: g.x[0]
        })
    );
    check_state(&c, &m, &g);
}

#[test]
fn llvm_loop_matches_full_unicorn_state_in_exact_fuel() {
    verify_exact("loop_stack", LOOP);
}
#[test]
fn llvm_flags_matches_full_unicorn_state_in_exact_fuel() {
    verify_exact("flags_stack", FLAGS);
}

#[test]
fn every_partial_budget_resumes_to_the_same_oracle_state() {
    for (name, code) in [("loop_stack", LOOP), ("flags_stack", FLAGS)] {
        let g = oracle(name);
        for prefix in 0..g.instructions {
            let (mut c, mut m) = setup(code, Some(Perms::READ_WRITE));
            let err = run(&mut c, &mut m, EXIT, prefix);
            assert_eq!(
                err,
                Err(MachineError::BudgetExhausted {
                    retired: prefix,
                    pc: c.pc()
                }),
                "{name}:{prefix}"
            );
            if prefix + 1 == g.instructions {
                // Both oracle programs end with a final explicit RET to LR.
                assert_eq!(c.pc(), CODE + code.len() as u64 - 4);
            }
            let remaining = g.instructions - prefix;
            assert_eq!(
                run(&mut c, &mut m, EXIT, remaining),
                Ok(RunReport {
                    instructions: remaining,
                    x0: g.x[0]
                }),
                "{name}:{prefix}"
            );
            check_state(&c, &m, &g);
        }
    }
}

#[test]
fn intermediate_flags_and_stack_changes_are_not_masked_by_final_state() {
    let (mut c, mut m) = setup(FLAGS, Some(Perms::READ_WRITE));
    let mut advance = |steps, pc, sp_val, flags| {
        assert_eq!(
            run(&mut c, &mut m, EXIT, steps),
            Err(MachineError::BudgetExhausted { retired: steps, pc })
        );
        assert_eq!(c.read(sp(), Width::X64), sp_val);
        assert_eq!(nzcv_bits(c.nzcv), flags);
    };
    advance(1, CODE + 4, DATA + 16, 0);
    advance(1, CODE + 8, DATA + 8, 0);
    advance(2, CODE + 16, DATA + 8, 0x3000_0000); // subtract 1 from signed W min
    advance(3, CODE + 28, DATA + 8, 0x9000_0000); // add 1 to signed W max
    advance(3, CODE + 40, DATA, 0x9000_0000);
}

#[test]
fn read_from_absent_data_reports_fault_before_writing_a_destination() {
    let (mut c, mut m) = setup(LOOP, None);
    // Enter the fixture at its LDR W3,[SP,#8]; distinguish a write of zero from no write.
    c.set_pc(CODE + 20).unwrap();
    c.write(x(3), Width::X64, 0xfeed_0123_4567_89ab);
    let before = c.clone();
    assert_eq!(
        run(&mut c, &mut m, EXIT, 1),
        Err(MachineError::Memory {
            pc: CODE + 20,
            error: MemError::Unmapped { address: DATA + 8 }
        })
    );
    assert_eq!(c, before);
}

#[test]
fn denied_store_does_not_change_data_or_faulting_instruction_state() {
    let (mut c, mut m) = setup(LOOP, Some(Perms::READ));
    // Three real MOVZs retire, then STR X2,[SP,#8] is denied on a read-only mapping.
    assert_eq!(
        run(&mut c, &mut m, EXIT, 3),
        Err(MachineError::BudgetExhausted {
            retired: 3,
            pc: CODE + 12
        })
    );
    assert_eq!(c.read(x(2), Width::X64), 7);
    let before = c.clone();
    assert_eq!(
        run(&mut c, &mut m, EXIT, 1),
        Err(MachineError::Memory {
            pc: CODE + 12,
            error: MemError::PermissionDenied {
                address: DATA + 8,
                access: Access::Write
            }
        })
    );
    assert_eq!(c, before);
    let mut bytes = [0; 16];
    m.read(DATA, &mut bytes).unwrap();
    assert_eq!(bytes, INITIAL);
}
