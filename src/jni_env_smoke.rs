//! First-party JNI callback fixture. Guest addresses are modeled, never host pointers.
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use crate::guest_decode::{self, Instruction, Width as IWidth};
use crate::{elf_jni_map, elf_symbols, guest_machine, guest_mem::Perms};

const BASE: u64 = 0x0100_0000;
const ENV: u64 = 0x0200_0000;
const TABLE: u64 = 0x0200_1000;
const STACK: u64 = 0x0300_0000;
const HOST_GET_VERSION: u64 = 0x1fff_0000;
const RETURN_PC: u64 = 0x1ffe_0000;
const JNI_1_6: u32 = 0x0001_0006;

#[derive(Debug, PartialEq, Eq)]
pub struct EnvReport {
    pub version: u32,
    pub retired: u64,
    pub callbacks: u32,
}

pub fn run_fixture(elf: &[u8], budget: u64) -> Result<EnvReport, String> {
    let export = elf_symbols::find_export(elf, "guest_get_jni_version")
        .map_err(|e| format!("JNI environment export: {e:?}"))?;
    if export.size != 32 {
        return Err("expected eight ARM64 instructions in JNI environment fixture".into());
    }
    let entry = BASE
        .checked_add(export.value)
        .ok_or("export address overflow")?;
    let mut mem = elf_jni_map::map_jni_image(elf, BASE).map_err(|e| format!("ELF: {e:?}"))?;
    let expected = [
        Instruction::AddSubImm {
            width: IWidth::X64,
            rd: 31,
            rn: 31,
            imm: 16,
            sub: true,
            set_flags: false,
        },
        Instruction::LoadStoreUimm {
            width: IWidth::X64,
            rt: 30,
            rn: 31,
            offset: 0,
            load: false,
        },
        Instruction::LoadStoreUimm {
            width: IWidth::X64,
            rt: 9,
            rn: 0,
            offset: 0,
            load: true,
        },
        Instruction::LoadStoreUimm {
            width: IWidth::X64,
            rt: 10,
            rn: 9,
            offset: 32,
            load: true,
        },
        Instruction::Blr { rn: 10 },
        Instruction::LoadStoreUimm {
            width: IWidth::X64,
            rt: 30,
            rn: 31,
            offset: 0,
            load: true,
        },
        Instruction::AddSubImm {
            width: IWidth::X64,
            rd: 31,
            rn: 31,
            imm: 16,
            sub: false,
            set_flags: false,
        },
        Instruction::Ret { rn: 30 },
    ];
    for (i, op) in expected.into_iter().enumerate() {
        let pc = entry
            .checked_add(i as u64 * 4)
            .ok_or("fixture address overflow")?;
        let w = mem.fetch_u32(pc).map_err(|e| format!("fetch: {e:?}"))?;
        if guest_decode::decode(w).map_err(|e| format!("{e:?}"))? != op {
            return Err("unsupported JNI callback fixture instruction sequence".into());
        }
    }
    mem.map(ENV, 8, Perms::READ, &TABLE.to_le_bytes())
        .map_err(|e| format!("JNI env pointer map: {e:?}"))?;
    let mut table = [0u8; 40];
    table[32..40].copy_from_slice(&HOST_GET_VERSION.to_le_bytes());
    mem.map(TABLE, table.len(), Perms::READ, &table)
        .map_err(|e| format!("JNI method table map: {e:?}"))?;
    mem.map(STACK, 4096, Perms::READ_WRITE, &[])
        .map_err(|e| format!("JNI guest stack: {e:?}"))?;
    let sp = Reg::new(31, Reg31Role::StackPointer).expect("constant stack register");
    let reg = |encoded| Reg::new(encoded, Reg31Role::Zero).expect("constant valid register");
    let mut cpu = CpuState::default();
    cpu.set_pc(entry).map_err(|e| format!("entry: {e:?}"))?;
    cpu.write(reg(0), Width::X64, ENV);
    cpu.write(reg(30), Width::X64, RETURN_PC);
    cpu.write(sp, Width::X64, STACK + 4096);

    let next_after_blr = entry.checked_add(20).ok_or("link address overflow")?;
    let expected_blr = entry.checked_add(16).ok_or("call address overflow")?;
    let mut callbacks = 0;
    for retired_so_far in 0..budget.min(8) {
        let source = cpu.pc();
        let step = guest_machine::step(&mut cpu, &mut mem, RETURN_PC)
            .map_err(|e| format!("guest step: {e:?}"))?;
        if matches!(step, guest_machine::StepOutcome::Returned) {
            if callbacks != 1 || retired_so_far != 7 || cpu.read(sp, Width::X64) != STACK + 4096 {
                return Err("unexpected return before/after a valid callback".into());
            }
            return Ok(EnvReport {
                version: cpu.read(reg(0), Width::W32) as u32,
                retired: retired_so_far + 1,
                callbacks,
            });
        }
        if cpu.pc() == HOST_GET_VERSION {
            let link = cpu.read(reg(30), Width::X64);
            if source != expected_blr
                || link != next_after_blr
                || callbacks != 0
                || cpu.read(reg(0), Width::X64) != ENV
            {
                return Err("invalid JNI environment callback context".into());
            }
            callbacks += 1;
            cpu.write(reg(11), Width::X64, 0xDEAD_BEEF);
            cpu.write(reg(0), Width::W32, u64::from(JNI_1_6));
            cpu.set_pc(link)
                .map_err(|e| format!("callback resume: {e:?}"))?;
        }
    }
    Err("JNI environment fixture exhausted instruction budget before RET".into())
}
