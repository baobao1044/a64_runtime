//! First-party prototype: a DEX native call into a bounded AArch64 leaf.
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use crate::guest_decode::{self, Instruction};
use crate::{apk, dex, elf_jni_map, elf_symbols, guest_hybrid};

const CLASS: &str = "Lcom/example/nativefixture/Smoke;";
const EXPORT: &str = "Java_com_example_nativefixture_Smoke_nativeAnswer";
const LIBRARY: &[u8] = b"lib/arm64-v8a/libnativefixture.so";
const BASE: u64 = 0x0100_0000;
const RETURN_PC: u64 = 0x1000_0000;

#[derive(Debug, PartialEq, Eq)]
pub struct JniSmoke {
    pub argument: i32,
    pub result: i32,
    pub native_instructions: u64,
}

/// Validate the exact fixture's single static native (I)I invocation and
/// recover its guest DEX argument. This does not run or resolve native code.
pub(crate) fn decode_caller(dex: &[u8]) -> Result<i32, String> {
    let callee =
        dex::find_static_native_i32(dex, CLASS, "nativeAnswer").map_err(|e| format!("{e:?}"))?;
    let method = dex::find_static_i32_method(dex, CLASS, "answer").map_err(|e| format!("{e:?}"))?;
    let [constant, literal, invoke, method_id, args, move_result, ret] = method.code.as_slice()
    else {
        return Err("unsupported DEX JNI caller shape".into());
    };
    let argument_register = constant >> 8;
    let result_register = move_result >> 8;
    if constant & 0xff != 0x13
        || *invoke != 0x1071
        || *method_id != callee
        || *args != argument_register
        || argument_register > 15
        || argument_register >= method.registers
        || move_result & 0xff != 0x0a
        || ret & 0xff != 0x0f
        || ret >> 8 != result_register
        || result_register >= method.registers
    {
        return Err("DEX call must be const/16; invoke-static; move-result; return".into());
    }
    Ok(i32::from(i16::from_le_bytes(literal.to_le_bytes())))
}

/// Models only this approved leaf call, not a real JNI environment. Guest code
/// may not dereference null placeholder environment/class registers.
pub fn run(apk_bytes: &[u8], budget: u64) -> Result<JniSmoke, String> {
    let data = apk::read_classes_dex(apk_bytes).map_err(|e| format!("DEX archive: {e:?}"))?;
    let argument = decode_caller(data.as_ref())?;
    let library = apk::read_exact_jni_fixture(apk_bytes, LIBRARY)
        .map_err(|e| format!("library archive: {e:?}"))?;
    let export =
        elf_symbols::find_export(library.as_ref(), EXPORT).map_err(|e| format!("export: {e:?}"))?;
    if export.size != 8 {
        return Err("only an eight-byte ARM64 integer leaf is supported".into());
    }
    let start = BASE
        .checked_add(export.value)
        .ok_or("export address overflow")?;
    let mut guest = elf_jni_map::map_jni_image(library.as_ref(), BASE)
        .map_err(|e| format!("shared ELF: {e:?}"))?;
    let read = |a| {
        guest
            .fetch_u32(a)
            .map_err(|e| format!("instruction fetch: {e:?}"))
    };
    let first = guest_decode::decode(read(start)?).map_err(|e| format!("{e:?}"))?;
    let last = guest_decode::decode(read(start.checked_add(4).ok_or("PC overflow")?)?)
        .map_err(|e| format!("{e:?}"))?;
    if !matches!(
        first,
        Instruction::AddSubImm {
            width: guest_decode::Width::W32,
            rd: 0,
            rn: 2,
            set_flags: false,
            ..
        }
    ) || !matches!(last, Instruction::Ret { rn: 30 })
    {
        return Err("unsupported native leaf: expected W2 arithmetic to W0 then RET".into());
    }
    let mut cpu = CpuState::default();
    cpu.set_pc(start).map_err(|e| format!("PC: {e:?}"))?;
    let arg = Reg::new(2, Reg31Role::Zero).map_err(|e| format!("{e:?}"))?;
    let lr = Reg::new(30, Reg31Role::Zero).map_err(|e| format!("{e:?}"))?;
    cpu.write(arg, Width::W32, u64::from(argument as u32));
    cpu.write(lr, Width::X64, RETURN_PC);
    let result = guest_hybrid::run_hybrid(&mut cpu, &mut guest, RETURN_PC, budget)
        .map_err(|e| format!("guest native execution: {e:?}"))?;
    Ok(JniSmoke {
        argument,
        result: (result.x0 as u32) as i32,
        native_instructions: result.native_instructions,
    })
}
