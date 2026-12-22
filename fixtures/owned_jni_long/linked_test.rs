// Only included in lib unit tests. There is no production registration API.
use super::*;
use crate::{
    bionic_jni_bridge::{BionicJniBridge, BridgeError, RETURN_SENTINEL, STACK_TOP},
    elf_dynlink,
    guest_cpu::{CpuState, Reg, Reg31Role, Width},
    guest_dbt::{DbtEngine, DbtStop},
    guest_machine::MachineError,
};
use std::{cell::RefCell, env, rc::Rc};

const CLASS: &str = "Lorg/a64runtime/gardentally/HarvestActivity;";
const SO: &str = "libgardentally.so";
const EXPORT: &str = "Java_org_a64runtime_gardentally_HarvestActivity_estimate";
const MAX_NATIVE_CALLS: usize = 4;
const PER_CALL_FUEL: u64 = 64;
const LEAF_STEPS: u64 = 18;
const EXPECTED: &str = "35|10001100000|-14|2:1411165408|-1:-14|42";
type Rows = Rc<RefCell<Vec<Observed>>>;
type Observed = (i32, i32, u64, u64, u64, u64, u64);

pub(super) struct Binding {
    bridge: BionicJniBridge,
    replay: DbtEngine,
    symbol: u64,
    jni_env: u64,
    jclass: u64,
    captured: Rows,
}

impl Binding {
    fn new(bytes: &[u8], captured: Rows) -> Self {
        assert_eq!(bytes.len(), 4096);
        let imports = BionicJniBridge::bionic_imports();
        let audit = elf_dynlink::audit_dso(SO, bytes, &imports).expect("checked original owned ELF");
        assert_eq!(audit.needed, ["libm.so", "libdl.so", "libc.so"]);
        assert_eq!(audit.rela_count, 6);
        assert!(audit.unresolved_imports.is_empty());

        let image = elf_dynlink::link_dsos_strict(
            &[(SO, bytes)],
            &imports,
            &["libc.so", "libdl.so", "libm.so"],
        )
        .expect("all original relocations must link through stock providers");
        let symbol = image.lookup_dso_symbol(SO, EXPORT).expect("original owned JNI export");
        let mut bridge = BionicJniBridge::from_linked(image).unwrap();
        assert_eq!(bridge.dsos()[0].load_bias + 0x608, symbol);
        assert!(bridge.init_array_entries().is_empty());
        let jni_env = bridge.jni_env_ptr();
        let jclass = bridge.register_class("org/a64runtime/gardentally/HarvestActivity");
        Self {
            bridge,
            replay: DbtEngine::new(),
            symbol,
            jni_env,
            jclass,
            captured,
        }
    }

    fn call(&mut self, beans: i32, peas: i32, fuel: u64) -> Result<Observed, BridgeError> {
        let args = [self.jni_env, self.jclass, u64::from(beans as u32), u64::from(peas as u32)];
        let run = self.bridge.call(self.symbol, &args, fuel)?;
        assert_eq!((run.instructions, run.trap_calls), (LEAF_STEPS, 0));
        assert_eq!((run.live_alloc_bytes, run.live_alloc_count), (0, 0));

        // Counters are from a separate identical trap-free public DBT replay
        // with the same checked guest memory and ABI, not a second DEX result.
        let mut cpu = CpuState::default();
        cpu.set_pc(self.symbol).unwrap();
        cpu.write(Reg::new(31, Reg31Role::StackPointer).unwrap(), Width::X64, STACK_TOP);
        cpu.write(Reg::new(30, Reg31Role::Zero).unwrap(), Width::X64, RETURN_SENTINEL);
        for (i, arg) in args.into_iter().enumerate() {
            cpu.write(Reg::new(i as u8, Reg31Role::Zero).unwrap(), Width::X64, arg);
        }
        let DbtStop::Returned(replay) = self.replay.run_with_traps(
            &mut cpu, self.bridge.memory_mut(), RETURN_SENTINEL, fuel,
        )? else {
            panic!("owned leaf must not trap");
        };
        assert_eq!((run.x0, run.instructions), (replay.x0, replay.instructions));
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert!(replay.native_entries > 0 && replay.interpreter_steps == 0);
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        assert_eq!((replay.native_entries, replay.interpreter_steps), (0, LEAF_STEPS));
        Ok((beans, peas, run.x0, run.instructions, run.trap_calls,
            replay.native_entries, replay.interpreter_steps))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_call(
    vm: &mut Vm<'_>,
    caller_class: &str,
    caller_method: &str,
    caller_pc: usize,
    op: u8,
    target_class: &str,
    access: u32,
    without_code: bool,
    sig: &MethodSig,
    args: &[Value],
) -> Result<Option<CallOutcome>, ProbeError> {
    let Some(binding) = vm.owned_garden_jlong.as_mut() else {
        return Ok(None); // even in tests, default public invocation remains unchanged
    };
    // Exact independent D8 fixture: private static native, no code, exact
    // symbolic AND resolved owner, and this verified invoke-static callsite.
    if vm.package != "org.a64runtime.gardentally"
        || caller_class != CLASS || caller_method != "relay(II)J" || caller_pc != 0
        || op != 0x71 || !without_code || access != (0x02 | 0x08 | ACC_NATIVE)
        || target_class != CLASS || sig.class != CLASS
        || sig.name != "estimate" || sig.proto != "(II)J"
        || binding.captured.borrow().len() >= MAX_NATIVE_CALLS
    {
        return Ok(None);
    }
    let [Value::Int(beans), Value::Int(peas)] = args else { return Ok(None) };
    let fuel = vm.fuel.saturating_sub(vm.steps).min(PER_CALL_FUEL);
    match binding.call(*beans, *peas, fuel) {
        Ok(row) => {
            binding.captured.borrow_mut().push(row);
            vm.steps += row.3; // charge original bridge-retired work exactly once
            Ok(Some(CallOutcome::Returned(Some(Value::Wide(row.2)))))
        }
        Err(BridgeError::Machine(MachineError::BudgetExhausted { retired, .. })) => {
            vm.steps += retired;
            vm.stop_at(caller_class, caller_method, caller_pc, "owned JNI instruction budget exhausted");
            Ok(Some(CallOutcome::Stopped))
        }
        Err(e) => err(format!("owned original JNI leaf failed: {e}")),
    }
}

fn fixture_bytes(name: &str, max: usize) -> Vec<u8> {
    // The bounded driver supplies the verified bytes themselves, not paths
    // that could be reread after verification. Neither environment variable
    // nor this function exists in production binaries.
    let raw = env::var(name).expect("run the owned pinned fixture driver");
    assert!(raw.len().is_multiple_of(2) && raw.len() <= (2 * max));
    raw.as_bytes().chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

#[test]
#[ignore = "requires exact independently frozen D8 control and original signed Garden APK ELF"]
fn original_garden_bridge_to_compiled_dex_wide_return() {
    let dex = fixture_bytes("A64_WAVE68_TEST_ARCHIVE_HEX", 8192);
    let elf = fixture_bytes("A64_WAVE68_GARDEN_ELF_HEX", 4096);
    let check_default = || {
        let baseline = run_apk_probe(&dex, 256).unwrap();
        let stop = baseline.stop.as_ref().unwrap();
        assert_eq!((stop.class.as_str(), stop.method.as_str(), stop.pc), (CLASS, "relay(II)J", 0));
        assert_eq!(stop.reason, format!("native method {CLASS}->estimate(II)J"));
        assert!(baseline.ui_text.is_none());
        baseline.executed_steps
    };
    let default_steps = check_default();

    let probe = |fuel| {
        let rows = Rows::default();
        let binding = Binding::new(&elf, rows.clone());
        let report = run_apk_probe_inner(&dex, fuel, Some(binding)).unwrap();
        (report, Rc::try_unwrap(rows).unwrap().into_inner())
    };
    let exact_partial_fuel = default_steps + 7;
    let (limited, limited_rows) = probe(exact_partial_fuel);
    let stop = limited.stop.unwrap();
    assert_eq!((stop.class.as_str(), stop.method.as_str(), stop.pc), (CLASS, "relay(II)J", 0));
    assert_eq!(stop.reason, "owned JNI instruction budget exhausted");
    assert_eq!(limited.executed_steps, exact_partial_fuel);
    assert!(limited.ui_text.is_none() && limited_rows.is_empty());
    println!("WAVE68_FUEL partial_native=7 total={exact_partial_fuel} no_value_or_preview=true");

    let (run, observed) = probe(256);
    assert!(run.stop.is_none(), "{:?}", run.stop);
    assert_eq!(run.ui_text.as_deref(), Some(EXPECTED));
    assert_eq!(
        observed.iter().map(|r| (r.0, r.1, r.2 as i64)).collect::<Vec<_>>(),
        [(2, 3, 35), (100_000, 100_000, 10_001_100_000), (-5, 3, -14), (3, 3, 42)],
    );
    for (beans, peas, value, retired, traps, jit, interpreter) in &observed {
        let value = *value as i64;
        println!("WAVE68_NATIVE beans={beans} peas={peas} actual={value} retired={retired} traps={traps} replay_native={jit} replay_interpreter={interpreter}");
    }
    println!("WAVE68_DALVIK text={} combined_fuel={}", run.ui_text.unwrap(), run.executed_steps);
    assert_eq!(check_default(), default_steps);
    println!("WAVE68_DEFAULT same_compiled_bytes_refused_before_and_after=true");
}
