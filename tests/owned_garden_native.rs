use a64_runtime::{
    bionic_jni_bridge::{BionicJniBridge, BridgeError, EINVAL, RETURN_SENTINEL, STACK_TOP},
    elf_dynlink,
    guest_cpu::{CpuState, Reg, Reg31Role, Width},
    guest_dbt::{DbtEngine, DbtStop},
    guest_machine::MachineError,
};
use std::{env, fs};

const SO: &str = "libgardentally.so";
const CLASS: &str = "org/a64runtime/gardentally/HarvestActivity";
const EXPORT: &str = "Java_org_a64runtime_gardentally_HarvestActivity_estimate";

// Separate from the supported DEX/JNI entry points. The launcher pins and extracts
// the original owned APK member before supplying it to this ignored test.
#[test]
#[ignore = "requires the original independently authored and hash-pinned Garden Tally ELF"]
fn original_garden_native_export() {
    let path = env::var_os("A64_WAVE66_OWNED_ELF").expect("run the pinned diagnostic driver");
    assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
    let bytes = fs::read(path).unwrap();

    let load = || {
        let imports = BionicJniBridge::bionic_imports();
        let audit = elf_dynlink::audit_dso(SO, &bytes, &imports)
            .unwrap_or_else(|err| panic!("WAVE66_STOP stage=elf-audit error={err}"));
        assert_eq!(audit.needed, ["libm.so", "libdl.so", "libc.so"]);
        assert_eq!(audit.rela_count, 6);
        assert!(audit.unresolved_imports.is_empty());
        let mut resolved = audit.resolved_imports;
        resolved.sort();
        assert_eq!(
            resolved,
            ["__cxa_atexit", "__cxa_finalize", "__register_atfork"]
        );

        // Use the existing checked path (all original relocations and stock imports).
        // Match the fixture's known DT_NEEDED list to modeled libraries; no added
        // symbol definitions and no retry using a less restrictive loader.
        let linked = elf_dynlink::link_dsos_strict(
            &[(SO, bytes.as_slice())],
            &imports,
            &["libc.so", "libdl.so", "libm.so"],
        )
        .unwrap_or_else(|err| panic!("WAVE66_STOP stage=elf-link error={err}"));
        let entry = linked.lookup_dso_symbol(SO, EXPORT).expect("actual linked export");
        let mut bridge = BionicJniBridge::from_linked(linked)
            .unwrap_or_else(|err| panic!("WAVE66_STOP stage=guest-bridge error={err}"));
        assert_eq!(bridge.dsos().len(), 1);
        assert_eq!(bridge.dsos()[0].load_bias + 0x608, entry); // independently disassembled original export
        assert!(bridge.dsos()[0].relro_range.is_some());
        assert!(bridge.init_array_entries().is_empty());
        assert_eq!(bridge.run_init_arrays(64).unwrap(), 0);
        let args = [bridge.jni_env_ptr(), bridge.register_class(CLASS), 0, 0];
        (bridge, entry, args)
    };
    let checked_call = |bridge: &mut BionicJniBridge,
                        backend_probe: &mut DbtEngine,
                        entry,
                        mut args: [u64; 4],
                        beans: i32,
                        peas: i32,
                        expected: i64| {
        // AAPCS64 jint uses W2/W3: fill irrelevant high bits independently,
        // so accidental consumption as X2/X3 is observable.
        args[2] = 0x5a53_a59b_0000_0000 | u64::from(beans as u32);
        args[3] = 0xa589_61c0_0000_0000 | u64::from(peas as u32);
        let errno = bridge.errno().unwrap();
        let mapped = (bridge.memory().mapped_bytes(), bridge.memory().region_count());
        let (relro, end) = bridge.dsos()[0].relro_range.unwrap();
        let mut before_data = vec![0; (end - relro) as usize];
        bridge.memory().read(relro, &mut before_data).unwrap();
        let outcome = bridge.call(entry, &args, 64)
            .unwrap_or_else(|err| panic!("WAVE66_STOP stage=guest-call error={err}"));
        let actual = outcome.x0 as i64;
        assert_eq!(actual, expected);
        assert_eq!((outcome.instructions, outcome.trap_calls), (18, 0));

        // BridgeOutcome has no public backend accounting. Replay this exact
        // trap-free leaf on the same checked memory, with the bridge's AAPCS64
        // setup, through the existing public DBT API and compare both results.
        let mut cpu = CpuState::default();
        cpu.set_pc(entry).unwrap();
        cpu.write(Reg::new(31, Reg31Role::StackPointer).unwrap(), Width::X64, STACK_TOP);
        cpu.write(Reg::new(30, Reg31Role::Zero).unwrap(), Width::X64, RETURN_SENTINEL);
        if let Some(tp) = bridge.thread_pointer() {
            cpu.set_thread_pointer(tp);
        }
        for (i, arg) in args.into_iter().enumerate() {
            cpu.write(Reg::new(i as u8, Reg31Role::Zero).unwrap(), Width::X64, arg);
        }
        let stop = backend_probe.run_with_traps(&mut cpu, bridge.memory_mut(), RETURN_SENTINEL, 64)
            .unwrap_or_else(|err| panic!("WAVE66_STOP stage=backend-replay error={err}"));
        let DbtStop::Returned(report) = stop else {
            panic!("WAVE66_STOP stage=backend-replay unexpected trap");
        };
        assert_eq!((report.x0, report.instructions), (outcome.x0, outcome.instructions));
        let trace = (report.instructions, report.native_entries, report.interpreter_steps);
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert!(trace.1 > 0 && trace.2 == 0, "{trace:?}");
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        assert_eq!((trace.1, trace.2), (0, 18));
        assert_eq!((outcome.live_alloc_bytes, outcome.live_alloc_count), (0, 0));
        assert_eq!((bridge.memory().mapped_bytes(), bridge.memory().region_count()), mapped);
        assert_eq!(bridge.errno().unwrap(), errno);
        let mut after_data = vec![0; before_data.len()];
        bridge.memory().read(relro, &mut after_data).unwrap();
        assert_eq!(before_data, after_data);
        println!(
            "WAVE66_CASE beans={beans} peas={peas} expected={expected} actual={actual} instructions={} traps={} native_entries={} interpreter_steps={}",
            trace.0, outcome.trap_calls, trace.1, trace.2
        );
    };
    let (mut warm, entry, args) = load();
    let (mut cold, cold_entry, cold_args) = load();
    let mut warm_backend = DbtEngine::new();
    let mut cold_backend = DbtEngine::new();
    warm.set_errno(EINVAL).unwrap();
    assert_eq!(cold.errno().unwrap(), 0);
    assert!(matches!(
        warm.call(entry, &args, 0),
        Err(BridgeError::Machine(MachineError::BudgetExhausted { retired: 0, .. }))
    ));

    // Independently evaluated public integer arithmetic from the fixture oracle.
    checked_call(&mut warm, &mut warm_backend, entry, args, 2, 3, 35);
    checked_call(&mut warm, &mut warm_backend, entry, args, 3, 3, 42);
    checked_call(&mut warm, &mut warm_backend, entry, args, 100_000, 100_000, 10_001_100_000);
    checked_call(&mut warm, &mut warm_backend, entry, args, -5, 3, -14);
    checked_call(&mut cold, &mut cold_backend, cold_entry, cold_args, 0, 0, 0);
    checked_call(&mut warm, &mut warm_backend, entry, args, 2, 3, 35);
    println!("WAVE66_BOUNDARY two fresh guest spaces, zero-budget refused, no allocation/RELRO/errno drift");
}
