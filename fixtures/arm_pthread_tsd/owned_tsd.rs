use super::*;

const EXPECT_ISOLATED: bool = true;
const DATA: u64 = 0x5000_0000;
const STAMP: u64 = DATA + 272;

#[test]
#[ignore = "requires owned Clang AArch64 pthread TSD ELF; use fixtures/arm_pthread_tsd/probe.py"]
fn owned_clang_guest_tsd_is_separate_from_elf_tls() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_PTHREAD_TSD_ELF").unwrap()).unwrap();
    let mut bridge = BionicJniBridge::link(&[("libowned_tsd.so", &elf)]).unwrap();
    assert!(bridge.tls_template.is_none() && bridge.tp.is_none());
    bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let tid = bridge.tid();
    let allocations = bridge.live_alloc_count();

    let story = bridge.lookup_symbol("owned_tsd_story").unwrap();
    let core = bridge.call(story, &[DATA], 9_000).unwrap();
    assert_eq!(core.x0, 0);
    let field = |n: u64| bridge.memory().read_u64(DATA + 8 * n).unwrap();
    let tids = [0, 3, 7, 10, 15, 19].map(field);
    println!("TSD_OBSERVER core_status={} parent_tid={tid} slots={tids:?}", core.x0);
    assert_eq!(tids[0], tid);
    assert_eq!(tids.into_iter().collect::<BTreeSet<_>>().len(), 6);
    assert_eq!(field(29), tid);
    let before = [1, 4, 8, 11, 16, 20, 22, 25].map(field);
    let writes = [2, 5, 9, 12, 17, 21, 26].map(field);
    let restored = [6, 13, 14, 18, 23].map(field);
    let destructor = field(27);
    assert_eq!(field(24), 0);
    if EXPECT_ISOLATED {
        assert_eq!(before, [0; 8]);
        assert_eq!(writes, [1, 2, 3, 4, 5, 0, 6]);
        assert_eq!(restored, [1, 3, 1, 1, 1]);
        assert_eq!(destructor, 95);
        assert_eq!(field(28), 0xaa55_aa55);
    } else {
        assert_eq!(before, [0, 1, 2, 3, 4, 5, 7, 0]);
        assert_eq!(writes, [1, 2, 3, 4, 5, 5, 6]);
        assert_eq!(restored, [2, 4, 4, 5, 5]);
        assert_eq!(destructor, 0);
    }
    let (retired, native, fallback) = bridge.dbt_test_steps;
    assert_eq!(retired, core.instructions);
    assert!(core.trap_calls > 20);
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert!(native > 0 && fallback < retired);
    } else {
        assert_eq!((native, fallback), (0, retired));
    }

    assert_eq!(bridge.tid(), tid);
    assert_eq!(bridge.active_thread_count(), 0);
    assert_eq!(bridge.live_alloc_count(), allocations);
    let capacity = bridge.lookup_symbol("owned_tsd_capacity").unwrap();
    assert_eq!(bridge.call(capacity, &[], 15_000).unwrap().x0, 0);

    let setup = bridge.lookup_symbol("owned_tsd_budget_setup").unwrap();
    assert_eq!(bridge.call(setup, &[DATA], 256).unwrap().x0, 0);
    let interrupt = bridge.lookup_symbol("owned_tsd_interrupt").unwrap();
    assert!(matches!(
        bridge.call(interrupt, &[DATA], 512),
        Err(BridgeError::Machine(MachineError::BudgetExhausted { .. }))
    ));
    assert_eq!(bridge.memory().read_u32(STAMP).unwrap(), 0xaa77);
    assert_eq!(bridge.tid(), tid);
    assert_eq!(bridge.active_thread_count(), 0);
    assert_eq!(bridge.live_alloc_count(), allocations);
    let cleanup = bridge.lookup_symbol("owned_tsd_budget_cleanup").unwrap();
    let after_budget = bridge.call(cleanup, &[DATA], 256).unwrap().x0;
    assert_eq!(after_budget, if EXPECT_ISOLATED { 1 } else { 2 });
    assert_eq!(bridge.live_alloc_count(), allocations);

    println!(
        "OWNED_TSD_PROOF {{\"isolated\":{EXPECT_ISOLATED},\"initial_markers\":{before:?},\"written_markers\":{writes:?},\"restored_markers\":{restored:?},\"distinct_tids\":6,\"nonnull_destructor_rc\":{destructor},\"after_budget_marker\":{after_budget},\"cap\":128,\"child_resources_restored\":true,\"pt_tls_present\":false,\"retired\":{retired},\"native_entries\":{native},\"interpreter_steps\":{fallback},\"core_traps\":{}}}",
        core.trap_calls
    );
}
