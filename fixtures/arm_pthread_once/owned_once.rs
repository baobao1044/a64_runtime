use super::*;

const DATA: u64 = 0x5000_0000;

#[test]
#[ignore = "requires owned Clang AArch64 pthread_once ELF; use fixtures/arm_pthread_once/probe.py"]
fn owned_clang_pthread_once_shares_tokens_and_retries_budget_failure() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_ONCE_ELF").unwrap()).unwrap();
    let mut b = BionicJniBridge::link(&[("libowned_once.so", &elf)]).unwrap();
    assert!(b.tls_template.is_none() && b.tp.is_none());
    b.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let parent = b.tid();
    let allocations = b.live_alloc_count();

    let story = b.lookup_symbol("owned_once_story").unwrap();
    let result = b.call(story, &[DATA], 8192).unwrap();
    assert_eq!(result.x0, 0, "guest pthread join/result failed");
    let load = |b: &BionicJniBridge, i: u64| b.memory().read_u64(DATA + 8 * i).unwrap();
    let f = |i: u64| load(&b, i);
    let tids = [0, 5, 10, 15].map(f);
    assert_eq!(tids[0], parent);
    assert_eq!(tids.into_iter().collect::<BTreeSet<_>>().len(), 4);
    assert_eq!(f(20), parent);
    let seen = [0, 5, 10, 15, 20].map(|base| [1, 2, 3, 4].map(|off| f(base + off)));
    assert_eq!(
        seen,
        [
            [0, 0xff, 0x1234, 0],
            [0, 0, 0x1234, 0x5678],
            [0, 0, 0x1234, 0x5678],
            [0, 0, 0x1234, 0x5678],
            [0, 0, 0x1234, 0x5678],
        ]
    );
    let meta = [25, 26, 27, 28, 29, 30, 31, 32, 33, 34].map(f);
    assert_eq!(
        meta,
        [
            parent,
            tids[2],
            EDEADLK as u64,
            1,
            1,
            EINVAL as u64,
            EINVAL as u64,
            u64::from(PTHREAD_ONCE_DONE),
            u64::from(PTHREAD_ONCE_DONE),
            u64::from(PTHREAD_ONCE_INIT),
        ]
    );
    assert_eq!(b.tid(), parent);
    assert_eq!(b.active_thread_count(), 0);
    assert_eq!(b.live_alloc_count(), allocations);
    let stats = b.dbt_test_steps;
    assert_eq!(stats.0, result.instructions);
    assert!(result.trap_calls > 16);
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert!(stats.1 > 0 && stats.2 < stats.0);
    } else {
        assert_eq!((stats.1, stats.2), (0, stats.0));
    }

    let interrupt = b.lookup_symbol("owned_once_interrupt").unwrap();
    assert!(matches!(
        b.call(interrupt, &[], 512),
        Err(BridgeError::Machine(MachineError::BudgetExhausted { .. }))
    ));
    assert_eq!(b.tid(), parent);
    assert_eq!(b.active_thread_count(), 0);
    assert_eq!(b.live_alloc_count(), allocations);
    let status = b.lookup_symbol("owned_once_retry_probe").unwrap();
    b.call(status, &[DATA], 256).unwrap();
    let before = [40, 41, 42, 43, 44, 45].map(|i| load(&b, i));
    assert_eq!(before[..4], [u64::from(PTHREAD_ONCE_INIT), 1, 0x9abc, 0]);
    assert!(!tids.contains(&before[4]) && before[4] != 0 && before[5] > 0);
    let finish = b.lookup_symbol("owned_once_finish").unwrap();
    assert_eq!(b.call(finish, &[], 1024).unwrap().x0, 0);
    b.call(status, &[DATA], 256).unwrap();
    let after = [40, 41, 42, 43, 44, 45].map(|i| load(&b, i));
    assert_eq!(
        after,
        [u64::from(PTHREAD_ONCE_DONE), 2, 0x9abc, 0xdef0, parent, before[5]]
    );
    assert_eq!(b.tid(), parent);
    assert_eq!(b.active_thread_count(), 0);
    assert_eq!(b.live_alloc_count(), allocations);

    // A second bridge maps the same ELF independently.
    let mut fresh = BionicJniBridge::link(&[("libowned_once.so", &elf)]).unwrap();
    fresh.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let fresh_status = fresh.lookup_symbol("owned_once_retry_probe").unwrap();
    fresh.call(fresh_status, &[DATA], 256).unwrap();
    assert_eq!([40, 41, 42, 43, 44, 45].map(|i| load(&fresh, i)), [0; 6]);
    let fresh_story = fresh.lookup_symbol("owned_once_story").unwrap();
    assert_eq!(fresh.call(fresh_story, &[DATA], 8192).unwrap().x0, 0);
    assert_eq!([28, 29].map(|i| load(&fresh, i)), [1, 1]);

    println!(
        "OWNED_ONCE_PROOF {{\"distinct_story_tids\":4,\"init_counts\":[1,1],\"observed_rows\":{seen:?},\"recursion_errno\":{},\"null_errnos\":[{},{}],\"retry_before\":{:?},\"retry_after\":{:?},\"retry_tid_changed\":true,\"abort_resources_restored\":true,\"fresh_bridge\":true,\"retired\":{},\"native_entries\":{},\"interpreter_steps\":{},\"guest_traps\":{}}}",
        meta[2], meta[5], meta[6], &before[..4], &after[..4], stats.0, stats.1, stats.2, result.trap_calls
    );
}
