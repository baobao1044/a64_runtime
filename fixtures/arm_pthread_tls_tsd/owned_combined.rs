use super::*;

const DATA: u64 = 0x5000_0000;
const TEMPLATE: [u64; 3] = [0x41, 0, 0];

fn row(b: &BionicJniBridge, index: u64) -> [u64; 5] {
    [0, 1, 2, 3, 4].map(|cell| b.memory().read_u64(DATA + 8 * (index * 5 + cell)).unwrap())
}

fn triple(row: [u64; 5]) -> [u64; 3] {
    [row[2], row[3], row[4]]
}

fn accounting(b: &BionicJniBridge) -> (usize, usize, usize, u64, usize) {
    (
        b.memory().mapped_bytes(),
        b.memory().region_count(),
        b.live_alloc_count(),
        b.live_alloc_bytes(),
        b.active_thread_count(),
    )
}

#[test]
#[ignore = "requires Clang-owned DSO with actual PT_TLS and pthread PLT; use its probe.py"]
fn owned_clang_pt_tls_and_key_tsd_coexist_in_each_logical_pthread() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_TLS_TSD_ELF").unwrap()).unwrap();
    let mut b = BionicJniBridge::link(&[("libowned_tls_tsd.so", &elf)]).unwrap();
    let template = b.tls_template.as_ref().unwrap();
    assert_eq!((template.alignment, template.tp_offset, template.mem_len), (32, 32, 24));
    assert_eq!(template.bytes(), 0x41u64.to_le_bytes().as_slice());
    let parent = [b.tid(), b.thread_pointer().unwrap()];
    b.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let before = accounting(&b);

    let story = b.lookup_symbol("owned_combined_story").unwrap();
    let core = b.call(story, &[DATA], 16_384).unwrap();
    assert_eq!(core.x0, 0, "owned startup and normal join checks");
    assert_eq!(accounting(&b), before);
    assert_eq!([b.tid(), b.thread_pointer().unwrap()], parent);
    let history = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(|i| row(&b, i));
    let normal = history.map(triple);
    assert_eq!(
        normal,
        [
            TEMPLATE,
            TEMPLATE,
            [0x52, 0x62, 2],
            TEMPLATE,
            [0x53, 0x63, 3],
            [0x52, 0x62, 2],
            [0x51, 0x61, 1],
            TEMPLATE,
            [0x54, 0x64, 4],
            [0x51, 0x61, 1],
        ]
    );
    for i in [0, 6, 9] {
        assert_eq!(history[i][..2], parent);
    }
    for (i, j) in [(1, 2), (1, 5), (3, 4), (7, 8)] {
        assert_eq!(history[i][..2], history[j][..2]);
    }
    let stats = b.dbt_test_steps;
    assert_eq!(stats.0, core.instructions);
    assert!(core.trap_calls >= 30);
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert!(stats.1 > 0 && stats.2 < stats.0);
    } else {
        assert_eq!((stats.1, stats.2), (0, stats.0));
    }

    let interrupt = b.lookup_symbol("owned_combined_interrupt").unwrap();
    assert!(matches!(
        b.call(interrupt, &[DATA], 1024),
        Err(BridgeError::Machine(MachineError::BudgetExhausted { .. }))
    ));
    assert_eq!(accounting(&b), before);
    assert_eq!([b.tid(), b.thread_pointer().unwrap()], parent);
    let before_abort = row(&b, 10);
    let writes_before_abort = row(&b, 11);
    assert_eq!(before_abort[..2], writes_before_abort[..2]);
    assert_eq!(triple(before_abort), TEMPLATE);
    assert_eq!(triple(writes_before_abort), [0x55, 0x65, 5]);
    b.memory().ensure_unmapped(before_abort[1], 56).unwrap();
    let spin = b.lookup_symbol("owned_combined_work_done").unwrap();
    assert!(b.call(spin, &[DATA], 128).unwrap().x0 > 0);

    // Recovery also checks through the real PLT that the interrupted child is
    // not joinable. A new child still begins at the original template.
    let recover = b.lookup_symbol("owned_combined_recover").unwrap();
    assert_eq!(b.call(recover, &[DATA], 8192).unwrap().x0, 0);
    assert_eq!(accounting(&b), before);
    assert_eq!([b.tid(), b.thread_pointer().unwrap()], parent);
    assert!(b.tsd_keys.is_empty() && b.tsd_values.is_empty());
    let last = [12, 13, 14, 15].map(|i| row(&b, i));
    let recovered = last.map(triple);
    assert_eq!(recovered, [[0x51, 0x61, 1], TEMPLATE, [0x56, 0x66, 6], [0x51, 0x61, 1]]);
    assert_eq!(last[0][..2], parent);
    assert_eq!(last[1][..2], last[2][..2]);
    assert_eq!(last[3][..2], parent);

    let contexts = [history[0], history[1], history[3], history[7], before_abort, last[1]];
    for column in [0, 1] {
        let ids: BTreeSet<_> = contexts.iter().map(|r| r[column]).collect();
        assert_eq!(ids.len(), 6);
        assert!(!ids.contains(&0));
    }
    for child in &contexts[1..] {
        // Verify mapping metadata without reading memory after its lifetime.
        b.memory().ensure_unmapped(child[1], 56).unwrap();
    }
    let aborted = [triple(before_abort), triple(writes_before_abort)];
    println!(
        "OWNED_COMBINED_PROOF {{\"normal\":{normal:?},\"aborted\":{aborted:?},\"recovered\":{recovered:?},\"distinct_tids\":6,\"distinct_tps\":6,\"child_maps_reclaimed\":true,\"aborted_join_esrch\":true,\"tsd_key_cleaned\":true,\"story_retired\":{},\"story_native_entries\":{},\"story_interpreter_steps\":{},\"story_guest_traps\":{}}}",
        stats.0, stats.1, stats.2, core.trap_calls
    );
}
