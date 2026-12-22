use super::*;

const DATA: u64 = 0x5000_0000;
const READ_START: u64 = DATA + 24 * 8;
const PATH: &str = "/assets/wave53-owned-vfs.txt";
const FILE: &[u8] = b"abcdefghij";
const EXPECT: [&[u8]; 8] = [b"abc", b"ab", b"de", b"cde", b"ghij", b"", b"", b"abcd"];

#[test]
#[ignore = "requires owned Clang AArch64 PLT VFS witness; run fixtures/arm_owned_vfs/probe.py"]
fn owned_clang_vfs_open_descriptions_alias_and_eof() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_VFS_ELF").unwrap()).unwrap();
    let mut b = BionicJniBridge::link(&[("libowned_vfs.so", &elf)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    for sym in ["open", "read", "lseek", "close", "syscall"] {
        assert!(imports.contains_key(sym));
    }
    assert!(!imports.contains_key("dup"), "scope is SYS_DUP via syscall PLT");
    b.vfs_add_readonly_file(PATH, FILE).unwrap();
    b.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    assert_eq!((b.vfs_open_fd_count(), b.vfs_opens.len()), (0, 0));
    let story = b.lookup_symbol("owned_vfs_cursor_story").unwrap();
    let mut observations = Vec::new();
    let mut backend = Vec::new();
    for _ in 0..2 {
        b.memory_mut().write(DATA, &[0; 192]).unwrap();
        b.memory_mut().write(READ_START, &[0xa5; 64]).unwrap();
        let before = b.dbt_test_steps;
        let result = b.call(story, &[DATA], 4096).unwrap();
        assert_eq!(result.x0, 0);
        assert_eq!(result.trap_calls, 24);
        let stats = (
            b.dbt_test_steps.0 - before.0,
            b.dbt_test_steps.1 - before.1,
            b.dbt_test_steps.2 - before.2,
        );
        assert_eq!(result.instructions, stats.0);
        if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            assert!(stats.1 > 0 && stats.2 < stats.0);
        } else {
            assert_eq!((stats.1, stats.2), (0, stats.0));
        }
        let scalars: Vec<_> = (0..24)
            .map(|i| b.memory().read_u64(DATA + 8 * i).unwrap())
            .collect();
        assert!(scalars[..4].iter().all(|&fd| fd >= 3));
        assert_eq!(scalars[..3].iter().collect::<BTreeSet<_>>().len(), 3);
        assert_eq!(
            scalars[4..],
            [3, 2, 3, 2, 5, 6, 6, 3, 0, 4, 10, 0, 0, 5, 0, 0, 0, 4, 4, 0],
        );
        let mut strings = Vec::new();
        for (i, expected) in EXPECT.into_iter().enumerate() {
            let mut got = [0u8; 8];
            b.memory().read(READ_START + 8 * i as u64, &mut got).unwrap();
            assert_eq!(&got[..expected.len()], expected);
            assert!(got[expected.len()..].iter().all(|&sentinel| sentinel == 0xa5));
            strings.push(std::str::from_utf8(&got[..expected.len()]).unwrap().to_owned());
        }
        assert_eq!(b.vfs_read_file(PATH), Some(FILE));
        assert_eq!((b.vfs_open_fd_count(), b.vfs_opens.len()), (0, 0));
        observations.push((scalars[4..].to_vec(), strings));
        backend.push([stats.0, stats.1, stats.2, result.trap_calls]);
    }
    assert_eq!(observations[0], observations[1]);
    let (scalars, strings) = &observations[0];
    println!(
        "OWNED_VFS_PROOF {{\"read_bytes\":{strings:?},\"scalars_after_fds\":{scalars:?},\"backend_per_round\":{backend:?},\"separate_open_descriptions\":true,\"dup_survives_original_close\":true,\"sentinels_preserved\":true,\"open_descriptions_cleaned\":true,\"identical_second_round\":true,\"libc_dup_available\":false,\"uses_sys_dup_plt\":true}}"
    );
}
