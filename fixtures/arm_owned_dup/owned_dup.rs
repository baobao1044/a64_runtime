use super::*;

const SONAME: &str = "libowned_direct_dup.so";
const DATA: u64 = 0x5000_0000;
const READ_START: u64 = DATA + 30 * 8;
const PATH: &str = "/assets/wave54-owned-dup.txt";
const FILE: &[u8] = b"abcdefghij";
const EXPECT: [&[u8]; 8] = [b"abc", b"ab", b"de", b"cde", b"ghij", b"", b"", b"abcd"];

#[test]
#[ignore = "requires owned Clang AArch64 ELF; use fixtures/arm_owned_dup/probe.py"]
fn owned_clang_direct_dup_preserves_description_and_libc_errno() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_DUP_ELF").unwrap()).unwrap();
    let mode = std::env::var("A64_OWNED_DUP_MODE").unwrap();
    let linked = BionicJniBridge::link(&[(SONAME, &elf)]);
    if mode == "absent" {
        assert!(!BionicJniBridge::bionic_imports().contains_key("dup"));
        let Err(BridgeError::Dynlink(elf_dynlink::DynlinkError::UnresolvedSymbol {
            soname,
            name,
        })) = linked else {
            panic!("baseline must fail solely at the real named dup relocation");
        };
        assert_eq!((soname.as_str(), name.as_str()), (SONAME, "dup"));
        println!(
            "OWNED_DUP_PROOF {{\"mode\":\"absent\",\"owner\":{soname:?},\"unresolved\":{name:?},\"guest_executed\":false}}"
        );
        return;
    }
    assert_eq!(mode, "present");
    let mut b = linked.unwrap();
    let dup_stub = BionicJniBridge::bionic_imports()["dup"];
    let id = TrapId::from_imm(494).unwrap();
    assert_eq!(dup_stub, id.stub_addr());
    assert_eq!(b.memory().fetch_u32(dup_stub).unwrap(), encode_brk(494));
    assert_eq!(b.memory().fetch_u32(dup_stub + 4).unwrap(), RET_X30);

    b.vfs_add_readonly_file(PATH, FILE).unwrap();
    b.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    b.memory_mut().write(READ_START, &[0xa5; 64]).unwrap();
    assert_eq!((b.vfs_open_fd_count(), b.vfs_opens.len()), (0, 0));
    // Raw syscall ABI remains unchanged. This is a modeled fd, not an OS fd.
    b.set_errno(0).unwrap();
    assert_eq!(b.syscall_dispatch(SYS_DUP, [u64::MAX, 0, 0, 0, 0, 0]), -i64::from(EBADF));
    assert_eq!(b.errno().unwrap(), 0);
    let story = b.lookup_symbol("owned_direct_dup_story").unwrap();
    let result = b.call(story, &[DATA], 4096).unwrap();
    assert_eq!(result.x0, 0);
    assert_eq!(result.trap_calls, 30);
    let stats = b.dbt_test_steps;
    assert_eq!(result.instructions, stats.0);
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        assert!(stats.1 > 0 && stats.2 < stats.0);
    } else {
        assert_eq!((stats.1, stats.2), (0, stats.0));
    }
    let scalars: Vec<_> = (0..30)
        .map(|i| b.memory().read_u64(DATA + 8 * i).unwrap() as i64)
        .collect();
    assert!(scalars[..4].iter().all(|&fd| fd >= 3));
    assert_eq!(scalars[..3].iter().collect::<BTreeSet<_>>().len(), 3);
    assert_eq!(
        scalars[4..24],
        [3, 2, 3, 2, 5, 6, 6, 3, 0, 4, 10, 0, 0, 5, 0, 0, 0, 4, 4, 0],
    );
    assert_eq!(scalars[24..], [FD_CLOEXEC as i64, 0, -1, EBADF as i64, -1, EBADF as i64]);
    let mut reads = Vec::new();
    for (i, expected) in EXPECT.into_iter().enumerate() {
        let mut got = [0u8; 8];
        b.memory().read(READ_START + 8 * i as u64, &mut got).unwrap();
        assert_eq!(&got[..expected.len()], expected);
        assert!(got[expected.len()..].iter().all(|&v| v == 0xa5));
        reads.push(std::str::from_utf8(&got[..expected.len()]).unwrap().to_owned());
    }
    assert_eq!(b.vfs_read_file(PATH), Some(FILE));
    assert_eq!((b.vfs_open_fd_count(), b.vfs_opens.len()), (0, 0));
    println!(
        "OWNED_DUP_PROOF {{\"mode\":\"present\",\"owner\":\"{SONAME}\",\"direct_name\":\"dup\",\"read_bytes\":{reads:?},\"scalars_after_fds\":{:?},\"raw_invalid\":{},\"native_entries\":{},\"interpreter_steps\":{},\"retired\":{},\"guest_traps\":{},\"no_leaks\":true,\"seed_unchanged\":true,\"eof_canaries_unchanged\":true}}",
        &scalars[4..], -EBADF, stats.1, stats.2, stats.0, result.trap_calls
    );
}
