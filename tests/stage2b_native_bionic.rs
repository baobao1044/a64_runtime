use a64_runtime::{
    bionic_jni_bridge::{
        _SC_CLK_TCK, _SC_NPROCESSORS_ONLN, _SC_OPEN_MAX, _SC_PAGESIZE, _SC_PHYS_PAGES,
        ACONFIGURATION_DENSITY_420, AF_UNIX, ALOOPER_EVENT_INPUT, ALOOPER_POLL_CALLBACK,
        ALOOPER_POLL_ERROR, ALOOPER_POLL_TIMEOUT, ALOOPER_POLL_WAKE, AT_FDCWD, AT_HWCAP, AT_HWCAP2,
        AT_PAGESZ, AT_RANDOM, AT_RANDOM_ADDR, BRK_BASE, BRK_MAX_SPAN, BionicJniBridge, BridgeError,
        CLOCK_MONOTONIC, CLOCK_REALTIME, DEFAULT_GID, DEFAULT_PPID, DEFAULT_UID, EACCES,
        EAFNOSUPPORT, EAGAIN, EBADF, EBUSY, EDEADLK, EEXIST, EFAULT, EFD_NONBLOCK, EFD_SEMAPHORE,
        EINVAL, ENOENT, ENOMEM, ENOSYS, ENOTSUP, EPERM, EPIPE, EPOLL_CLOEXEC, EPOLL_CTL_ADD,
        EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLHUP, EPOLLIN, EPOLLOUT, EPROTONOSUPPORT, ERANGE,
        ERRNO_ADDR, ESPIPE, ESRCH, ETIMEDOUT, F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC,
        FUTEX_PRIVATE_FLAG, FUTEX_WAIT, FUTEX_WAKE, JAVA_VM_ADDR,
        JAVA_VM_SLOT_ATTACH_CURRENT_THREAD, JAVA_VM_SLOT_ATTACH_CURRENT_THREAD_AS_DAEMON,
        JAVA_VM_SLOT_DESTROY_JAVA_VM, JAVA_VM_SLOT_DETACH_CURRENT_THREAD, JAVA_VM_SLOT_GET_ENV,
        JAVA_VM_TABLE_ADDR, JNI_EDETACHED, JNI_ENV_ADDR, JNI_ERR, JNI_EVERSION, JNI_OK,
        JNI_SLOT_CALL_INT_METHOD, JNI_SLOT_CALL_STATIC_INT_METHOD, JNI_SLOT_DELETE_GLOBAL_REF,
        JNI_SLOT_EXCEPTION_CHECK, JNI_SLOT_EXCEPTION_CLEAR, JNI_SLOT_FIND_CLASS,
        JNI_SLOT_GET_JAVA_VM, JNI_SLOT_GET_METHOD_ID, JNI_SLOT_GET_OBJECT_CLASS,
        JNI_SLOT_GET_OBJECT_REF_TYPE, JNI_SLOT_GET_STATIC_METHOD_ID, JNI_SLOT_NEW_GLOBAL_REF,
        JNI_SLOT_REGISTER_NATIVES, JNI_SLOT_THROW_NEW, JNI_VERSION_1_4, JNI_VERSION_1_6,
        MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, MFD_ALLOW_SEALING, MFD_CLOEXEC, O_APPEND,
        O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, PR_GET_NAME, PR_SET_NAME,
        PROT_EXEC, PROT_READ, PROT_WRITE, PTHREAD_BARRIER_SERIAL_THREAD, RUSAGE_SELF, S_IFIFO,
        S_IFREG, S_IFSOCK, SEEK_CUR, SEEK_END, SEEK_SET, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK,
        SIGKILL, SIGSTOP, SOCK_NONBLOCK, SOCK_STREAM, SS_DISABLE, STACK_BASE, STACK_CHK_GUARD_ADDR,
        STACK_SIZE, STDERR_PTR_ADDR, STDIN_PTR_ADDR, STDIO_SF_ADDR, STDOUT_PTR_ADDR, SYS_BRK,
        SYS_CLOCK_GETTIME, SYS_CLOSE, SYS_DUP, SYS_DUP3, SYS_EPOLL_CREATE1, SYS_EPOLL_CTL,
        SYS_EPOLL_PWAIT, SYS_EVENTFD2, SYS_EXIT_GROUP, SYS_FCNTL, SYS_FSTAT, SYS_FUTEX,
        SYS_GETEGID, SYS_GETEUID, SYS_GETGID, SYS_GETPID, SYS_GETPPID, SYS_GETRANDOM,
        SYS_GETRUSAGE, SYS_GETTID, SYS_GETTIMEOFDAY, SYS_GETUID, SYS_LSEEK, SYS_MADVISE,
        SYS_MEMFD_CREATE, SYS_MMAP, SYS_MPROTECT, SYS_MUNMAP, SYS_NANOSLEEP, SYS_OPENAT, SYS_PIPE2,
        SYS_PRCTL, SYS_READ, SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_SCHED_YIELD,
        SYS_SIGALTSTACK, SYS_SOCKETPAIR, SYS_UNAME, SYS_WRITE, WINDOW_FORMAT_RGBA_8888,
    },
    elf_dynlink::{
        self, DlError, DlTable, DynlinkError, RTLD_DEFAULT, RTLD_GLOBAL, RTLD_LAZY, RTLD_NOW,
    },
    guest_mem::{Access, MemError, Perms},
};
use std::collections::BTreeMap;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_R: u32 = 4;
const PF_W: u32 = 2;
const PF_X: u32 = 1;
const RET: u32 = 0xd65f_03c0;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    b: &mut [u8],
    idx: usize,
    ty: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    let p = 64 + idx * 56;
    put32(b, p, ty);
    put32(b, p + 4, flags);
    put64(b, p + 8, offset);
    put64(b, p + 16, vaddr);
    put64(b, p + 24, vaddr);
    put64(b, p + 32, filesz);
    put64(b, p + 40, memsz);
    put64(b, p + 48, align);
}

#[allow(clippy::too_many_arguments)]
fn write_sym(
    b: &mut [u8],
    off: usize,
    st_name: u32,
    bind: u8,
    sym_type: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    put32(b, off, st_name);
    b[off + 4] = (bind << 4) | (sym_type & 0xf);
    b[off + 5] = 0;
    put16(b, off + 6, shndx);
    put64(b, off + 8, value);
    put64(b, off + 16, size);
}

fn write_rela(b: &mut [u8], off: usize, r_offset: u64, r_sym: u32, r_type: u32, addend: i64) {
    put64(b, off, r_offset);
    put64(b, off + 8, (u64::from(r_sym) << 32) | u64::from(r_type));
    put64(b, off + 16, addend as u64);
}

fn enc_movz64(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xd280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
}
fn enc_movk64(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xf280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
}
fn enc_mov_imm64(out: &mut Vec<u32>, rd: u32, val: u64) {
    out.push(enc_movz64(rd, (val & 0xffff) as u16, 0));
    for hw in 1..4u32 {
        let part = ((val >> (hw * 16)) & 0xffff) as u16;
        if part != 0 {
            out.push(enc_movk64(rd, part, hw));
        }
    }
}
fn enc_blr(rn: u32) -> u32 {
    0xd63f_0000 | (rn << 5)
}
fn enc_stp_x(mode: u32, load: bool, imm7: i32, rt2: u32, rn: u32, rt: u32) -> u32 {
    (0b10 << 30)
        | (0b1010 << 26)
        | (mode << 23)
        | (u32::from(load) << 22)
        | (((imm7 as u32) & 0x7f) << 15)
        | (rt2 << 10)
        | (rn << 5)
        | rt
}
fn enc_adrp(pc_va: u64, target_va: u64, rd: u32) -> u32 {
    let pages = ((target_va as i64 & !0xfff) - (pc_va as i64 & !0xfff)) >> 12;
    let immlo = (pages as u32) & 3;
    let immhi = ((pages as u32) >> 2) & 0x7_ffff;
    0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
}

/// Build a tiny ET_DYN DSO with configurable DT_SONAME, DT_NEEDED list, exported symbol,
/// and optional DT_INIT_ARRAY function that writes `init_val` into `rw_target` (or appends
/// to a shared log slot via `imports` if `log_sym` is provided).
fn build_chain_dso(
    soname: &str,
    needed: &[&str],
    export_sym: &str,
    export_ret: u64,
    init_val: Option<u32>,
) -> Vec<u8> {
    let mut b = vec![0u8; 0x3000];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put16(&mut b, 16, 3); // ET_DYN
    put16(&mut b, 18, 183); // EM_AARCH64
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 56, 4);

    write_phdr(
        &mut b, 0, PT_LOAD, PF_R, 0x0000, 0x0000, 0x0800, 0x0800, 0x1000,
    );
    write_phdr(
        &mut b,
        1,
        PT_LOAD,
        PF_R | PF_X,
        0x1000,
        0x1000,
        0x0400,
        0x0400,
        0x1000,
    );
    write_phdr(
        &mut b,
        2,
        PT_LOAD,
        PF_R | PF_W,
        0x2000,
        0x2000,
        0x0800,
        0x0800,
        0x1000,
    );

    let mut strtab = Vec::new();
    strtab.push(0);
    let soname_off = strtab.len() as u64;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);
    let mut needed_offs = Vec::new();
    for dep in needed {
        needed_offs.push(strtab.len() as u64);
        strtab.extend_from_slice(dep.as_bytes());
        strtab.push(0);
    }
    let sym_off = strtab.len() as u32;
    strtab.extend_from_slice(export_sym.as_bytes());
    strtab.push(0);
    b[0x0300..0x0300 + strtab.len()].copy_from_slice(&strtab);

    // Symbol table: 0=NULL, 1=export_sym at VA 0x1000
    write_sym(&mut b, 0x0200 + 24, sym_off, 1, 2, 2, 0x1000, 16);
    // SysV hash: nbucket=1, nchain=2
    put32(&mut b, 0x0400, 1);
    put32(&mut b, 0x0404, 2);
    put32(&mut b, 0x0408, 1);

    // Exported function at VA 0x1000: MOVZ X0, #export_ret; RET
    let mut code = Vec::new();
    enc_mov_imm64(&mut code, 0, export_ret);
    code.push(RET);
    for (i, w) in code.iter().enumerate() {
        put32(&mut b, 0x1000 + i * 4, *w);
    }

    // Optional init function at VA 0x1100: writes init_val to [0x2200] (in own RW page)
    let mut dyn_entries: Vec<(u64, u64)> = vec![(14, soname_off)];
    for noff in needed_offs {
        dyn_entries.push((1, noff));
    }
    dyn_entries.push((5, 0x0300));
    dyn_entries.push((10, strtab.len() as u64));
    dyn_entries.push((6, 0x0200));
    dyn_entries.push((11, 24));
    dyn_entries.push((4, 0x0400));

    if let Some(val) = init_val {
        let init_code = [
            enc_adrp(0x1100, 0x2200, 8),
            0x5280_0009 | ((val & 0xffff) << 5), // MOVZ W9, #val
            0xb902_0109,                         // STR W9, [X8, #0x200]
            RET,
        ];
        for (i, w) in init_code.iter().enumerate() {
            put32(&mut b, 0x1100 + i * 4, *w);
        }
        // R_AARCH64_RELATIVE for init_array[0] at VA 0x2100 -> bias + 0x1100
        write_rela(&mut b, 0x0500, 0x2100, 0, 1027, 0x1100);
        dyn_entries.push((7, 0x0500));
        dyn_entries.push((8, 24));
        dyn_entries.push((9, 24));
        dyn_entries.push((25, 0x2100));
        dyn_entries.push((27, 8));
    }
    dyn_entries.push((0, 0));

    write_phdr(
        &mut b,
        3,
        PT_DYNAMIC,
        PF_R | PF_W,
        0x2000,
        0x2000,
        (dyn_entries.len() * 16) as u64,
        (dyn_entries.len() * 16) as u64,
        8,
    );
    for (i, (t, v)) in dyn_entries.iter().enumerate() {
        put64(&mut b, 0x2000 + i * 16, *t);
        put64(&mut b, 0x2000 + i * 16 + 8, *v);
    }
    b
}

/// Helper: load a minimal bridge with an extra RW data region and RX code region.
fn make_test_bridge() -> BionicJniBridge {
    let base = build_chain_dso("libbase.so", &[], "base_fn", 11, None);
    BionicJniBridge::link(&[("libbase.so", &base)]).expect("link base")
}

#[test]
fn dt_needed_topological_order_cycles_and_strict_mode() {
    let base = build_chain_dso("libbase.so", &[], "base_fn", 11, Some(1));
    let mid = build_chain_dso("libmid.so", &["libbase.so"], "mid_fn", 22, Some(2));
    let app = build_chain_dso("libapp.so", &["libmid.so"], "app_fn", 33, Some(3));
    let imports = BionicJniBridge::bionic_imports();

    // Pass in REVERSE dependency order: loader MUST sort dependencies first!
    let image = elf_dynlink::link_dsos_strict(
        &[
            ("libapp.so", &app),
            ("libmid.so", &mid),
            ("libbase.so", &base),
        ],
        &imports,
        &[],
    )
    .expect("strict topological link");
    assert_eq!(
        image.load_order(),
        vec!["libbase.so", "libmid.so", "libapp.so"]
    );
    assert!(image.dsos[0].load_bias < image.dsos[1].load_bias);
    assert!(image.dsos[1].load_bias < image.dsos[2].load_bias);
    assert_eq!(image.init_array_entries().len(), 3);
    // INIT_ARRAY entries correspond to base -> mid -> app in exact order.
    assert_eq!(
        image.init_array_entries()[0],
        image.dsos[0].load_bias + 0x1100
    );
    assert_eq!(
        image.init_array_entries()[1],
        image.dsos[1].load_bias + 0x1100
    );
    assert_eq!(
        image.init_array_entries()[2],
        image.dsos[2].load_bias + 0x1100
    );
    let base_rw = image.dsos[0].load_bias + 0x2200;
    let mid_rw = image.dsos[1].load_bias + 0x2200;
    let app_rw = image.dsos[2].load_bias + 0x2200;
    let mut bridge = BionicJniBridge::from_linked(image).expect("from_linked");
    assert!(bridge.run_init_arrays(1000).expect("run_init_arrays") > 0);
    assert_eq!(bridge.memory().read_u32(base_rw).unwrap(), 1);
    assert_eq!(bridge.memory().read_u32(mid_rw).unwrap(), 2);
    assert_eq!(bridge.memory().read_u32(app_rw).unwrap(), 3);

    // Self-cycle fails closed.
    let self_cyc = build_chain_dso("libself.so", &["libself.so"], "self_fn", 1, None);
    assert!(matches!(
        elf_dynlink::link_dsos(&[("libself.so", &self_cyc)], &imports),
        Err(DynlinkError::CyclicDependency(ref s)) if s == "libself.so"
    ));

    // Mutual cycle (A -> B -> A) fails closed.
    let cyc_a = build_chain_dso("liba.so", &["libb.so"], "a_fn", 1, None);
    let cyc_b = build_chain_dso("libb.so", &["liba.so"], "b_fn", 2, None);
    assert!(matches!(
        elf_dynlink::link_dsos(&[("liba.so", &cyc_a), ("libb.so", &cyc_b)], &imports),
        Err(DynlinkError::CyclicDependency(_))
    ));

    // Strict mode rejects missing DT_NEEDED unless explicitly allowlisted as virtual.
    let orphan = build_chain_dso("liborphan.so", &["libmissing.so"], "o_fn", 9, None);
    assert!(matches!(
        elf_dynlink::link_dsos_strict(&[("liborphan.so", &orphan)], &imports, &[]),
        Err(DynlinkError::MissingNeeded { ref soname, ref needed })
            if soname == "liborphan.so" && needed == "libmissing.so"
    ));
    let ok_virtual =
        elf_dynlink::link_dsos_strict(&[("liborphan.so", &orphan)], &imports, &["libmissing.so"])
            .expect("virtual lib allowed");
    assert_eq!(ok_virtual.load_order(), vec!["liborphan.so"]);
}

#[test]
fn dlopen_dlsym_dlclose_handle_table_refcounts_and_fail_closed() {
    let base = build_chain_dso("libbase.so", &[], "base_fn", 11, None);
    let app = build_chain_dso("libapp.so", &["libbase.so"], "app_fn", 33, None);
    let image = elf_dynlink::link_dsos(
        &[("libapp.so", &app), ("libbase.so", &base)],
        &BTreeMap::new(),
    )
    .expect("link");
    let mut dl = DlTable::from_image(&image);

    // Invalid flags and missing library fail closed and populate dlerror().
    assert_eq!(
        dl.dlopen("libbase.so", 0x8000),
        Err(DlError::InvalidFlags(0x8000))
    );
    assert!(dl.dlerror().is_some());
    assert!(dl.dlerror().is_none()); // cleared after read

    assert_eq!(
        dl.dlopen("libnope.so", RTLD_NOW),
        Err(DlError::MissingLibrary("libnope.so".to_owned()))
    );
    assert!(dl.dlerror().is_some());

    // RTLD_DEFAULT finds symbols across loaded DSOs.
    let base_sym = dl.dlsym(RTLD_DEFAULT, "base_fn").expect("global base_fn");
    let app_sym = dl.dlsym(RTLD_DEFAULT, "app_fn").expect("global app_fn");
    assert_ne!(base_sym, app_sym);
    assert!(matches!(
        dl.dlsym(RTLD_DEFAULT, "does_not_exist"),
        Err(DlError::MissingSymbol { .. })
    ));

    // Refcounted open / close + fresh handle on reopen (no stale handle aliasing).
    let h1 = dl.dlopen("libbase.so", RTLD_LAZY | RTLD_GLOBAL).unwrap();
    let h2 = dl.dlopen("libbase.so", RTLD_NOW).unwrap();
    assert_eq!(h1, h2);
    assert_eq!(dl.ref_count("libbase.so"), Some(2));
    assert_eq!(dl.dlsym(h1, "base_fn"), Ok(base_sym));
    // Handle-scoped dlsym does NOT leak symbols from another DSO.
    assert!(matches!(
        dl.dlsym(h1, "app_fn"),
        Err(DlError::MissingSymbol { .. })
    ));

    dl.dlclose(h1).unwrap();
    assert_eq!(dl.ref_count("libbase.so"), Some(1));
    assert!(dl.is_valid_handle(h1));
    dl.dlclose(h2).unwrap();
    assert_eq!(dl.ref_count("libbase.so"), Some(0));
    assert!(!dl.is_valid_handle(h1));

    // Closed handle fails closed for both dlsym and double-dlclose.
    assert!(matches!(
        dl.dlsym(h1, "base_fn"),
        Err(DlError::InvalidHandle(_))
    ));
    assert!(matches!(dl.dlclose(h1), Err(DlError::InvalidHandle(_))));

    let h3 = dl.dlopen("libbase.so", RTLD_NOW).unwrap();
    assert_ne!(h3, h1);
    assert_eq!(dl.dlsym(h3, "base_fn"), Ok(base_sym));
    assert!(matches!(
        dl.dlsym(h1, "base_fn"),
        Err(DlError::InvalidHandle(_))
    ));
}

#[test]
fn bionic_libc_string_mem_realloc_and_errno_hooks_work() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // calloc zeroes memory and rejects multiplication overflow by returning NULL.
    let p = bridge.call(imports["calloc"], &[4, 8], 100).unwrap().x0;
    assert_ne!(p, 0);
    let mut z = [0xaa; 32];
    bridge.memory().read(p, &mut z).unwrap();
    assert_eq!(z, [0; 32]);
    assert_eq!(
        bridge
            .call(imports["calloc"], &[u64::MAX, 2], 100)
            .unwrap()
            .x0,
        0
    );

    // realloc grows preserving data, fails oversized without freeing old, frees on size 0.
    bridge.memory_mut().write(p, b"abcdefgh").unwrap();
    let p2 = bridge.call(imports["realloc"], &[p, 64], 100).unwrap().x0;
    assert_ne!(p2, 0);
    assert_ne!(p2, p);
    let mut prefix = [0u8; 8];
    bridge.memory().read(p2, &mut prefix).unwrap();
    assert_eq!(&prefix, b"abcdefgh");
    // Oversized realloc returns 0 and leaves p2 valid.
    assert_eq!(
        bridge
            .call(imports["realloc"], &[p2, 8192], 100)
            .unwrap()
            .x0,
        0
    );
    bridge.memory().read(p2, &mut prefix).unwrap();
    assert_eq!(&prefix, b"abcdefgh");
    // Free via realloc(p2, 0).
    let out = bridge.call(imports["realloc"], &[p2, 0], 100).unwrap();
    assert_eq!(out.x0, 0);
    assert_eq!(out.live_alloc_count, 0);
    assert_eq!(out.live_alloc_bytes, 0);
    // Bogus realloc fails closed.
    assert!(
        bridge
            .call(imports["realloc"], &[0x1234_5670, 16], 100)
            .is_err()
    );

    // memmove handles overlapping forward & backward ranges.
    bridge.memory_mut().write(data, b"12345678\0\0").unwrap();
    bridge
        .call(imports["memmove"], &[data + 2, data, 6], 100)
        .unwrap();
    let mut mv = [0u8; 8];
    bridge.memory().read(data, &mut mv).unwrap();
    assert_eq!(&mv, b"12123456");
    bridge
        .call(imports["memmove"], &[data, data + 2, 6], 100)
        .unwrap();
    bridge.memory().read(data, &mut mv).unwrap();
    assert_eq!(&mv, b"12345656");

    // memcmp compares unsigned bytes.
    bridge
        .memory_mut()
        .write(data + 0x100, &[0x01, 0x80])
        .unwrap();
    bridge
        .memory_mut()
        .write(data + 0x110, &[0x01, 0x7f])
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["memcmp"], &[data + 0x100, data + 0x100, 2], 100)
            .unwrap()
            .x0 as i64,
        0
    );
    assert!(
        (bridge
            .call(imports["memcmp"], &[data + 0x100, data + 0x110, 2], 100)
            .unwrap()
            .x0 as i64)
            > 0
    );
    assert!(
        (bridge
            .call(imports["memcmp"], &[data + 0x110, data + 0x100, 2], 100)
            .unwrap()
            .x0 as i64)
            < 0
    );

    // strcmp / strncmp / strncpy.
    let s_a = data + 0x200;
    let s_b = data + 0x220;
    let s_dst = data + 0x240;
    bridge.memory_mut().write(s_a, b"alpha\0").unwrap();
    bridge.memory_mut().write(s_b, b"alpin\0").unwrap();
    assert!((bridge.call(imports["strcmp"], &[s_a, s_b], 100).unwrap().x0 as i64) < 0);
    assert_eq!(
        bridge
            .call(imports["strncmp"], &[s_a, s_b, 3], 100)
            .unwrap()
            .x0 as i64,
        0
    );
    assert!(
        (bridge
            .call(imports["strncmp"], &[s_a, s_b, 4], 100)
            .unwrap()
            .x0 as i64)
            < 0
    );
    // n == 0 does not dereference NULL.
    assert_eq!(
        bridge.call(imports["strncmp"], &[0, 0, 0], 100).unwrap().x0,
        0
    );
    bridge.memory_mut().write(s_dst, &[0xff; 8]).unwrap();
    assert_eq!(
        bridge
            .call(imports["strncpy"], &[s_dst, s_a, 8], 100)
            .unwrap()
            .x0,
        s_dst
    );
    let mut copied = [0u8; 8];
    bridge.memory().read(s_dst, &mut copied).unwrap();
    assert_eq!(&copied, b"alpha\0\0\0");

    // __errno returns valid RW slot.
    let ep = bridge.call(imports["__errno"], &[], 100).unwrap().x0;
    assert_eq!(ep, ERRNO_ADDR);
    assert_eq!(bridge.errno().unwrap(), 0);
    bridge.set_errno(EINVAL).unwrap();
    assert_eq!(bridge.errno().unwrap(), EINVAL);
    assert_eq!(bridge.memory().read_u32(ep).unwrap() as i32, EINVAL);
}

#[test]
fn pthread_mutex_once_and_tls_keys_enforce_contracts() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // Mutex lifecycle & error checks.
    let mtx = data;
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_init"], &[mtx, 0x1000], 100)
            .unwrap()
            .x0 as i32,
        ENOTSUP
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_lock"], &[mtx], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_init"], &[mtx, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_lock"], &[mtx], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_lock"], &[mtx], 100)
            .unwrap()
            .x0 as i32,
        EDEADLK
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_destroy"], &[mtx], 100)
            .unwrap()
            .x0 as i32,
        EBUSY
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_unlock"], &[mtx], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_unlock"], &[mtx], 100)
            .unwrap()
            .x0 as i32,
        EPERM
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_destroy"], &[mtx], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_lock"], &[mtx], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );

    // pthread_once runs init routine exactly once and blocks recursion.
    let once_ctrl = data + 0x20;
    let counter_addr = data + 0x30;
    let mut init_words = Vec::new();
    enc_mov_imm64(&mut init_words, 8, counter_addr);
    init_words.push(0xb940_0109); // LDR W9, [X8]
    init_words.push(0x1100_0529); // ADD W9, W9, #1
    init_words.push(0xb900_0109); // STR W9, [X8]
    init_words.push(RET);
    let init_bytes: Vec<u8> = init_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, init_bytes.len(), Perms::READ_EXECUTE, &init_bytes)
        .unwrap();

    assert_eq!(
        bridge
            .call(imports["pthread_once"], &[once_ctrl, code], 1000)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_once"], &[once_ctrl, code], 1000)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.memory().read_u32(counter_addr).unwrap(), 1);

    // Recursive pthread_once returns EDEADLK.
    let rec_code = code + 0x100;
    let mut rec_words = vec![enc_stp_x(0b011, false, -2, 30, 31, 29)];
    enc_mov_imm64(&mut rec_words, 0, data + 0x50);
    enc_mov_imm64(&mut rec_words, 1, rec_code);
    enc_mov_imm64(&mut rec_words, 9, imports["pthread_once"]);
    rec_words.push(enc_blr(9));
    enc_mov_imm64(&mut rec_words, 8, data + 0x60);
    rec_words.push(0xb900_0100); // STR W0, [X8]
    rec_words.push(enc_stp_x(0b001, true, 2, 30, 31, 29));
    rec_words.push(RET);
    let rec_bytes: Vec<u8> = rec_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(rec_code, rec_bytes.len(), Perms::READ_EXECUTE, &rec_bytes)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["pthread_once"], &[data + 0x50, rec_code], 1000)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.memory().read_u32(data + 0x60).unwrap() as i32,
        EDEADLK
    );

    // pthread_key_create / setspecific / getspecific.
    let key_ptr = data + 0x80;
    assert_eq!(
        bridge
            .call(imports["pthread_key_create"], &[key_ptr, 0], 100)
            .unwrap()
            .x0,
        0
    );
    let key = bridge.memory().read_u32(key_ptr).unwrap() as u64;
    assert_ne!(key, 0);
    assert_eq!(
        bridge
            .call(imports["pthread_getspecific"], &[key], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_setspecific"], &[key, 0xCAFE_BABEu64], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_getspecific"], &[key], 100)
            .unwrap()
            .x0,
        0xCAFE_BABE
    );
    assert_eq!(
        bridge
            .call(imports["pthread_setspecific"], &[999, 1], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );
    assert_eq!(
        bridge
            .call(imports["pthread_getspecific"], &[999], 100)
            .unwrap()
            .x0,
        0
    );
}

#[test]
fn linux_aarch64_syscall_dispatch_and_guest_svc_shim() {
    let mut bridge = make_test_bridge();
    bridge.set_pid_tid(4242, 4243);
    let imports = BionicJniBridge::bionic_imports();
    let scratch = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(scratch, 4096, Perms::READ_WRITE, b"hello syscall\n")
        .unwrap();

    // getpid / gettid
    assert_eq!(bridge.syscall_dispatch(SYS_GETPID, [0; 6]), 4242);
    assert_eq!(bridge.syscall_dispatch(SYS_GETTID, [0; 6]), 4243);

    // Unsupported syscall -> explicit -ENOSYS
    assert_eq!(bridge.syscall_dispatch(999, [0; 6]), -i64::from(ENOSYS));
    assert_eq!(bridge.syscall_dispatch(220, [0; 6]), -i64::from(ENOSYS)); // clone (unimplemented)

    // clock_gettime
    let tp = scratch + 0x100;
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOCK_GETTIME, [CLOCK_MONOTONIC, tp, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOCK_GETTIME, [CLOCK_REALTIME, tp, 0, 0, 0, 0]),
        0
    );
    let sec = bridge.memory().read_u64(tp).unwrap() as i64;
    let nsec = bridge.memory().read_u64(tp + 8).unwrap() as i64;
    assert!(sec > 1_600_000_000);
    assert!((0..1_000_000_000).contains(&nsec));
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOCK_GETTIME, [99, tp, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOCK_GETTIME, [CLOCK_MONOTONIC, 0, 0, 0, 0, 0]),
        -i64::from(EFAULT)
    );

    // brk multi-page grow / cross-page read+write / partial shrink / full shrink / out-of-range
    assert_eq!(bridge.syscall_dispatch(SYS_BRK, [0; 6]) as u64, BRK_BASE);
    let grown = bridge.syscall_dispatch(SYS_BRK, [BRK_BASE + 12_000, 0, 0, 0, 0, 0]) as u64;
    assert_eq!(grown, BRK_BASE + 12_000);
    // Cross-page write spanning page 0 and page 1.
    bridge
        .memory_mut()
        .write_u32(BRK_BASE + 4094, 0xA1B2_C3D4)
        .unwrap();
    assert_eq!(
        bridge.memory().read_u32(BRK_BASE + 4094).unwrap(),
        0xA1B2_C3D4
    );
    bridge
        .memory_mut()
        .write_u32(BRK_BASE + 8192, 0x1357_2468)
        .unwrap();
    // Out-of-bounds brk leaves current break untouched.
    assert_eq!(
        bridge.syscall_dispatch(SYS_BRK, [BRK_BASE + BRK_MAX_SPAN + 1, 0, 0, 0, 0, 0]) as u64,
        grown
    );
    // Partial shrink releases page 2 while keeping page 0..1 intact.
    let mid_brk = bridge.syscall_dispatch(SYS_BRK, [BRK_BASE + 5000, 0, 0, 0, 0, 0]) as u64;
    assert_eq!(mid_brk, BRK_BASE + 5000);
    assert_eq!(
        bridge.memory().read_u32(BRK_BASE + 4094).unwrap(),
        0xA1B2_C3D4
    );
    assert!(matches!(
        bridge.memory().read_u32(BRK_BASE + 8192),
        Err(MemError::Unmapped { .. })
    ));
    let shrunk = bridge.syscall_dispatch(SYS_BRK, [BRK_BASE, 0, 0, 0, 0, 0]) as u64;
    assert_eq!(shrunk, BRK_BASE);
    assert!(matches!(
        bridge.memory().read_u32(BRK_BASE + 4096),
        Err(MemError::Unmapped { .. })
    ));

    // mmap / mprotect / munmap with W^X enforcement
    let rw_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    assert_eq!(
        bridge.syscall_dispatch(
            SYS_MMAP,
            [0, 4096, PROT_WRITE | PROT_EXEC, rw_flags, u64::MAX, 0],
        ),
        -i64::from(EACCES)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_MMAP, [0, 4096, PROT_READ, MAP_PRIVATE, 3, 0]),
        -i64::from(ENOSYS)
    );
    let mapped = bridge.syscall_dispatch(
        SYS_MMAP,
        [0, 4096, PROT_READ | PROT_WRITE, rw_flags, u64::MAX, 0],
    ) as u64;
    assert_eq!(mapped % 4096, 0);
    assert_eq!(bridge.mmap_region_count(), 1);
    bridge
        .memory_mut()
        .write_u64(mapped, 0xDEAD_C0DE_1234_5678)
        .unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_MPROTECT, [mapped, 4096, PROT_READ, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.memory().read_u64(mapped).unwrap(),
        0xDEAD_C0DE_1234_5678
    );
    assert_eq!(
        bridge.memory_mut().write_u64(mapped, 0),
        Err(MemError::PermissionDenied {
            address: mapped,
            access: Access::Write
        })
    );
    assert_eq!(
        bridge.syscall_dispatch(
            SYS_MPROTECT,
            [mapped, 4096, PROT_WRITE | PROT_EXEC, 0, 0, 0]
        ),
        -i64::from(EACCES)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_MUNMAP, [scratch, 4096, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_MUNMAP, [mapped, 4096, 0, 0, 0, 0]),
        0
    );
    assert_eq!(bridge.mmap_region_count(), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_MUNMAP, [mapped, 4096, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );

    // write to stdout/stderr capture buffers + negative controls
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [1, scratch, 14, 0, 0, 0]),
        14
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [2, scratch, 5, 0, 0, 0]),
        5
    );
    assert_eq!(bridge.stdout(), b"hello syscall\n");
    assert_eq!(bridge.stderr(), b"hello");
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [3, scratch, 4, 0, 0, 0]),
        -i64::from(EBADF)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [1, 0, 4, 0, 0, 0]),
        -i64::from(EFAULT)
    );

    // Guest code calling __a64_svc (X8=nr, X0..X5=args) for write + exit_group!
    bridge.clear_output();
    let guest_va = 0x5002_0000u64;
    let mut words = Vec::new();
    words.push(enc_stp_x(0b011, false, -2, 30, 31, 29));
    // write(1, scratch, 5) via __a64_svc
    enc_mov_imm64(&mut words, 8, SYS_WRITE);
    enc_mov_imm64(&mut words, 0, 1);
    enc_mov_imm64(&mut words, 1, scratch);
    enc_mov_imm64(&mut words, 2, 5);
    enc_mov_imm64(&mut words, 9, imports["__a64_svc"]);
    words.push(enc_blr(9));
    // exit_group(7) via syscall C-ABI wrapper
    enc_mov_imm64(&mut words, 0, SYS_EXIT_GROUP);
    enc_mov_imm64(&mut words, 1, 7);
    enc_mov_imm64(&mut words, 9, imports["syscall"]);
    words.push(enc_blr(9));
    // Unreachable sentinel write if exit_group didn't stop execution.
    enc_mov_imm64(&mut words, 0, 99);
    words.push(enc_stp_x(0b001, true, 2, 30, 31, 29));
    words.push(RET);

    let gbytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(guest_va, gbytes.len(), Perms::READ_EXECUTE, &gbytes)
        .unwrap();
    let outcome = bridge.call(guest_va, &[], 1000).unwrap();
    assert_eq!(outcome.x0, 7);
    assert_eq!(bridge.exit_status(), Some(7));
    assert_eq!(bridge.stdout(), b"hello");
    assert_eq!(outcome.trap_calls, 2);
}

#[test]
fn guest_dlopen_dlsym_dlclose_and_dlerror_traps_work_end_to_end() {
    let base = build_chain_dso("libbase.so", &[], "base_fn", 11, None);
    let mid = build_chain_dso("libmid.so", &["libbase.so"], "mid_fn", 22, None);
    let mut bridge = BionicJniBridge::link(&[("libmid.so", &mid), ("libbase.so", &base)]).unwrap();
    assert_eq!(bridge.load_order(), vec!["libbase.so", "libmid.so"]);
    let imports = BionicJniBridge::bionic_imports();

    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    bridge.memory_mut().write(data, b"libmid.so\0").unwrap();
    bridge.memory_mut().write(data + 0x20, b"mid_fn\0").unwrap();
    bridge
        .memory_mut()
        .write(data + 0x40, b"libbad.so\0")
        .unwrap();

    // Missing library returns NULL and sets dlerror().
    let bad = bridge
        .call(imports["dlopen"], &[data + 0x40, u64::from(RTLD_NOW)], 100)
        .unwrap()
        .x0;
    assert_eq!(bad, 0);
    let err_ptr = bridge.call(imports["dlerror"], &[], 100).unwrap().x0;
    assert_ne!(err_ptr, 0);
    assert_eq!(bridge.call(imports["dlerror"], &[], 100).unwrap().x0, 0);

    // Valid dlopen -> dlsym -> call resolved AArch64 function -> dlclose.
    let h = bridge
        .call(imports["dlopen"], &[data, u64::from(RTLD_NOW)], 100)
        .unwrap()
        .x0;
    assert_ne!(h, 0);
    let sym = bridge
        .call(imports["dlsym"], &[h, data + 0x20], 100)
        .unwrap()
        .x0;
    assert_ne!(sym, 0);
    assert_eq!(bridge.call(sym, &[], 100).unwrap().x0, 22);
    assert_eq!(bridge.call(imports["dlclose"], &[h], 100).unwrap().x0, 0);
    assert_eq!(
        bridge
            .call(imports["dlsym"], &[h, data + 0x20], 100)
            .unwrap()
            .x0,
        0
    );
}

#[test]
fn bidirectional_jni_find_class_methods_exceptions_and_register_natives() {
    let mut bridge = make_test_bridge();
    let cls_calc = bridge.register_class("com/example/Calc");
    let _cls_err = bridge.register_class("java/lang/IllegalStateException");
    bridge.register_int_method(
        "com/example/Calc",
        "add",
        "(II)I",
        false,
        Box::new(|_obj, args| Ok((args[0] as i32).wrapping_add(args[1] as i32))),
    );
    bridge.register_int_method(
        "com/example/Calc",
        "mul",
        "(II)I",
        true,
        Box::new(|_cls, args| Ok((args[0] as i32).wrapping_mul(args[1] as i32))),
    );
    bridge.register_int_method(
        "com/example/Calc",
        "boom",
        "()I",
        false,
        Box::new(|_obj, _args| {
            Err((
                "java/lang/ArithmeticException".to_owned(),
                "divide by zero".to_owned(),
            ))
        }),
    );

    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let write_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };
    let s_calc = write_s(&mut bridge, 0x00, b"com/example/Calc\0");
    let s_missing = write_s(&mut bridge, 0x20, b"com/example/Nope\0");
    let s_err = write_s(&mut bridge, 0x40, b"java/lang/IllegalStateException\0");
    let s_add = write_s(&mut bridge, 0x70, b"add\0");
    let s_sig_ii = write_s(&mut bridge, 0x80, b"(II)I\0");
    let s_mul = write_s(&mut bridge, 0x90, b"mul\0");
    let s_boom = write_s(&mut bridge, 0xa0, b"boom\0");
    let s_sig_void = write_s(&mut bridge, 0xb0, b"()I\0");
    let s_msg = write_s(&mut bridge, 0xc0, b"bad state\0");
    let s_native_fn = write_s(&mut bridge, 0xe0, b"nativeCompute\0");

    // Helper: read actual JNINativeInterface slot pointer from GuestMemory.
    let slot_fn = |b: &BionicJniBridge, slot: usize| -> u64 {
        let table = b.memory().read_u64(JNI_ENV_ADDR).unwrap();
        b.memory().read_u64(table + (slot as u64) * 8).unwrap()
    };

    // 1. FindClass (hit & miss -> NoClassDefFoundError)
    let find_cls = slot_fn(&bridge, JNI_SLOT_FIND_CLASS);
    let exc_chk = slot_fn(&bridge, JNI_SLOT_EXCEPTION_CHECK);
    let exc_clr = slot_fn(&bridge, JNI_SLOT_EXCEPTION_CLEAR);
    assert_eq!(
        bridge
            .call(find_cls, &[JNI_ENV_ADDR, s_calc], 100)
            .unwrap()
            .x0,
        cls_calc
    );
    assert_eq!(bridge.call(exc_chk, &[JNI_ENV_ADDR], 100).unwrap().x0, 0);
    assert_eq!(
        bridge
            .call(find_cls, &[JNI_ENV_ADDR, s_missing], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.call(exc_chk, &[JNI_ENV_ADDR], 100).unwrap().x0, 1);
    assert_eq!(
        bridge.pending_exception(),
        Some(("java/lang/NoClassDefFoundError", "com/example/Nope"))
    );
    bridge.call(exc_clr, &[JNI_ENV_ADDR], 100).unwrap();
    assert_eq!(bridge.pending_exception(), None);

    // 2. GetMethodID / CallIntMethod & GetStaticMethodID / CallStaticIntMethod
    let get_mid = slot_fn(&bridge, JNI_SLOT_GET_METHOD_ID);
    let call_int = slot_fn(&bridge, JNI_SLOT_CALL_INT_METHOD);
    let get_smid = slot_fn(&bridge, JNI_SLOT_GET_STATIC_METHOD_ID);
    let call_sint = slot_fn(&bridge, JNI_SLOT_CALL_STATIC_INT_METHOD);

    let add_id = bridge
        .call(get_mid, &[JNI_ENV_ADDR, cls_calc, s_add, s_sig_ii], 100)
        .unwrap()
        .x0;
    assert_ne!(add_id, 0);
    let sum = bridge
        .call(call_int, &[JNI_ENV_ADDR, 0x1111, add_id, 19, 23], 100)
        .unwrap()
        .x0 as i64;
    assert_eq!(sum, 42);

    let mul_id = bridge
        .call(get_smid, &[JNI_ENV_ADDR, cls_calc, s_mul, s_sig_ii], 100)
        .unwrap()
        .x0;
    assert_ne!(mul_id, 0);
    let prod = bridge
        .call(call_sint, &[JNI_ENV_ADDR, cls_calc, mul_id, 6, 7], 100)
        .unwrap()
        .x0 as i64;
    assert_eq!(prod, 42);

    // Missing method sets NoSuchMethodError.
    assert_eq!(
        bridge
            .call(get_mid, &[JNI_ENV_ADDR, cls_calc, s_mul, s_sig_ii], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.pending_exception(),
        Some(("java/lang/NoSuchMethodError", "mul(II)I"))
    );
    bridge.call(exc_clr, &[JNI_ENV_ADDR], 100).unwrap();

    // Callback returning Err sets pending exception; calling again while pending fails closed.
    let boom_id = bridge
        .call(get_mid, &[JNI_ENV_ADDR, cls_calc, s_boom, s_sig_void], 100)
        .unwrap()
        .x0;
    assert_eq!(
        bridge
            .call(call_int, &[JNI_ENV_ADDR, 0x1111, boom_id], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.pending_exception(),
        Some(("java/lang/ArithmeticException", "divide by zero"))
    );
    assert!(
        bridge
            .call(call_int, &[JNI_ENV_ADDR, 0x1111, add_id, 1, 2], 100)
            .is_err()
    );
    bridge.call(exc_clr, &[JNI_ENV_ADDR], 100).unwrap();

    // 3. ThrowNew
    let exc_cls = bridge
        .call(find_cls, &[JNI_ENV_ADDR, s_err], 100)
        .unwrap()
        .x0;
    let throw_new = slot_fn(&bridge, JNI_SLOT_THROW_NEW);
    assert_eq!(
        bridge
            .call(throw_new, &[JNI_ENV_ADDR, exc_cls, s_msg], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.pending_exception(),
        Some(("java/lang/IllegalStateException", "bad state"))
    );
    bridge.call(exc_clr, &[JNI_ENV_ADDR], 100).unwrap();

    // 4. RegisterNatives (valid commit + atomic rejection on bad second entry)
    let reg_natives = slot_fn(&bridge, JNI_SLOT_REGISTER_NATIVES);
    let table_addr = data + 0x200;
    let entry_fn = bridge.lookup_symbol("base_fn").unwrap();
    bridge
        .memory_mut()
        .write_u64(table_addr, s_native_fn)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(table_addr + 8, s_sig_ii)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(table_addr + 16, entry_fn)
        .unwrap();
    assert_eq!(
        bridge
            .call(reg_natives, &[JNI_ENV_ADDR, cls_calc, table_addr, 1], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.lookup_registered_native("com/example/Calc", "nativeCompute", "(II)I"),
        Some(entry_fn)
    );

    // Bad second entry (unaligned fnPtr = 3) must reject entire batch without inserting entry 0.
    let bad_table = data + 0x300;
    bridge.memory_mut().write_u64(bad_table, s_add).unwrap();
    bridge
        .memory_mut()
        .write_u64(bad_table + 8, s_sig_ii)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(bad_table + 16, entry_fn)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(bad_table + 24, s_mul)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(bad_table + 32, s_sig_ii)
        .unwrap();
    bridge.memory_mut().write_u64(bad_table + 40, 3).unwrap();
    assert!(
        bridge
            .call(reg_natives, &[JNI_ENV_ADDR, cls_calc, bad_table, 2], 100)
            .is_err()
    );
    assert_eq!(bridge.registered_native_count(), 1);
}

#[test]
fn bionic_strnlen_strchr_strstr_abort_and_assert2_work() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    bridge.memory_mut().write(data, b"hello world\0").unwrap();
    bridge.memory_mut().write(data + 0x20, b"world\0").unwrap();
    bridge.memory_mut().write(data + 0x30, b"xyz\0").unwrap();
    bridge.memory_mut().write(data + 0x40, b"\0").unwrap();
    bridge.memory_mut().write(data + 0x50, b"main.c\0").unwrap();
    bridge.memory_mut().write(data + 0x60, b"init\0").unwrap();
    bridge.memory_mut().write(data + 0x70, b"x != 0\0").unwrap();

    // strnlen
    assert_eq!(bridge.call(imports["strnlen"], &[0, 0], 100).unwrap().x0, 0);
    assert_eq!(
        bridge.call(imports["strnlen"], &[data, 5], 100).unwrap().x0,
        5
    );
    assert_eq!(
        bridge
            .call(imports["strnlen"], &[data, 100], 100)
            .unwrap()
            .x0,
        11
    );
    assert!(bridge.call(imports["strnlen"], &[0, 4], 100).is_err());

    // strchr
    assert_eq!(
        bridge
            .call(imports["strchr"], &[data, u64::from(b'w')], 100)
            .unwrap()
            .x0,
        data + 6
    );
    assert_eq!(
        bridge
            .call(imports["strchr"], &[data, u64::from(b'z')], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.call(imports["strchr"], &[data, 0], 100).unwrap().x0,
        data + 11
    );

    // strstr
    assert_eq!(
        bridge
            .call(imports["strstr"], &[data, data + 0x20], 100)
            .unwrap()
            .x0,
        data + 6
    );
    assert_eq!(
        bridge
            .call(imports["strstr"], &[data, data + 0x30], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["strstr"], &[data, data + 0x40], 100)
            .unwrap()
            .x0,
        data
    );

    // abort & __assert2 fail closed cleanly (never host abort/UB).
    assert!(matches!(
        bridge.call(imports["abort"], &[], 100),
        Err(BridgeError::Aborted { .. })
    ));
    let err = bridge
        .call(
            imports["__assert2"],
            &[data + 0x50, 42, data + 0x60, data + 0x70],
            100,
        )
        .unwrap_err();
    match err {
        BridgeError::Aborted { msg } => {
            assert!(msg.contains("main.c:42"));
            assert!(msg.contains("init"));
            assert!(msg.contains("x != 0"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn pthread_cond_and_futex_sched_yield_enforce_single_thread_semantics() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let mtx = data;
    let cond = data + 0x20;
    let futex_word = data + 0x40;

    // pthread_cond lifecycle & honest EDEADLK on wait.
    assert_eq!(
        bridge
            .call(imports["pthread_cond_init"], &[cond, 0x1000], 100)
            .unwrap()
            .x0 as i32,
        ENOTSUP
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_init"], &[cond, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_init"], &[mtx, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_wait"], &[cond, mtx], 100)
            .unwrap()
            .x0 as i32,
        EPERM
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_lock"], &[mtx], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_wait"], &[cond, mtx], 100)
            .unwrap()
            .x0 as i32,
        EDEADLK
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_signal"], &[cond], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_broadcast"], &[cond], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_destroy"], &[cond], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_cond_signal"], &[cond], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );

    // SYS_SCHED_YIELD & SYS_FUTEX
    assert_eq!(bridge.syscall_dispatch(SYS_SCHED_YIELD, [0; 6]), 0);
    bridge.memory_mut().write_u32(futex_word, 5).unwrap();
    let wait_priv = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
    let wake_priv = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [futex_word, wait_priv, 9, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [futex_word, wait_priv, 5, 0, 0, 0]),
        -i64::from(EDEADLK)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [futex_word, wait_priv, 5, data + 0x80, 0, 0]),
        -i64::from(ETIMEDOUT)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [futex_word, wake_priv, 1, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [futex_word + 1, wait_priv, 5, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [0x9000_0000, wait_priv, 0, 0, 0, 0]),
        -i64::from(EFAULT)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FUTEX, [futex_word, 3, 0, 0, 0, 0]),
        -i64::from(ENOSYS)
    );
}

#[test]
fn sandboxed_vfs_openat_read_write_lseek_fstat_close_and_fail_closed() {
    let mut bridge = make_test_bridge();
    bridge
        .vfs_add_readonly_file("/assets/config.txt", b"mode=prod\n")
        .unwrap();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };
    let p_cfg = put_s(&mut bridge, 0x00, b"/assets/config.txt\0");
    let p_trav = put_s(&mut bridge, 0x20, b"/data/../etc/passwd\0");
    let p_etc = put_s(&mut bridge, 0x40, b"/etc/passwd\0");
    let p_miss = put_s(&mut bridge, 0x60, b"/assets/missing.txt\0");
    let p_out = put_s(&mut bridge, 0x80, b"/data/out.txt\0");
    let buf = data + 0x100;
    let stat_buf = data + 0x200;
    let cwd = AT_FDCWD as i64 as u64;

    // Negative controls: bad dirfd, traversal, host path, missing file, readonly write.
    assert_eq!(
        bridge.syscall_dispatch(SYS_OPENAT, [5, p_cfg, O_RDONLY, 0, 0, 0]),
        -i64::from(EBADF)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_trav, O_RDONLY, 0, 0, 0]),
        -i64::from(EACCES)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_etc, O_CREAT | O_WRONLY, 0, 0, 0]),
        -i64::from(EACCES)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_miss, O_RDONLY, 0, 0, 0]),
        -i64::from(ENOENT)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_cfg, O_WRONLY, 0, 0, 0]),
        -i64::from(EACCES)
    );

    // Open readonly asset, fstat, read, lseek, write-denied, close + double-close.
    let fd_ro = bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_cfg, O_RDONLY, 0, 0, 0]) as u64;
    assert!(fd_ro >= 3);
    assert_eq!(
        bridge.syscall_dispatch(SYS_FSTAT, [fd_ro, stat_buf, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.memory().read_u32(stat_buf + 16).unwrap(),
        S_IFREG | 0o444
    );
    assert_eq!(bridge.memory().read_u64(stat_buf + 48).unwrap(), 10);
    assert_eq!(bridge.memory().read_u32(stat_buf + 56).unwrap(), 4096);
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [fd_ro, buf, 4, 0, 0, 0]),
        4
    );
    let mut tmp = [0u8; 4];
    bridge.memory().read(buf, &mut tmp).unwrap();
    assert_eq!(&tmp, b"mode");
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [fd_ro, 1, SEEK_CUR, 0, 0, 0]),
        5
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [fd_ro, buf, 4, 0, 0, 0]),
        4
    );
    bridge.memory().read(buf, &mut tmp).unwrap();
    assert_eq!(&tmp, b"prod");
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [fd_ro, 0, SEEK_END, 0, 0, 0]),
        10
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [fd_ro, buf, 4, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [fd_ro, buf, 1, 0, 0, 0]),
        -i64::from(EBADF)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOSE, [fd_ro, 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOSE, [fd_ro, 0, 0, 0, 0, 0]),
        -i64::from(EBADF)
    );

    // Writable scratch file with O_CREAT | O_RDWR + seek overwrite + O_APPEND.
    let fd_rw = bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_out, O_CREAT | O_RDWR, 0, 0, 0]) as u64;
    bridge.memory_mut().write(buf, b"abc").unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [fd_rw, buf, 3, 0, 0, 0]),
        3
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [fd_rw, 1, SEEK_SET, 0, 0, 0]),
        1
    );
    bridge.memory_mut().write(buf, b"Z").unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [fd_rw, buf, 1, 0, 0, 0]),
        1
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOSE, [fd_rw, 0, 0, 0, 0, 0]),
        0
    );
    let fd_app =
        bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_out, O_WRONLY | O_APPEND, 0, 0, 0]) as u64;
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [fd_app, 0, SEEK_SET, 0, 0, 0]),
        0
    );
    bridge.memory_mut().write(buf, b"!").unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [fd_app, buf, 1, 0, 0, 0]),
        1
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_CLOSE, [fd_app, 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.vfs_read_file("/data/out.txt"),
        Some(b"aZc!".as_slice())
    );
    assert_eq!(bridge.vfs_open_fd_count(), 0);
}

#[test]
fn bionic_log_print_strtol_atoi_memchr_strdup_and_cxa_atexit_lifo() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // __android_log_print
    let s_tag = put_s(&mut bridge, 0x00, b"TEST\0");
    let s_fmt = put_s(&mut bridge, 0x10, b"s=%s d=%d u=%u x=%x p=%p %%\0");
    let s_val = put_s(&mut bridge, 0x40, b"ok\0");
    let log_len = bridge
        .call(
            imports["__android_log_print"],
            &[
                4,
                s_tag,
                s_fmt,
                s_val,
                (-7i32) as u32 as u64,
                9,
                0x2a,
                0x1000,
            ],
            100,
        )
        .unwrap()
        .x0;
    assert_eq!(bridge.logcat().len(), 1);
    assert_eq!(
        bridge.logcat()[0],
        (
            4,
            "TEST".to_owned(),
            "s=ok d=-7 u=9 x=2a p=0x1000 %".to_owned()
        )
    );
    assert_eq!(log_len as usize, bridge.logcat()[0].2.len());

    // strtol & atoi
    let s_hex = put_s(&mut bridge, 0x60, b"  0x2az\0");
    let s_dec = put_s(&mut bridge, 0x70, b"-123abc\0");
    let s_ovf = put_s(&mut bridge, 0x80, b"9999999999999999999999999\0");
    let endptr = data + 0x100;
    assert_eq!(
        bridge
            .call(imports["strtol"], &[s_hex, endptr, 0], 100)
            .unwrap()
            .x0,
        42
    );
    assert_eq!(bridge.memory().read_u64(endptr).unwrap(), s_hex + 6);
    assert_eq!(
        bridge.call(imports["atoi"], &[s_dec], 100).unwrap().x0 as i64,
        -123
    );
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["strtol"], &[s_ovf, 0, 10], 100)
            .unwrap()
            .x0 as i64,
        i64::MAX
    );
    assert_eq!(bridge.errno().unwrap(), ERANGE);
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["strtol"], &[s_dec, 0, 99], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);

    // memchr & strdup
    assert_eq!(
        bridge
            .call(imports["memchr"], &[s_val, u64::from(b'k'), 3], 100)
            .unwrap()
            .x0,
        s_val + 1
    );
    assert_eq!(
        bridge.call(imports["memchr"], &[0, 0, 0], 100).unwrap().x0,
        0
    );
    let dup = bridge.call(imports["strdup"], &[s_val], 100).unwrap().x0;
    assert_ne!(dup, 0);
    assert_eq!(bridge.live_alloc_count(), 1);
    let mut dup_bytes = [0u8; 3];
    bridge.memory().read(dup, &mut dup_bytes).unwrap();
    assert_eq!(&dup_bytes, b"ok\0");
    bridge.call(imports["free"], &[dup], 100).unwrap();
    assert_eq!(bridge.live_alloc_count(), 0);
    assert_eq!(bridge.live_alloc_bytes(), 0);

    // __cxa_atexit / __cxa_finalize LIFO per dso_handle.
    // Destructor appends (arg & 0xff) byte to [log_buf + *idx], then increments *idx.
    let idx_addr = data + 0x200;
    let log_buf = data + 0x210;
    let mut dtor_words = Vec::new();
    enc_mov_imm64(&mut dtor_words, 8, idx_addr);
    dtor_words.push(0xb940_0109); // LDR W9, [X8]
    enc_mov_imm64(&mut dtor_words, 10, log_buf);
    dtor_words.push(0x8b09_014a); // ADD X10, X10, X9
    dtor_words.push(0x3900_0140); // STRB W0, [X10]
    dtor_words.push(0x1100_0529); // ADD W9, W9, #1
    dtor_words.push(0xb900_0109); // STR W9, [X8]
    dtor_words.push(RET);
    let dtor_bytes: Vec<u8> = dtor_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, dtor_bytes.len(), Perms::READ_EXECUTE, &dtor_bytes)
        .unwrap();

    assert_eq!(
        bridge
            .call(imports["__cxa_atexit"], &[code, 1, 0xAA], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["__cxa_atexit"], &[code, 2, 0xBB], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["__cxa_atexit"], &[code, 3, 0xAA], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.atexit_count(), 3);
    assert_eq!(
        bridge
            .call(imports["__cxa_finalize"], &[0xAA], 1000)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.atexit_count(), 1);
    bridge.run_cxa_finalize(0, 1000).unwrap();
    assert_eq!(bridge.atexit_count(), 0);
    let mut seq = [0u8; 3];
    bridge.memory().read(log_buf, &mut seq).unwrap();
    assert_eq!(seq, [3, 1, 2]);
}

#[test]
fn wave3_end_to_end_multi_dso_jni_log_vfs_and_cxa_finalize() {
    let base = build_chain_dso("libbase.so", &[], "base_fn", 11, Some(1));
    let app = build_chain_dso("libapp.so", &["libbase.so"], "app_fn", 33, Some(2));
    let mut bridge = BionicJniBridge::link(&[("libapp.so", &app), ("libbase.so", &base)]).unwrap();
    assert_eq!(bridge.load_order(), vec!["libbase.so", "libapp.so"]);
    assert!(bridge.run_init_arrays(1000).unwrap() > 0);
    assert_eq!(
        bridge
            .memory()
            .read_u32(bridge.lookup_symbol("base_fn").unwrap() - 0x1000 + 0x2200)
            .unwrap(),
        1
    );

    bridge
        .vfs_add_readonly_file("/assets/in.txt", b"WAVE3")
        .unwrap();
    let cls = bridge.register_class("com/example/Native");
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    bridge
        .memory_mut()
        .write(data, b"/assets/in.txt\0")
        .unwrap();
    bridge
        .memory_mut()
        .write(data + 0x20, b"/data/result.txt\0")
        .unwrap();
    bridge.memory_mut().write(data + 0x40, b"NATIVE\0").unwrap();
    bridge.memory_mut().write(data + 0x60, b"got=%s\0").unwrap();
    bridge.memory_mut().write(data + 0x80, b"run\0").unwrap();
    bridge.memory_mut().write(data + 0x90, b"()V\0").unwrap();
    // JNINativeMethod table at data + 0x100
    let app_fn = bridge.lookup_symbol("app_fn").unwrap();
    bridge
        .memory_mut()
        .write_u64(data + 0x100, data + 0x80)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(data + 0x108, data + 0x90)
        .unwrap();
    bridge.memory_mut().write_u64(data + 0x110, app_fn).unwrap();

    // Guest destructor marks [data + 0x300] = 0x77.
    let dtor_va = code + 0x200;
    let mut dtor = Vec::new();
    enc_mov_imm64(&mut dtor, 8, data + 0x300);
    enc_mov_imm64(&mut dtor, 9, 0x77);
    dtor.push(0xb900_0109);
    dtor.push(RET);
    let dtor_b: Vec<u8> = dtor.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(dtor_va, dtor_b.len(), Perms::READ_EXECUTE, &dtor_b)
        .unwrap();

    // Guest JNI_OnLoad-style function:
    //  1) RegisterNatives("com/example/Native", [{run, ()V, app_fn}], 1)
    //  2) openat("/assets/in.txt", O_RDONLY) -> read 5 bytes -> close
    //  3) __android_log_print(4, "NATIVE", "got=%s", buf)
    //  4) openat("/data/result.txt", O_CREAT|O_WRONLY) -> write 5 bytes -> close
    //  5) __cxa_atexit(dtor_va, 0, 0)
    let buf = data + 0x200;
    let cwd = AT_FDCWD as i64 as u64;
    let mut c = vec![
        enc_stp_x(0b011, false, -4, 30, 31, 29),
        enc_stp_x(0b010, false, 2, 20, 31, 19),
    ];
    // RegisterNatives
    enc_mov_imm64(&mut c, 0, JNI_ENV_ADDR);
    enc_mov_imm64(&mut c, 1, cls);
    enc_mov_imm64(&mut c, 2, data + 0x100);
    enc_mov_imm64(&mut c, 3, 1);
    let jni_tbl = bridge.memory().read_u64(JNI_ENV_ADDR).unwrap();
    let reg_fn = bridge
        .memory()
        .read_u64(jni_tbl + (JNI_SLOT_REGISTER_NATIVES as u64) * 8)
        .unwrap();
    enc_mov_imm64(&mut c, 9, reg_fn);
    c.push(enc_blr(9));
    // openat("/assets/in.txt", O_RDONLY)
    enc_mov_imm64(&mut c, 8, SYS_OPENAT);
    enc_mov_imm64(&mut c, 0, cwd);
    enc_mov_imm64(&mut c, 1, data);
    enc_mov_imm64(&mut c, 2, O_RDONLY);
    enc_mov_imm64(&mut c, 9, imports["__a64_svc"]);
    c.push(enc_blr(9));
    c.push(0xaa00_03f3); // MOV X19, X0 (fd_in)
    // read(fd_in, buf, 5)
    enc_mov_imm64(&mut c, 8, SYS_READ);
    c.push(0xaa13_03e0); // MOV X0, X19
    enc_mov_imm64(&mut c, 1, buf);
    enc_mov_imm64(&mut c, 2, 5);
    enc_mov_imm64(&mut c, 9, imports["__a64_svc"]);
    c.push(enc_blr(9));
    // close(fd_in)
    enc_mov_imm64(&mut c, 8, SYS_CLOSE);
    c.push(0xaa13_03e0);
    enc_mov_imm64(&mut c, 9, imports["__a64_svc"]);
    c.push(enc_blr(9));
    // __android_log_print(4, "NATIVE", "got=%s", buf)
    enc_mov_imm64(&mut c, 0, 4);
    enc_mov_imm64(&mut c, 1, data + 0x40);
    enc_mov_imm64(&mut c, 2, data + 0x60);
    enc_mov_imm64(&mut c, 3, buf);
    enc_mov_imm64(&mut c, 9, imports["__android_log_print"]);
    c.push(enc_blr(9));
    // openat("/data/result.txt", O_CREAT|O_WRONLY)
    enc_mov_imm64(&mut c, 8, SYS_OPENAT);
    enc_mov_imm64(&mut c, 0, cwd);
    enc_mov_imm64(&mut c, 1, data + 0x20);
    enc_mov_imm64(&mut c, 2, O_CREAT | O_WRONLY);
    enc_mov_imm64(&mut c, 9, imports["__a64_svc"]);
    c.push(enc_blr(9));
    c.push(0xaa00_03f4); // MOV X20, X0 (fd_out)
    // write(fd_out, buf, 5)
    enc_mov_imm64(&mut c, 8, SYS_WRITE);
    c.push(0xaa14_03e0);
    enc_mov_imm64(&mut c, 1, buf);
    enc_mov_imm64(&mut c, 2, 5);
    enc_mov_imm64(&mut c, 9, imports["__a64_svc"]);
    c.push(enc_blr(9));
    // close(fd_out)
    enc_mov_imm64(&mut c, 8, SYS_CLOSE);
    c.push(0xaa14_03e0);
    enc_mov_imm64(&mut c, 9, imports["__a64_svc"]);
    c.push(enc_blr(9));
    // __cxa_atexit(dtor_va, 0, 0)
    enc_mov_imm64(&mut c, 0, dtor_va);
    enc_mov_imm64(&mut c, 1, 0);
    enc_mov_imm64(&mut c, 2, 0);
    enc_mov_imm64(&mut c, 9, imports["__cxa_atexit"]);
    c.push(enc_blr(9));
    // return 0
    enc_mov_imm64(&mut c, 0, 0);
    c.push(enc_stp_x(0b010, true, 2, 20, 31, 19));
    c.push(enc_stp_x(0b001, true, 4, 30, 31, 29));
    c.push(RET);

    let cb: Vec<u8> = c.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, cb.len(), Perms::READ_EXECUTE, &cb)
        .unwrap();

    let out = bridge.call(code, &[], 5000).unwrap();
    assert_eq!(out.x0, 0);
    assert_eq!(
        bridge.lookup_registered_native("com/example/Native", "run", "()V"),
        Some(app_fn)
    );
    assert_eq!(
        bridge.logcat(),
        &[(4, "NATIVE".to_owned(), "got=WAVE3".to_owned())]
    );
    assert_eq!(
        bridge.vfs_read_file("/data/result.txt"),
        Some(b"WAVE3".as_slice())
    );
    assert_eq!(bridge.vfs_open_fd_count(), 0);
    bridge.run_cxa_finalize(0, 1000).unwrap();
    assert_eq!(bridge.memory().read_u32(data + 0x300).unwrap(), 0x77);
    assert_eq!(bridge.live_alloc_count(), 0);
    assert_eq!(bridge.live_alloc_bytes(), 0);
}

#[test]
fn pthread_create_join_detach_self_equal_and_limits() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // Thread function: return arg * 3 + 7
    let mut words = Vec::new();
    enc_mov_imm64(&mut words, 9, 3);
    words.push(0x9b09_7c00); // MUL X0, X0, X9
    words.push(0x9100_1c00); // ADD X0, X0, #7
    words.push(RET);
    let tb: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, tb.len(), Perms::READ_EXECUTE, &tb)
        .unwrap();

    let self_tid = bridge.call(imports["pthread_self"], &[], 100).unwrap().x0;
    assert_eq!(self_tid, bridge.tid());
    assert_ne!(
        bridge
            .call(imports["pthread_equal"], &[self_tid, self_tid], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_equal"], &[self_tid, self_tid + 1], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_join"], &[self_tid, 0], 100)
            .unwrap()
            .x0 as i32,
        EDEADLK
    );
    assert_eq!(
        bridge
            .call(imports["pthread_join"], &[99999, 0], 100)
            .unwrap()
            .x0 as i32,
        ESRCH
    );

    // Non-null attr fails closed with ENOTSUP.
    assert_eq!(
        bridge
            .call(imports["pthread_create"], &[data, 0x1000, code, 1], 100)
            .unwrap()
            .x0 as i32,
        ENOTSUP
    );

    // Create + join propagates return value cleanly and leaves 0 live heap allocations.
    let tid_ptr = data;
    let ret_ptr = data + 8;
    assert_eq!(
        bridge
            .call(imports["pthread_create"], &[tid_ptr, 0, code, 10], 1000)
            .unwrap()
            .x0,
        0
    );
    let tid = bridge.memory().read_u64(tid_ptr).unwrap();
    assert_eq!(bridge.active_thread_count(), 1);
    assert_eq!(
        bridge
            .call(imports["pthread_join"], &[tid, ret_ptr], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.memory().read_u64(ret_ptr).unwrap(), 37);
    assert_eq!(bridge.active_thread_count(), 0);
    assert_eq!(bridge.live_alloc_count(), 0);
    // Double-join fails closed with EINVAL.
    assert_eq!(
        bridge
            .call(imports["pthread_join"], &[tid, 0], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );

    // Detach prevents subsequent join.
    assert_eq!(
        bridge
            .call(imports["pthread_create"], &[tid_ptr, 0, code, 2], 1000)
            .unwrap()
            .x0,
        0
    );
    let dtid = bridge.memory().read_u64(tid_ptr).unwrap();
    assert_eq!(
        bridge
            .call(imports["pthread_detach"], &[dtid], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_join"], &[dtid, 0], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );

    // Cap at MAX_THREADS (8) active unjoined threads, then join to free slots.
    let mut tids = Vec::new();
    for i in 0..8u64 {
        assert_eq!(
            bridge
                .call(imports["pthread_create"], &[tid_ptr, 0, code, i], 1000)
                .unwrap()
                .x0,
            0
        );
        tids.push(bridge.memory().read_u64(tid_ptr).unwrap());
    }
    assert_eq!(
        bridge
            .call(imports["pthread_create"], &[tid_ptr, 0, code, 9], 1000)
            .unwrap()
            .x0 as i32,
        EAGAIN
    );
    for (i, t) in tids.into_iter().enumerate() {
        assert_eq!(
            bridge
                .call(imports["pthread_join"], &[t, ret_ptr], 100)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(
            bridge.memory().read_u64(ret_ptr).unwrap(),
            (i as u64) * 3 + 7
        );
    }
    assert_eq!(bridge.active_thread_count(), 0);
    assert_eq!(bridge.live_alloc_count(), 0);
}

#[test]
fn libm_snprintf_and_qsort_hooks_work_end_to_end() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // libm IEEE-754 f64 bit-pattern ABI
    let f = |b: &mut BionicJniBridge, name: &str, args: &[f64]| -> f64 {
        let raw: Vec<u64> = args.iter().map(|v| v.to_bits()).collect();
        f64::from_bits(b.call(imports[name], &raw, 100).unwrap().x0)
    };
    assert_eq!(f(&mut bridge, "sqrt", &[9.0]), 3.0);
    assert!(f(&mut bridge, "sqrt", &[-1.0]).is_nan());
    assert_eq!(f(&mut bridge, "floor", &[2.9]), 2.0);
    assert_eq!(f(&mut bridge, "ceil", &[2.1]), 3.0);
    assert_eq!(f(&mut bridge, "fabs", &[-3.5]), 3.5);
    assert_eq!(f(&mut bridge, "sin", &[0.0]), 0.0);
    assert_eq!(f(&mut bridge, "cos", &[0.0]), 1.0);
    assert_eq!(f(&mut bridge, "pow", &[2.0, 10.0]), 1024.0);
    assert_eq!(f(&mut bridge, "exp", &[0.0]), 1.0);
    assert_eq!(f(&mut bridge, "log", &[1.0]), 0.0);

    // snprintf (normal, truncated, and NULL/0 length probe)
    bridge.memory_mut().write(data, b"n=%d s=%s\0").unwrap();
    bridge.memory_mut().write(data + 0x20, b"world\0").unwrap();
    let out_buf = data + 0x40;
    let full_len = bridge
        .call(imports["snprintf"], &[0, 0, data, 7, data + 0x20], 100)
        .unwrap()
        .x0;
    assert_eq!(full_len, 11); // "n=7 s=world"
    assert_eq!(
        bridge
            .call(
                imports["snprintf"],
                &[out_buf, 6, data, 7, data + 0x20],
                100
            )
            .unwrap()
            .x0,
        11
    );
    let mut trunc = [0u8; 6];
    bridge.memory().read(out_buf, &mut trunc).unwrap();
    assert_eq!(&trunc, b"n=7 s\0");
    assert_eq!(
        bridge
            .call(
                imports["snprintf"],
                &[out_buf, 32, data, 7, data + 0x20],
                100,
            )
            .unwrap()
            .x0,
        11
    );
    let mut full = [0u8; 12];
    bridge.memory().read(out_buf, &mut full).unwrap();
    assert_eq!(&full, b"n=7 s=world\0");

    // qsort with real guest AArch64 i32 comparator: LDR W8,[X0]; LDR W9,[X1]; SUB W0,W8,W9; RET
    let cmp_words: [u32; 4] = [0xb940_0008, 0xb940_0029, 0x4b09_0100, RET];
    let cmp_bytes: Vec<u8> = cmp_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, cmp_bytes.len(), Perms::READ_EXECUTE, &cmp_bytes)
        .unwrap();
    let arr_addr = data + 0x100;
    let initial: [i32; 6] = [42, -5, 19, 0, 7, 19];
    for (i, &v) in initial.iter().enumerate() {
        bridge
            .memory_mut()
            .write_u32(arr_addr + (i as u64) * 4, v as u32)
            .unwrap();
    }
    assert_eq!(
        bridge
            .call(imports["qsort"], &[arr_addr, 6, 4, code], 5000)
            .unwrap()
            .x0,
        0
    );
    let sorted: Vec<i32> = (0..6u64)
        .map(|i| bridge.memory().read_u32(arr_addr + i * 4).unwrap() as i32)
        .collect();
    assert_eq!(sorted, vec![-5, 0, 7, 19, 19, 42]);
    // Oversize qsort fails closed.
    assert!(
        bridge
            .call(imports["qsort"], &[arr_addr, 10_000, 4, code], 100)
            .is_err()
    );
}

#[test]
fn syscalls_uname_nanosleep_and_getrandom_fail_closed() {
    let mut bridge = make_test_bridge();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // SYS_UNAME
    assert_eq!(
        bridge.syscall_dispatch(SYS_UNAME, [0; 6]),
        -i64::from(EFAULT)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_UNAME, [data, 0, 0, 0, 0, 0]), 0);
    let read_field = |b: &BionicJniBridge, idx: usize| -> String {
        let mut raw = [0u8; 65];
        b.memory().read(data + (idx as u64) * 65, &mut raw).unwrap();
        let end = raw.iter().position(|&c| c == 0).unwrap();
        String::from_utf8(raw[..end].to_vec()).unwrap()
    };
    assert_eq!(read_field(&bridge, 0), "Linux");
    assert_eq!(read_field(&bridge, 1), "a64_runtime");
    assert_eq!(read_field(&bridge, 4), "aarch64");
    assert_eq!(read_field(&bridge, 5), "(none)");

    // SYS_NANOSLEEP
    let req = data + 0x200;
    let rem = data + 0x210;
    bridge.memory_mut().write_u64(req, 0).unwrap();
    bridge.memory_mut().write_u64(req + 8, 5_000_000).unwrap();
    bridge.memory_mut().write_u64(rem, 99).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_NANOSLEEP, [req, rem, 0, 0, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(rem).unwrap(), 0);
    // Negative tv_sec or invalid tv_nsec -> -EINVAL.
    bridge.memory_mut().write_u64(req, (-1i64) as u64).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_NANOSLEEP, [req, 0, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    bridge.memory_mut().write_u64(req, 0).unwrap();
    bridge
        .memory_mut()
        .write_u64(req + 8, 1_000_000_000)
        .unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_NANOSLEEP, [req, 0, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );

    // SYS_GETRANDOM fails closed when unseeded, deterministic when seeded.
    let rbuf = data + 0x300;
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETRANDOM, [rbuf, 16, 0, 0, 0, 0]),
        -i64::from(ENOSYS)
    );
    bridge.seed_test_rng(0x1234_5678);
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETRANDOM, [rbuf, 16, 0, 0, 0, 0]),
        16
    );
    let mut r1 = [0u8; 16];
    bridge.memory().read(rbuf, &mut r1).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETRANDOM, [rbuf, 16, 0x8000, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    let mut bridge2 = make_test_bridge();
    bridge2
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    bridge2.seed_test_rng(0x1234_5678);
    assert_eq!(
        bridge2.syscall_dispatch(SYS_GETRANDOM, [rbuf, 16, 0, 0, 0, 0]),
        16
    );
    let mut r2 = [0u8; 16];
    bridge2.memory().read(rbuf, &mut r2).unwrap();
    assert_eq!(r1, r2);
}

#[test]
fn sysconf_getauxval_gettimeofday_madvise_prctl_and_getrusage() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // sysconf
    assert_eq!(
        bridge
            .call(imports["sysconf"], &[_SC_PAGESIZE], 100)
            .unwrap()
            .x0,
        4096
    );
    assert_eq!(
        bridge
            .call(imports["sysconf"], &[_SC_CLK_TCK], 100)
            .unwrap()
            .x0,
        100
    );
    assert_eq!(
        bridge
            .call(imports["sysconf"], &[_SC_NPROCESSORS_ONLN], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["sysconf"], &[_SC_OPEN_MAX], 100)
            .unwrap()
            .x0,
        64
    );
    assert!(
        bridge
            .call(imports["sysconf"], &[_SC_PHYS_PAGES], 100)
            .unwrap()
            .x0
            > 0
    );
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge.call(imports["sysconf"], &[9999], 100).unwrap().x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);

    // getauxval
    assert_eq!(
        bridge
            .call(imports["getauxval"], &[AT_PAGESZ], 100)
            .unwrap()
            .x0,
        4096
    );
    assert_eq!(
        bridge
            .call(imports["getauxval"], &[AT_HWCAP], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["getauxval"], &[AT_HWCAP2], 100)
            .unwrap()
            .x0,
        0
    );
    let rand_ptr = bridge
        .call(imports["getauxval"], &[AT_RANDOM], 100)
        .unwrap()
        .x0;
    assert_eq!(rand_ptr, AT_RANDOM_ADDR);
    let mut r16 = [0u8; 16];
    bridge.memory().read(rand_ptr, &mut r16).unwrap();
    assert_ne!(r16, [0u8; 16]);
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge.call(imports["getauxval"], &[9999], 100).unwrap().x0,
        0
    );
    assert_eq!(bridge.errno().unwrap(), ENOENT);

    // gettimeofday (C trap + syscall)
    let tv = data;
    let tz = data + 0x10;
    bridge.memory_mut().write_u64(tz, 0xdead).unwrap();
    assert_eq!(
        bridge
            .call(imports["gettimeofday"], &[tv, tz], 100)
            .unwrap()
            .x0,
        0
    );
    assert!(bridge.memory().read_u64(tv).unwrap() > 1_600_000_000);
    assert!(bridge.memory().read_u64(tv + 8).unwrap() < 1_000_000);
    assert_eq!(bridge.memory().read_u64(tz).unwrap(), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETTIMEOFDAY, [tv, tz, 0, 0, 0, 0]),
        0
    );

    // madvise (C trap + syscall)
    assert_eq!(
        bridge
            .call(imports["madvise"], &[data, 4096, MADV_DONTNEED], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_MADVISE, [data, 4096, MADV_DONTNEED, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_MADVISE, [data + 1, 4096, MADV_DONTNEED, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["madvise"], &[data, 4096, 999], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);

    // prctl PR_SET_NAME / PR_GET_NAME + fail-closed unknown op
    let name_in = data + 0x100;
    let name_out = data + 0x120;
    bridge
        .memory_mut()
        .write(name_in, b"render-thread-12345\0")
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["prctl"], &[PR_SET_NAME, name_in, 0, 0, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.thread_name(), "render-thread-1"); // truncated to 15 bytes
    assert_eq!(
        bridge
            .call(imports["prctl"], &[PR_GET_NAME, name_out, 0, 0, 0], 100)
            .unwrap()
            .x0,
        0
    );
    let mut got_name = [0u8; 16];
    bridge.memory().read(name_out, &mut got_name).unwrap();
    assert_eq!(&got_name, b"render-thread-1\0");
    assert_eq!(
        bridge.syscall_dispatch(SYS_PRCTL, [99, 0, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );

    // SYS_GETRUSAGE
    let ru = data + 0x200;
    bridge.memory_mut().write(ru, &[0xaa; 144]).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETRUSAGE, [RUSAGE_SELF as u32 as u64, ru, 0, 0, 0, 0]),
        0
    );
    let mut ru_got = [0xff; 144];
    bridge.memory().read(ru, &mut ru_got).unwrap();
    assert_eq!(ru_got, [0u8; 144]);
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETRUSAGE, [99, ru, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETRUSAGE, [0, 0, 0, 0, 0, 0]),
        -i64::from(EFAULT)
    );
}

#[test]
fn pthread_rwlock_and_dl_iterate_phdr_end_to_end() {
    let base = build_chain_dso("libbase.so", &[], "base_fn", 11, None);
    let app = build_chain_dso("libapp.so", &["libbase.so"], "app_fn", 33, None);
    let mut bridge = BionicJniBridge::link(&[("libapp.so", &app), ("libbase.so", &base)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();

    // pthread_rwlock lifecycle & single-thread fail-closed checks
    let rwl = data;
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_init"], &[rwl, 0x1000], 100)
            .unwrap()
            .x0 as i32,
        ENOTSUP
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_init"], &[rwl, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_rdlock"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_rdlock"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_wrlock"], &[rwl], 100)
            .unwrap()
            .x0 as i32,
        EDEADLK
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_destroy"], &[rwl], 100)
            .unwrap()
            .x0 as i32,
        EBUSY
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_unlock"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_unlock"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_wrlock"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_rdlock"], &[rwl], 100)
            .unwrap()
            .x0 as i32,
        EDEADLK
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_unlock"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_unlock"], &[rwl], 100)
            .unwrap()
            .x0 as i32,
        EPERM
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_destroy"], &[rwl], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_rwlock_rdlock"], &[rwl], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );

    // dl_iterate_phdr: cb(info, size, count_ptr) increments *count_ptr and returns 0
    //   LDR W9, [X2]; ADD W9, W9, #1; STR W9, [X2]; MOVZ X0, #0; RET
    let cb_all: [u32; 5] = [0xb940_0049, 0x1100_0529, 0xb900_0049, 0xd280_0000, RET];
    // cb_stop: increments *count_ptr and returns 77 (early stop after 1st DSO)
    let cb_stop: [u32; 5] = [0xb940_0049, 0x1100_0529, 0xb900_0049, 0xd280_09a0, RET];
    let mut code_bytes = Vec::new();
    for w in cb_all {
        code_bytes.extend_from_slice(&w.to_le_bytes());
    }
    let cb_stop_va = code + code_bytes.len() as u64;
    for w in cb_stop {
        code_bytes.extend_from_slice(&w.to_le_bytes());
    }
    bridge
        .memory_mut()
        .map(code, code_bytes.len(), Perms::READ_EXECUTE, &code_bytes)
        .unwrap();

    let count_ptr = data + 0x100;
    bridge.memory_mut().write_u32(count_ptr, 0).unwrap();
    assert_eq!(
        bridge
            .call(imports["dl_iterate_phdr"], &[code, count_ptr], 1000)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.memory().read_u32(count_ptr).unwrap(), 2);

    bridge.memory_mut().write_u32(count_ptr, 0).unwrap();
    assert_eq!(
        bridge
            .call(imports["dl_iterate_phdr"], &[cb_stop_va, count_ptr], 1000)
            .unwrap()
            .x0,
        77
    );
    assert_eq!(bridge.memory().read_u32(count_ptr).unwrap(), 1);
}

#[test]
fn ipc_pipe2_and_eventfd2_syscalls_and_fail_closed() {
    let mut bridge = make_test_bridge();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 8192, Perms::READ_WRITE, &[])
        .unwrap();
    let fds_ptr = data;
    let stat_buf = data + 0x10;
    let buf = data + 0x100;

    // pipe2 invalid flag
    assert_eq!(
        bridge.syscall_dispatch(SYS_PIPE2, [fds_ptr, 0x4000, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    // pipe2 O_NONBLOCK
    assert_eq!(
        bridge.syscall_dispatch(SYS_PIPE2, [fds_ptr, O_NONBLOCK, 0, 0, 0, 0]),
        0
    );
    let rfd = bridge.memory().read_u32(fds_ptr).unwrap() as u64;
    let wfd = bridge.memory().read_u32(fds_ptr + 4).unwrap() as u64;
    assert!(rfd >= 3 && wfd >= 3 && rfd != wfd);
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [rfd, 0, SEEK_SET, 0, 0, 0]),
        -i64::from(ESPIPE)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FSTAT, [rfd, stat_buf, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.memory().read_u32(stat_buf + 16).unwrap(),
        S_IFIFO | 0o600
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd, buf, 8, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    bridge.memory_mut().write(buf, b"mojo!").unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [wfd, buf, 5, 0, 0, 0]),
        5
    );
    let mut got = [0u8; 5];
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd, buf + 0x10, 5, 0, 0, 0]),
        5
    );
    bridge.memory().read(buf + 0x10, &mut got).unwrap();
    assert_eq!(&got, b"mojo!");
    // Fill 4096-byte ring buffer -> next nonblocking write returns -EAGAIN.
    let full = data + 0x1000;
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [wfd, full, 4096, 0, 0, 0]),
        4096
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [wfd, buf, 1, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd, full, 4096, 0, 0, 0]),
        4096
    );
    // Close writer -> EOF (0).
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [wfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [rfd, buf, 4, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [rfd, 0, 0, 0, 0, 0]), 0);

    // Blocking pipe: empty read -> -EDEADLK, closed reader write -> -EPIPE.
    assert_eq!(
        bridge.syscall_dispatch(SYS_PIPE2, [fds_ptr, 0, 0, 0, 0, 0]),
        0
    );
    let rfd2 = bridge.memory().read_u32(fds_ptr).unwrap() as u64;
    let wfd2 = bridge.memory().read_u32(fds_ptr + 4).unwrap() as u64;
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd2, buf, 4, 0, 0, 0]),
        -i64::from(EDEADLK)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [rfd2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [wfd2, buf, 1, 0, 0, 0]),
        -i64::from(EPIPE)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [wfd2, 0, 0, 0, 0, 0]), 0);

    // eventfd2 normal + EFD_NONBLOCK
    assert_eq!(
        bridge.syscall_dispatch(SYS_EVENTFD2, [u64::MAX, 0, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    let ev = bridge.syscall_dispatch(SYS_EVENTFD2, [2, EFD_NONBLOCK, 0, 0, 0, 0]) as u64;
    assert!(ev >= 3);
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [ev, 0, SEEK_SET, 0, 0, 0]),
        -i64::from(ESPIPE)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [ev, buf, 4, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [ev, buf, 8, 0, 0, 0]), 8);
    assert_eq!(bridge.memory().read_u64(buf).unwrap(), 2);
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [ev, buf, 8, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    bridge.memory_mut().write_u64(buf, 5).unwrap();
    assert_eq!(bridge.syscall_dispatch(SYS_WRITE, [ev, buf, 8, 0, 0, 0]), 8);
    bridge.memory_mut().write_u64(buf, 3).unwrap();
    assert_eq!(bridge.syscall_dispatch(SYS_WRITE, [ev, buf, 8, 0, 0, 0]), 8);
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [ev, buf, 8, 0, 0, 0]), 8);
    assert_eq!(bridge.memory().read_u64(buf).unwrap(), 8);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [ev, 0, 0, 0, 0, 0]), 0);

    // eventfd2 EFD_SEMAPHORE | EFD_NONBLOCK
    let evs =
        bridge.syscall_dispatch(SYS_EVENTFD2, [2, EFD_SEMAPHORE | EFD_NONBLOCK, 0, 0, 0, 0]) as u64;
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [evs, buf, 8, 0, 0, 0]), 8);
    assert_eq!(bridge.memory().read_u64(buf).unwrap(), 1);
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [evs, buf, 8, 0, 0, 0]), 8);
    assert_eq!(bridge.memory().read_u64(buf).unwrap(), 1);
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [evs, buf, 8, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [evs, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.vfs_open_fd_count(), 0);
}

#[test]
fn wave6_strtoul_strtod_time_gmtime_r_key_delete_and_semaphores() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };
    let endptr = data + 0x100;

    // strtoul / strtoull / strtoll
    let s_max = put_s(&mut bridge, 0x00, b"0xffffffffffffffffz\0");
    let s_neg1 = put_s(&mut bridge, 0x20, b"-1\0");
    let s_ovf = put_s(&mut bridge, 0x30, b"99999999999999999999999\0");
    let s_sll = put_s(&mut bridge, 0x50, b"-999999999999\0");
    assert_eq!(
        bridge
            .call(imports["strtoul"], &[s_max, endptr, 0], 100)
            .unwrap()
            .x0,
        u64::MAX
    );
    assert_eq!(bridge.memory().read_u64(endptr).unwrap(), s_max + 18);
    assert_eq!(
        bridge
            .call(imports["strtoull"], &[s_neg1, 0, 10], 100)
            .unwrap()
            .x0,
        u64::MAX
    );
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["strtoul"], &[s_ovf, 0, 10], 100)
            .unwrap()
            .x0,
        u64::MAX
    );
    assert_eq!(bridge.errno().unwrap(), ERANGE);
    assert_eq!(
        bridge
            .call(imports["strtoll"], &[s_sll, 0, 10], 100)
            .unwrap()
            .x0 as i64,
        -999_999_999_999
    );

    // strtod
    let s_flt = put_s(&mut bridge, 0x70, b"  -3.25e2x\0");
    let s_inf = put_s(&mut bridge, 0x80, b"inf\0");
    let s_nan = put_s(&mut bridge, 0x90, b"NaN\0");
    let d1 = f64::from_bits(
        bridge
            .call(imports["strtod"], &[s_flt, endptr], 100)
            .unwrap()
            .x0,
    );
    assert_eq!(d1, -325.0);
    assert_eq!(bridge.memory().read_u64(endptr).unwrap(), s_flt + 9);
    assert!(
        f64::from_bits(bridge.call(imports["strtod"], &[s_inf, 0], 100).unwrap().x0).is_infinite()
    );
    assert!(f64::from_bits(bridge.call(imports["strtod"], &[s_nan, 0], 100).unwrap().x0).is_nan());

    // time & gmtime_r
    let tloc = data + 0x110;
    let now = bridge.call(imports["time"], &[tloc], 100).unwrap().x0 as i64;
    assert!(now > 1_600_000_000);
    assert_eq!(bridge.memory().read_u64(tloc).unwrap() as i64, now);
    let tm_buf = data + 0x120;
    // Leap day 2024-02-29 12:34:56 UTC (Thursday, yday=59)
    bridge.memory_mut().write_u64(tloc, 1_709_210_096).unwrap();
    assert_eq!(
        bridge
            .call(imports["gmtime_r"], &[tloc, tm_buf], 100)
            .unwrap()
            .x0,
        tm_buf
    );
    let tm_i32 = |b: &BionicJniBridge, off: u64| b.memory().read_u32(tm_buf + off).unwrap() as i32;
    assert_eq!(tm_i32(&bridge, 0), 56);
    assert_eq!(tm_i32(&bridge, 4), 34);
    assert_eq!(tm_i32(&bridge, 8), 12);
    assert_eq!(tm_i32(&bridge, 12), 29);
    assert_eq!(tm_i32(&bridge, 16), 1);
    assert_eq!(tm_i32(&bridge, 20), 124);
    assert_eq!(tm_i32(&bridge, 24), 4);
    assert_eq!(tm_i32(&bridge, 28), 59);
    // Pre-epoch -86400 -> 1969-12-31
    bridge
        .memory_mut()
        .write_u64(tloc, (-86_400i64) as u64)
        .unwrap();
    bridge
        .call(imports["gmtime_r"], &[tloc, tm_buf], 100)
        .unwrap();
    assert_eq!(tm_i32(&bridge, 12), 31);
    assert_eq!(tm_i32(&bridge, 16), 11);
    assert_eq!(tm_i32(&bridge, 20), 69);

    // pthread_key_delete
    let key_ptr = data + 0x180;
    bridge
        .call(imports["pthread_key_create"], &[key_ptr, 0], 100)
        .unwrap();
    let key = bridge.memory().read_u32(key_ptr).unwrap() as u64;
    bridge
        .call(imports["pthread_setspecific"], &[key, 0x55], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["pthread_key_delete"], &[key], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_key_delete"], &[key], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );
    assert_eq!(
        bridge
            .call(imports["pthread_setspecific"], &[key, 1], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );

    // sem_{init,wait,trywait,post,getvalue,destroy}
    let sem = data + 0x200;
    let sval = data + 0x210;
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["sem_init"], &[sem, 1, 1], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), ENOTSUP);
    assert_eq!(
        bridge
            .call(imports["sem_init"], &[sem, 0, 1], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["sem_getvalue"], &[sem, sval], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.memory().read_u32(sval).unwrap(), 1);
    assert_eq!(bridge.call(imports["sem_wait"], &[sem], 100).unwrap().x0, 0);
    assert_eq!(
        bridge.call(imports["sem_trywait"], &[sem], 100).unwrap().x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EAGAIN);
    assert_eq!(
        bridge.call(imports["sem_wait"], &[sem], 100).unwrap().x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EDEADLK);
    assert_eq!(bridge.call(imports["sem_post"], &[sem], 100).unwrap().x0, 0);
    bridge
        .call(imports["sem_getvalue"], &[sem, sval], 100)
        .unwrap();
    assert_eq!(bridge.memory().read_u32(sval).unwrap(), 1);
    assert_eq!(
        bridge.call(imports["sem_destroy"], &[sem], 100).unwrap().x0,
        0
    );
    assert_eq!(
        bridge.call(imports["sem_wait"], &[sem], 100).unwrap().x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);
}

#[test]
fn epoll_readiness_loop_with_pipe2_and_eventfd2() {
    let mut bridge = make_test_bridge();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let fds_ptr = data;
    let ev_in = data + 0x20;
    let ev_out = data + 0x100;
    let buf = data + 0x200;

    let write_ev = |b: &mut BionicJniBridge, events: u32, user: u64| {
        let mut raw = [0u8; 16];
        raw[0..4].copy_from_slice(&events.to_le_bytes());
        raw[8..16].copy_from_slice(&user.to_le_bytes());
        b.memory_mut().write(ev_in, &raw).unwrap();
    };
    let read_ev = |b: &BionicJniBridge, idx: usize| -> (u32, u64) {
        let mut raw = [0u8; 16];
        b.memory()
            .read(ev_out + (idx as u64) * 16, &mut raw)
            .unwrap();
        (
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        )
    };

    let epfd = bridge.syscall_dispatch(SYS_EPOLL_CREATE1, [EPOLL_CLOEXEC, 0, 0, 0, 0, 0]) as u64;
    assert!(epfd >= 3);
    assert_eq!(
        bridge.syscall_dispatch(SYS_PIPE2, [fds_ptr, O_NONBLOCK, 0, 0, 0, 0]),
        0
    );
    let rfd = bridge.memory().read_u32(fds_ptr).unwrap() as u64;
    let wfd = bridge.memory().read_u32(fds_ptr + 4).unwrap() as u64;
    let evfd = bridge.syscall_dispatch(SYS_EVENTFD2, [0, EFD_NONBLOCK, 0, 0, 0, 0]) as u64;

    // Register pipe reader and eventfd
    write_ev(&mut bridge, EPOLLIN, 0x1111);
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, rfd, ev_in, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, rfd, ev_in, 0, 0]),
        -i64::from(EEXIST)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, epfd, ev_in, 0, 0]),
        -i64::from(EINVAL)
    );
    write_ev(&mut bridge, EPOLLIN, 0x2222);
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, evfd, ev_in, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_DEL, 99, 0, 0, 0]),
        -i64::from(EBADF)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_DEL, wfd, 0, 0, 0]),
        -i64::from(ENOENT)
    );

    // Neither readable yet -> 0 on timeout=0, -EDEADLK on blocking timeout
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [epfd, ev_out, 4, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [epfd, ev_out, 4, 10, 0, 0]),
        -i64::from(EDEADLK)
    );

    // Write pipe -> rfd ready
    bridge.memory_mut().write(buf, b"hi").unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [wfd, buf, 2, 0, 0, 0]),
        2
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [epfd, ev_out, 4, 0, 0, 0]),
        1
    );
    assert_eq!(read_ev(&bridge, 0), (EPOLLIN, 0x1111));

    // Signal eventfd -> both ready
    bridge.memory_mut().write_u64(buf, 1).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [evfd, buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [epfd, ev_out, 4, 0, 0, 0]),
        2
    );
    let mut got = vec![read_ev(&bridge, 0), read_ev(&bridge, 1)];
    got.sort_by_key(|&(_, d)| d);
    assert_eq!(got, vec![(EPOLLIN, 0x1111), (EPOLLIN, 0x2222)]);

    // Drain eventfd, mod rfd to EPOLLOUT, close wfd -> EPOLLHUP reported unconditionally
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [evfd, buf, 8, 0, 0, 0]),
        8
    );
    write_ev(&mut bridge, EPOLLOUT, 0x1111);
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_MOD, rfd, ev_in, 0, 0]),
        0
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [wfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [epfd, ev_out, 4, 0, 0, 0]),
        1
    );
    assert_eq!(read_ev(&bridge, 0), (EPOLLHUP, 0x1111));

    // Cleanup all FDs
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [epfd, EPOLL_CTL_DEL, rfd, 0, 0, 0]),
        0
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [rfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [evfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [epfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.vfs_open_fd_count(), 0);
}

#[test]
fn fcntl_nonblock_cloexec_and_sandboxed_identity_syscalls() {
    let mut bridge = make_test_bridge();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let fds_ptr = data;
    let buf = data + 0x10;

    // Blocking pipe initially
    assert_eq!(
        bridge.syscall_dispatch(SYS_PIPE2, [fds_ptr, 0, 0, 0, 0, 0]),
        0
    );
    let rfd = bridge.memory().read_u32(fds_ptr).unwrap() as u64;
    let wfd = bridge.memory().read_u32(fds_ptr + 4).unwrap() as u64;

    // F_GETFD / F_SETFD
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_GETFD, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_SETFD, FD_CLOEXEC, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_GETFD, 0, 0, 0, 0]),
        1
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_SETFD, 0x10, 0, 0, 0]),
        -i64::from(EINVAL)
    );

    // Toggle O_NONBLOCK via F_SETFL: empty read transitions -EDEADLK -> -EAGAIN
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd, buf, 4, 0, 0, 0]),
        -i64::from(EDEADLK)
    );
    let fl = bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_GETFL, 0, 0, 0, 0]) as u64;
    assert_eq!(fl & O_NONBLOCK, 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_SETFL, fl | O_NONBLOCK, 0, 0, 0]),
        0
    );
    let fl2 = bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_GETFL, 0, 0, 0, 0]) as u64;
    assert_ne!(fl2 & O_NONBLOCK, 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd, buf, 4, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [rfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [wfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [rfd, F_GETFD, 0, 0, 0, 0]),
        -i64::from(EBADF)
    );

    // Identity syscalls (sandboxed non-root app UID/GID)
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETPPID, [0; 6]) as u64,
        DEFAULT_PPID
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETUID, [0; 6]) as u64,
        DEFAULT_UID
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETEUID, [0; 6]) as u64,
        DEFAULT_UID
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETGID, [0; 6]) as u64,
        DEFAULT_GID
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_GETEGID, [0; 6]) as u64,
        DEFAULT_GID
    );
    assert_ne!(bridge.syscall_dispatch(SYS_GETUID, [0; 6]), 0);
}

#[test]
fn dup_dup3_shared_state_and_af_unix_socketpair_with_epoll() {
    let mut bridge = make_test_bridge();
    bridge
        .vfs_add_readonly_file("/assets/dup.txt", b"abcdef")
        .unwrap();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let p_file = data;
    let fds_ptr = data + 0x20;
    let ev_in = data + 0x40;
    let ev_out = data + 0x80;
    let stat_buf = data + 0x100;
    let buf = data + 0x200;
    bridge
        .memory_mut()
        .write(p_file, b"/assets/dup.txt\0")
        .unwrap();
    let cwd = AT_FDCWD as i64 as u64;

    // dup shares live VFS offset & keeps open file alive after original closes.
    let fd1 = bridge.syscall_dispatch(SYS_OPENAT, [cwd, p_file, O_RDONLY, 0, 0, 0]) as u64;
    let fd2 = bridge.syscall_dispatch(SYS_DUP, [fd1, 0, 0, 0, 0, 0]) as u64;
    assert!(fd2 >= 3 && fd2 != fd1);
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [fd1, buf, 3, 0, 0, 0]), 3);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [fd1, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [fd2, buf, 3, 0, 0, 0]), 3);
    let mut got3 = [0u8; 3];
    bridge.memory().read(buf, &mut got3).unwrap();
    assert_eq!(&got3, b"def");
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [fd2, 0, 0, 0, 0, 0]), 0);

    // dup3 on pipe writer: rejects old==new, preserves O_CLOEXEC, keeps pipe alive until last writer closes.
    assert_eq!(
        bridge.syscall_dispatch(SYS_PIPE2, [fds_ptr, O_NONBLOCK, 0, 0, 0, 0]),
        0
    );
    let rfd = bridge.memory().read_u32(fds_ptr).unwrap() as u64;
    let wfd = bridge.memory().read_u32(fds_ptr + 4).unwrap() as u64;
    assert_eq!(
        bridge.syscall_dispatch(SYS_DUP3, [wfd, wfd, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    let wfd2 = 10u64;
    assert_eq!(
        bridge.syscall_dispatch(SYS_DUP3, [wfd, wfd2, O_CLOEXEC, 0, 0, 0]),
        wfd2 as i64
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [wfd2, F_GETFD, 0, 0, 0, 0]),
        1
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [wfd, 0, 0, 0, 0, 0]), 0);
    // wfd2 still open -> empty read is -EAGAIN, NOT EOF!
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [rfd, buf, 4, 0, 0, 0]),
        -i64::from(EAGAIN)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [wfd2, 0, 0, 0, 0, 0]), 0);
    // Now all writers closed -> EOF (0).
    assert_eq!(bridge.syscall_dispatch(SYS_READ, [rfd, buf, 4, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [rfd, 0, 0, 0, 0, 0]), 0);

    // socketpair negative controls
    assert_eq!(
        bridge.syscall_dispatch(SYS_SOCKETPAIR, [2, SOCK_STREAM, 0, fds_ptr, 0, 0]),
        -i64::from(EAFNOSUPPORT)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_SOCKETPAIR, [AF_UNIX, 2, 0, fds_ptr, 0, 0]),
        -i64::from(EPROTONOSUPPORT)
    );

    // AF_UNIX SOCK_STREAM | SOCK_NONBLOCK bidirectional + epoll
    assert_eq!(
        bridge.syscall_dispatch(
            SYS_SOCKETPAIR,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds_ptr, 0, 0],
        ),
        0
    );
    let s0 = bridge.memory().read_u32(fds_ptr).unwrap() as u64;
    let s1 = bridge.memory().read_u32(fds_ptr + 4).unwrap() as u64;
    assert_eq!(
        bridge.syscall_dispatch(SYS_FSTAT, [s0, stat_buf, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.memory().read_u32(stat_buf + 16).unwrap(),
        S_IFSOCK | 0o600
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [s0, 0, SEEK_SET, 0, 0, 0]),
        -i64::from(ESPIPE)
    );
    bridge.memory_mut().write(buf, b"ping").unwrap();
    assert_eq!(bridge.syscall_dispatch(SYS_WRITE, [s0, buf, 4, 0, 0, 0]), 4);
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [s1, buf + 0x10, 4, 0, 0, 0]),
        4
    );
    let mut msg = [0u8; 4];
    bridge.memory().read(buf + 0x10, &mut msg).unwrap();
    assert_eq!(&msg, b"ping");
    bridge.memory_mut().write(buf, b"pong").unwrap();
    assert_eq!(bridge.syscall_dispatch(SYS_WRITE, [s1, buf, 4, 0, 0, 0]), 4);
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [s0, buf + 0x10, 4, 0, 0, 0]),
        4
    );
    bridge.memory().read(buf + 0x10, &mut msg).unwrap();
    assert_eq!(&msg, b"pong");

    let ep = bridge.syscall_dispatch(SYS_EPOLL_CREATE1, [EPOLL_CLOEXEC, 0, 0, 0, 0, 0]) as u64;
    let mut ev = [0u8; 16];
    ev[0..4].copy_from_slice(&EPOLLIN.to_le_bytes());
    ev[8..16].copy_from_slice(&0xABCDu64.to_le_bytes());
    bridge.memory_mut().write(ev_in, &ev).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_CTL, [ep, EPOLL_CTL_ADD, s0, ev_in, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [ep, ev_out, 2, 0, 0, 0]),
        0
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [s1, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_EPOLL_PWAIT, [ep, ev_out, 2, 0, 0, 0]),
        1
    );
    let mut out_ev = [0u8; 16];
    bridge.memory().read(ev_out, &mut out_ev).unwrap();
    assert_eq!(
        u32::from_le_bytes(out_ev[0..4].try_into().unwrap()),
        EPOLLHUP
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [s0, buf, 1, 0, 0, 0]),
        -i64::from(EPIPE)
    );
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [s0, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [ep, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.vfs_open_fd_count(), 0);
}

#[test]
fn strndup_strcasecmp_strncasecmp_and_sandboxed_env() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // strndup
    let s_hi = put_s(&mut bridge, 0x00, b"HelloWorld\0");
    let dup = bridge.call(imports["strndup"], &[s_hi, 5], 100).unwrap().x0;
    assert_ne!(dup, 0);
    let mut d5 = [0u8; 6];
    bridge.memory().read(dup, &mut d5).unwrap();
    assert_eq!(&d5, b"Hello\0");
    bridge.call(imports["free"], &[dup], 100).unwrap();
    assert_eq!(bridge.live_alloc_count(), 0);

    // strcasecmp / strncasecmp
    let s1 = put_s(&mut bridge, 0x20, b"Hello\0");
    let s2 = put_s(&mut bridge, 0x30, b"hElLo\0");
    let s3 = put_s(&mut bridge, 0x40, b"hElLz\0");
    assert_eq!(
        bridge
            .call(imports["strcasecmp"], &[s1, s2], 100)
            .unwrap()
            .x0,
        0
    );
    assert!(
        (bridge
            .call(imports["strcasecmp"], &[s1, s3], 100)
            .unwrap()
            .x0 as i64)
            < 0
    );
    assert_eq!(
        bridge
            .call(imports["strncasecmp"], &[s1, s3, 4], 100)
            .unwrap()
            .x0,
        0
    );
    assert!(
        (bridge
            .call(imports["strncasecmp"], &[s1, s3, 5], 100)
            .unwrap()
            .x0 as i64)
            < 0
    );
    assert_eq!(
        bridge
            .call(imports["strncasecmp"], &[0, 0, 0], 100)
            .unwrap()
            .x0,
        0
    );

    // Sandboxed getenv/setenv/unsetenv (never leaks host PATH/SYSTEMROOT).
    let k_path = put_s(&mut bridge, 0x60, b"PATH\0");
    let k_foo = put_s(&mut bridge, 0x70, b"FOO\0");
    let v_bar = put_s(&mut bridge, 0x80, b"bar\0");
    let v_baz = put_s(&mut bridge, 0x90, b"baz\0");
    let v_qux = put_s(&mut bridge, 0xa0, b"qux\0");
    let k_bad = put_s(&mut bridge, 0xb0, b"A=B\0");
    assert_eq!(
        bridge.call(imports["getenv"], &[k_path], 100).unwrap().x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["setenv"], &[k_foo, v_bar, 1], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["setenv"], &[k_foo, v_baz, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.get_env("FOO"), Some("bar"));
    assert_eq!(
        bridge
            .call(imports["setenv"], &[k_foo, v_qux, 1], 100)
            .unwrap()
            .x0,
        0
    );
    let ptr = bridge.call(imports["getenv"], &[k_foo], 100).unwrap().x0;
    assert_ne!(ptr, 0);
    let mut gval = [0u8; 4];
    bridge.memory().read(ptr, &mut gval).unwrap();
    assert_eq!(&gval, b"qux\0");
    assert_eq!(
        bridge.call(imports["unsetenv"], &[k_foo], 100).unwrap().x0,
        0
    );
    assert_eq!(bridge.call(imports["getenv"], &[k_foo], 100).unwrap().x0, 0);
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["setenv"], &[k_bad, v_bar, 1], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);
    assert_eq!(bridge.live_alloc_count(), 0);
}

#[test]
fn memfd_create_and_signal_stubs_enforce_contracts() {
    let mut bridge = make_test_bridge();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let p_name = data;
    let p_bad_name = data + 0x20;
    let p_memfd_path = data + 0x40;
    let buf = data + 0x100;
    let stat_buf = data + 0x200;
    let ss_in = data + 0x300;
    let ss_out = data + 0x320;
    let act_in = data + 0x400;
    let act_out = data + 0x440;
    let mask_in = data + 0x480;
    let mask_out = data + 0x490;
    bridge.memory_mut().write(p_name, b"shared_shm\0").unwrap();
    bridge
        .memory_mut()
        .write(p_bad_name, b"bad/name\0")
        .unwrap();
    bridge
        .memory_mut()
        .write(p_memfd_path, b"/__memfd/1_x\0")
        .unwrap();

    // memfd_create validation & round-trip
    assert_eq!(
        bridge.syscall_dispatch(SYS_MEMFD_CREATE, [p_name, 0x8000, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_MEMFD_CREATE, [p_bad_name, 0, 0, 0, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(
            SYS_OPENAT,
            [AT_FDCWD as i64 as u64, p_memfd_path, O_RDONLY, 0, 0, 0],
        ),
        -i64::from(EACCES)
    );
    let mfd = bridge.syscall_dispatch(
        SYS_MEMFD_CREATE,
        [p_name, MFD_CLOEXEC | MFD_ALLOW_SEALING, 0, 0, 0, 0],
    ) as u64;
    assert!(mfd >= 3);
    assert_eq!(
        bridge.syscall_dispatch(SYS_FCNTL, [mfd, F_GETFD, 0, 0, 0, 0]),
        1
    );
    bridge.memory_mut().write(buf, b"hello memfd").unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_WRITE, [mfd, buf, 11, 0, 0, 0]),
        11
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_FSTAT, [mfd, stat_buf, 0, 0, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(stat_buf + 48).unwrap(), 11);
    let mfd2 = bridge.syscall_dispatch(SYS_DUP, [mfd, 0, 0, 0, 0, 0]) as u64;
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [mfd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_LSEEK, [mfd2, 0, SEEK_SET, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_READ, [mfd2, buf + 0x20, 11, 0, 0, 0]),
        11
    );
    let mut got = [0u8; 11];
    bridge.memory().read(buf + 0x20, &mut got).unwrap();
    assert_eq!(&got, b"hello memfd");
    assert_eq!(bridge.syscall_dispatch(SYS_CLOSE, [mfd2, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bridge.vfs_open_fd_count(), 0);

    // sigaltstack
    assert_eq!(
        bridge.syscall_dispatch(SYS_SIGALTSTACK, [0, ss_out, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.memory().read_u32(ss_out + 8).unwrap() as i32,
        SS_DISABLE
    );
    let mut bad_ss = [0u8; 24];
    bad_ss[0..8].copy_from_slice(&0x5000_0800u64.to_le_bytes());
    bad_ss[16..24].copy_from_slice(&128u64.to_le_bytes()); // < MIN_SIGSTKSZ
    bridge.memory_mut().write(ss_in, &bad_ss).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_SIGALTSTACK, [ss_in, 0, 0, 0, 0, 0]),
        -i64::from(ENOMEM)
    );
    let mut good_ss = [0u8; 24];
    good_ss[0..8].copy_from_slice(&0x5000_0800u64.to_le_bytes());
    good_ss[16..24].copy_from_slice(&4096u64.to_le_bytes());
    bridge.memory_mut().write(ss_in, &good_ss).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_SIGALTSTACK, [ss_in, 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_SIGALTSTACK, [0, ss_out, 0, 0, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(ss_out + 16).unwrap(), 4096);

    // rt_sigaction
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGACTION, [10, act_in, act_out, 4, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGACTION, [SIGKILL, act_in, 0, 8, 0, 0]),
        -i64::from(EINVAL)
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGACTION, [SIGSTOP, act_in, 0, 8, 0, 0]),
        -i64::from(EINVAL)
    );
    bridge.memory_mut().write_u64(act_in, 0x1000_4000).unwrap();
    bridge.memory_mut().write_u64(act_in + 24, 0x55).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGACTION, [10, act_in, act_out, 8, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(act_out).unwrap(), 0);
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGACTION, [10, 0, act_out, 8, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(act_out).unwrap(), 0x1000_4000);
    assert_eq!(bridge.memory().read_u64(act_out + 24).unwrap(), 0x55);

    // rt_sigprocmask strips uncatchable SIGKILL/SIGSTOP
    let uncatch = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
    bridge
        .memory_mut()
        .write_u64(mask_in, uncatch | 0x200)
        .unwrap();
    assert_eq!(
        bridge.syscall_dispatch(
            SYS_RT_SIGPROCMASK,
            [SIG_SETMASK, mask_in, mask_out, 8, 0, 0]
        ),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGPROCMASK, [SIG_BLOCK, 0, mask_out, 8, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(mask_out).unwrap(), 0x200);
    bridge.memory_mut().write_u64(mask_in, 0x4).unwrap();
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGPROCMASK, [SIG_BLOCK, mask_in, 0, 8, 0, 0]),
        0
    );
    assert_eq!(
        bridge.syscall_dispatch(
            SYS_RT_SIGPROCMASK,
            [SIG_UNBLOCK, mask_in, mask_out, 8, 0, 0]
        ),
        0
    );
    assert_eq!(bridge.memory().read_u64(mask_out).unwrap(), 0x204);
    assert_eq!(
        bridge.syscall_dispatch(SYS_RT_SIGPROCMASK, [SIG_SETMASK, 0, mask_out, 8, 0, 0]),
        0
    );
    assert_eq!(bridge.memory().read_u64(mask_out).unwrap(), 0x200);
}

#[test]
fn wave9_strtok_r_strpbrk_strspn_strcspn_usleep_and_barriers() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // strtok_r
    let s_tok = put_s(&mut bridge, 0x00, b",alpha,,beta:gamma\0");
    let s_delim = put_s(&mut bridge, 0x20, b",:\0");
    let saveptr = data + 0x40;
    let read_c = |b: &BionicJniBridge, p: u64| -> String {
        let mut v = Vec::new();
        for i in 0..32u64 {
            let mut c = [0u8; 1];
            b.memory().read(p + i, &mut c).unwrap();
            if c[0] == 0 {
                break;
            }
            v.push(c[0]);
        }
        String::from_utf8(v).unwrap()
    };
    let t1 = bridge
        .call(imports["strtok_r"], &[s_tok, s_delim, saveptr], 100)
        .unwrap()
        .x0;
    assert_eq!(read_c(&bridge, t1), "alpha");
    let t2 = bridge
        .call(imports["strtok_r"], &[0, s_delim, saveptr], 100)
        .unwrap()
        .x0;
    assert_eq!(read_c(&bridge, t2), "beta");
    let t3 = bridge
        .call(imports["strtok_r"], &[0, s_delim, saveptr], 100)
        .unwrap()
        .x0;
    assert_eq!(read_c(&bridge, t3), "gamma");
    assert_eq!(
        bridge
            .call(imports["strtok_r"], &[0, s_delim, saveptr], 100)
            .unwrap()
            .x0,
        0
    );

    // strpbrk / strspn / strcspn
    let s_txt = put_s(&mut bridge, 0x60, b"1234abc56\0");
    let s_dig = put_s(&mut bridge, 0x80, b"0123456789\0");
    let s_let = put_s(&mut bridge, 0x90, b"xyzb\0");
    assert_eq!(
        bridge
            .call(imports["strpbrk"], &[s_txt, s_let], 100)
            .unwrap()
            .x0,
        s_txt + 5
    );
    assert_eq!(
        bridge
            .call(imports["strspn"], &[s_txt, s_dig], 100)
            .unwrap()
            .x0,
        4
    );
    assert_eq!(
        bridge
            .call(imports["strcspn"], &[s_txt, s_let], 100)
            .unwrap()
            .x0,
        5
    );

    // usleep
    assert_eq!(
        bridge.call(imports["usleep"], &[50_000], 100).unwrap().x0,
        0
    );
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["usleep"], &[1_000_000], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);

    // pthread_barrier_{init,wait,destroy}
    let b1 = data + 0x100;
    let b2 = data + 0x110;
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_init"], &[b1, 0, 0], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_init"], &[b1, 0x1000, 1], 100)
            .unwrap()
            .x0 as i32,
        ENOTSUP
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_init"], &[b1, 0, 1], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_wait"], &[b1], 100)
            .unwrap()
            .x0 as i32,
        PTHREAD_BARRIER_SERIAL_THREAD
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_init"], &[b2, 0, 2], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_wait"], &[b2], 100)
            .unwrap()
            .x0 as i32,
        EDEADLK
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_destroy"], &[b1], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_barrier_wait"], &[b1], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );
}

#[test]
fn wave10_stack_chk_pure_virtual_memalign_memrchr_stpcpy_chk_and_log() {
    let mut bridge = make_test_bridge();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // __stack_chk_fail & __cxa_pure_virtual fail closed cleanly
    assert!(matches!(
        bridge.call(imports["__stack_chk_fail"], &[], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert!(matches!(
        bridge.call(imports["__cxa_pure_virtual"], &[], 100),
        Err(BridgeError::Aborted { .. })
    ));

    // posix_memalign & aligned_alloc
    let out_ptr = data;
    assert_eq!(
        bridge
            .call(imports["posix_memalign"], &[out_ptr, 12, 32], 100)
            .unwrap()
            .x0 as i32,
        EINVAL
    );
    assert_eq!(
        bridge
            .call(imports["posix_memalign"], &[out_ptr, 64, 32], 100)
            .unwrap()
            .x0 as i32,
        ENOTSUP
    );
    assert_eq!(
        bridge
            .call(imports["posix_memalign"], &[out_ptr, 16, 32], 100)
            .unwrap()
            .x0,
        0
    );
    let p1 = bridge.memory().read_u64(out_ptr).unwrap();
    assert_eq!(p1 % 16, 0);
    bridge.call(imports["free"], &[p1], 100).unwrap();
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["aligned_alloc"], &[16, 10], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.errno().unwrap(), EINVAL);
    let p2 = bridge
        .call(imports["aligned_alloc"], &[16, 32], 100)
        .unwrap()
        .x0;
    assert_ne!(p2, 0);
    assert_eq!(p2 % 16, 0);
    bridge.call(imports["free"], &[p2], 100).unwrap();
    assert_eq!(bridge.live_alloc_count(), 0);

    // memrchr & stpcpy
    let s_src = put_s(&mut bridge, 0x20, b"abacaba\0");
    let dst = data + 0x40;
    assert_eq!(
        bridge
            .call(imports["memrchr"], &[s_src, u64::from(b'a'), 7], 100)
            .unwrap()
            .x0,
        s_src + 6
    );
    assert_eq!(
        bridge
            .call(imports["memrchr"], &[s_src, u64::from(b'z'), 7], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.call(imports["memrchr"], &[0, 0, 0], 100).unwrap().x0,
        0
    );
    let end = bridge
        .call(imports["stpcpy"], &[dst, s_src], 100)
        .unwrap()
        .x0;
    assert_eq!(end, dst + 7);
    let mut copied = [0u8; 8];
    bridge.memory().read(dst, &mut copied).unwrap();
    assert_eq!(&copied, b"abacaba\0");

    // __memcpy_chk & __memset_chk
    let dst2 = data + 0x60;
    assert_eq!(
        bridge
            .call(imports["__memcpy_chk"], &[dst2, s_src, 4, 8], 100)
            .unwrap()
            .x0,
        dst2
    );
    assert!(matches!(
        bridge.call(imports["__memcpy_chk"], &[dst2, s_src, 9, 8], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(imports["__memset_chk"], &[dst2, 0x41, 4, 8], 100)
            .unwrap()
            .x0,
        dst2
    );
    assert!(matches!(
        bridge.call(imports["__memset_chk"], &[dst2, 0x41, 9, 8], 100),
        Err(BridgeError::Aborted { .. })
    ));

    // __android_log_write & __android_log_assert
    let s_tag = put_s(&mut bridge, 0x80, b"RBX\0");
    let s_msg = put_s(&mut bridge, 0x90, b"boot\0");
    let s_fmt = put_s(&mut bridge, 0xa0, b"boom %d\0");
    assert_eq!(
        bridge
            .call(imports["__android_log_write"], &[4, s_tag, s_msg], 100)
            .unwrap()
            .x0,
        4
    );
    assert_eq!(bridge.logcat().len(), 1);
    assert_eq!(bridge.logcat()[0], (4, "RBX".to_owned(), "boot".to_owned()));
    let err = bridge
        .call(imports["__android_log_assert"], &[0, s_tag, s_fmt, 99], 100)
        .unwrap_err();
    match err {
        BridgeError::Aborted { msg } => {
            assert!(msg.contains("RBX"));
            assert!(msg.contains("boom 99"));
        }
        other => panic!("unexpected error: {other}"),
    }
    assert_eq!(bridge.logcat().len(), 2);
}

fn push_sleb128(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn build_aps2_versioned_dso() -> Vec<u8> {
    let mut b = vec![0u8; 0x3000];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put16(&mut b, 16, 3); // ET_DYN
    put16(&mut b, 18, 183); // EM_AARCH64
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64); // e_phoff
    put16(&mut b, 52, 64); // e_ehsize
    put16(&mut b, 54, 56); // e_phentsize
    put16(&mut b, 56, 3); // e_phnum

    write_phdr(
        &mut b,
        0,
        PT_LOAD,
        PF_R | PF_X,
        0,
        0,
        0x2000,
        0x2000,
        0x1000,
    );
    write_phdr(
        &mut b,
        1,
        PT_LOAD,
        PF_R | PF_W,
        0x2000,
        0x2000,
        0x1000,
        0x1000,
        0x1000,
    );

    let strtab = b"\0libaps2.so\0libc.so\0LIBC\0malloc\0my_val\0";
    b[0x0300..0x0300 + strtab.len()].copy_from_slice(strtab);

    // sym 0: null; sym 1: UNDEF malloc (global func); sym 2: DEF my_val @ 0x2200
    b[0x0200 + 24..0x0200 + 28].copy_from_slice(&25u32.to_le_bytes()); // "malloc"
    b[0x0200 + 24 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    b[0x0200 + 24 + 6..0x0200 + 24 + 8].copy_from_slice(&0u16.to_le_bytes()); // SHN_UNDEF

    b[0x0200 + 48..0x0200 + 52].copy_from_slice(&32u32.to_le_bytes()); // "my_val"
    b[0x0200 + 48 + 4] = 0x11; // STB_GLOBAL | STT_OBJECT
    b[0x0200 + 48 + 6..0x0200 + 48 + 8].copy_from_slice(&1u16.to_le_bytes());
    put64(&mut b, 0x0200 + 48 + 8, 0x2200);

    // DT_HASH: nbucket=1, nchain=3
    put32(&mut b, 0x0400, 1);
    put32(&mut b, 0x0404, 3);
    put32(&mut b, 0x0408, 2);

    // DT_VERNEED at 0x0500 (1 Verneed + 1 Vernaux for libc.so / LIBC index 2)
    put16(&mut b, 0x0500, 1); // vn_version
    put16(&mut b, 0x0502, 1); // vn_cnt
    put32(&mut b, 0x0504, 12); // vn_file = "libc.so"
    put32(&mut b, 0x0508, 16); // vn_aux
    put32(&mut b, 0x050c, 0); // vn_next
    put32(&mut b, 0x0510, 0x0005_0d63); // vna_hash
    put16(&mut b, 0x0514, 0); // vna_flags
    put16(&mut b, 0x0516, 2); // vna_other
    put32(&mut b, 0x0518, 20); // vna_name = "LIBC"
    put32(&mut b, 0x051c, 0); // vna_next

    // DT_VERSYM at 0x0540
    put16(&mut b, 0x0540, 0); // sym 0 local
    put16(&mut b, 0x0542, 2); // sym 1 malloc -> LIBC (index 2)
    put16(&mut b, 0x0544, 1); // sym 2 my_val -> global

    // APS2 packed DT_ANDROID_RELA at 0x0600
    let mut aps2 = Vec::from(*b"APS2");
    push_sleb128(&mut aps2, 3); // num_relocs
    push_sleb128(&mut aps2, 0x21f8); // initial r_offset
    // Group 1: 2x R_AARCH64_RELATIVE (1027), grouped info+offset+has_addend (1|2|8=11)
    push_sleb128(&mut aps2, 2); // group_size
    push_sleb128(&mut aps2, 11); // group_flags
    push_sleb128(&mut aps2, 8); // group_r_offset_delta
    push_sleb128(&mut aps2, 1027); // R_AARCH64_RELATIVE
    push_sleb128(&mut aps2, 0x1234); // reloc 0 addend delta -> 0x1234
    push_sleb128(&mut aps2, 0x4444); // reloc 1 addend delta -> 0x5678
    // Group 2: 1x R_AARCH64_GLOB_DAT (1025) for sym 1 (malloc), ungrouped no addend (0)
    push_sleb128(&mut aps2, 1); // group_size
    push_sleb128(&mut aps2, 0); // group_flags
    push_sleb128(&mut aps2, 8); // offset delta -> 0x2210
    push_sleb128(&mut aps2, ((1i64) << 32) | 1025); // R_AARCH64_GLOB_DAT(sym=1)
    b[0x0600..0x0600 + aps2.len()].copy_from_slice(&aps2);

    let dyn_entries = [
        (14u64, 1u64),                    // DT_SONAME
        (1, 12),                          // DT_NEEDED libc.so
        (5, 0x0300),                      // DT_STRTAB
        (10, strtab.len() as u64),        // DT_STRSZ
        (6, 0x0200),                      // DT_SYMTAB
        (11, 24),                         // DT_SYMENT
        (4, 0x0400),                      // DT_HASH
        (0x6fff_fff0, 0x0540),            // DT_VERSYM
        (0x6fff_fffe, 0x0500),            // DT_VERNEED
        (0x6fff_ffff, 1),                 // DT_VERNEEDNUM
        (0x6000_0011, 0x0600),            // DT_ANDROID_RELA
        (0x6000_0012, aps2.len() as u64), // DT_ANDROID_RELASZ
        (0, 0),
    ];
    let dyn_sz = (dyn_entries.len() * 16) as u64;
    write_phdr(
        &mut b,
        2,
        PT_DYNAMIC,
        PF_R | PF_W,
        0x2000,
        0x2000,
        dyn_sz,
        dyn_sz,
        8,
    );
    for (i, (t, v)) in dyn_entries.iter().enumerate() {
        put64(&mut b, 0x2000 + i * 16, *t);
        put64(&mut b, 0x2000 + i * 16 + 8, *v);
    }
    b
}

#[test]
fn wave11_aps2_android_rela_and_versym_verneed() {
    let dso = build_aps2_versioned_dso();
    let imports = BionicJniBridge::bionic_imports();

    // 1. Read-only audit verifies APS2 decoding + DT_VERNEED/DT_VERSYM + import match.
    let audit = elf_dynlink::audit_dso("libaps2.so", &dso, &imports).unwrap();
    assert_eq!(audit.elf_soname.as_deref(), Some("libaps2.so"));
    assert_eq!(audit.needed, vec!["libc.so".to_owned()]);
    assert_eq!(audit.symbol_count, 3);
    assert_eq!(audit.android_rela_count, 3);
    assert_eq!(audit.rela_count, 3);
    assert_eq!(audit.verneeds.len(), 1);
    assert_eq!(audit.verneeds[0].library, "libc.so");
    assert_eq!(audit.verneeds[0].version, "LIBC");
    assert_eq!(audit.verneeds[0].index, 2);
    assert_eq!(audit.resolved_imports, vec!["malloc".to_owned()]);
    assert!(audit.unresolved_imports.is_empty());

    // 2. Full link applies APS2 relocations into GuestMemory accurately.
    let linked = elf_dynlink::link_dsos(&[("libaps2.so", &dso)], &imports).unwrap();
    let bias = linked.dsos[0].load_bias;
    assert_eq!(
        linked.memory.read_u64(bias + 0x2200).unwrap(),
        bias + 0x1234
    );
    assert_eq!(
        linked.memory.read_u64(bias + 0x2208).unwrap(),
        bias + 0x5678
    );
    assert_eq!(
        linked.memory.read_u64(bias + 0x2210).unwrap(),
        imports["malloc"]
    );

    // 3. Negative controls: bad magic, truncated SLEB128, unknown versym index, hidden undef.
    let mut bad_magic = dso.clone();
    bad_magic[0x0600..0x0604].copy_from_slice(b"BAD!");
    assert!(matches!(
        elf_dynlink::audit_dso("libaps2.so", &bad_magic, &imports),
        Err(DynlinkError::Format(_))
    ));

    let mut trunc = dso.clone();
    // Shorten DT_ANDROID_RELASZ by 1 byte so trailing SLEB128 fails closed.
    let cur_sz = u64::from_le_bytes(
        trunc[0x2000 + 11 * 16 + 8..0x2000 + 12 * 16]
            .try_into()
            .unwrap(),
    );
    put64(&mut trunc, 0x2000 + 11 * 16 + 8, cur_sz - 1);
    assert!(matches!(
        elf_dynlink::audit_dso("libaps2.so", &trunc, &imports),
        Err(DynlinkError::Format(_))
    ));

    let mut bad_ver = dso.clone();
    put16(&mut bad_ver, 0x0542, 9);
    assert!(matches!(
        elf_dynlink::audit_dso("libaps2.so", &bad_ver, &imports),
        Err(DynlinkError::Format(_))
    ));

    let mut hidden_undef = dso.clone();
    put16(&mut hidden_undef, 0x0542, 0x8002);
    assert!(matches!(
        elf_dynlink::audit_dso("libaps2.so", &hidden_undef, &imports),
        Err(DynlinkError::Format(_))
    ));
}

#[test]
fn wave11_ndk_atfork_alooper_aconfig_window_and_assets() {
    let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    // Tiny guest looper callback returning 0 (auto-removes fd after first firing).
    let cb = [0xd280_0000u32, RET]; // MOVZ X0, #0; RET
    let cb_bytes: Vec<u8> = cb.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, cb_bytes.len(), Perms::EXECUTE, &cb_bytes)
        .unwrap();

    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| -> u64 {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // __register_atfork
    assert_eq!(bridge.atfork_count(), 0);
    assert_eq!(
        bridge
            .call(
                imports["__register_atfork"],
                &[0x100, 0x200, 0x300, 0x400],
                100
            )
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.atfork_count(), 1);

    // ALooper lifecycle: forThread -> prepare -> timeout -> wake -> pipe input -> callback auto-remove
    assert_eq!(
        bridge
            .call(imports["ALooper_forThread"], &[], 100)
            .unwrap()
            .x0,
        0
    );
    let looper = bridge
        .call(imports["ALooper_prepare"], &[1], 100)
        .unwrap()
        .x0;
    assert_ne!(looper, 0);
    assert_eq!(bridge.looper_count(), 1);
    assert_eq!(
        bridge
            .call(imports["ALooper_forThread"], &[], 100)
            .unwrap()
            .x0,
        looper
    );
    assert_eq!(
        bridge
            .call(imports["ALooper_pollOnce"], &[0, 0, 0, 0], 100)
            .unwrap()
            .x0 as i32,
        ALOOPER_POLL_TIMEOUT
    );
    bridge
        .call(imports["ALooper_wake"], &[looper], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["ALooper_pollOnce"], &[0, 0, 0, 0], 100)
            .unwrap()
            .x0 as i32,
        ALOOPER_POLL_WAKE
    );
    // Pipe fd monitored by ALooper
    let pfd_ptr = data + 0x10;
    assert_eq!(
        bridge
            .call(imports["syscall"], &[SYS_PIPE2, pfd_ptr, 0], 100)
            .unwrap()
            .x0,
        0
    );
    let rfd = bridge.memory().read_u32(pfd_ptr).unwrap();
    let wfd = bridge.memory().read_u32(pfd_ptr + 4).unwrap();
    let msg = put_s(&mut bridge, 0x20, b"hi");
    assert_eq!(
        bridge
            .call(
                imports["syscall"],
                &[SYS_WRITE, u64::from(wfd), msg, 2],
                100
            )
            .unwrap()
            .x0,
        2
    );
    let out_fd = data + 0x30;
    let out_ev = data + 0x34;
    let out_data = data + 0x38;
    // Non-callback poll returns ident (77)
    assert_eq!(
        bridge
            .call(
                imports["ALooper_addFd"],
                &[
                    looper,
                    u64::from(rfd),
                    77,
                    ALOOPER_EVENT_INPUT as u64,
                    0,
                    0xbeef
                ],
                100,
            )
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(
                imports["ALooper_pollOnce"],
                &[0, out_fd, out_ev, out_data],
                100,
            )
            .unwrap()
            .x0 as i32,
        77
    );
    assert_eq!(bridge.memory().read_u32(out_fd).unwrap(), rfd);
    assert_eq!(
        bridge.memory().read_u32(out_ev).unwrap() as i32,
        ALOOPER_EVENT_INPUT
    );
    assert_eq!(bridge.memory().read_u64(out_data).unwrap(), 0xbeef);
    assert_eq!(
        bridge
            .call(imports["ALooper_removeFd"], &[looper, u64::from(rfd)], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["ALooper_removeFd"], &[looper, u64::from(rfd)], 100)
            .unwrap()
            .x0,
        0
    );
    // Callback poll returning 0 invokes guest callback and removes fd automatically.
    assert_eq!(
        bridge
            .call(
                imports["ALooper_addFd"],
                &[
                    looper,
                    u64::from(rfd),
                    88,
                    ALOOPER_EVENT_INPUT as u64,
                    code,
                    0x1234
                ],
                100,
            )
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(
                imports["ALooper_pollOnce"],
                &[0, out_fd, out_ev, out_data],
                200,
            )
            .unwrap()
            .x0 as i32,
        ALOOPER_POLL_CALLBACK
    );
    assert_eq!(
        bridge
            .call(imports["ALooper_removeFd"], &[looper, u64::from(rfd)], 100)
            .unwrap()
            .x0,
        0
    );
    bridge
        .call(imports["syscall"], &[SYS_CLOSE, u64::from(rfd)], 100)
        .unwrap();
    bridge
        .call(imports["syscall"], &[SYS_CLOSE, u64::from(wfd)], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["ALooper_pollOnce"], &[0, 0, 0, 0], 100)
            .unwrap()
            .x0 as i32,
        ALOOPER_POLL_TIMEOUT
    );
    // Unprepared thread error
    bridge.set_pid_tid(1000, 1099);
    assert_eq!(
        bridge
            .call(imports["ALooper_pollOnce"], &[0, 0, 0, 0], 100)
            .unwrap()
            .x0 as i32,
        ALOOPER_POLL_ERROR
    );

    // AConfiguration
    let cfg = bridge
        .call(imports["AConfiguration_new"], &[], 100)
        .unwrap()
        .x0;
    assert_ne!(cfg, 0);
    assert_eq!(bridge.aconfig_count(), 1);
    assert_eq!(
        bridge
            .call(imports["AConfiguration_getDensity"], &[cfg], 100)
            .unwrap()
            .x0,
        u64::from(ACONFIGURATION_DENSITY_420)
    );
    let lang_ptr = data + 0x50;
    bridge
        .call(imports["AConfiguration_getLanguage"], &[cfg, lang_ptr], 100)
        .unwrap();
    let mut lang = [0u8; 2];
    bridge.memory().read(lang_ptr, &mut lang).unwrap();
    assert_eq!(&lang, b"en");
    bridge
        .call(imports["AConfiguration_delete"], &[cfg], 100)
        .unwrap();
    assert_eq!(bridge.aconfig_count(), 0);

    // ANativeWindow
    let win = bridge
        .create_native_window(1280, 720, WINDOW_FORMAT_RGBA_8888)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["ANativeWindow_getWidth"], &[win], 100)
            .unwrap()
            .x0,
        1280
    );
    assert_eq!(
        bridge
            .call(imports["ANativeWindow_getHeight"], &[win], 100)
            .unwrap()
            .x0,
        720
    );
    assert_eq!(
        bridge
            .call(imports["ANativeWindow_getFormat"], &[win], 100)
            .unwrap()
            .x0 as i32,
        WINDOW_FORMAT_RGBA_8888
    );
    bridge
        .call(imports["ANativeWindow_acquire"], &[win], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(
                imports["ANativeWindow_setBuffersGeometry"],
                &[win, 1920, 1080, 2],
                100,
            )
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["ANativeWindow_getWidth"], &[win], 100)
            .unwrap()
            .x0,
        1920
    );
    assert_eq!(
        bridge
            .call(
                imports["ANativeWindow_setBuffersGeometry"],
                &[win, (-1i32) as i64 as u64, 100, 1],
                100,
            )
            .unwrap()
            .x0 as i32,
        -EINVAL
    );
    bridge
        .call(imports["ANativeWindow_release"], &[win], 100)
        .unwrap();
    bridge
        .call(imports["ANativeWindow_release"], &[win], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["ANativeWindow_getWidth"], &[win], 100)
            .unwrap()
            .x0,
        0
    );

    // AAssetManager / AAsset backed by sandboxed VFS /assets/...
    bridge
        .vfs_add_readonly_file("/assets/hello.txt", b"abcdef")
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["AAssetManager_fromJava"], &[0, 1], 100)
            .unwrap()
            .x0,
        0
    );
    let mgr = bridge
        .call(
            imports["AAssetManager_fromJava"],
            &[JNI_ENV_ADDR, 0x99],
            100,
        )
        .unwrap()
        .x0;
    assert_ne!(mgr, 0);
    let p_trav = put_s(&mut bridge, 0x60, b"../secret\0");
    let p_abs = put_s(&mut bridge, 0x70, b"/etc/passwd\0");
    let p_bs = put_s(&mut bridge, 0x80, b"a\\b\0");
    let p_ok = put_s(&mut bridge, 0x90, b"hello.txt\0");
    assert_eq!(
        bridge
            .call(imports["AAssetManager_open"], &[mgr, p_trav, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["AAssetManager_open"], &[mgr, p_abs, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["AAssetManager_open"], &[mgr, p_bs, 0], 100)
            .unwrap()
            .x0,
        0
    );
    let asset = bridge
        .call(imports["AAssetManager_open"], &[mgr, p_ok, 0], 100)
        .unwrap()
        .x0;
    assert_ne!(asset, 0);
    assert_eq!(bridge.aasset_open_count(), 1);
    assert_eq!(
        bridge
            .call(imports["AAsset_getLength"], &[asset], 100)
            .unwrap()
            .x0,
        6
    );
    let rbuf = data + 0xa0;
    assert_eq!(
        bridge
            .call(imports["AAsset_read"], &[asset, rbuf, 4], 100)
            .unwrap()
            .x0,
        4
    );
    let mut got = [0u8; 4];
    bridge.memory().read(rbuf, &mut got).unwrap();
    assert_eq!(&got, b"abcd");
    assert_eq!(
        bridge
            .call(
                imports["AAsset_seek"],
                &[asset, (-2i64) as u64, SEEK_END],
                100
            )
            .unwrap()
            .x0,
        4
    );
    assert_eq!(
        bridge
            .call(
                imports["AAsset_seek"],
                &[asset, (-1i64) as u64, SEEK_SET],
                100
            )
            .unwrap()
            .x0 as i64,
        -1
    );
    let mut tail = [0u8; 2];
    assert_eq!(
        bridge
            .call(imports["AAsset_read"], &[asset, rbuf, 10], 100)
            .unwrap()
            .x0,
        2
    );
    bridge.memory().read(rbuf, &mut tail).unwrap();
    assert_eq!(&tail, b"ef");
    bridge.call(imports["AAsset_close"], &[asset], 100).unwrap();
    assert_eq!(bridge.aasset_open_count(), 0);
}

#[test]
fn wave12_bionic_chk_libc_libm_pthread_and_ndk() {
    let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 8192, Perms::READ_WRITE, &[])
        .unwrap();

    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| -> u64 {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // 1. Fortify *_chk + __ctype_get_mb_cur_max + __android_log_buf_write + __assert
    assert_eq!(
        bridge
            .call(imports["__ctype_get_mb_cur_max"], &[], 100)
            .unwrap()
            .x0,
        1
    );
    let s_hi = put_s(&mut bridge, 0x00, b"hi\0");
    let s_buf = data + 0x20;
    assert_eq!(
        bridge
            .call(imports["__strlen_chk"], &[s_hi, 4], 100)
            .unwrap()
            .x0,
        2
    );
    assert!(matches!(
        bridge.call(imports["__strlen_chk"], &[s_hi, 2], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(imports["__strcpy_chk"], &[s_buf, s_hi, 8], 100)
            .unwrap()
            .x0,
        s_buf
    );
    assert!(matches!(
        bridge.call(imports["__strcpy_chk"], &[s_buf, s_hi, 2], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(imports["__strcat_chk"], &[s_buf, s_hi, 8], 100)
            .unwrap()
            .x0,
        s_buf
    );
    let mut cat = [0u8; 5];
    bridge.memory().read(s_buf, &mut cat).unwrap();
    assert_eq!(&cat, b"hihi\0");
    assert!(matches!(
        bridge.call(imports["__strcat_chk"], &[s_buf, s_hi, 5], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(imports["__strchr_chk"], &[s_buf, u64::from(b'i'), 8], 100)
            .unwrap()
            .x0,
        s_buf + 1
    );
    assert_eq!(
        bridge
            .call(imports["__strncpy_chk"], &[data + 0x40, s_hi, 4, 4], 100)
            .unwrap()
            .x0,
        data + 0x40
    );
    assert!(matches!(
        bridge.call(imports["__strncpy_chk"], &[data + 0x40, s_hi, 5, 4], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(imports["__memmove_chk"], &[data + 0x60, s_hi, 3, 4], 100)
            .unwrap()
            .x0,
        data + 0x60
    );
    assert!(matches!(
        bridge.call(imports["__memmove_chk"], &[data + 0x60, s_hi, 5, 4], 100),
        Err(BridgeError::Aborted { .. })
    ));
    let s_tag = put_s(&mut bridge, 0x80, b"NDK\0");
    let s_msg = put_s(&mut bridge, 0x90, b"buf\0");
    assert_eq!(
        bridge
            .call(
                imports["__android_log_buf_write"],
                &[0, 4, s_tag, s_msg],
                100
            )
            .unwrap()
            .x0,
        3
    );
    assert_eq!(bridge.logcat().last().unwrap().1, "NDK");
    assert!(matches!(
        bridge.call(imports["__assert"], &[s_tag, 42, s_msg], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert!(matches!(
        bridge.call(imports["__read_chk"], &[3, data + 0x100, 10, 4], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert!(matches!(
        bridge.call(imports["__write_chk"], &[1, s_hi, 10, 4], 100),
        Err(BridgeError::Aborted { .. })
    ));

    // 2. Direct libc syscall wrappers & VFS stat/access/unlink
    assert_eq!(
        bridge.call(imports["getpagesize"], &[], 100).unwrap().x0,
        4096
    );
    assert_eq!(
        bridge.call(imports["getppid"], &[], 100).unwrap().x0,
        DEFAULT_PPID
    );
    assert_eq!(
        bridge.call(imports["getuid"], &[], 100).unwrap().x0,
        DEFAULT_UID
    );
    assert_eq!(
        bridge.call(imports["geteuid"], &[], 100).unwrap().x0,
        DEFAULT_UID
    );
    assert_eq!(bridge.call(imports["sched_yield"], &[], 100).unwrap().x0, 0);
    let p_file = put_s(&mut bridge, 0x100, b"/tmp/w12.txt\0");
    let fd = bridge
        .call(imports["open"], &[p_file, O_RDWR | O_CREAT, 0o644], 100)
        .unwrap()
        .x0;
    assert!((fd as i64) >= 3);
    assert_eq!(
        bridge
            .call(imports["write"], &[fd, s_hi, 2], 100)
            .unwrap()
            .x0,
        2
    );
    assert_eq!(
        bridge
            .call(imports["lseek"], &[fd, 0, SEEK_SET], 100)
            .unwrap()
            .x0,
        0
    );
    let rbuf = data + 0x120;
    assert_eq!(
        bridge
            .call(imports["read"], &[fd, rbuf, 2], 100)
            .unwrap()
            .x0,
        2
    );
    let mut got2 = [0u8; 2];
    bridge.memory().read(rbuf, &mut got2).unwrap();
    assert_eq!(&got2, b"hi");
    assert_eq!(bridge.call(imports["close"], &[fd], 100).unwrap().x0, 0);
    assert_eq!(
        bridge
            .call(imports["access"], &[p_file, 2], 100)
            .unwrap()
            .x0,
        0
    );
    let st_ptr = data + 0x140;
    assert_eq!(
        bridge
            .call(imports["stat"], &[p_file, st_ptr], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.memory().read_u64(st_ptr + 48).unwrap(), 2);
    assert_eq!(
        bridge
            .call(imports["lstat"], &[p_file, st_ptr], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.call(imports["unlink"], &[p_file], 100).unwrap().x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["access"], &[p_file, 0], 100)
            .unwrap()
            .x0 as i64,
        -1
    );

    // epoll_create / pipe / mmap / mprotect / munmap libc wrappers
    let ep = bridge.call(imports["epoll_create"], &[4], 100).unwrap().x0;
    assert!((ep as i64) >= 3);
    assert_eq!(bridge.call(imports["close"], &[ep], 100).unwrap().x0, 0);
    let mm = bridge
        .call(
            imports["mmap"],
            &[
                0,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                (-1i32) as i64 as u64,
                0,
            ],
            100,
        )
        .unwrap()
        .x0;
    assert_ne!(mm as i64, -1);
    assert_eq!(
        bridge
            .call(imports["mprotect"], &[mm, 4096, PROT_READ], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge.call(imports["munmap"], &[mm, 4096], 100).unwrap().x0,
        0
    );

    // 3. Pure libc strings / parse / ctype / wide chars / sigset
    let dst = data + 0x200;
    bridge.call(imports["strcpy"], &[dst, s_hi], 100).unwrap();
    bridge.call(imports["strcat"], &[dst, s_hi], 100).unwrap();
    bridge
        .call(imports["strncat"], &[dst, s_hi, 1], 100)
        .unwrap();
    let mut s5 = [0u8; 6];
    bridge.memory().read(dst, &mut s5).unwrap();
    assert_eq!(&s5, b"hihih\0");
    assert_eq!(
        bridge
            .call(imports["strrchr"], &[dst, u64::from(b'h')], 100)
            .unwrap()
            .x0,
        dst + 4
    );
    let s_num = put_s(&mut bridge, 0x220, b"  -42\0");
    assert_eq!(
        bridge.call(imports["atol"], &[s_num], 100).unwrap().x0 as i64,
        -42
    );
    assert_eq!(
        bridge.call(imports["atoll"], &[s_num], 100).unwrap().x0 as i64,
        -42
    );
    let s_flt = put_s(&mut bridge, 0x230, b"3.5x\0");
    let endp = data + 0x240;
    let fbits = bridge
        .call(imports["strtof"], &[s_flt, endp], 100)
        .unwrap()
        .x0;
    assert_eq!(f32::from_bits(fbits as u32), 3.5);
    assert_eq!(bridge.memory().read_u64(endp).unwrap(), s_flt + 3);
    assert_eq!(
        bridge
            .call(imports["isspace"], &[u64::from(b' ')], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["tolower"], &[u64::from(b'Z')], 100)
            .unwrap()
            .x0,
        u64::from(b'z')
    );
    assert_eq!(bridge.call(imports["ldiv"], &[17, 5], 100).unwrap().x0, 3);
    let w1 = data + 0x260;
    for (i, ch) in [b'a' as u32, b'b' as u32, b'c' as u32, 0u32]
        .iter()
        .enumerate()
    {
        bridge
            .memory_mut()
            .write_u32(w1 + i as u64 * 4, *ch)
            .unwrap();
    }
    assert_eq!(bridge.call(imports["wcslen"], &[w1], 100).unwrap().x0, 3);
    assert_eq!(
        bridge
            .call(imports["wmemchr"], &[w1, b'b' as u64, 3], 100)
            .unwrap()
            .x0,
        w1 + 4
    );
    assert_eq!(
        bridge
            .call(imports["wmemcmp"], &[w1, w1, 3], 100)
            .unwrap()
            .x0,
        0
    );
    let sigp = data + 0x280;
    bridge.call(imports["sigfillset"], &[sigp], 100).unwrap();
    assert_eq!(bridge.memory().read_u64(sigp).unwrap(), u64::MAX);
    bridge.call(imports["sigemptyset"], &[sigp], 100).unwrap();
    assert_eq!(bridge.memory().read_u64(sigp).unwrap(), 0);

    // 4. IEEE-754 libm f64 + f32
    let two_bits = 2.0f64.to_bits();
    let eight_bits = 8.0f64.to_bits();
    assert!(
        (f64::from_bits(bridge.call(imports["cbrt"], &[eight_bits], 100).unwrap().x0) - 2.0).abs()
            < 1e-12
    );
    assert!(
        (f64::from_bits(bridge.call(imports["log2"], &[eight_bits], 100).unwrap().x0) - 3.0).abs()
            < 1e-12
    );
    assert!(
        (f64::from_bits(
            bridge
                .call(imports["ldexp"], &[two_bits, 3], 100)
                .unwrap()
                .x0
        ) - 16.0)
            .abs()
            < 1e-12
    );
    let h = bridge
        .call(
            imports["hypotf"],
            &[u64::from(3.0f32.to_bits()), u64::from(4.0f32.to_bits())],
            100,
        )
        .unwrap()
        .x0;
    assert!((f32::from_bits(h as u32) - 5.0).abs() < 1e-6);
    assert_eq!(
        bridge
            .call(
                imports["finitef"],
                &[u64::from(f32::INFINITY.to_bits())],
                100
            )
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["finitef"], &[u64::from(1.0f32.to_bits())], 100)
            .unwrap()
            .x0,
        1
    );

    // 5. pthread_mutex_trylock / attr / setname_np
    let mtx = data + 0x300;
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_init"], &[mtx, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_trylock"], &[mtx], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_trylock"], &[mtx], 100)
            .unwrap()
            .x0,
        u64::from(EBUSY as u32)
    );
    assert_eq!(
        bridge
            .call(imports["pthread_mutex_unlock"], &[mtx], 100)
            .unwrap()
            .x0,
        0
    );
    let tname = put_s(&mut bridge, 0x320, b"worker\0");
    assert_eq!(
        bridge
            .call(imports["pthread_setname_np"], &[1000, tname], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.thread_name(), "worker");

    // 6. NDK ALooper_acquire/release, AConfiguration_getCountry, AAsset_getBuffer (freed on close)
    let looper = bridge
        .call(imports["ALooper_prepare"], &[1], 100)
        .unwrap()
        .x0;
    bridge
        .call(imports["ALooper_acquire"], &[looper], 100)
        .unwrap();
    bridge
        .call(imports["ALooper_release"], &[looper], 100)
        .unwrap();
    let cfg = bridge
        .call(imports["AConfiguration_new"], &[], 100)
        .unwrap()
        .x0;
    let ctry = data + 0x340;
    bridge
        .call(imports["AConfiguration_getCountry"], &[cfg, ctry], 100)
        .unwrap();
    let mut cc = [0u8; 2];
    bridge.memory().read(ctry, &mut cc).unwrap();
    assert_eq!(&cc, b"US");
    bridge
        .call(imports["AConfiguration_delete"], &[cfg], 100)
        .unwrap();

    bridge
        .vfs_add_readonly_file("/assets/buf.bin", b"xyzzy")
        .unwrap();
    let mgr = bridge
        .call(imports["AAssetManager_fromJava"], &[JNI_ENV_ADDR, 1], 100)
        .unwrap()
        .x0;
    let p_a = put_s(&mut bridge, 0x350, b"buf.bin\0");
    let asset = bridge
        .call(imports["AAssetManager_open"], &[mgr, p_a, 0], 100)
        .unwrap()
        .x0;
    let bptr = bridge
        .call(imports["AAsset_getBuffer"], &[asset], 100)
        .unwrap()
        .x0;
    assert_ne!(bptr, 0);
    let mut ab = [0u8; 5];
    bridge.memory().read(bptr, &mut ab).unwrap();
    assert_eq!(&ab, b"xyzzy");
    bridge.call(imports["AAsset_close"], &[asset], 100).unwrap();
    assert_eq!(bridge.live_alloc_count(), 0);
}

#[test]
fn wave13_bionic_data_chk_pthread_ndk_stdio_math_and_bsearch() {
    let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    let data = 0x5000_0000u64;
    let code = 0x5001_0000u64;
    bridge
        .memory_mut()
        .map(data, 8192, Perms::READ_WRITE, &[])
        .unwrap();
    // Guest int comparator for bsearch: `SUB W0, W0, W1; RET` on dereferenced u32 keys.
    // 0: LDR W0, [X0]  (0xb940_0000)
    // 1: LDR W1, [X1]  (0xb940_0021)
    // 2: SUB W0, W0, W1 (0x4b01_0000)
    // 3: RET           (0xd65f_03c0)
    let cmp_words = [0xb940_0000u32, 0xb940_0021, 0x4b01_0000, RET];
    let cmp_bytes: Vec<u8> = cmp_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bridge
        .memory_mut()
        .map(code, cmp_bytes.len(), Perms::EXECUTE, &cmp_bytes)
        .unwrap();

    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| -> u64 {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // 1. Data globals
    assert_eq!(imports["__stack_chk_guard"], STACK_CHK_GUARD_ADDR);
    assert_ne!(bridge.memory().read_u64(STACK_CHK_GUARD_ADDR).unwrap(), 0);
    assert_eq!(imports["__sF"], STDIO_SF_ADDR);
    assert_eq!(
        bridge.memory().read_u64(STDIN_PTR_ADDR).unwrap(),
        STDIO_SF_ADDR
    );
    assert_eq!(
        bridge.memory().read_u64(STDOUT_PTR_ADDR).unwrap(),
        STDIO_SF_ADDR + 16
    );
    assert_eq!(
        bridge.memory().read_u64(STDERR_PTR_ADDR).unwrap(),
        STDIO_SF_ADDR + 32
    );
    assert_eq!(
        bridge
            .call(imports["fileno"], &[STDIO_SF_ADDR + 16], 100)
            .unwrap()
            .x0,
        1
    );

    // 2. Remaining bionic_chk / compiler helpers
    let p_ro = put_s(&mut bridge, 0x00, b"/tmp/w13_o2.txt\0");
    assert_eq!(
        bridge
            .call(imports["__open_2"], &[p_ro, O_RDONLY | O_CREAT], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    let s_src = put_s(&mut bridge, 0x20, b"abc\0");
    let dst = data + 0x30;
    assert_eq!(
        bridge
            .call(imports["__strncpy_chk2"], &[dst, s_src, 4, 4, 4], 100)
            .unwrap()
            .x0,
        dst
    );
    assert!(matches!(
        bridge.call(imports["__strncpy_chk2"], &[dst, s_src, 4, 4, 3], 100),
        Err(BridgeError::Aborted { .. })
    ));
    let errbuf = data + 0x40;
    assert_eq!(
        bridge
            .call(
                imports["__gnu_strerror_r"],
                &[ENOENT as u64, errbuf, 64],
                100
            )
            .unwrap()
            .x0,
        errbuf
    );
    let mut ebytes = [0u8; 2];
    bridge.memory().read(errbuf, &mut ebytes).unwrap();
    assert_eq!(&ebytes, b"No");
    let fdset = data + 0x80;
    bridge.memory_mut().write_u64(fdset, 0).unwrap();
    bridge
        .call(imports["__FD_SET_chk"], &[5, fdset, 8], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["__FD_ISSET_chk"], &[5, fdset, 8], 100)
            .unwrap()
            .x0,
        1
    );
    bridge
        .call(imports["__FD_CLR_chk"], &[5, fdset, 8], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["__FD_ISSET_chk"], &[5, fdset, 8], 100)
            .unwrap()
            .x0,
        0
    );
    assert!(matches!(
        bridge.call(imports["__FD_SET_chk"], &[64, fdset, 8], 100),
        Err(BridgeError::Aborted { .. })
    ));
    let prop_val = data + 0x90;
    bridge
        .memory_mut()
        .write_u64(prop_val, 0xaaaa_bbbb)
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["__system_property_get"], &[s_src, prop_val], 100)
            .unwrap()
            .x0,
        0
    );
    let mut zero = [1u8; 1];
    bridge.memory().read(prop_val, &mut zero).unwrap();
    assert_eq!(zero[0], 0);
    assert_eq!(bridge.call(imports["__gcov_dump"], &[], 100).unwrap().x0, 0);
    assert_eq!(
        bridge.call(imports["__gcov_flush"], &[], 100).unwrap().x0,
        0
    );

    // 3. Remaining pthread
    let cattr = data + 0x100;
    assert_eq!(
        bridge
            .call(imports["pthread_condattr_init"], &[cattr], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(
                imports["pthread_condattr_setclock"],
                &[cattr, CLOCK_MONOTONIC],
                100
            )
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["pthread_condattr_destroy"], &[cattr], 100)
            .unwrap()
            .x0,
        0
    );
    let saddr_p = data + 0x110;
    let ssz_p = data + 0x118;
    assert_eq!(
        bridge
            .call(
                imports["pthread_attr_getstack"],
                &[cattr, saddr_p, ssz_p],
                100
            )
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.memory().read_u64(saddr_p).unwrap(), STACK_BASE);
    assert_eq!(bridge.memory().read_u64(ssz_p).unwrap(), STACK_SIZE as u64);
    assert_eq!(
        bridge
            .call(imports["pthread_getattr_np"], &[1000, data + 0x120], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(
                imports["pthread_getschedparam"],
                &[1000, data + 0x160, data + 0x164],
                100
            )
            .unwrap()
            .x0,
        0
    );
    let mtx = data + 0x170;
    let cond = data + 0x180;
    bridge
        .call(imports["pthread_mutex_init"], &[mtx, 0], 100)
        .unwrap();
    bridge
        .call(imports["pthread_cond_init"], &[cond, 0], 100)
        .unwrap();
    bridge
        .call(imports["pthread_mutex_lock"], &[mtx], 100)
        .unwrap();
    assert_eq!(
        bridge
            .call(
                imports["pthread_cond_timedwait"],
                &[cond, mtx, data + 0x190],
                100
            )
            .unwrap()
            .x0,
        u64::from(ETIMEDOUT as u32)
    );

    // 4. Remaining NDK
    let cfg = bridge
        .call(imports["AConfiguration_new"], &[], 100)
        .unwrap()
        .x0;
    assert_eq!(
        bridge
            .call(imports["AConfiguration_getScreenWidthDp"], &[cfg], 100)
            .unwrap()
            .x0,
        360
    );
    assert_eq!(
        bridge
            .call(imports["AConfiguration_getScreenHeightDp"], &[cfg], 100)
            .unwrap()
            .x0,
        640
    );
    assert_eq!(
        bridge
            .call(imports["AConfiguration_getNavHidden"], &[cfg], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["AConfiguration_getScreenSize"], &[cfg], 100)
            .unwrap()
            .x0,
        2
    );
    let mgr = bridge
        .call(imports["AAssetManager_fromJava"], &[JNI_ENV_ADDR, 1], 100)
        .unwrap()
        .x0;
    bridge
        .call(imports["AConfiguration_fromAssetManager"], &[cfg, mgr], 100)
        .unwrap();
    let win = bridge
        .call(
            imports["ANativeWindow_fromSurface"],
            &[JNI_ENV_ADDR, 0x77],
            100,
        )
        .unwrap()
        .x0;
    assert_ne!(win, 0);
    assert_eq!(
        bridge
            .call(imports["ANativeWindow_getWidth"], &[win], 100)
            .unwrap()
            .x0,
        1280
    );
    bridge
        .vfs_add_readonly_file("/assets/fd.bin", b"012345")
        .unwrap();
    let p_fd = put_s(&mut bridge, 0x1a0, b"fd.bin\0");
    let asset = bridge
        .call(imports["AAssetManager_open"], &[mgr, p_fd, 0], 100)
        .unwrap()
        .x0;
    let out_start = data + 0x1b0;
    let out_len = data + 0x1b8;
    let afd = bridge
        .call(
            imports["AAsset_openFileDescriptor"],
            &[asset, out_start, out_len],
            100,
        )
        .unwrap()
        .x0;
    assert!((afd as i64) >= 3);
    assert_eq!(bridge.memory().read_u64(out_start).unwrap(), 0);
    assert_eq!(bridge.memory().read_u64(out_len).unwrap(), 6);
    bridge.call(imports["close"], &[afd], 100).unwrap();
    bridge.call(imports["AAsset_close"], &[asset], 100).unwrap();

    // 5. stdio / VFS rename / ftruncate / time roundtrip / puts / libm / wctype / bsearch
    let p_f = put_s(&mut bridge, 0x200, b"/tmp/s13.txt\0");
    let p_f2 = put_s(&mut bridge, 0x220, b"/tmp/s13_r.txt\0");
    let p_mode = put_s(&mut bridge, 0x240, b"w+\0");
    let fp = bridge
        .call(imports["fopen"], &[p_f, p_mode], 100)
        .unwrap()
        .x0;
    assert_ne!(fp, 0);
    assert_eq!(
        bridge
            .call(imports["fwrite"], &[s_src, 1, 3, fp], 100)
            .unwrap()
            .x0,
        3
    );
    assert_eq!(bridge.call(imports["ftell"], &[fp], 100).unwrap().x0, 3);
    assert_eq!(
        bridge
            .call(imports["fseek"], &[fp, 0, SEEK_SET], 100)
            .unwrap()
            .x0,
        0
    );
    let rbuf = data + 0x250;
    assert_eq!(
        bridge
            .call(imports["fread"], &[rbuf, 1, 3, fp], 100)
            .unwrap()
            .x0,
        3
    );
    let mut rd3 = [0u8; 3];
    bridge.memory().read(rbuf, &mut rd3).unwrap();
    assert_eq!(&rd3, b"abc");
    assert_eq!(bridge.call(imports["fclose"], &[fp], 100).unwrap().x0, 0);
    assert_eq!(
        bridge
            .call(imports["rename"], &[p_f, p_f2], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(bridge.call(imports["remove"], &[p_f2], 100).unwrap().x0, 0);
    bridge.clear_output();
    bridge.call(imports["puts"], &[s_src], 100).unwrap();
    assert_eq!(bridge.stdout(), b"abc\n");

    // gmtime <-> mktime roundtrip (2024-01-01 00:00:00 UTC = 1704067200)
    let tp = data + 0x260;
    bridge.memory_mut().write_u64(tp, 1_704_067_200).unwrap();
    let tm_ptr = bridge.call(imports["gmtime"], &[tp], 100).unwrap().x0;
    assert_ne!(tm_ptr, 0);
    assert_eq!(
        bridge.call(imports["mktime"], &[tm_ptr], 100).unwrap().x0,
        1_704_067_200
    );

    // libm frexp / modf / sincos / nextafter / remquof + wctype
    let exp_p = data + 0x270;
    let m_bits = bridge
        .call(imports["frexp"], &[8.0f64.to_bits(), exp_p], 100)
        .unwrap()
        .x0;
    assert!((f64::from_bits(m_bits) - 0.5).abs() < 1e-12);
    assert_eq!(bridge.memory().read_u32(exp_p).unwrap(), 4);
    assert_eq!(
        bridge
            .call(imports["iswalpha_l"], &[b'A' as u64, 0], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["towupper_l"], &[b'z' as u64, 0], 100)
            .unwrap()
            .x0,
        b'Z' as u64
    );

    // rand/srand deterministic + getcwd + bsearch via guest comparator
    bridge.call(imports["srand"], &[42], 100).unwrap();
    let r1 = bridge.call(imports["rand"], &[], 100).unwrap().x0;
    bridge.call(imports["srand"], &[42], 100).unwrap();
    assert_eq!(bridge.call(imports["rand"], &[], 100).unwrap().x0, r1);
    let cwd = data + 0x280;
    assert_eq!(
        bridge.call(imports["getcwd"], &[cwd, 8], 100).unwrap().x0,
        cwd
    );
    let arr = data + 0x300;
    for (i, v) in [10u32, 20, 30, 40].iter().enumerate() {
        bridge
            .memory_mut()
            .write_u32(arr + i as u64 * 4, *v)
            .unwrap();
    }
    let key = data + 0x320;
    bridge.memory_mut().write_u32(key, 30).unwrap();
    let found = bridge
        .call(imports["bsearch"], &[key, arr, 4, 4, code], 500)
        .unwrap()
        .x0;
    assert_eq!(found, arr + 8);
    bridge.memory_mut().write_u32(key, 25).unwrap();
    assert_eq!(
        bridge
            .call(imports["bsearch"], &[key, arr, 4, 4, code], 500)
            .unwrap()
            .x0,
        0
    );
}

#[test]
fn wave14_egl_gles_trap_wiring_and_ahardwarebuffer() {
    let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    assert!(imports.len() >= 457);
    assert!(bridge.gles().is_none(), "GLES must be lazy-initialized");

    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 8192, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| -> u64 {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // 1. AHardwareBuffer_acquire / release
    assert_eq!(
        bridge
            .call(imports["AHardwareBuffer_acquire"], &[0x1234], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["AHardwareBuffer_release"], &[0x1234], 100)
            .unwrap()
            .x0,
        0
    );

    // 2. eglGetProcAddress exact lookup + fail-closed unknown
    let s_gl_clear = put_s(&mut bridge, 0x00, b"glClearColor\0");
    let s_unknown = put_s(&mut bridge, 0x20, b"glNoSuchProc\0");
    assert_eq!(
        bridge
            .call(imports["eglGetProcAddress"], &[s_gl_clear], 100)
            .unwrap()
            .x0,
        imports["glClearColor"]
    );
    assert_eq!(
        bridge
            .call(imports["eglGetProcAddress"], &[s_unknown], 100)
            .unwrap()
            .x0,
        0
    );

    // 3. Full software EGL lifecycle through trap stubs
    let dpy = bridge.call(imports["eglGetDisplay"], &[0], 100).unwrap().x0;
    assert_ne!(dpy, 0);
    assert!(bridge.gles().is_some());
    let maj_p = data + 0x40;
    let min_p = data + 0x44;
    assert_eq!(
        bridge
            .call(imports["eglInitialize"], &[dpy, maj_p, min_p], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(bridge.memory().read_u32(maj_p).unwrap(), 1);
    let cfg_p = data + 0x50;
    let num_cfg_p = data + 0x58;
    assert_eq!(
        bridge
            .call(
                imports["eglChooseConfig"],
                &[dpy, 0, cfg_p, 1, num_cfg_p],
                100
            )
            .unwrap()
            .x0,
        1
    );
    assert_eq!(bridge.memory().read_u32(num_cfg_p).unwrap(), 1);
    let cfg = bridge.memory().read_u64(cfg_p).unwrap();
    let red_p = data + 0x60;
    assert_eq!(
        bridge
            .call(
                imports["eglGetConfigAttrib"],
                &[dpy, cfg, 0x3024, red_p], // EGL_RED_SIZE
                100,
            )
            .unwrap()
            .x0,
        1
    );
    assert_eq!(bridge.memory().read_u32(red_p).unwrap(), 8);
    let ctx = bridge
        .call(imports["eglCreateContext"], &[dpy, cfg, 0, 0], 100)
        .unwrap()
        .x0;
    assert_ne!(ctx, 0);
    let attrs_p = data + 0x70;
    for (i, v) in [0x3057u32, 4, 0x3056, 4, 0x3038].iter().enumerate() {
        bridge
            .memory_mut()
            .write_u32(attrs_p + i as u64 * 4, *v)
            .unwrap();
    }
    let surf = bridge
        .call(
            imports["eglCreatePbufferSurface"],
            &[dpy, cfg, attrs_p],
            100,
        )
        .unwrap()
        .x0;
    assert_ne!(surf, 0);
    assert_eq!(
        bridge
            .call(imports["eglMakeCurrent"], &[dpy, surf, surf, ctx], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["eglGetCurrentContext"], &[], 100)
            .unwrap()
            .x0,
        ctx
    );
    let w_p = data + 0x64;
    assert_eq!(
        bridge
            .call(imports["eglQuerySurface"], &[dpy, surf, 0x3057, w_p], 100) // EGL_WIDTH
            .unwrap()
            .x0,
        1
    );
    assert_eq!(bridge.memory().read_u32(w_p).unwrap(), 4);
    assert_eq!(
        bridge
            .call(imports["eglSwapInterval"], &[dpy, 0], 100)
            .unwrap()
            .x0,
        1
    );

    // 4. GLES clear + ReadPixels exact pixel parity through trap stubs
    bridge
        .call(imports["glViewport"], &[0, 0, 4, 4], 100)
        .unwrap();
    bridge
        .call(
            imports["glClearColor"],
            &[
                u64::from(1.0f32.to_bits()),
                0,
                0,
                u64::from(1.0f32.to_bits()),
            ],
            100,
        )
        .unwrap();
    bridge.call(imports["glClear"], &[0x4000], 100).unwrap();
    let px_buf = data + 0x100;
    bridge
        .call(
            imports["glReadPixels"],
            &[0, 0, 4, 4, 0x1908, 0x1401, px_buf],
            200,
        )
        .unwrap();
    let mut px = [0u8; 4];
    bridge.memory().read(px_buf, &mut px).unwrap();
    assert_eq!(px, [255, 0, 0, 255]);
    assert_eq!(bridge.call(imports["glGetError"], &[], 100).unwrap().x0, 0);

    // 5. glGetString + Gen/Delete buffers/textures/framebuffers
    let ver_ptr = bridge
        .call(imports["glGetString"], &[0x1F02], 100)
        .unwrap()
        .x0;
    assert_ne!(ver_ptr, 0);
    let ids_p = data + 0x200;
    bridge
        .call(imports["glGenBuffers"], &[1, ids_p], 100)
        .unwrap();
    let bid = bridge.memory().read_u32(ids_p).unwrap();
    assert_ne!(bid, 0);
    bridge
        .call(imports["glBindBuffer"], &[0x8892, u64::from(bid)], 100)
        .unwrap();
    bridge
        .call(imports["glDeleteBuffers"], &[1, ids_p], 100)
        .unwrap();
    bridge
        .call(imports["glGenFramebuffers"], &[1, ids_p], 100)
        .unwrap();
    let fid = bridge.memory().read_u32(ids_p).unwrap();
    assert_ne!(fid, 0);
    bridge
        .call(imports["glDeleteFramebuffers"], &[1, ids_p], 100)
        .unwrap();

    // 6. Teardown
    assert_eq!(
        bridge
            .call(imports["eglSwapBuffers"], &[dpy, surf], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["eglDestroySurface"], &[dpy, surf], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["eglDestroyContext"], &[dpy, ctx], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["eglTerminate"], &[dpy], 100)
            .unwrap()
            .x0,
        1
    );
    assert_eq!(
        bridge
            .call(imports["eglGetCurrentContext"], &[], 100)
            .unwrap()
            .x0,
        0
    );
}

#[test]
fn wave15_bionic_chk_mediandk_aimage_and_sandboxed_libc() {
    let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    assert!(imports.len() >= 598);

    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| -> u64 {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // 1. Read-only NDK/libc data globals & empty dyninit section markers
    assert_eq!(
        imports["__start_ls_rbx_dyninit1"],
        imports["__stop_ls_rbx_dyninit1"]
    );
    let mut mime = [0u8; 5];
    bridge
        .memory()
        .read(imports["AMEDIAFORMAT_KEY_MIME"], &mut mime)
        .unwrap();
    assert_eq!(&mime, b"mime\0");
    let mut lo6 = [0u8; 16];
    bridge
        .memory()
        .read(imports["in6addr_loopback"], &mut lo6)
        .unwrap();
    assert_eq!(lo6[15], 1);
    assert_eq!(bridge.memory().read_u32(imports["optind"]).unwrap(), 1);

    // 2. Remaining bionic_chk overflow checks
    let p_file = put_s(&mut bridge, 0x00, b"/tmp/w15.bin\0");
    let p_mode = put_s(&mut bridge, 0x20, b"w+\0");
    let s_hi = put_s(&mut bridge, 0x30, b"hello\0");
    let fp = bridge
        .call(imports["fopen"], &[p_file, p_mode], 100)
        .unwrap()
        .x0;
    assert_ne!(fp, 0);
    assert_eq!(
        bridge
            .call(imports["__fwrite_chk"], &[s_hi, 8, 1, 5, fp], 100)
            .unwrap()
            .x0,
        5
    );
    assert!(matches!(
        bridge.call(imports["__fwrite_chk"], &[s_hi, 4, 1, 5, fp], 100),
        Err(BridgeError::Aborted { .. })
    ));
    bridge
        .call(imports["fseek"], &[fp, 0, SEEK_SET], 100)
        .unwrap();
    let rbuf = data + 0x40;
    assert_eq!(
        bridge
            .call(imports["__fread_chk"], &[rbuf, 8, 1, 5, fp], 100)
            .unwrap()
            .x0,
        5
    );
    assert!(matches!(
        bridge.call(imports["__fread_chk"], &[rbuf, 4, 1, 5, fp], 100),
        Err(BridgeError::Aborted { .. })
    ));
    bridge.call(imports["fclose"], &[fp], 100).unwrap();
    assert!(matches!(
        bridge.call(imports["__readlink_chk"], &[s_hi, rbuf, 10, 4], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert!(matches!(
        bridge.call(imports["__sendto_chk"], &[3, s_hi, 10, 4, 0, 0, 0], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(imports["__vsnprintf_chk"], &[rbuf, 4, 0, 4, s_hi, 0], 100)
            .unwrap()
            .x0,
        5
    );
    let mut trunc = [0u8; 4];
    bridge.memory().read(rbuf, &mut trunc).unwrap();
    assert_eq!(&trunc, b"hel\0");
    assert!(matches!(
        bridge.call(imports["__vsprintf_chk"], &[rbuf, 0, 4, s_hi, 0], 100),
        Err(BridgeError::Aborted { .. })
    ));

    // 3. Honest fail-closed MediaNDK / AImage / host-net / subprocess stubs
    assert_eq!(
        bridge
            .call(imports["AMediaCodec_createDecoderByType"], &[s_hi], 100)
            .unwrap()
            .x0,
        0
    );
    assert_eq!(
        bridge
            .call(imports["AMediaCodec_configure"], &[0, 0, 0, 0, 0], 100)
            .unwrap()
            .x0 as i64,
        -10_001
    );
    assert_eq!(
        bridge
            .call(
                imports["AImageReader_newWithUsage"],
                &[16, 16, 1, 0, 2, 0],
                100
            )
            .unwrap()
            .x0 as i64,
        -10_001
    );
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["socket"], &[AF_UNIX, SOCK_STREAM, 0], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), ENOSYS);
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge.call(imports["fork"], &[], 100).unwrap().x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), ENOSYS);
    assert_eq!(
        bridge
            .call(imports["getaddrinfo"], &[s_hi, 0, 0, 0], 100)
            .unwrap()
            .x0 as i64,
        -4
    );
    assert_ne!(
        bridge
            .call(imports["gai_strerror"], &[(-4i32) as i64 as u64], 100)
            .unwrap()
            .x0,
        0
    );

    // 4. gethostname / printf / strcoll_l / localeconv / vsnprintf
    let host = data + 0x80;
    assert_eq!(
        bridge
            .call(imports["gethostname"], &[host, 32], 100)
            .unwrap()
            .x0,
        0
    );
    let mut hbuf = [0u8; 12];
    bridge.memory().read(host, &mut hbuf).unwrap();
    assert_eq!(&hbuf, b"a64-sandbox\0");
    bridge.clear_output();
    let fmt = put_s(&mut bridge, 0xa0, b"n=%d\0");
    bridge.call(imports["printf"], &[fmt, 7], 100).unwrap();
    assert_eq!(bridge.stdout(), b"n=7");
    assert_eq!(
        bridge
            .call(imports["strcoll_l"], &[s_hi, s_hi, 0], 100)
            .unwrap()
            .x0,
        0
    );
    assert_ne!(bridge.call(imports["localeconv"], &[], 100).unwrap().x0, 0);
    assert_eq!(
        bridge
            .call(imports["vsnprintf"], &[rbuf, 6, s_hi, 0], 100)
            .unwrap()
            .x0,
        5
    );
}

#[test]
fn wave16_final_16_symbols_and_utf8_strftime_getopt_setjmp() {
    let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
    let imports = BionicJniBridge::bionic_imports();
    assert_eq!(imports.len(), 904);

    let data = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(data, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let put_s = |b: &mut BionicJniBridge, off: u64, s: &[u8]| -> u64 {
        b.memory_mut().write(data + off, s).unwrap();
        data + off
    };

    // 1. erff / erfcf accuracy
    let e0 = f32::from_bits(
        bridge
            .call(imports["erff"], &[u64::from(0.0f32.to_bits())], 100)
            .unwrap()
            .x0 as u32,
    );
    let e1 = f32::from_bits(
        bridge
            .call(imports["erff"], &[u64::from(1.0f32.to_bits())], 100)
            .unwrap()
            .x0 as u32,
    );
    let ec1 = f32::from_bits(
        bridge
            .call(imports["erfcf"], &[u64::from(1.0f32.to_bits())], 100)
            .unwrap()
            .x0 as u32,
    );
    assert_eq!(e0, 0.0);
    assert!((e1 - 0.842_700_8).abs() < 1e-5);
    assert!((ec1 - 0.157_299_2).abs() < 1e-5);

    // 2. UTF-8 <-> UTF-32 multibyte codecs (2-byte 'é' = 0x00E9)
    let u8_s = put_s(&mut bridge, 0x00, &[0xc3, 0xa9, b'A', 0]);
    let wc_out = data + 0x20;
    assert_eq!(
        bridge
            .call(imports["mbrlen"], &[u8_s, 4, 0], 100)
            .unwrap()
            .x0,
        2
    );
    assert_eq!(
        bridge
            .call(imports["mbrtowc"], &[wc_out, u8_s, 4, 0], 100)
            .unwrap()
            .x0,
        2
    );
    assert_eq!(bridge.memory().read_u32(wc_out).unwrap(), 0x00e9);
    let mb_out = data + 0x30;
    assert_eq!(
        bridge
            .call(imports["wcrtomb"], &[mb_out, 0x00e9, 0], 100)
            .unwrap()
            .x0,
        2
    );
    let mut enc2 = [0u8; 2];
    bridge.memory().read(mb_out, &mut enc2).unwrap();
    assert_eq!(enc2, [0xc3, 0xa9]);
    let src_pp = data + 0x40;
    let warr = data + 0x50;
    bridge.memory_mut().write_u64(src_pp, u8_s).unwrap();
    assert_eq!(
        bridge
            .call(imports["mbsrtowcs"], &[warr, src_pp, 8, 0], 100)
            .unwrap()
            .x0,
        2
    );
    assert_eq!(bridge.memory().read_u32(warr).unwrap(), 0x00e9);
    assert_eq!(bridge.memory().read_u32(warr + 4).unwrap(), u32::from(b'A'));
    assert_eq!(bridge.memory().read_u64(src_pp).unwrap(), 0);
    // Roundtrip back via wcsnrtombs
    let mb_rt = data + 0x70;
    bridge.memory_mut().write_u64(src_pp, warr).unwrap();
    assert_eq!(
        bridge
            .call(imports["wcsnrtombs"], &[mb_rt, src_pp, 3, 16, 0], 100)
            .unwrap()
            .x0,
        3
    );
    let mut rt = [0u8; 4];
    bridge.memory().read(mb_rt, &mut rt).unwrap();
    assert_eq!(rt, [0xc3, 0xa9, b'A', 0]);
    // Invalid UTF-8 rejected with EILSEQ (84)
    let bad = put_s(&mut bridge, 0x80, &[0xff, 0]);
    bridge.set_errno(0).unwrap();
    assert_eq!(
        bridge
            .call(imports["mbrlen"], &[bad, 1, 0], 100)
            .unwrap()
            .x0 as i64,
        -1
    );
    assert_eq!(bridge.errno().unwrap(), 84);

    // 3. fputwc / getwc on VFS stdio stream
    let p_f = put_s(&mut bridge, 0x90, b"/tmp/wc16.txt\0");
    let p_m = put_s(&mut bridge, 0xa0, b"w+\0");
    let fp = bridge.call(imports["fopen"], &[p_f, p_m], 100).unwrap().x0;
    assert_eq!(
        bridge
            .call(imports["fputwc"], &[0x00e9, fp], 100)
            .unwrap()
            .x0,
        0x00e9
    );
    bridge
        .call(imports["fseek"], &[fp, 0, SEEK_SET], 100)
        .unwrap();
    assert_eq!(
        bridge.call(imports["getwc"], &[fp], 100).unwrap().x0,
        0x00e9
    );
    bridge.call(imports["fclose"], &[fp], 100).unwrap();

    // 4. strftime / strftime_l (2024-01-01 00:00:00 UTC)
    let tp = data + 0xb0;
    bridge.memory_mut().write_u64(tp, 1_704_067_200).unwrap();
    let tm = bridge.call(imports["gmtime"], &[tp], 100).unwrap().x0;
    let fmt = put_s(&mut bridge, 0xc0, b"%F %T %Z\0");
    let tbuf = data + 0xe0;
    let n = bridge
        .call(imports["strftime"], &[tbuf, 64, fmt, tm], 100)
        .unwrap()
        .x0;
    let mut ts = vec![0u8; n as usize];
    bridge.memory().read(tbuf, &mut ts).unwrap();
    assert_eq!(&ts, b"2024-01-01 00:00:00 UTC");
    assert_eq!(
        bridge
            .call(imports["strftime_l"], &[tbuf, 64, fmt, tm, 0], 100)
            .unwrap()
            .x0,
        n
    );

    // 5. getopt_long short + --long=val
    let a0 = put_s(&mut bridge, 0x120, b"app\0");
    let a1 = put_s(&mut bridge, 0x130, b"-v\0");
    let a2 = put_s(&mut bridge, 0x140, b"--out=foo\0");
    let argv = data + 0x150;
    bridge.memory_mut().write_u64(argv, a0).unwrap();
    bridge.memory_mut().write_u64(argv + 8, a1).unwrap();
    bridge.memory_mut().write_u64(argv + 16, a2).unwrap();
    let opts = put_s(&mut bridge, 0x170, b"v\0");
    assert_eq!(
        bridge
            .call(imports["getopt_long"], &[3, argv, opts, 0, 0], 100)
            .unwrap()
            .x0,
        u64::from(b'v')
    );
    let long_name = put_s(&mut bridge, 0x180, b"out\0");
    let lopts = data + 0x1a0;
    bridge.memory_mut().write_u64(lopts, long_name).unwrap();
    bridge.memory_mut().write_u32(lopts + 8, 1).unwrap(); // required_argument
    bridge.memory_mut().write_u64(lopts + 16, 0).unwrap(); // flag = NULL
    bridge
        .memory_mut()
        .write_u32(lopts + 24, u32::from(b'o'))
        .unwrap();
    assert_eq!(
        bridge
            .call(imports["getopt_long"], &[3, argv, opts, lopts, 0], 100)
            .unwrap()
            .x0,
        u64::from(b'o')
    );
    let optarg_ptr = bridge.memory().read_u64(imports["optarg"]).unwrap();
    let mut ov = [0u8; 4];
    bridge.memory().read(optarg_ptr, &mut ov).unwrap();
    assert_eq!(&ov, b"foo\0");

    // 6. setjmp / longjmp (invalid env fails closed; valid env returns non-zero val)
    let jbuf = data + 0x200;
    assert!(matches!(
        bridge.call(imports["longjmp"], &[jbuf, 7], 100),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(bridge.call(imports["setjmp"], &[jbuf], 100).unwrap().x0, 0);
    assert_eq!(
        bridge.call(imports["longjmp"], &[jbuf, 0], 100).unwrap().x0,
        1
    );
    assert_eq!(
        bridge.call(imports["longjmp"], &[jbuf, 7], 100).unwrap().x0,
        7
    );
}

#[test]
fn wave16_libroblox_585_of_585_audit_and_link_readiness() {
    let apk_path =
        std::path::Path::new(r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk");
    if !apk_path.exists() {
        return;
    }
    let apk = std::fs::read(apk_path).expect("read apk");
    let eocd_pos = apk
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("EOCD");
    let cd_size =
        u32::from_le_bytes(apk[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let target = b"lib/arm64-v8a/libroblox.so";
    let mut p = cd_off;
    let mut found = None;
    while p + 46 <= cd_off + cd_size {
        if &apk[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes(apk[p + 10..p + 12].try_into().unwrap());
        let comp_sz = u32::from_le_bytes(apk[p + 20..p + 24].try_into().unwrap()) as usize;
        let uncomp_sz = u32::from_le_bytes(apk[p + 24..p + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(apk[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(apk[p + 30..p + 32].try_into().unwrap()) as usize;
        let comm_len = u16::from_le_bytes(apk[p + 32..p + 34].try_into().unwrap()) as usize;
        let lfh_off = u32::from_le_bytes(apk[p + 42..p + 46].try_into().unwrap()) as usize;
        let name = &apk[p + 46..p + 46 + name_len];
        if name == target {
            found = Some((method, comp_sz, uncomp_sz, lfh_off));
            break;
        }
        p += 46 + name_len + extra_len + comm_len;
    }
    let (method, comp_sz, uncomp_sz, lfh_off) = found.expect("libroblox.so entry");
    let ln = u16::from_le_bytes(apk[lfh_off + 26..lfh_off + 28].try_into().unwrap()) as usize;
    let le = u16::from_le_bytes(apk[lfh_off + 28..lfh_off + 30].try_into().unwrap()) as usize;
    let data_start = lfh_off + 30 + ln + le;
    let raw = &apk[data_start..data_start + comp_sz];
    let so = match method {
        0 => raw.to_vec(),
        8 => a64_runtime::deflate::inflate_raw(raw, uncomp_sz).expect("inflate libroblox.so"),
        other => panic!("unexpected zip method {other}"),
    };
    assert_eq!(so.len(), 111_912_920);
    let imports = BionicJniBridge::bionic_imports();
    let audit = elf_dynlink::audit_dso("libroblox.so", &so, &imports).expect("audit libroblox.so");
    assert_eq!(audit.needed.len(), 10);
    assert_eq!(audit.android_rela_count, 604_382);
    assert_eq!(audit.rela_count, 604_933);
    assert_eq!(audit.resolved_imports.len(), 585);
    assert!(
        audit.unresolved_imports.is_empty(),
        "unexpected unresolved: {:?}",
        audit.unresolved_imports
    );
}

#[test]
fn wave17_libroblox_relocate_link_and_init_array_dbt_probe() {
    let apk_path =
        std::path::Path::new(r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk");
    if !apk_path.exists() {
        return;
    }
    let apk = std::fs::read(apk_path).expect("read apk");
    let eocd_pos = apk
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("EOCD");
    let cd_size =
        u32::from_le_bytes(apk[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let target = b"lib/arm64-v8a/libroblox.so";
    let mut p = cd_off;
    let mut found = None;
    while p + 46 <= cd_off + cd_size {
        if &apk[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes(apk[p + 10..p + 12].try_into().unwrap());
        let comp_sz = u32::from_le_bytes(apk[p + 20..p + 24].try_into().unwrap()) as usize;
        let uncomp_sz = u32::from_le_bytes(apk[p + 24..p + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(apk[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(apk[p + 30..p + 32].try_into().unwrap()) as usize;
        let comm_len = u16::from_le_bytes(apk[p + 32..p + 34].try_into().unwrap()) as usize;
        let lfh_off = u32::from_le_bytes(apk[p + 42..p + 46].try_into().unwrap()) as usize;
        if &apk[p + 46..p + 46 + name_len] == target {
            found = Some((method, comp_sz, uncomp_sz, lfh_off));
            break;
        }
        p += 46 + name_len + extra_len + comm_len;
    }
    let (method, comp_sz, uncomp_sz, lfh_off) = found.expect("libroblox.so entry");
    let ln = u16::from_le_bytes(apk[lfh_off + 26..lfh_off + 28].try_into().unwrap()) as usize;
    let le = u16::from_le_bytes(apk[lfh_off + 28..lfh_off + 30].try_into().unwrap()) as usize;
    let raw = &apk[lfh_off + 30 + ln + le..lfh_off + 30 + ln + le + comp_sz];
    let so = match method {
        0 => raw.to_vec(),
        8 => a64_runtime::deflate::inflate_raw(raw, uncomp_sz).expect("inflate libroblox.so"),
        other => panic!("unexpected zip method {other}"),
    };

    // Full sandboxed link inside GuestMemory (zero host execution!).
    let mut bridge = BionicJniBridge::link(&[("libroblox.so", &so)])
        .expect("full link of libroblox.so with 604,933 relocs + 585/585 imports");
    let dso = &bridge.dsos()[0];
    let bias = dso.load_bias;
    let rx_end = bias + 0x648_7e30;
    let init_entries = bridge.init_array_entries();
    println!(
        "libroblox.so linked: bias={bias:#x} relro={:?} init_array_len={} jni_onload={:?}",
        dso.relro_range,
        init_entries.len(),
        bridge
            .lookup_symbol("JNI_OnLoad")
            .map(|v| format!("{v:#x}")),
    );
    assert_eq!(init_entries.len(), 2376);
    assert!(bridge.lookup_symbol("JNI_OnLoad").is_some());
    for (i, &va) in init_entries.iter().take(25).enumerate() {
        assert!(
            va >= bias && va < rx_end && va.is_multiple_of(4),
            "DT_INIT_ARRAY[{i}]={va:#x} outside RX [{bias:#x}, {rx_end:#x})"
        );
    }

    // Execute DT_INIT_ARRAY[0..25] strictly inside DbtEngine::run_with_traps (persistent state, zero host exec).
    let mut ok_count = 0usize;
    let mut total_insns = 0u64;
    let mut total_traps = 0u64;
    let mut stop_reasons: std::collections::BTreeMap<String, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (i, &entry_va) in init_entries.iter().take(25).enumerate() {
        let rel_va = entry_va - bias;
        match bridge.call(entry_va, &[], 100_000) {
            Ok(out) => {
                ok_count += 1;
                total_insns = total_insns.saturating_add(out.instructions);
                total_traps = total_traps.saturating_add(out.trap_calls);
                println!(
                    "DT_INIT_ARRAY[{i}] (va={entry_va:#x}, rel={rel_va:#x}): OK x0={:#x} insns={} traps={} live_allocs={}",
                    out.x0, out.instructions, out.trap_calls, out.live_alloc_count
                );
            }
            Err(err) => {
                let msg = err.to_string();
                println!("DT_INIT_ARRAY[{i}] (va={entry_va:#x}, rel={rel_va:#x}): STOPPED {msg}");
                stop_reasons.entry(msg).or_default().push(i);
            }
        }
        if let Some(code) = bridge.exit_status() {
            println!("DT_INIT_ARRAY[{i}] set exit_status={code}; stopping loop");
            break;
        }
    }
    println!(
        "DT_INIT_ARRAY[0..25] summary: ok={ok_count}/25 total_insns={total_insns} total_traps={total_traps} live_allocs={} live_bytes={} unique_stops={}",
        bridge.live_alloc_count(),
        bridge.live_alloc_bytes(),
        stop_reasons.len()
    );
    for (reason, idxs) in &stop_reasons {
        println!("  stop {idxs:?}: {reason}");
    }
}

#[test]
fn fdroid_chromium_libchrome_so_audit_probe() {
    let apk_path =
        std::path::Path::new(r"c:\Users\Admin\Downloads\org.chromium.chrome.fdroid_819506004.apk");
    if !apk_path.exists() {
        return;
    }
    let apk = std::fs::read(apk_path).expect("read chromium apk");
    let eocd_pos = apk
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("EOCD");
    let cd_size =
        u32::from_le_bytes(apk[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let target = b"lib/arm64-v8a/libchrome.so";
    let mut p = cd_off;
    let mut found = None;
    while p + 46 <= cd_off + cd_size {
        if &apk[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes(apk[p + 10..p + 12].try_into().unwrap());
        let comp_sz = u32::from_le_bytes(apk[p + 20..p + 24].try_into().unwrap()) as usize;
        let uncomp_sz = u32::from_le_bytes(apk[p + 24..p + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(apk[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(apk[p + 30..p + 32].try_into().unwrap()) as usize;
        let comm_len = u16::from_le_bytes(apk[p + 32..p + 34].try_into().unwrap()) as usize;
        let lfh_off = u32::from_le_bytes(apk[p + 42..p + 46].try_into().unwrap()) as usize;
        if &apk[p + 46..p + 46 + name_len] == target {
            found = Some((method, comp_sz, uncomp_sz, lfh_off));
            break;
        }
        p += 46 + name_len + extra_len + comm_len;
    }
    let (method, comp_sz, uncomp_sz, lfh_off) = found.expect("libchrome.so entry");
    let ln = u16::from_le_bytes(apk[lfh_off + 26..lfh_off + 28].try_into().unwrap()) as usize;
    let le = u16::from_le_bytes(apk[lfh_off + 28..lfh_off + 30].try_into().unwrap()) as usize;
    let data_start = lfh_off + 30 + ln + le;
    let raw = &apk[data_start..data_start + comp_sz];
    let so = match method {
        0 => raw.to_vec(),
        8 => a64_runtime::deflate::inflate_raw(raw, uncomp_sz).expect("inflate libchrome.so"),
        other => panic!("unexpected zip method {other}"),
    };
    let imports = BionicJniBridge::bionic_imports();
    let audit = elf_dynlink::audit_dso("libchrome.so", &so, &imports).expect("audit libchrome.so");
    println!(
        "libchrome.so audit OK: needed={} android_rela={} total_relas={} resolved={} unresolved={}",
        audit.needed.len(),
        audit.android_rela_count,
        audit.rela_count,
        audit.resolved_imports.len(),
        audit.unresolved_imports.len(),
    );
    println!("  needed: {:?}", audit.needed);
    println!("  unresolved: {:?}", audit.unresolved_imports);
    assert_eq!(audit.needed.len(), 10);
    assert!(audit.rela_count > 290_000, "RELR relocs must be decoded");
    assert_eq!(audit.resolved_imports.len(), 684);
    assert!(
        audit.unresolved_imports.is_empty(),
        "unexpected unresolved libchrome.so imports: {:?}",
        audit.unresolved_imports
    );

    // Full sandboxed link inside GuestMemory (zero host execution!).
    let mut bridge = BionicJniBridge::link(&[("libchrome.so", &so)])
        .expect("full link of libchrome.so with 293,283 relocs + 684/684 imports");
    assert!(
        bridge.lookup_symbol("JNI_OnLoad").is_some(),
        "expected JNI_OnLoad export in linked libchrome.so"
    );

    // Execute all 3 DT_INIT_ARRAY constructors of libchrome.so inside DbtEngine (including BFM/BFI).
    let init_entries = bridge.init_array_entries();
    assert_eq!(init_entries.len(), 3);
    for (idx, &entry_va) in init_entries.iter().enumerate() {
        let out = bridge.call(entry_va, &[], 200_000).unwrap_or_else(|e| {
            panic!("libchrome.so DT_INIT_ARRAY[{idx}] ({entry_va:#x}) failed: {e}")
        });
        assert!(out.instructions > 0);
    }

    // Execute libchrome.so JNI_OnLoad(JavaVM*, void*) inside DbtEngine with guest JAVA_VM_ADDR!
    bridge.set_auto_resolve_jni_metadata(true);
    bridge.set_libm_aapcs64(true);
    let (onload_ver, onload_out) = bridge
        .call_jni_onload(200_000)
        .expect("libchrome.so JNI_OnLoad execution failed")
        .expect("libchrome.so JNI_OnLoad export");
    println!(
        "libchrome.so JNI_OnLoad OK: version={onload_ver:#x} insns={} traps={}",
        onload_out.instructions, onload_out.trap_calls
    );
    assert_eq!(onload_ver, JNI_VERSION_1_4);
    assert!(onload_out.instructions >= 12);
}

#[test]
fn wave21_javavm_invoke_interface_and_libroblox_jni_onload() {
    let dso = build_chain_dso(
        "libjvmtest.so",
        &[],
        "JNI_OnLoad",
        JNI_VERSION_1_6 as u64,
        None,
    );
    let mut bridge = BionicJniBridge::link(&[("libjvmtest.so", &dso)]).unwrap();

    // 1. Verify JAVA_VM_ADDR -> JAVA_VM_TABLE_ADDR layout and GetJavaVM round-trip.
    let jvm_tbl = bridge.memory().read_u64(JAVA_VM_ADDR).unwrap();
    assert_eq!(jvm_tbl, JAVA_VM_TABLE_ADDR);
    for reserved in 0..3u64 {
        assert_eq!(bridge.memory().read_u64(jvm_tbl + reserved * 8).unwrap(), 0);
    }
    let fn_destroy = bridge
        .memory()
        .read_u64(jvm_tbl + (JAVA_VM_SLOT_DESTROY_JAVA_VM as u64) * 8)
        .unwrap();
    let fn_attach = bridge
        .memory()
        .read_u64(jvm_tbl + (JAVA_VM_SLOT_ATTACH_CURRENT_THREAD as u64) * 8)
        .unwrap();
    let fn_detach = bridge
        .memory()
        .read_u64(jvm_tbl + (JAVA_VM_SLOT_DETACH_CURRENT_THREAD as u64) * 8)
        .unwrap();
    let fn_getenv = bridge
        .memory()
        .read_u64(jvm_tbl + (JAVA_VM_SLOT_GET_ENV as u64) * 8)
        .unwrap();
    let fn_attach_daemon = bridge
        .memory()
        .read_u64(jvm_tbl + (JAVA_VM_SLOT_ATTACH_CURRENT_THREAD_AS_DAEMON as u64) * 8)
        .unwrap();

    let jni_tbl = bridge.memory().read_u64(JNI_ENV_ADDR).unwrap();
    let fn_get_javavm = bridge
        .memory()
        .read_u64(jni_tbl + (JNI_SLOT_GET_JAVA_VM as u64) * 8)
        .unwrap();
    let fn_new_gref = bridge
        .memory()
        .read_u64(jni_tbl + (JNI_SLOT_NEW_GLOBAL_REF as u64) * 8)
        .unwrap();
    let fn_del_gref = bridge
        .memory()
        .read_u64(jni_tbl + (JNI_SLOT_DELETE_GLOBAL_REF as u64) * 8)
        .unwrap();
    let fn_ref_type = bridge
        .memory()
        .read_u64(jni_tbl + (JNI_SLOT_GET_OBJECT_REF_TYPE as u64) * 8)
        .unwrap();
    let fn_get_obj_cls = bridge
        .memory()
        .read_u64(jni_tbl + (JNI_SLOT_GET_OBJECT_CLASS as u64) * 8)
        .unwrap();

    let scratch = 0x5000_0000u64;
    bridge
        .memory_mut()
        .map(scratch, 4096, Perms::READ_WRITE, &[])
        .unwrap();
    let p_env = scratch;
    let p_vm = scratch + 8;
    let attach_args = scratch + 16;
    let tname_ptr = scratch + 64;
    bridge
        .memory_mut()
        .write(tname_ptr, b"NativeRenderWorker\0")
        .unwrap();
    bridge
        .memory_mut()
        .write_u32(attach_args, JNI_VERSION_1_6)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(attach_args + 8, tname_ptr)
        .unwrap();
    bridge.memory_mut().write_u64(attach_args + 16, 0).unwrap();

    // GetJavaVM writes JAVA_VM_ADDR.
    assert_eq!(
        bridge
            .call(fn_get_javavm, &[JNI_ENV_ADDR, p_vm], 64)
            .unwrap()
            .x0 as i32,
        JNI_OK
    );
    assert_eq!(bridge.memory().read_u64(p_vm).unwrap(), JAVA_VM_ADDR);
    assert_eq!(
        bridge
            .call(fn_get_javavm, &[JNI_ENV_ADDR, 0], 64)
            .unwrap()
            .x0 as i32,
        JNI_ERR
    );

    // GetEnv valid version -> JNI_OK + JNI_ENV_ADDR; bad version -> JNI_EVERSION + 0; NULL -> JNI_ERR.
    assert_eq!(
        bridge
            .call(
                fn_getenv,
                &[JAVA_VM_ADDR, p_env, JNI_VERSION_1_6 as u64],
                64
            )
            .unwrap()
            .x0 as i32,
        JNI_OK
    );
    assert_eq!(bridge.memory().read_u64(p_env).unwrap(), JNI_ENV_ADDR);
    assert_eq!(
        bridge
            .call(fn_getenv, &[JAVA_VM_ADDR, p_env, 0x0009_0000], 64)
            .unwrap()
            .x0 as i32,
        JNI_EVERSION
    );
    assert_eq!(bridge.memory().read_u64(p_env).unwrap(), 0);
    assert_eq!(
        bridge
            .call(fn_getenv, &[JAVA_VM_ADDR, 0, JNI_VERSION_1_6 as u64], 64)
            .unwrap()
            .x0 as i32,
        JNI_ERR
    );
    assert!(matches!(
        bridge.call(fn_getenv, &[0xDEAD_BEE0, p_env, JNI_VERSION_1_6 as u64], 64),
        Err(BridgeError::InvalidJavaVm(0xDEAD_BEE0))
    ));

    // DetachCurrentThread -> GetEnv returns JNI_EDETACHED -> AttachCurrentThread re-attaches & names thread.
    assert_eq!(
        bridge.call(fn_detach, &[JAVA_VM_ADDR], 64).unwrap().x0 as i32,
        JNI_OK
    );
    assert!(!bridge.is_jvm_thread_attached());
    assert_eq!(
        bridge
            .call(
                fn_getenv,
                &[JAVA_VM_ADDR, p_env, JNI_VERSION_1_6 as u64],
                64
            )
            .unwrap()
            .x0 as i32,
        JNI_EDETACHED
    );
    assert_eq!(
        bridge
            .call(fn_attach, &[JAVA_VM_ADDR, p_env, attach_args], 64)
            .unwrap()
            .x0 as i32,
        JNI_OK
    );
    assert!(bridge.is_jvm_thread_attached());
    assert_eq!(bridge.thread_name(), "NativeRenderWorker");
    assert_eq!(bridge.memory().read_u64(p_env).unwrap(), JNI_ENV_ADDR);
    assert_eq!(
        bridge
            .call(fn_attach_daemon, &[JAVA_VM_ADDR, p_env, 0], 64)
            .unwrap()
            .x0 as i32,
        JNI_OK
    );
    assert_eq!(
        bridge.call(fn_destroy, &[JAVA_VM_ADDR], 64).unwrap().x0 as i32,
        JNI_OK
    );

    // Global ref lifecycle & GetObjectClass.
    let cls_h = bridge.register_class("com/example/Widget");
    assert_eq!(
        bridge
            .call(fn_ref_type, &[JNI_ENV_ADDR, cls_h], 64)
            .unwrap()
            .x0,
        1 // JNILocalRefType
    );
    let gref = bridge
        .call(fn_new_gref, &[JNI_ENV_ADDR, cls_h], 64)
        .unwrap()
        .x0;
    assert_eq!(gref, cls_h);
    assert_eq!(bridge.global_ref_count(), 1);
    assert_eq!(
        bridge
            .call(fn_ref_type, &[JNI_ENV_ADDR, gref], 64)
            .unwrap()
            .x0,
        2 // JNIGlobalRefType
    );
    let meta_cls = bridge
        .call(fn_get_obj_cls, &[JNI_ENV_ADDR, gref], 64)
        .unwrap()
        .x0;
    assert_eq!(meta_cls, bridge.register_class("java/lang/Class"));
    bridge.call(fn_del_gref, &[JNI_ENV_ADDR, gref], 64).unwrap();
    assert_eq!(bridge.global_ref_count(), 0);

    // Guest AArch64 JNI_OnLoad(JavaVM* vm, void* reserved) calling (*vm)->GetEnv + RegisterNatives.
    let code_va = 0x5100_0000u64;
    let target_fn_va = code_va + 0x100;
    let cls_cstr = scratch + 0x200;
    let mname_cstr = scratch + 0x240;
    let msig_cstr = scratch + 0x260;
    let nat_tbl = scratch + 0x280;
    bridge
        .memory_mut()
        .write(cls_cstr, b"com/example/Widget\0")
        .unwrap();
    bridge.memory_mut().write(mname_cstr, b"ping\0").unwrap();
    bridge.memory_mut().write(msig_cstr, b"(I)I\0").unwrap();
    bridge.memory_mut().write_u64(nat_tbl, mname_cstr).unwrap();
    bridge
        .memory_mut()
        .write_u64(nat_tbl + 8, msig_cstr)
        .unwrap();
    bridge
        .memory_mut()
        .write_u64(nat_tbl + 16, target_fn_va)
        .unwrap();

    // Assemble real AArch64 JNI_OnLoad using only pointer dereferences from X0 (JavaVM*):
    //   STP X29, X30, [SP, #-32]!; STR X19, [SP, #16]
    //   LDR X8, [X0, #0]            // *vm (JNIInvokeInterface*)
    //   LDR X8, [X8, #48]           // slot 6 = GetEnv
    //   ADD X1, SP, #24             // &env on stack
    //   MOVZ W2, #0x6; MOVK W2, #0x1, LSL #16
    //   BLR X8
    //   CBNZ W0, fail
    //   LDR X19, [SP, #24]          // env
    //   LDR X8, [X19, #0]; LDR X8, [X8, #48]  // FindClass (slot 6)
    //   MOV X0, X19; MOV X1, cls_cstr; BLR X8
    //   MOV X1, X0; MOV X0, X19; MOV X2, nat_tbl; MOVZ W3, #1
    //   LDR X8, [X19, #0]; LDR X8, [X8, #1720] // RegisterNatives (slot 215 * 8 = 1720)
    //   BLR X8
    //   MOVZ W0, #0x6; MOVK W0, #0x1, LSL #16
    //   LDR X19, [SP, #16]; LDP X29, X30, [SP], #32; RET
    let mut onload_words: Vec<u32> = vec![
        0xa9be_7bfd, // STP X29, X30, [SP, #-32]!
        0xf900_0bf3, // STR X19, [SP, #16]
        0xf940_0008, // LDR X8, [X0, #0]
        0xf940_1908, // LDR X8, [X8, #48]
        0x9100_63e1, // ADD X1, SP, #24
        0x5280_00c2, // MOVZ W2, #6
        0x72a0_0022, // MOVK W2, #1, LSL #16
        0xd63f_0100, // BLR X8
        0xf940_0ff3, // LDR X19, [SP, #24]
        0xaa13_03e0, // MOV X0, X19
    ];
    enc_mov_imm64(&mut onload_words, 1, cls_cstr);
    onload_words.push(0xf940_0268); // LDR X8, [X19, #0]
    onload_words.push(0xf940_1908); // LDR X8, [X8, #48] (FindClass)
    onload_words.push(0xd63f_0100); // BLR X8
    onload_words.push(0xaa00_03e1); // MOV X1, X0 (jclass)
    onload_words.push(0xaa13_03e0); // MOV X0, X19
    enc_mov_imm64(&mut onload_words, 2, nat_tbl);
    onload_words.push(0x5280_0023); // MOVZ W3, #1
    onload_words.push(0xf940_0268); // LDR X8, [X19, #0]
    onload_words.push(0xf943_5d08); // LDR X8, [X8, #1720] (slot 215 = RegisterNatives)
    onload_words.push(0xd63f_0100); // BLR X8
    onload_words.push(0x5280_00c0); // MOVZ W0, #6
    onload_words.push(0x72a0_0020); // MOVK W0, #1, LSL #16
    onload_words.push(0xf940_0bf3); // LDR X19, [SP, #16]
    onload_words.push(0xa8c2_7bfd); // LDP X29, X30, [SP], #32
    onload_words.push(RET);

    let mut code_page = vec![0u8; 0x200];
    for (i, w) in onload_words.iter().enumerate() {
        put32(&mut code_page, i * 4, *w);
    }
    // target_fn at +0x100: ADD W0, W2, #10; RET
    put32(&mut code_page, 0x100, 0x1100_2840);
    put32(&mut code_page, 0x104, RET);
    bridge
        .memory_mut()
        .map(code_va, code_page.len(), Perms::READ_EXECUTE, &code_page)
        .unwrap();

    let out = bridge.call(code_va, &[JAVA_VM_ADDR, 0], 500).unwrap();
    assert_eq!(out.x0 as u32, JNI_VERSION_1_6);
    let reg_va = bridge
        .lookup_registered_native("com/example/Widget", "ping", "(I)I")
        .expect("ping registered by JNI_OnLoad");
    assert_eq!(reg_va, target_fn_va);
    assert_eq!(
        bridge
            .call(reg_va, &[JNI_ENV_ADDR, cls_h, 32], 64)
            .unwrap()
            .x0,
        42
    );

    // Invalid JNI_OnLoad return version (-1) must fail closed.
    let bad_dso = build_chain_dso("libbadver.so", &[], "JNI_OnLoad", 0xffff_ffff, None);
    let mut bad_bridge = BionicJniBridge::link(&[("libbadver.so", &bad_dso)]).unwrap();
    assert!(matches!(
        bad_bridge.call_jni_onload(64),
        Err(BridgeError::InvalidJniOnLoadVersion(0xffff_ffff))
    ));

    // Owned-fixture verification of __strncpy_chk2 short-source zero-padding, Bionic LP64
    // &__sF[2] (stderr at +304), and AArch64 struct __va_list vsnprintf decoding.
    let imports = BionicJniBridge::bionic_imports();
    let short_src = scratch + 0x300;
    let pad_dst = scratch + 0x310;
    bridge.memory_mut().write(short_src, b"/\0").unwrap();
    bridge.memory_mut().write(pad_dst, &[0xff; 8]).unwrap();
    assert_eq!(
        bridge
            .call(
                imports["__strncpy_chk2"],
                &[pad_dst, short_src, 8, u64::MAX, 2],
                64
            )
            .unwrap()
            .x0,
        pad_dst
    );
    let mut padded = [0u8; 8];
    bridge.memory().read(pad_dst, &mut padded).unwrap();
    assert_eq!(padded, [b'/', 0, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        bridge.call(
            imports["__strncpy_chk2"],
            &[pad_dst, short_src, 8, u64::MAX, 1],
            64
        ),
        Err(BridgeError::Aborted { .. })
    ));
    assert!(matches!(
        bridge.call(
            imports["__strncpy_chk2"],
            &[pad_dst, short_src, 8, 7, 2],
            64
        ),
        Err(BridgeError::Aborted { .. })
    ));
    // Bionic LP64 &__sF[2] = STDIO_SF_ADDR + 304 must write to guest stderr capture.
    bridge.clear_output();
    let sf_addr = imports["__sF"];
    let err_msg = scratch + 0x330;
    bridge.memory_mut().write(err_msg, b"lp64-err").unwrap();
    assert_eq!(
        bridge
            .call(imports["fwrite"], &[err_msg, 1, 8, sf_addr + 304], 64)
            .unwrap()
            .x0,
        8
    );
    assert_eq!(bridge.stderr(), b"lp64-err");
    // AArch64 PCS struct __va_list { __stack, __gr_top, __vr_top, __gr_offs=-56, __vr_offs=0 }.
    let gr_save = scratch + 0x380;
    let va_struct = scratch + 0x3c0;
    let fmt_va = scratch + 0x400;
    let str_arg = scratch + 0x420;
    let out_va = scratch + 0x440;
    bridge.memory_mut().write(fmt_va, b"tag=%s:%d\0").unwrap();
    bridge.memory_mut().write(str_arg, b"ok\0").unwrap();
    bridge
        .memory_mut()
        .write_u64(gr_save - 56, str_arg)
        .unwrap();
    bridge.memory_mut().write_u64(gr_save - 48, 77).unwrap();
    bridge.memory_mut().write_u64(va_struct, gr_save).unwrap(); // __stack
    bridge
        .memory_mut()
        .write_u64(va_struct + 8, gr_save)
        .unwrap(); // __gr_top
    bridge
        .memory_mut()
        .write_u64(va_struct + 16, gr_save)
        .unwrap(); // __vr_top
    bridge
        .memory_mut()
        .write_u32(va_struct + 24, (-56i32) as u32)
        .unwrap(); // __gr_offs
    bridge.memory_mut().write_u32(va_struct + 28, 0).unwrap(); // __vr_offs
    assert_eq!(
        bridge
            .call(imports["vsnprintf"], &[out_va, 32, fmt_va, va_struct], 100)
            .unwrap()
            .x0,
        9
    );
    let mut formatted = [0u8; 10];
    bridge.memory().read(out_va, &mut formatted).unwrap();
    assert_eq!(&formatted, b"tag=ok:77\0");

    // Verify __vsnprintf_chk FORTIFY bounds check, __android_log_vprint(va_list),
    // vfprintf(stderr, fmt, va_list), and AAPCS64 libm IEEE-754 frexp/ldexp/ilogb/remainder.
    assert!(matches!(
        bridge.call(
            imports["__vsnprintf_chk"],
            &[out_va, 16, 0, 8, fmt_va, va_struct],
            100,
        ),
        Err(BridgeError::Aborted { .. })
    ));
    assert_eq!(
        bridge
            .call(
                imports["__vsnprintf_chk"],
                &[out_va, 8, 0, 8, fmt_va, va_struct],
                100,
            )
            .unwrap()
            .x0,
        9
    );
    let mut trunc_chk = [0u8; 8];
    bridge.memory().read(out_va, &mut trunc_chk).unwrap();
    assert_eq!(&trunc_chk, b"tag=ok:\0");

    let tag_va = scratch + 0x480;
    bridge.memory_mut().write(tag_va, b"VLOG\0").unwrap();
    assert_eq!(
        bridge
            .call(
                imports["__android_log_vprint"],
                &[4, tag_va, fmt_va, va_struct],
                100,
            )
            .unwrap()
            .x0,
        9
    );
    assert!(
        bridge
            .logcat()
            .iter()
            .any(|(p, t, m)| *p == 4 && t == "VLOG" && m == "tag=ok:77"),
        "expected __android_log_vprint va_list entry in logcat, got {:?}",
        bridge.logcat()
    );

    bridge.clear_output();
    assert_eq!(
        bridge
            .call(
                imports["vfprintf"],
                &[sf_addr + 304, fmt_va, va_struct],
                100,
            )
            .unwrap()
            .x0,
        9
    );
    assert_eq!(bridge.stderr(), b"tag=ok:77");

    bridge.set_libm_aapcs64(true);
    let exp_out = scratch + 0x4a0;
    let (_, frexp_max_d0) = bridge
        .call_aapcs64(imports["frexp"], &[exp_out], &[f64::MAX.to_bits()], &[], 64)
        .unwrap();
    let frexp_max_m = f64::from_bits(frexp_max_d0);
    let frexp_max_e = bridge.memory().read_u32(exp_out).unwrap() as i32;
    assert_eq!(frexp_max_e, 1024);
    assert!((0.5..1.0).contains(&frexp_max_m) && frexp_max_m > 0.999_999_999);

    let (_, frexp_sub_d0) = bridge
        .call_aapcs64(imports["frexp"], &[exp_out], &[1u64], &[], 64)
        .unwrap();
    assert_eq!(f64::from_bits(frexp_sub_d0), 0.5);
    assert_eq!(bridge.memory().read_u32(exp_out).unwrap() as i32, -1073);

    let (_, frexpf_max_s0) = bridge
        .call_aapcs64(
            imports["frexpf"],
            &[exp_out],
            &[u64::from(f32::MAX.to_bits())],
            &[],
            64,
        )
        .unwrap();
    let frexpf_max_m = f32::from_bits(frexpf_max_s0 as u32);
    assert_eq!(bridge.memory().read_u32(exp_out).unwrap() as i32, 128);
    assert!((0.5..1.0).contains(&frexpf_max_m) && frexpf_max_m > 0.999_999);

    let (_, ldexp_zero_d0) = bridge
        .call_aapcs64(imports["ldexp"], &[2000], &[0.0f64.to_bits()], &[], 64)
        .unwrap();
    assert_eq!(f64::from_bits(ldexp_zero_d0), 0.0);
    let (_, ldexp_half_d0) = bridge
        .call_aapcs64(imports["ldexp"], &[1024], &[0.5f64.to_bits()], &[], 64)
        .unwrap();
    assert_eq!(f64::from_bits(ldexp_half_d0), 2.0f64.powi(1023));
    let (_, ldexp_max_neg_d0) = bridge
        .call_aapcs64(
            imports["ldexp"],
            &[(-2000i32) as u32 as u64],
            &[f64::MAX.to_bits()],
            &[],
            64,
        )
        .unwrap();
    let scaled_down = f64::from_bits(ldexp_max_neg_d0);
    assert!(scaled_down.is_finite() && scaled_down > 0.0);

    let (ilogb_max, _) = bridge
        .call_aapcs64(imports["ilogb"], &[], &[f64::MAX.to_bits()], &[], 64)
        .unwrap();
    assert_eq!(ilogb_max.x0 as i32, 1023);
    let (ilogbf_max, _) = bridge
        .call_aapcs64(
            imports["ilogbf"],
            &[],
            &[u64::from(f32::MAX.to_bits())],
            &[],
            64,
        )
        .unwrap();
    assert_eq!(ilogbf_max.x0 as i32, 127);

    let (_, rem_inf_d0) = bridge
        .call_aapcs64(
            imports["remainder"],
            &[],
            &[3.0f64.to_bits(), f64::INFINITY.to_bits()],
            &[],
            64,
        )
        .unwrap();
    assert_eq!(f64::from_bits(rem_inf_d0), 3.0);
    bridge.set_libm_aapcs64(false);

    // 2. Real libroblox.so JNI_OnLoad(JAVA_VM_ADDR, 0) inside DbtEngine (sandboxed, zero host exec).
    let roblox_apk_path =
        std::path::Path::new(r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk");
    if roblox_apk_path.exists() {
        let apk = std::fs::read(roblox_apk_path).expect("read roblox apk");
        let eocd_pos = apk
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
            .expect("EOCD");
        let cd_size =
            u32::from_le_bytes(apk[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
        let cd_off =
            u32::from_le_bytes(apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
        let target = b"lib/arm64-v8a/libroblox.so";
        let mut p = cd_off;
        let mut found = None;
        while p + 46 <= cd_off + cd_size {
            if &apk[p..p + 4] != b"PK\x01\x02" {
                break;
            }
            let method = u16::from_le_bytes(apk[p + 10..p + 12].try_into().unwrap());
            let comp_sz = u32::from_le_bytes(apk[p + 20..p + 24].try_into().unwrap()) as usize;
            let uncomp_sz = u32::from_le_bytes(apk[p + 24..p + 28].try_into().unwrap()) as usize;
            let name_len = u16::from_le_bytes(apk[p + 28..p + 30].try_into().unwrap()) as usize;
            let extra_len = u16::from_le_bytes(apk[p + 30..p + 32].try_into().unwrap()) as usize;
            let comm_len = u16::from_le_bytes(apk[p + 32..p + 34].try_into().unwrap()) as usize;
            let lfh_off = u32::from_le_bytes(apk[p + 42..p + 46].try_into().unwrap()) as usize;
            if &apk[p + 46..p + 46 + name_len] == target {
                found = Some((method, comp_sz, uncomp_sz, lfh_off));
                break;
            }
            p += 46 + name_len + extra_len + comm_len;
        }
        let (method, comp_sz, uncomp_sz, lfh_off) = found.expect("libroblox.so entry");
        let ln = u16::from_le_bytes(apk[lfh_off + 26..lfh_off + 28].try_into().unwrap()) as usize;
        let le = u16::from_le_bytes(apk[lfh_off + 28..lfh_off + 30].try_into().unwrap()) as usize;
        let data_start = lfh_off + 30 + ln + le;
        let raw = &apk[data_start..data_start + comp_sz];
        let so = match method {
            0 => raw.to_vec(),
            8 => a64_runtime::deflate::inflate_raw(raw, uncomp_sz).expect("inflate libroblox.so"),
            other => panic!("unexpected zip method {other}"),
        };
        let mut rbx_bridge = BionicJniBridge::link(&[("libroblox.so", &so)]).unwrap();
        rbx_bridge.set_auto_resolve_jni_metadata(true);
        rbx_bridge.set_defer_background_pthreads(true);
        rbx_bridge.set_allow_static_pthread_initializers(true);
        rbx_bridge.set_libm_aapcs64(true);
        rbx_bridge.seed_test_rng(0x5242_5831);
        rbx_bridge
            .vfs_add_writable_file("/dev/urandom", &[0x5a; 64])
            .unwrap();
        let init_entries = rbx_bridge.init_array_entries();
        let mut ran_ctors = 0usize;
        for (idx, &ctor_va) in init_entries.iter().enumerate() {
            if rbx_bridge.call(ctor_va, &[], 4_000_000).is_ok() {
                if let Some(code) = rbx_bridge.exit_status() {
                    panic!("ctor [{idx}] {ctor_va:#x} called exit({code})");
                }
                ran_ctors += 1;
            }
        }
        assert!(
            ran_ctors >= 2360,
            "expected >=2360/2376 libroblox.so ctors to complete, got {ran_ctors}"
        );
        let (rbx_ver, rbx_out) = rbx_bridge
            .call_jni_onload(128_000_000)
            .expect("libroblox.so JNI_OnLoad must succeed cleanly")
            .expect("libroblox.so exports JNI_OnLoad");
        println!(
            "libroblox.so ctors={ran_ctors}/{} JNI_OnLoad OK: version={rbx_ver:#x} insns={} traps={} global_refs={} logcat={:?}",
            init_entries.len(),
            rbx_out.instructions,
            rbx_out.trap_calls,
            rbx_bridge.global_ref_count(),
            rbx_bridge.logcat()
        );
        assert_eq!(rbx_ver, JNI_VERSION_1_6);
        assert!(rbx_out.instructions > 50_000_000);
        assert!(rbx_bridge.global_ref_count() >= 20);
        assert!(
            rbx_bridge
                .logcat()
                .iter()
                .any(|(_, tag, _)| tag == "JNIMain")
        );
    }
}

#[test]
fn wave22_libroblox_all_init_array_ctors_complete_cleanly() {
    let roblox_apk_path =
        std::path::Path::new(r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk");
    if !roblox_apk_path.exists() {
        return;
    }
    let apk = std::fs::read(roblox_apk_path).expect("read roblox apk");
    let eocd_pos = apk
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("EOCD");
    let cd_size =
        u32::from_le_bytes(apk[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let target = b"lib/arm64-v8a/libroblox.so";
    let mut p = cd_off;
    let mut found = None;
    while p + 46 <= cd_off + cd_size {
        if &apk[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes(apk[p + 10..p + 12].try_into().unwrap());
        let comp_sz = u32::from_le_bytes(apk[p + 20..p + 24].try_into().unwrap()) as usize;
        let uncomp_sz = u32::from_le_bytes(apk[p + 24..p + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(apk[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(apk[p + 30..p + 32].try_into().unwrap()) as usize;
        let comm_len = u16::from_le_bytes(apk[p + 32..p + 34].try_into().unwrap()) as usize;
        let lfh_off = u32::from_le_bytes(apk[p + 42..p + 46].try_into().unwrap()) as usize;
        if &apk[p + 46..p + 46 + name_len] == target {
            found = Some((method, comp_sz, uncomp_sz, lfh_off));
            break;
        }
        p += 46 + name_len + extra_len + comm_len;
    }
    let (method, comp_sz, uncomp_sz, lfh_off) = found.expect("libroblox.so entry");
    let ln = u16::from_le_bytes(apk[lfh_off + 26..lfh_off + 28].try_into().unwrap()) as usize;
    let le = u16::from_le_bytes(apk[lfh_off + 28..lfh_off + 30].try_into().unwrap()) as usize;
    let data_start = lfh_off + 30 + ln + le;
    let raw = &apk[data_start..data_start + comp_sz];
    let so = match method {
        0 => raw.to_vec(),
        8 => a64_runtime::deflate::inflate_raw(raw, uncomp_sz).expect("inflate libroblox.so"),
        other => panic!("unexpected zip method {other}"),
    };
    let mut rbx_bridge = BionicJniBridge::link(&[("libroblox.so", &so)]).unwrap();
    rbx_bridge.set_auto_resolve_jni_metadata(true);
    rbx_bridge.set_defer_background_pthreads(true);
    rbx_bridge.set_allow_static_pthread_initializers(true);
    rbx_bridge.set_libm_aapcs64(true);
    rbx_bridge.seed_test_rng(0x5242_5831);
    rbx_bridge
        .vfs_add_writable_file("/dev/urandom", &[0x5a; 64])
        .unwrap();
    assert_eq!(rbx_bridge.init_array_entries().len(), 2376);
    let init_insns = rbx_bridge
        .run_init_arrays(100_000_000)
        .expect("all 2376/2376 libroblox.so DT_INIT_ARRAY ctors must complete cleanly");
    assert_eq!(rbx_bridge.exit_status(), None);
    assert!(init_insns > 100_000);
    let (ver, onload_out) = rbx_bridge
        .call_jni_onload(128_000_000)
        .expect("libroblox.so JNI_OnLoad after 2376/2376 DT_INIT_ARRAY must succeed")
        .expect("libroblox.so exports JNI_OnLoad");
    assert_eq!(ver, JNI_VERSION_1_6);
    assert!(onload_out.instructions > 50_000_000);
}
