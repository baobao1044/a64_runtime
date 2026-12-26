//! Guest Bionic C runtime & JNIEnv bridge executed inside `DbtEngine::run_with_traps`.
//!
//! Maps a `TRAP_PAGE` (`Perms::EXECUTE`) containing `[BRK #trap_id; RET]` stubs,
//! a real guest `JNIEnv` + `JNINativeInterface` table in `GuestMemory`, and a
//! `GuestArena` heap. On `DbtStop::Trap`, validates AAPCS64 arguments, services
//! the modeled Bionic/JNI call, writes `X0`, resumes at `X30`, and continues
//! execution with remaining fuel budget.

use crate::elf_dynlink::{self, DlTable, DynlinkError, LinkedImage};
use crate::guest_arena::{ArenaError, GuestArena, MAX_ALLOC_BYTES};
use crate::guest_c_abi::{self, GuestCAbiError, MAX_MEMCPY_BYTES};
use crate::guest_cpu::{CpuState, PcError, Reg, Reg31Role, Width};
use crate::guest_dbt::{DbtEngine, DbtStop, VecRegs};
use crate::guest_gles_bridge::{
    BlendFactor, BufferTarget, CullMode, DepthFunc, DrawMode, EGL_HEIGHT, EGL_WIDTH, EglCommand,
    EglCommandResult, FramebufferAttachment, FramebufferTarget, GL_INVALID_ENUM, GlesCap,
    GlesCommand, GlesCommandResult, GlesStringName, GuestGlesContext, IndexType, RenderBackendKind,
    RenderbufferFormat, ShaderKind, StencilFunc, StencilOp, TextureFilter, TextureParams,
    TextureWrap,
};
use crate::guest_machine::MachineError;
use crate::guest_mem::{GuestMemory, MemError, Perms};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const TRAP_BASE: u64 = 0x1FFF_0000;
pub const TRAP_PAGE_LEN: usize = 8192;
pub const JNI_ENV_ADDR: u64 = 0x2000_0000;
pub const JNI_TABLE_ADDR: u64 = 0x2000_1000;
pub const JNI_TABLE_SLOTS: usize = 256;
pub const JAVA_VM_ADDR: u64 = 0x2000_4000;
pub const JAVA_VM_TABLE_ADDR: u64 = 0x2000_5000;
pub const JAVA_VM_TABLE_SLOTS: usize = 8;
pub const RUNTIME_DATA_ADDR: u64 = 0x2000_2000;
pub const RUNTIME_DATA_LEN: usize = 4096;
pub const ERRNO_ADDR: u64 = RUNTIME_DATA_ADDR;
pub const DLERROR_BUF_ADDR: u64 = RUNTIME_DATA_ADDR + 0x100;
pub const DLERROR_BUF_LEN: usize = 256;
pub const AT_RANDOM_ADDR: u64 = RUNTIME_DATA_ADDR + 0x200;
const DL_PHDR_INFO_ADDR: u64 = RUNTIME_DATA_ADDR + 0x240;
const DL_PHDR_NAME_ADDR: u64 = RUNTIME_DATA_ADDR + 0x280;
const DL_PHDR_NAME_LEN: usize = 128;
pub const STACK_CHK_GUARD_ADDR: u64 = RUNTIME_DATA_ADDR + 0x300;
const STACK_CHK_GUARD_CANARY: u64 = 0x5a3c_9e17_2b4d_8f01;
const STATIC_TM_ADDR: u64 = RUNTIME_DATA_ADDR + 0x340;
const STATIC_STRERROR_ADDR: u64 = RUNTIME_DATA_ADDR + 0x380;
const EMPTY_ENVIRON_ADDR: u64 = RUNTIME_DATA_ADDR + 0x3c0;
pub const STDIN_PTR_ADDR: u64 = RUNTIME_DATA_ADDR + 0x3d0;
pub const STDOUT_PTR_ADDR: u64 = RUNTIME_DATA_ADDR + 0x3d8;
pub const STDERR_PTR_ADDR: u64 = RUNTIME_DATA_ADDR + 0x3e0;
pub const STDIO_SF_ADDR: u64 = RUNTIME_DATA_ADDR + 0x500;
const BIONIC_LP64_SFILE_STRIDE: u64 = 152;
pub const NDK_CONST_ADDR: u64 = 0x2000_3000;
pub const NDK_CONST_LEN: usize = 4096;
const IN6ADDR_ANY_ADDR: u64 = NDK_CONST_ADDR;
const IN6ADDR_LOOPBACK_ADDR: u64 = NDK_CONST_ADDR + 0x10;
const TZNAME_UTC_ADDR: u64 = NDK_CONST_ADDR + 0x20;
const TZNAME_ARRAY_ADDR: u64 = NDK_CONST_ADDR + 0x30;
const DAYLIGHT_ADDR: u64 = NDK_CONST_ADDR + 0x40;
const TIMEZONE_ADDR: u64 = NDK_CONST_ADDR + 0x44;
const OPTIND_ADDR: u64 = NDK_CONST_ADDR + 0x48;
const OPTARG_ADDR: u64 = NDK_CONST_ADDR + 0x50;
const EMPTY_DYNINIT_ADDR: u64 = NDK_CONST_ADDR + 0x60;
const STATIC_LCONV_ADDR: u64 = NDK_CONST_ADDR + 0x80;
const FE_DFL_ENV_ADDR: u64 = NDK_CONST_ADDR + 0xA0;
const LOCALE_C_STR_ADDR: u64 = NDK_CONST_ADDR + 0xB0;
const PROGNAME_STR_ADDR: u64 = NDK_CONST_ADDR + 0xB8;
const STRSIGNAL_STR_ADDR: u64 = NDK_CONST_ADDR + 0xC8;
const MEDIA_KEY_BASE: u64 = NDK_CONST_ADDR + 0x100;
const AMEDIA_ERROR_UNSUPPORTED: i64 = -10_001;
const AAUDIO_ERROR_UNAVAILABLE: i64 = -899;
const ASTATUS_OK_HANDLE: u64 = 0x4F00_0001;
const ASTATUS_ERR_HANDLE: u64 = 0x4F00_0002;
pub const ENOTTY: i32 = 25;
const STDIO_HANDLE_BASE: u64 = 0x4E00_0001;
const MAX_STDIO_STREAMS: usize = 32;
const ENV_BUF_ADDR: u64 = RUNTIME_DATA_ADDR + 0x700;
const ENV_BUF_LEN: usize = RUNTIME_DATA_LEN - 0x700;
pub const STACK_BASE: u64 = 0x6000_0000;
pub const STACK_SIZE: usize = 64 * 1024;
pub const STACK_TOP: u64 = STACK_BASE + STACK_SIZE as u64;
pub const RETURN_SENTINEL: u64 = 0x7000_0000;
pub const HEAP_BASE: u64 = 0x1_0000_0000;
pub const HEAP_SPAN: u64 = 0x0010_0000;
pub const BRK_BASE: u64 = HEAP_BASE + HEAP_SPAN;
pub const BRK_MAX_SPAN: u64 = 256 * 1024;
pub const MMAP_BASE: u64 = BRK_BASE + BRK_MAX_SPAN;
pub const MMAP_SPAN: u64 = 64 * 1024 * 1024;

// Linux AArch64 errno constants
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EPIPE: i32 = 32;
pub const ERANGE: i32 = 34;
pub const EDEADLK: i32 = 35;
pub const ENOSYS: i32 = 38;
pub const EOVERFLOW: i32 = 75;
pub const EPROTONOSUPPORT: i32 = 93;
pub const ENOTSUP: i32 = 95;
pub const EAFNOSUPPORT: i32 = 97;
pub const ETIMEDOUT: i32 = 110;

// Linux AArch64 syscall numbers
pub const SYS_EVENTFD2: u64 = 19;
pub const SYS_EPOLL_CREATE1: u64 = 20;
pub const SYS_EPOLL_CTL: u64 = 21;
pub const SYS_EPOLL_PWAIT: u64 = 22;
pub const SYS_DUP: u64 = 23;
pub const SYS_DUP3: u64 = 24;
pub const SYS_FCNTL: u64 = 25;
pub const SYS_OPENAT: u64 = 56;
pub const SYS_CLOSE: u64 = 57;
pub const SYS_PIPE2: u64 = 59;
pub const SYS_LSEEK: u64 = 62;
pub const SYS_READ: u64 = 63;
pub const SYS_WRITE: u64 = 64;
pub const SYS_FSTAT: u64 = 80;
pub const SYS_EXIT_GROUP: u64 = 94;
pub const SYS_FUTEX: u64 = 98;
pub const SYS_NANOSLEEP: u64 = 101;
pub const SYS_CLOCK_GETTIME: u64 = 113;
pub const SYS_RT_SIGACTION: u64 = 134;
pub const SYS_RT_SIGPROCMASK: u64 = 135;
pub const SYS_SIGALTSTACK: u64 = 132;
pub const SYS_SCHED_YIELD: u64 = 124;
pub const SYS_UNAME: u64 = 160;
pub const SYS_GETPID: u64 = 172;
pub const SYS_GETPPID: u64 = 173;
pub const SYS_GETUID: u64 = 174;
pub const SYS_GETEUID: u64 = 175;
pub const SYS_GETGID: u64 = 176;
pub const SYS_GETEGID: u64 = 177;
pub const SYS_GETTID: u64 = 178;
pub const SYS_SOCKETPAIR: u64 = 199;
pub const SYS_GETRUSAGE: u64 = 165;
pub const SYS_PRCTL: u64 = 167;
pub const SYS_GETTIMEOFDAY: u64 = 169;
pub const SYS_BRK: u64 = 214;
pub const SYS_MUNMAP: u64 = 215;
pub const SYS_MMAP: u64 = 222;
pub const SYS_MPROTECT: u64 = 226;
pub const SYS_MADVISE: u64 = 233;
pub const SYS_GETRANDOM: u64 = 278;
pub const SYS_MEMFD_CREATE: u64 = 279;

// Linux memfd / signal / barrier constants
pub const MFD_CLOEXEC: u64 = 0x0001;
pub const MFD_ALLOW_SEALING: u64 = 0x0002;
pub const SIG_BLOCK: u64 = 0;
pub const SIG_UNBLOCK: u64 = 1;
pub const SIG_SETMASK: u64 = 2;
pub const SS_DISABLE: i32 = 2;
pub const SIGKILL: u64 = 9;
pub const SIGSTOP: u64 = 19;
pub const PTHREAD_BARRIER_SERIAL_THREAD: i32 = -1;

// Android NDK ALooper / AConfiguration / ANativeWindow constants
pub const ALOOPER_POLL_WAKE: i32 = -1;
pub const ALOOPER_POLL_CALLBACK: i32 = -2;
pub const ALOOPER_POLL_TIMEOUT: i32 = -3;
pub const ALOOPER_POLL_ERROR: i32 = -4;
pub const ALOOPER_EVENT_INPUT: i32 = 1 << 0;
pub const ALOOPER_EVENT_OUTPUT: i32 = 1 << 1;
pub const ALOOPER_EVENT_ERROR: i32 = 1 << 2;
pub const ALOOPER_EVENT_HANGUP: i32 = 1 << 3;
pub const ALOOPER_EVENT_INVALID: i32 = 1 << 4;
pub const ALOOPER_PREPARE_ALLOW_NON_CALLBACKS: u32 = 1 << 0;
pub const ACONFIGURATION_DENSITY_420: u32 = 420;
pub const WINDOW_FORMAT_RGBA_8888: i32 = 1;
const MAX_ATFORK_HANDLERS: usize = 64;
const MAX_LOOPERS: usize = 16;
const MAX_ACONFIGS: usize = 32;
const MAX_NATIVE_WINDOWS: usize = 16;
const MAX_AASSETS: usize = 64;
const MAX_WINDOW_DIM: i32 = 8192;
const LOOPER_HANDLE_BASE: u64 = 0x4900_0001;
const ACONFIG_HANDLE_BASE: u64 = 0x4A00_0001;
const ANATIVE_WINDOW_HANDLE_BASE: u64 = 0x4B00_0001;
const AASSET_MANAGER_HANDLE: u64 = 0x4C00_0001;
const AASSET_HANDLE_BASE: u64 = 0x4D00_0001;

// Android Bionic sysconf / auxvec / prctl / madvise / rusage constants
pub const _SC_OPEN_MAX: u64 = 4;
pub const _SC_CLK_TCK: u64 = 6;
pub const _SC_PAGESIZE: u64 = 39;
pub const _SC_NPROCESSORS_CONF: u64 = 96;
pub const _SC_NPROCESSORS_ONLN: u64 = 97;
pub const _SC_PHYS_PAGES: u64 = 98;
pub const _SC_AVPHYS_PAGES: u64 = 99;
pub const AT_PAGESZ: u64 = 6;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const PR_SET_NAME: u64 = 15;
pub const PR_GET_NAME: u64 = 16;
pub const MADV_NORMAL: u64 = 0;
pub const MADV_RANDOM: u64 = 1;
pub const MADV_SEQUENTIAL: u64 = 2;
pub const MADV_WILLNEED: u64 = 3;
pub const MADV_DONTNEED: u64 = 4;
pub const MADV_FREE: u64 = 8;
pub const RUSAGE_SELF: i32 = 0;
pub const RUSAGE_CHILDREN: i32 = -1;
pub const RUSAGE_THREAD: i32 = 1;

// Linux getrandom flags
pub const GRND_NONBLOCK: u64 = 0x01;
pub const GRND_RANDOM: u64 = 0x02;

// Linux openat / lseek / stat constants
pub const AT_FDCWD: i32 = -100;
pub const O_RDONLY: u64 = 0;
pub const O_WRONLY: u64 = 1;
pub const O_RDWR: u64 = 2;
pub const O_ACCMODE: u64 = 3;
pub const O_CREAT: u64 = 0x40;
pub const O_TRUNC: u64 = 0x200;
pub const O_APPEND: u64 = 0x400;
pub const O_NONBLOCK: u64 = 0x800;
pub const O_CLOEXEC: u64 = 0x8_0000;
pub const EFD_SEMAPHORE: u64 = 0x01;
pub const EFD_NONBLOCK: u64 = 0x800;
pub const EFD_CLOEXEC: u64 = 0x8_0000;
pub const EPOLL_CLOEXEC: u64 = 0x8_0000;
pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;
pub const EPOLLIN: u32 = 0x0001;
pub const EPOLLOUT: u32 = 0x0004;
pub const EPOLLERR: u32 = 0x0008;
pub const EPOLLHUP: u32 = 0x0010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const FD_CLOEXEC: u64 = 1;
pub const SEEK_SET: u64 = 0;
pub const SEEK_CUR: u64 = 1;
pub const SEEK_END: u64 = 2;
pub const S_IFIFO: u32 = 0o01_0000;
pub const S_IFREG: u32 = 0o10_0000;
pub const S_IFSOCK: u32 = 0o14_0000;
pub const AF_UNIX: u64 = 1;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_NONBLOCK: u64 = 0x800;
pub const SOCK_CLOEXEC: u64 = 0x8_0000;

// Linux futex ops
pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_WAIT_BITSET: u64 = 9;
pub const FUTEX_WAKE_BITSET: u64 = 10;
pub const FUTEX_PRIVATE_FLAG: u64 = 128;
pub const FUTEX_CLOCK_REALTIME: u64 = 256;

// Linux clock / mmap constants
pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const CLOCK_MONOTONIC_RAW: u64 = 4;
pub const CLOCK_BOOTTIME: u64 = 7;
pub const PROT_NONE: u64 = 0;
pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_NORESERVE: u64 = 0x4000;

pub const DEFAULT_PID: u64 = 1000;
pub const DEFAULT_PPID: u64 = 1;
pub const DEFAULT_TID: u64 = 1000;
pub const DEFAULT_UID: u64 = 10_000;
pub const DEFAULT_GID: u64 = 10_000;

pub const JNI_VERSION_1_1: u32 = 0x0001_0001;
pub const JNI_VERSION_1_2: u32 = 0x0001_0002;
pub const JNI_VERSION_1_4: u32 = 0x0001_0004;
pub const JNI_VERSION_1_6: u32 = 0x0001_0006;

pub const JNI_OK: i32 = 0;
pub const JNI_ERR: i32 = -1;
pub const JNI_EDETACHED: i32 = -2;
pub const JNI_EVERSION: i32 = -3;

pub const JAVA_VM_SLOT_DESTROY_JAVA_VM: usize = 3;
pub const JAVA_VM_SLOT_ATTACH_CURRENT_THREAD: usize = 4;
pub const JAVA_VM_SLOT_DETACH_CURRENT_THREAD: usize = 5;
pub const JAVA_VM_SLOT_GET_ENV: usize = 6;
pub const JAVA_VM_SLOT_ATTACH_CURRENT_THREAD_AS_DAEMON: usize = 7;

pub const JNI_SLOT_GET_VERSION: usize = 4;
pub const JNI_SLOT_FIND_CLASS: usize = 6;
pub const JNI_SLOT_THROW: usize = 13;
pub const JNI_SLOT_THROW_NEW: usize = 14;
pub const JNI_SLOT_EXCEPTION_OCCURRED: usize = 15;
pub const JNI_SLOT_EXCEPTION_DESCRIBE: usize = 16;
pub const JNI_SLOT_EXCEPTION_CLEAR: usize = 17;
pub const JNI_SLOT_PUSH_LOCAL_FRAME: usize = 19;
pub const JNI_SLOT_POP_LOCAL_FRAME: usize = 20;
pub const JNI_SLOT_NEW_GLOBAL_REF: usize = 21;
pub const JNI_SLOT_DELETE_GLOBAL_REF: usize = 22;
pub const JNI_SLOT_DELETE_LOCAL_REF: usize = 23;
pub const JNI_SLOT_IS_SAME_OBJECT: usize = 24;
pub const JNI_SLOT_NEW_LOCAL_REF: usize = 25;
pub const JNI_SLOT_ENSURE_LOCAL_CAPACITY: usize = 26;
pub const JNI_SLOT_GET_OBJECT_CLASS: usize = 31;
pub const JNI_SLOT_GET_METHOD_ID: usize = 33;
pub const JNI_SLOT_CALL_OBJECT_METHOD: usize = 34;
pub const JNI_SLOT_CALL_OBJECT_METHOD_V: usize = 35;
pub const JNI_SLOT_CALL_OBJECT_METHOD_A: usize = 36;
pub const JNI_SLOT_CALL_BOOLEAN_METHOD: usize = 37;
pub const JNI_SLOT_CALL_BOOLEAN_METHOD_V: usize = 38;
pub const JNI_SLOT_CALL_BOOLEAN_METHOD_A: usize = 39;
pub const JNI_SLOT_CALL_INT_METHOD: usize = 49;
pub const JNI_SLOT_CALL_INT_METHOD_V: usize = 50;
pub const JNI_SLOT_CALL_INT_METHOD_A: usize = 51;
pub const JNI_SLOT_CALL_LONG_METHOD: usize = 52;
pub const JNI_SLOT_CALL_LONG_METHOD_V: usize = 53;
pub const JNI_SLOT_CALL_LONG_METHOD_A: usize = 54;
pub const JNI_SLOT_CALL_VOID_METHOD: usize = 61;
pub const JNI_SLOT_CALL_VOID_METHOD_V: usize = 62;
pub const JNI_SLOT_CALL_VOID_METHOD_A: usize = 63;
pub const JNI_SLOT_GET_FIELD_ID: usize = 94;
pub const JNI_SLOT_GET_OBJECT_FIELD: usize = 95;
pub const JNI_SLOT_GET_BOOLEAN_FIELD: usize = 96;
pub const JNI_SLOT_GET_BYTE_FIELD: usize = 97;
pub const JNI_SLOT_GET_CHAR_FIELD: usize = 98;
pub const JNI_SLOT_GET_SHORT_FIELD: usize = 99;
pub const JNI_SLOT_GET_INT_FIELD: usize = 100;
pub const JNI_SLOT_GET_LONG_FIELD: usize = 101;
pub const JNI_SLOT_GET_FLOAT_FIELD: usize = 102;
pub const JNI_SLOT_GET_DOUBLE_FIELD: usize = 103;
pub const JNI_SLOT_SET_OBJECT_FIELD: usize = 104;
pub const JNI_SLOT_SET_BOOLEAN_FIELD: usize = 105;
pub const JNI_SLOT_SET_BYTE_FIELD: usize = 106;
pub const JNI_SLOT_SET_CHAR_FIELD: usize = 107;
pub const JNI_SLOT_SET_SHORT_FIELD: usize = 108;
pub const JNI_SLOT_SET_INT_FIELD: usize = 109;
pub const JNI_SLOT_SET_LONG_FIELD: usize = 110;
pub const JNI_SLOT_SET_FLOAT_FIELD: usize = 111;
pub const JNI_SLOT_SET_DOUBLE_FIELD: usize = 112;
pub const JNI_SLOT_GET_STATIC_METHOD_ID: usize = 113;
pub const JNI_SLOT_CALL_STATIC_OBJECT_METHOD: usize = 114;
pub const JNI_SLOT_CALL_STATIC_OBJECT_METHOD_V: usize = 115;
pub const JNI_SLOT_CALL_STATIC_OBJECT_METHOD_A: usize = 116;
pub const JNI_SLOT_CALL_STATIC_BOOLEAN_METHOD: usize = 117;
pub const JNI_SLOT_CALL_STATIC_BOOLEAN_METHOD_V: usize = 118;
pub const JNI_SLOT_CALL_STATIC_BOOLEAN_METHOD_A: usize = 119;
pub const JNI_SLOT_CALL_STATIC_INT_METHOD: usize = 129;
pub const JNI_SLOT_CALL_STATIC_INT_METHOD_V: usize = 130;
pub const JNI_SLOT_CALL_STATIC_INT_METHOD_A: usize = 131;
pub const JNI_SLOT_CALL_STATIC_LONG_METHOD: usize = 132;
pub const JNI_SLOT_CALL_STATIC_LONG_METHOD_V: usize = 133;
pub const JNI_SLOT_CALL_STATIC_LONG_METHOD_A: usize = 134;
pub const JNI_SLOT_CALL_STATIC_VOID_METHOD: usize = 141;
pub const JNI_SLOT_CALL_STATIC_VOID_METHOD_V: usize = 142;
pub const JNI_SLOT_CALL_STATIC_VOID_METHOD_A: usize = 143;
pub const JNI_SLOT_GET_STATIC_FIELD_ID: usize = 144;
pub const JNI_SLOT_GET_STATIC_OBJECT_FIELD: usize = 145;
pub const JNI_SLOT_GET_STATIC_BOOLEAN_FIELD: usize = 146;
pub const JNI_SLOT_GET_STATIC_BYTE_FIELD: usize = 147;
pub const JNI_SLOT_GET_STATIC_CHAR_FIELD: usize = 148;
pub const JNI_SLOT_GET_STATIC_SHORT_FIELD: usize = 149;
pub const JNI_SLOT_GET_STATIC_INT_FIELD: usize = 150;
pub const JNI_SLOT_GET_STATIC_LONG_FIELD: usize = 151;
pub const JNI_SLOT_GET_STATIC_FLOAT_FIELD: usize = 152;
pub const JNI_SLOT_GET_STATIC_DOUBLE_FIELD: usize = 153;
pub const JNI_SLOT_SET_STATIC_OBJECT_FIELD: usize = 154;
pub const JNI_SLOT_SET_STATIC_BOOLEAN_FIELD: usize = 155;
pub const JNI_SLOT_SET_STATIC_BYTE_FIELD: usize = 156;
pub const JNI_SLOT_SET_STATIC_CHAR_FIELD: usize = 157;
pub const JNI_SLOT_SET_STATIC_SHORT_FIELD: usize = 158;
pub const JNI_SLOT_SET_STATIC_INT_FIELD: usize = 159;
pub const JNI_SLOT_SET_STATIC_LONG_FIELD: usize = 160;
pub const JNI_SLOT_SET_STATIC_FLOAT_FIELD: usize = 161;
pub const JNI_SLOT_SET_STATIC_DOUBLE_FIELD: usize = 162;
pub const JNI_SLOT_NEW_STRING: usize = 163;
pub const JNI_SLOT_GET_STRING_LENGTH: usize = 164;
pub const JNI_SLOT_GET_STRING_CHARS: usize = 165;
pub const JNI_SLOT_RELEASE_STRING_CHARS: usize = 166;
pub const JNI_SLOT_NEW_STRING_UTF: usize = 167;
pub const JNI_SLOT_GET_STRING_UTF_LENGTH: usize = 168;
pub const JNI_SLOT_GET_STRING_UTF_CHARS: usize = 169;
pub const JNI_SLOT_RELEASE_STRING_UTF_CHARS: usize = 170;
pub const JNI_SLOT_REGISTER_NATIVES: usize = 215;
pub const JNI_SLOT_UNREGISTER_NATIVES: usize = 216;
pub const JNI_SLOT_GET_JAVA_VM: usize = 219;
pub const JNI_SLOT_GET_STRING_REGION: usize = 220;
pub const JNI_SLOT_GET_STRING_UTF_REGION: usize = 221;
pub const JNI_SLOT_EXCEPTION_CHECK: usize = 228;
pub const JNI_SLOT_GET_OBJECT_REF_TYPE: usize = 232;

const PAGE: u64 = 4096;
const MAX_STRLEN_BYTES: usize = 4096;
const MAX_MEMSET_BYTES: usize = 8 * 1024 * 1024;
const MAX_JSTRINGS: usize = 256;
const MAX_MUTEXES: usize = 256;
const MAX_CONDS: usize = 256;
const MAX_TSD_KEYS: usize = 128;
const MAX_REGISTER_NATIVES: usize = 512;
const MAX_WRITE_BYTES: usize = 4096;
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_MMAP_SINGLE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_JARRAYS: usize = 256;
const MAX_JARRAY_BYTES: usize = 256 * 1024;
const MAX_JARRAY_ELEMS: usize = 65_536;
const MAX_JOBJECTS: usize = 1024;
const MAX_VFS_PATH_BYTES: usize = 256;
const MAX_VFS_FILES: usize = 64;
const MAX_VFS_FILE_BYTES: usize = 64 * 1024;
const MAX_OPEN_FDS: usize = 64;
const MAX_PIPE_BYTES: usize = 4096;
const MAX_EPOLL_INTERESTS: usize = 64;
const MAX_EPOLL_EVENTS: usize = 64;
const EPOLL_EVENT_SIZE: usize = 16; // Linux AArch64 sizeof(struct epoll_event)
const MAX_ENV_VARS: usize = 64;
const MAX_ENV_VALUE_BYTES: usize = 256;
const MAX_BARRIERS: usize = 256;
const BARRIER_MAGIC_ACTIVE: u32 = 0x4241_5249;
const BARRIER_MAGIC_DESTROYED: u32 = 0xDEAD_4241;
const MIN_SIGSTKSZ: u64 = 2048;
const MEMFD_PREFIX: &str = "/__memfd/";
const MAX_SEMS: usize = 256;
const SEM_VALUE_MAX: u32 = i32::MAX as u32;
const SEM_MAGIC_ACTIVE: u32 = 0x5345_4D41;
const SEM_MAGIC_DESTROYED: u32 = 0xDEAD_5345;
const MAX_LOG_ENTRIES: usize = 128;
const MAX_LOG_MSG_BYTES: usize = 1024;
const MAX_ATEXIT_ENTRIES: usize = 4096;
const MAX_THREADS: usize = 8;
const THREAD_STACK_BYTES: u64 = 4096;
// Private guest VA, outside the guest mmap/brk windows. Only actual TLS
// bytes are mapped, and completed children never recycle a numerical TP.
const CHILD_TLS_BASE: u64 = MMAP_BASE + MMAP_SPAN;
const CHILD_TLS_SPAN: u64 = 16 * 1024 * 1024;
const MAX_QSORT_ITEMS: usize = 128;
const MAX_QSORT_ELEM_BYTES: usize = 256;
const MAX_RWLOCKS: usize = 256;
const RWLOCK_MAGIC_UNLOCKED: u32 = 0x5257_4C55;
const RWLOCK_MAGIC_RDLOCKED: u32 = 0x5257_4C52;
const RWLOCK_MAGIC_WRLOCKED: u32 = 0x5257_4C57;
const RWLOCK_MAGIC_DESTROYED: u32 = 0xDEAD_5257;
const DEFAULT_AT_RANDOM: [u8; 16] = [
    0xa6, 0x40, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
];
const JSTRING_HANDLE_BASE: u64 = 0x4000_0001;
const JCLASS_HANDLE_BASE: u64 = 0x4100_0001;
const JMETHOD_HANDLE_BASE: u64 = 0x4200_0001;
const JFIELD_HANDLE_BASE: u64 = 0x4300_0001;
const JTHROWABLE_HANDLE_BASE: u64 = 0x4400_0001;
const JARRAY_HANDLE_BASE: u64 = 0x4500_0001;
const JOBJECT_HANDLE_BASE: u64 = 0x4600_0001;
const JDIRECT_BUF_HANDLE_BASE: u64 = 0x4700_0001;
const MUTEX_MAGIC_UNLOCKED: u32 = 0x504D_5458;
const MUTEX_MAGIC_LOCKED: u32 = 0x504D_544C;
const MUTEX_MAGIC_DESTROYED: u32 = 0xDEAD_4D58;
const COND_MAGIC_INIT: u32 = 0x434F_4E44;
const COND_MAGIC_DESTROYED: u32 = 0xDEAD_434E;
const PTHREAD_ONCE_INIT: u32 = 0;
const PTHREAD_ONCE_IN_PROGRESS: u32 = 1;
const PTHREAD_ONCE_DONE: u32 = 2;

const RET_X30: u32 = 0xd65f_03c0;

const fn encode_brk(imm: u16) -> u32 {
    0xd420_0000 | ((imm as u32) << 5)
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapId {
    Malloc = 1,
    Free = 2,
    Calloc = 3,
    Memcpy = 4,
    Memset = 5,
    Strlen = 6,
    JniGetVersion = 7,
    JniNewStringUtf = 8,
    JniGetStringUtfChars = 9,
    JniReleaseStringUtfChars = 10,
    JniUnimplemented = 11,
    Realloc = 12,
    Memmove = 13,
    Memcmp = 14,
    Strcmp = 15,
    Strncmp = 16,
    Strncpy = 17,
    Errno = 18,
    PthreadMutexInit = 19,
    PthreadMutexLock = 20,
    PthreadMutexUnlock = 21,
    PthreadMutexDestroy = 22,
    PthreadOnce = 23,
    PthreadKeyCreate = 24,
    PthreadGetSpecific = 25,
    PthreadSetSpecific = 26,
    DlOpen = 27,
    DlSym = 28,
    DlClose = 29,
    DlError = 30,
    Syscall = 31,
    SvcShim = 32,
    Strnlen = 33,
    Strchr = 34,
    Strstr = 35,
    Abort = 36,
    Assert2 = 37,
    PthreadCondInit = 38,
    PthreadCondWait = 39,
    PthreadCondSignal = 40,
    PthreadCondBroadcast = 41,
    PthreadCondDestroy = 42,
    JniFindClass = 43,
    JniThrowNew = 44,
    JniExceptionClear = 45,
    JniGetMethodId = 46,
    JniCallIntMethod = 47,
    JniGetStaticMethodId = 48,
    JniCallStaticIntMethod = 49,
    JniRegisterNatives = 50,
    JniExceptionCheck = 51,
    AndroidLogPrint = 52,
    CxaAtExit = 53,
    CxaFinalize = 54,
    Strtol = 55,
    Atoi = 56,
    Memchr = 57,
    Strdup = 58,
    PthreadCreate = 59,
    PthreadJoin = 60,
    PthreadSelf = 61,
    PthreadEqual = 62,
    PthreadDetach = 63,
    LibmSqrt = 64,
    LibmFloor = 65,
    LibmCeil = 66,
    LibmFabs = 67,
    LibmSin = 68,
    LibmCos = 69,
    LibmPow = 70,
    LibmExp = 71,
    LibmLog = 72,
    Snprintf = 73,
    Qsort = 74,
    Sysconf = 75,
    Getauxval = 76,
    Gettimeofday = 77,
    PthreadRwlockInit = 78,
    PthreadRwlockRdlock = 79,
    PthreadRwlockWrlock = 80,
    PthreadRwlockUnlock = 81,
    PthreadRwlockDestroy = 82,
    DlIteratePhdr = 83,
    Madvise = 84,
    Prctl = 85,
    Strtoul = 86,
    Strtoll = 87,
    Strtoull = 88,
    Strtod = 89,
    Time = 90,
    GmtimeR = 91,
    PthreadKeyDelete = 92,
    SemInit = 93,
    SemWait = 94,
    SemTrywait = 95,
    SemPost = 96,
    SemGetvalue = 97,
    SemDestroy = 98,
    Strndup = 99,
    Strcasecmp = 100,
    Strncasecmp = 101,
    Getenv = 102,
    Setenv = 103,
    Unsetenv = 104,
    StrtokR = 105,
    Strpbrk = 106,
    Strspn = 107,
    Strcspn = 108,
    Usleep = 109,
    PthreadBarrierInit = 110,
    PthreadBarrierWait = 111,
    PthreadBarrierDestroy = 112,
    StackChkFail = 113,
    CxaPureVirtual = 114,
    PosixMemalign = 115,
    AlignedAlloc = 116,
    Memrchr = 117,
    Stpcpy = 118,
    MemcpyChk = 119,
    MemsetChk = 120,
    AndroidLogWrite = 121,
    AndroidLogAssert = 122,
    RegisterAtfork = 123,
    ALooperForThread = 124,
    ALooperPrepare = 125,
    ALooperAddFd = 126,
    ALooperRemoveFd = 127,
    ALooperPollOnce = 128,
    ALooperWake = 129,
    AConfigurationNew = 130,
    AConfigurationDelete = 131,
    AConfigurationGetDensity = 132,
    AConfigurationGetLanguage = 133,
    ANativeWindowAcquire = 134,
    ANativeWindowRelease = 135,
    ANativeWindowGetWidth = 136,
    ANativeWindowGetHeight = 137,
    ANativeWindowGetFormat = 138,
    ANativeWindowSetBuffersGeometry = 139,
    AAssetManagerFromJava = 140,
    AAssetManagerOpen = 141,
    AAssetRead = 142,
    AAssetGetLength = 143,
    AAssetSeek = 144,
    AAssetClose = 145,
    AndroidLogBufWrite = 146,
    Assert = 147,
    MemmoveChk = 148,
    StrlenChk = 149,
    StrcpyChk = 150,
    StrncpyChk = 151,
    StrchrChk = 152,
    StrcatChk = 153,
    ReadChk = 154,
    WriteChk = 155,
    CtypeGetMbCurMax = 156,
    Getpid = 157,
    Getppid = 158,
    Gettid = 159,
    Getuid = 160,
    Geteuid = 161,
    Getpagesize = 162,
    ClockGettime = 163,
    Nanosleep = 164,
    Uname = 165,
    SchedYield = 166,
    Open = 167,
    Close = 168,
    Read = 169,
    Write = 170,
    Lseek = 171,
    Fstat = 172,
    Fcntl = 173,
    Pipe = 174,
    Eventfd = 175,
    EpollCreate = 176,
    EpollCreate1 = 177,
    EpollCtl = 178,
    EpollWait = 179,
    Mmap = 180,
    Munmap = 181,
    Mprotect = 182,
    Socketpair = 183,
    Sigaction = 184,
    Sigaltstack = 185,
    Strcpy = 186,
    Strcat = 187,
    Strncat = 188,
    Strrchr = 189,
    Atol = 190,
    Atoll = 191,
    Atof = 192,
    Strtof = 193,
    Isspace = 194,
    Tolower = 195,
    Ldiv = 196,
    Difftime = 197,
    Sigemptyset = 198,
    Sigfillset = 199,
    Access = 200,
    Unlink = 201,
    Stat = 202,
    Wcslen = 203,
    Wmemchr = 204,
    Wmemcmp = 205,
    LibmAcos = 206,
    LibmAsin = 207,
    LibmAtan = 208,
    LibmAtan2 = 209,
    LibmCbrt = 210,
    LibmExp2 = 211,
    LibmExpm1 = 212,
    LibmFmod = 213,
    LibmLdexp = 214,
    LibmLog10 = 215,
    LibmLog2 = 216,
    LibmRound = 217,
    LibmSinh = 218,
    LibmCosh = 219,
    LibmTan = 220,
    LibmTanh = 221,
    LibmAcosf = 222,
    LibmAsinf = 223,
    LibmAtanf = 224,
    LibmAtan2f = 225,
    LibmCbrtf = 226,
    LibmCosf = 227,
    LibmCoshf = 228,
    LibmExpf = 229,
    LibmExp2f = 230,
    LibmFmodf = 231,
    LibmHypotf = 232,
    LibmLdexpf = 233,
    LibmLogf = 234,
    LibmLog10f = 235,
    LibmLog2f = 236,
    LibmPowf = 237,
    LibmRemainderf = 238,
    LibmSinf = 239,
    LibmSinhf = 240,
    LibmTanf = 241,
    LibmTanhf = 242,
    LibmFinitef = 243,
    PthreadMutexTrylock = 244,
    PthreadSigmask = 245,
    PthreadSetnameNp = 246,
    PthreadAttrInit = 247,
    PthreadAttrDestroy = 248,
    PthreadAttrSetdetachstate = 249,
    PthreadAttrSetstacksize = 250,
    PthreadMutexattrInit = 251,
    PthreadMutexattrDestroy = 252,
    PthreadMutexattrSettype = 253,
    ALooperAcquire = 254,
    ALooperRelease = 255,
    AConfigurationGetCountry = 256,
    AAssetGetBuffer = 257,
    Open2 = 258,
    StrncpyChk2 = 259,
    GnuStrerrorR = 260,
    FdSetChk = 261,
    FdClrChk = 262,
    FdIssetChk = 263,
    CxaThreadAtexitImpl = 264,
    PreadChk = 265,
    SystemPropertyGet = 266,
    GcovNoop = 267,
    PthreadCondattrInit = 268,
    PthreadCondattrDestroy = 269,
    PthreadCondattrSetclock = 270,
    PthreadAttrGetstack = 271,
    PthreadAttrSetschedparam = 272,
    PthreadGetattrNp = 273,
    PthreadGetschedparam = 274,
    PthreadSetschedparam = 275,
    PthreadCondTimedwait = 276,
    PthreadExit = 277,
    AConfigurationGetNavHidden = 278,
    AConfigurationGetScreenHeightDp = 279,
    AConfigurationGetScreenWidthDp = 280,
    AConfigurationGetScreenSize = 281,
    AConfigurationFromAssetManager = 282,
    ANativeWindowFromSurface = 283,
    AAssetOpenFileDescriptor = 284,
    Exit = 285,
    AndroidSetAbortMessage = 286,
    Raise = 287,
    Signal = 288,
    Strerror = 289,
    Getentropy = 290,
    Arc4randomBuf = 291,
    Rand = 292,
    Srand = 293,
    Clock = 294,
    Mktime = 295,
    Gmtime = 296,
    Tzset = 297,
    Getcwd = 298,
    Dladdr = 299,
    SchedGetcpu = 300,
    SchedGetPriorityMax = 301,
    SchedGetPriorityMin = 302,
    Getpriority = 303,
    Setpriority = 304,
    MlockMsync = 305,
    Mallinfo = 306,
    Pread = 307,
    Pwrite = 308,
    Ftruncate = 309,
    Fsync = 310,
    Rename = 311,
    Writev = 312,
    Fileno = 313,
    Fflush = 314,
    Feof = 315,
    Ferror = 316,
    Clearerr = 317,
    Fopen = 318,
    Fdopen = 319,
    Fclose = 320,
    Fread = 321,
    Fwrite = 322,
    Fseek = 323,
    Ftell = 324,
    Fputc = 325,
    Fputs = 326,
    Fgetc = 327,
    Fgets = 328,
    Puts = 329,
    Poll = 330,
    LibmNan = 331,
    LibmFrexp = 332,
    LibmFrexpf = 333,
    LibmModf = 334,
    LibmModff = 335,
    LibmScalbn = 336,
    LibmIlogb = 337,
    LibmSincos = 338,
    LibmSincosf = 339,
    LibmRoundl = 340,
    LibmLlroundl = 341,
    LibmNextafter = 342,
    LibmNextafterf = 343,
    LibmRemquof = 344,
    Btowc = 345,
    Wctob = 346,
    IswalphaL = 347,
    IswblankL = 348,
    IswcntrlL = 349,
    IswdigitL = 350,
    IswlowerL = 351,
    IswprintL = 352,
    IswpunctL = 353,
    IswspaceL = 354,
    IswupperL = 355,
    IswxdigitL = 356,
    TowlowerL = 357,
    TowupperL = 358,
    Bsearch = 359,
    // Wave 14: remaining AndroidNDK
    AHardwareBufferAcquire = 360,
    AHardwareBufferRelease = 361,
    // Wave 14: libEGL.so (17)
    EglChooseConfig = 362,
    EglCreateContext = 363,
    EglCreatePbufferSurface = 364,
    EglCreateWindowSurface = 365,
    EglDestroyContext = 366,
    EglDestroySurface = 367,
    EglGetConfigAttrib = 368,
    EglGetCurrentContext = 369,
    EglGetDisplay = 370,
    EglGetError = 371,
    EglGetProcAddress = 372,
    EglInitialize = 373,
    EglMakeCurrent = 374,
    EglQuerySurface = 375,
    EglSwapBuffers = 376,
    EglSwapInterval = 377,
    EglTerminate = 378,
    // Wave 14: libGLESv2.so (74)
    GlActiveTexture = 379,
    GlAttachShader = 380,
    GlBindAttribLocation = 381,
    GlBindBuffer = 382,
    GlBindFramebuffer = 383,
    GlBindRenderbuffer = 384,
    GlBindTexture = 385,
    GlBlendFunc = 386,
    GlBlendFuncSeparate = 387,
    GlBufferData = 388,
    GlBufferSubData = 389,
    GlCheckFramebufferStatus = 390,
    GlClear = 391,
    GlClearColor = 392,
    GlClearDepthf = 393,
    GlClearStencil = 394,
    GlColorMask = 395,
    GlCompileShader = 396,
    GlCompressedTexImage2D = 397,
    GlCompressedTexSubImage2D = 398,
    GlCopyTexSubImage2D = 399,
    GlCreateProgram = 400,
    GlCreateShader = 401,
    GlCullFace = 402,
    GlDeleteBuffers = 403,
    GlDeleteFramebuffers = 404,
    GlDeleteProgram = 405,
    GlDeleteRenderbuffers = 406,
    GlDeleteShader = 407,
    GlDeleteTextures = 408,
    GlDepthFunc = 409,
    GlDepthMask = 410,
    GlDisable = 411,
    GlDisableVertexAttribArray = 412,
    GlDrawArrays = 413,
    GlDrawElements = 414,
    GlEnable = 415,
    GlEnableVertexAttribArray = 416,
    GlFramebufferRenderbuffer = 417,
    GlFramebufferTexture2D = 418,
    GlGenBuffers = 419,
    GlGenerateMipmap = 420,
    GlGenFramebuffers = 421,
    GlGenRenderbuffers = 422,
    GlGenTextures = 423,
    GlGetActiveUniform = 424,
    GlGetError = 425,
    GlGetIntegerv = 426,
    GlGetProgramInfoLog = 427,
    GlGetProgramiv = 428,
    GlGetShaderInfoLog = 429,
    GlGetShaderiv = 430,
    GlGetString = 431,
    GlGetUniformLocation = 432,
    GlLinkProgram = 433,
    GlPixelStorei = 434,
    GlPolygonOffset = 435,
    GlReadPixels = 436,
    GlReleaseShaderCompiler = 437,
    GlRenderbufferStorage = 438,
    GlScissor = 439,
    GlShaderSource = 440,
    GlStencilFunc = 441,
    GlStencilMask = 442,
    GlStencilOp = 443,
    GlTexImage2D = 444,
    GlTexParameterf = 445,
    GlTexParameterfv = 446,
    GlTexParameteri = 447,
    GlTexSubImage2D = 448,
    GlUniform1i = 449,
    GlUseProgram = 450,
    GlVertexAttribPointer = 451,
    GlViewport = 452,
    // Wave 15: remaining compiler/bionic_chk, MediaNDK/AImage, and safe libc stubs
    FreadChk = 453,
    FwriteChk = 454,
    VsnprintfChk = 455,
    VsprintfChk = 456,
    ReadlinkChk = 457,
    SendtoChk = 458,
    ReturnZero = 459,
    ReturnNeg1 = 460,
    ReturnMediaUnsupported = 461,
    ReturnEnosysNeg1 = 462,
    GaiStrerror = 463,
    GetaddrinfoFail = 464,
    Gethostname = 465,
    LocaleToken = 466,
    Localeconv = 467,
    Setvbuf = 468,
    Closedir = 469,
    PrintfStub = 470,
    FprintfStub = 471,
    StrcollL = 472,
    StrxfrmL = 473,
    WcscollL = 474,
    WcsxfrmL = 475,
    SchedGetscheduler = 476,
    VsnprintfPlain = 477,
    // Wave 16: final 16 libroblox.so UNDEF_SYMS -> 585 / 585 (100.0%!)
    LibmErff = 478,
    LibmErfcf = 479,
    Fputwc = 480,
    Getwc = 481,
    GetoptLong = 482,
    Setjmp = 483,
    Longjmp = 484,
    Mbrlen = 485,
    Mbrtowc = 486,
    Mbsnrtowcs = 487,
    Mbsrtowcs = 488,
    Mbtowc = 489,
    Wcrtomb = 490,
    Wcsnrtombs = 491,
    Strftime = 492,
    GlUniform1f = 493,
    Dup = 494,
    // Wave 20: Chromium libchrome.so 684/684 (100.0%) Bionic / libm / NDK traps
    ReturnOne = 495,
    ReturnEnosysPos = 496,
    ReturnNegEnosys = 497,
    ReturnAAudioUnavailable = 498,
    AndroidGetDeviceApiLevel = 499,
    OpensslMemoryGetSize = 500,
    Strlcpy = 501,
    MemchrChk = 502,
    PwriteChk = 503,
    Openat = 504,
    Creat = 505,
    MemfdCreate = 506,
    Getrandom = 507,
    Getrusage = 508,
    Getrlimit = 509,
    SchedGetaffinity = 510,
    SchedCpucount = 511,
    PthreadAttrGetstacksize = 512,
    Sigaddset = 513,
    Sigismember = 514,
    Div = 515,
    Arc4random = 516,
    Setlocale = 517,
    Getprogname = 518,
    Strsignal = 519,
    Putchar = 520,
    Rewind = 521,
    Isatty = 522,
    Fnmatch = 523,
    AStatusNewOk = 524,
    AStatusFromStatus = 525,
    AStatusIsOk = 526,
    LibmNanf = 527,
    LibmExpm1f = 528,
    LibmLog1p = 529,
    LibmLog1pf = 530,
    LibmAcosh = 531,
    LibmAcoshf = 532,
    LibmAsinh = 533,
    LibmAsinhf = 534,
    LibmAtanh = 535,
    LibmAtanhf = 536,
    LibmErf = 537,
    LibmHypot = 538,
    LibmRemainder = 539,
    LibmIlogbf = 540,
    LibmPowl = 541,
    // Wave 21: Guest JavaVM* (JNIInvokeInterface) & JNI_OnLoad / extended JNINativeInterface traps
    JavaVmUnimplemented = 542,
    JavaVmDestroyJavaVm = 543,
    JavaVmAttachCurrentThread = 544,
    JavaVmDetachCurrentThread = 545,
    JavaVmGetEnv = 546,
    JavaVmAttachCurrentThreadAsDaemon = 547,
    JniGetJavaVm = 548,
    JniExceptionOccurred = 549,
    JniExceptionDescribe = 550,
    JniPushLocalFrame = 551,
    JniPopLocalFrame = 552,
    JniNewGlobalRef = 553,
    JniDeleteGlobalRef = 554,
    JniDeleteLocalRef = 555,
    JniIsSameObject = 556,
    JniNewLocalRef = 557,
    JniEnsureLocalCapacity = 558,
    JniGetObjectClass = 559,
    JniCallVoidMethod = 560,
    JniCallStaticVoidMethod = 561,
    JniGetFieldId = 562,
    JniGetField = 563,
    JniGetStaticFieldId = 564,
    JniGetStaticField = 565,
    JniGetStringUtfLength = 566,
    JniUnregisterNatives = 567,
    JniGetObjectRefType = 568,
    JniThrow = 569,
    JniSetField = 570,
    JniSetStaticField = 571,
    JniNewString = 572,
    JniGetStringLength = 573,
    JniGetStringChars = 574,
    JniReleaseStringChars = 575,
    JniGetStringRegion = 576,
    JniGetStringUtfRegion = 577,
    JniGetSuperclass = 578,
    JniIsAssignableFrom = 579,
    JniNewObject = 580,
    JniIsInstanceOf = 581,
    JniGetArrayLength = 582,
    JniNewObjectArray = 583,
    JniGetObjectArrayElement = 584,
    JniSetObjectArrayElement = 585,
    JniNewPrimArray1 = 586,
    JniNewPrimArray2 = 587,
    JniNewPrimArray4 = 588,
    JniNewPrimArray8 = 589,
    JniGetPrimArrayElements = 590,
    JniReleasePrimArrayElements = 591,
    JniGetPrimArrayRegion = 592,
    JniSetPrimArrayRegion = 593,
    JniMonitorOp = 594,
    JniNewDirectByteBuffer = 595,
    JniGetDirectBufferAddress = 596,
    JniGetDirectBufferCapacity = 597,
    AndroidLogVprint = 598,
    VfprintfStub = 599,
    // Wave 22: Re-entrant JNI object/field/method callbacks & AAPCS64 V/A/FP JNIEnv slots
    JniAllocObject = 600,
    JniNewObjectV = 601,
    JniNewObjectA = 602,
    JniGetFloatField = 603,
    JniGetDoubleField = 604,
    JniSetFloatField = 605,
    JniSetDoubleField = 606,
    JniGetStaticFloatField = 607,
    JniGetStaticDoubleField = 608,
    JniSetStaticFloatField = 609,
    JniSetStaticDoubleField = 610,
    JniCallMethodV = 611,
    JniCallMethodA = 612,
    JniCallNonvirtualMethod = 613,
    JniCallNonvirtualMethodV = 614,
    JniCallNonvirtualMethodA = 615,
    JniCallStaticMethodV = 616,
    JniCallStaticMethodA = 617,
}

impl TrapId {
    const ALL: [Self; 617] = [
        Self::Malloc,
        Self::Free,
        Self::Calloc,
        Self::Memcpy,
        Self::Memset,
        Self::Strlen,
        Self::JniGetVersion,
        Self::JniNewStringUtf,
        Self::JniGetStringUtfChars,
        Self::JniReleaseStringUtfChars,
        Self::JniUnimplemented,
        Self::Realloc,
        Self::Memmove,
        Self::Memcmp,
        Self::Strcmp,
        Self::Strncmp,
        Self::Strncpy,
        Self::Errno,
        Self::PthreadMutexInit,
        Self::PthreadMutexLock,
        Self::PthreadMutexUnlock,
        Self::PthreadMutexDestroy,
        Self::PthreadOnce,
        Self::PthreadKeyCreate,
        Self::PthreadGetSpecific,
        Self::PthreadSetSpecific,
        Self::DlOpen,
        Self::DlSym,
        Self::DlClose,
        Self::DlError,
        Self::Syscall,
        Self::SvcShim,
        Self::Strnlen,
        Self::Strchr,
        Self::Strstr,
        Self::Abort,
        Self::Assert2,
        Self::PthreadCondInit,
        Self::PthreadCondWait,
        Self::PthreadCondSignal,
        Self::PthreadCondBroadcast,
        Self::PthreadCondDestroy,
        Self::JniFindClass,
        Self::JniThrowNew,
        Self::JniExceptionClear,
        Self::JniGetMethodId,
        Self::JniCallIntMethod,
        Self::JniGetStaticMethodId,
        Self::JniCallStaticIntMethod,
        Self::JniRegisterNatives,
        Self::JniExceptionCheck,
        Self::AndroidLogPrint,
        Self::CxaAtExit,
        Self::CxaFinalize,
        Self::Strtol,
        Self::Atoi,
        Self::Memchr,
        Self::Strdup,
        Self::PthreadCreate,
        Self::PthreadJoin,
        Self::PthreadSelf,
        Self::PthreadEqual,
        Self::PthreadDetach,
        Self::LibmSqrt,
        Self::LibmFloor,
        Self::LibmCeil,
        Self::LibmFabs,
        Self::LibmSin,
        Self::LibmCos,
        Self::LibmPow,
        Self::LibmExp,
        Self::LibmLog,
        Self::Snprintf,
        Self::Qsort,
        Self::Sysconf,
        Self::Getauxval,
        Self::Gettimeofday,
        Self::PthreadRwlockInit,
        Self::PthreadRwlockRdlock,
        Self::PthreadRwlockWrlock,
        Self::PthreadRwlockUnlock,
        Self::PthreadRwlockDestroy,
        Self::DlIteratePhdr,
        Self::Madvise,
        Self::Prctl,
        Self::Strtoul,
        Self::Strtoll,
        Self::Strtoull,
        Self::Strtod,
        Self::Time,
        Self::GmtimeR,
        Self::PthreadKeyDelete,
        Self::SemInit,
        Self::SemWait,
        Self::SemTrywait,
        Self::SemPost,
        Self::SemGetvalue,
        Self::SemDestroy,
        Self::Strndup,
        Self::Strcasecmp,
        Self::Strncasecmp,
        Self::Getenv,
        Self::Setenv,
        Self::Unsetenv,
        Self::StrtokR,
        Self::Strpbrk,
        Self::Strspn,
        Self::Strcspn,
        Self::Usleep,
        Self::PthreadBarrierInit,
        Self::PthreadBarrierWait,
        Self::PthreadBarrierDestroy,
        Self::StackChkFail,
        Self::CxaPureVirtual,
        Self::PosixMemalign,
        Self::AlignedAlloc,
        Self::Memrchr,
        Self::Stpcpy,
        Self::MemcpyChk,
        Self::MemsetChk,
        Self::AndroidLogWrite,
        Self::AndroidLogAssert,
        Self::RegisterAtfork,
        Self::ALooperForThread,
        Self::ALooperPrepare,
        Self::ALooperAddFd,
        Self::ALooperRemoveFd,
        Self::ALooperPollOnce,
        Self::ALooperWake,
        Self::AConfigurationNew,
        Self::AConfigurationDelete,
        Self::AConfigurationGetDensity,
        Self::AConfigurationGetLanguage,
        Self::ANativeWindowAcquire,
        Self::ANativeWindowRelease,
        Self::ANativeWindowGetWidth,
        Self::ANativeWindowGetHeight,
        Self::ANativeWindowGetFormat,
        Self::ANativeWindowSetBuffersGeometry,
        Self::AAssetManagerFromJava,
        Self::AAssetManagerOpen,
        Self::AAssetRead,
        Self::AAssetGetLength,
        Self::AAssetSeek,
        Self::AAssetClose,
        Self::AndroidLogBufWrite,
        Self::Assert,
        Self::MemmoveChk,
        Self::StrlenChk,
        Self::StrcpyChk,
        Self::StrncpyChk,
        Self::StrchrChk,
        Self::StrcatChk,
        Self::ReadChk,
        Self::WriteChk,
        Self::CtypeGetMbCurMax,
        Self::Getpid,
        Self::Getppid,
        Self::Gettid,
        Self::Getuid,
        Self::Geteuid,
        Self::Getpagesize,
        Self::ClockGettime,
        Self::Nanosleep,
        Self::Uname,
        Self::SchedYield,
        Self::Open,
        Self::Close,
        Self::Read,
        Self::Write,
        Self::Lseek,
        Self::Fstat,
        Self::Fcntl,
        Self::Pipe,
        Self::Eventfd,
        Self::EpollCreate,
        Self::EpollCreate1,
        Self::EpollCtl,
        Self::EpollWait,
        Self::Mmap,
        Self::Munmap,
        Self::Mprotect,
        Self::Socketpair,
        Self::Sigaction,
        Self::Sigaltstack,
        Self::Strcpy,
        Self::Strcat,
        Self::Strncat,
        Self::Strrchr,
        Self::Atol,
        Self::Atoll,
        Self::Atof,
        Self::Strtof,
        Self::Isspace,
        Self::Tolower,
        Self::Ldiv,
        Self::Difftime,
        Self::Sigemptyset,
        Self::Sigfillset,
        Self::Access,
        Self::Unlink,
        Self::Stat,
        Self::Wcslen,
        Self::Wmemchr,
        Self::Wmemcmp,
        Self::LibmAcos,
        Self::LibmAsin,
        Self::LibmAtan,
        Self::LibmAtan2,
        Self::LibmCbrt,
        Self::LibmExp2,
        Self::LibmExpm1,
        Self::LibmFmod,
        Self::LibmLdexp,
        Self::LibmLog10,
        Self::LibmLog2,
        Self::LibmRound,
        Self::LibmSinh,
        Self::LibmCosh,
        Self::LibmTan,
        Self::LibmTanh,
        Self::LibmAcosf,
        Self::LibmAsinf,
        Self::LibmAtanf,
        Self::LibmAtan2f,
        Self::LibmCbrtf,
        Self::LibmCosf,
        Self::LibmCoshf,
        Self::LibmExpf,
        Self::LibmExp2f,
        Self::LibmFmodf,
        Self::LibmHypotf,
        Self::LibmLdexpf,
        Self::LibmLogf,
        Self::LibmLog10f,
        Self::LibmLog2f,
        Self::LibmPowf,
        Self::LibmRemainderf,
        Self::LibmSinf,
        Self::LibmSinhf,
        Self::LibmTanf,
        Self::LibmTanhf,
        Self::LibmFinitef,
        Self::PthreadMutexTrylock,
        Self::PthreadSigmask,
        Self::PthreadSetnameNp,
        Self::PthreadAttrInit,
        Self::PthreadAttrDestroy,
        Self::PthreadAttrSetdetachstate,
        Self::PthreadAttrSetstacksize,
        Self::PthreadMutexattrInit,
        Self::PthreadMutexattrDestroy,
        Self::PthreadMutexattrSettype,
        Self::ALooperAcquire,
        Self::ALooperRelease,
        Self::AConfigurationGetCountry,
        Self::AAssetGetBuffer,
        Self::Open2,
        Self::StrncpyChk2,
        Self::GnuStrerrorR,
        Self::FdSetChk,
        Self::FdClrChk,
        Self::FdIssetChk,
        Self::CxaThreadAtexitImpl,
        Self::PreadChk,
        Self::SystemPropertyGet,
        Self::GcovNoop,
        Self::PthreadCondattrInit,
        Self::PthreadCondattrDestroy,
        Self::PthreadCondattrSetclock,
        Self::PthreadAttrGetstack,
        Self::PthreadAttrSetschedparam,
        Self::PthreadGetattrNp,
        Self::PthreadGetschedparam,
        Self::PthreadSetschedparam,
        Self::PthreadCondTimedwait,
        Self::PthreadExit,
        Self::AConfigurationGetNavHidden,
        Self::AConfigurationGetScreenHeightDp,
        Self::AConfigurationGetScreenWidthDp,
        Self::AConfigurationGetScreenSize,
        Self::AConfigurationFromAssetManager,
        Self::ANativeWindowFromSurface,
        Self::AAssetOpenFileDescriptor,
        Self::Exit,
        Self::AndroidSetAbortMessage,
        Self::Raise,
        Self::Signal,
        Self::Strerror,
        Self::Getentropy,
        Self::Arc4randomBuf,
        Self::Rand,
        Self::Srand,
        Self::Clock,
        Self::Mktime,
        Self::Gmtime,
        Self::Tzset,
        Self::Getcwd,
        Self::Dladdr,
        Self::SchedGetcpu,
        Self::SchedGetPriorityMax,
        Self::SchedGetPriorityMin,
        Self::Getpriority,
        Self::Setpriority,
        Self::MlockMsync,
        Self::Mallinfo,
        Self::Pread,
        Self::Pwrite,
        Self::Ftruncate,
        Self::Fsync,
        Self::Rename,
        Self::Writev,
        Self::Fileno,
        Self::Fflush,
        Self::Feof,
        Self::Ferror,
        Self::Clearerr,
        Self::Fopen,
        Self::Fdopen,
        Self::Fclose,
        Self::Fread,
        Self::Fwrite,
        Self::Fseek,
        Self::Ftell,
        Self::Fputc,
        Self::Fputs,
        Self::Fgetc,
        Self::Fgets,
        Self::Puts,
        Self::Poll,
        Self::LibmNan,
        Self::LibmFrexp,
        Self::LibmFrexpf,
        Self::LibmModf,
        Self::LibmModff,
        Self::LibmScalbn,
        Self::LibmIlogb,
        Self::LibmSincos,
        Self::LibmSincosf,
        Self::LibmRoundl,
        Self::LibmLlroundl,
        Self::LibmNextafter,
        Self::LibmNextafterf,
        Self::LibmRemquof,
        Self::Btowc,
        Self::Wctob,
        Self::IswalphaL,
        Self::IswblankL,
        Self::IswcntrlL,
        Self::IswdigitL,
        Self::IswlowerL,
        Self::IswprintL,
        Self::IswpunctL,
        Self::IswspaceL,
        Self::IswupperL,
        Self::IswxdigitL,
        Self::TowlowerL,
        Self::TowupperL,
        Self::Bsearch,
        Self::AHardwareBufferAcquire,
        Self::AHardwareBufferRelease,
        Self::EglChooseConfig,
        Self::EglCreateContext,
        Self::EglCreatePbufferSurface,
        Self::EglCreateWindowSurface,
        Self::EglDestroyContext,
        Self::EglDestroySurface,
        Self::EglGetConfigAttrib,
        Self::EglGetCurrentContext,
        Self::EglGetDisplay,
        Self::EglGetError,
        Self::EglGetProcAddress,
        Self::EglInitialize,
        Self::EglMakeCurrent,
        Self::EglQuerySurface,
        Self::EglSwapBuffers,
        Self::EglSwapInterval,
        Self::EglTerminate,
        Self::GlActiveTexture,
        Self::GlAttachShader,
        Self::GlBindAttribLocation,
        Self::GlBindBuffer,
        Self::GlBindFramebuffer,
        Self::GlBindRenderbuffer,
        Self::GlBindTexture,
        Self::GlBlendFunc,
        Self::GlBlendFuncSeparate,
        Self::GlBufferData,
        Self::GlBufferSubData,
        Self::GlCheckFramebufferStatus,
        Self::GlClear,
        Self::GlClearColor,
        Self::GlClearDepthf,
        Self::GlClearStencil,
        Self::GlColorMask,
        Self::GlCompileShader,
        Self::GlCompressedTexImage2D,
        Self::GlCompressedTexSubImage2D,
        Self::GlCopyTexSubImage2D,
        Self::GlCreateProgram,
        Self::GlCreateShader,
        Self::GlCullFace,
        Self::GlDeleteBuffers,
        Self::GlDeleteFramebuffers,
        Self::GlDeleteProgram,
        Self::GlDeleteRenderbuffers,
        Self::GlDeleteShader,
        Self::GlDeleteTextures,
        Self::GlDepthFunc,
        Self::GlDepthMask,
        Self::GlDisable,
        Self::GlDisableVertexAttribArray,
        Self::GlDrawArrays,
        Self::GlDrawElements,
        Self::GlEnable,
        Self::GlEnableVertexAttribArray,
        Self::GlFramebufferRenderbuffer,
        Self::GlFramebufferTexture2D,
        Self::GlGenBuffers,
        Self::GlGenerateMipmap,
        Self::GlGenFramebuffers,
        Self::GlGenRenderbuffers,
        Self::GlGenTextures,
        Self::GlGetActiveUniform,
        Self::GlGetError,
        Self::GlGetIntegerv,
        Self::GlGetProgramInfoLog,
        Self::GlGetProgramiv,
        Self::GlGetShaderInfoLog,
        Self::GlGetShaderiv,
        Self::GlGetString,
        Self::GlGetUniformLocation,
        Self::GlLinkProgram,
        Self::GlPixelStorei,
        Self::GlPolygonOffset,
        Self::GlReadPixels,
        Self::GlReleaseShaderCompiler,
        Self::GlRenderbufferStorage,
        Self::GlScissor,
        Self::GlShaderSource,
        Self::GlStencilFunc,
        Self::GlStencilMask,
        Self::GlStencilOp,
        Self::GlTexImage2D,
        Self::GlTexParameterf,
        Self::GlTexParameterfv,
        Self::GlTexParameteri,
        Self::GlTexSubImage2D,
        Self::GlUniform1i,
        Self::GlUseProgram,
        Self::GlVertexAttribPointer,
        Self::GlViewport,
        Self::FreadChk,
        Self::FwriteChk,
        Self::VsnprintfChk,
        Self::VsprintfChk,
        Self::ReadlinkChk,
        Self::SendtoChk,
        Self::ReturnZero,
        Self::ReturnNeg1,
        Self::ReturnMediaUnsupported,
        Self::ReturnEnosysNeg1,
        Self::GaiStrerror,
        Self::GetaddrinfoFail,
        Self::Gethostname,
        Self::LocaleToken,
        Self::Localeconv,
        Self::Setvbuf,
        Self::Closedir,
        Self::PrintfStub,
        Self::FprintfStub,
        Self::StrcollL,
        Self::StrxfrmL,
        Self::WcscollL,
        Self::WcsxfrmL,
        Self::SchedGetscheduler,
        Self::VsnprintfPlain,
        Self::LibmErff,
        Self::LibmErfcf,
        Self::Fputwc,
        Self::Getwc,
        Self::GetoptLong,
        Self::Setjmp,
        Self::Longjmp,
        Self::Mbrlen,
        Self::Mbrtowc,
        Self::Mbsnrtowcs,
        Self::Mbsrtowcs,
        Self::Mbtowc,
        Self::Wcrtomb,
        Self::Wcsnrtombs,
        Self::Strftime,
        Self::GlUniform1f,
        Self::Dup,
        Self::ReturnOne,
        Self::ReturnEnosysPos,
        Self::ReturnNegEnosys,
        Self::ReturnAAudioUnavailable,
        Self::AndroidGetDeviceApiLevel,
        Self::OpensslMemoryGetSize,
        Self::Strlcpy,
        Self::MemchrChk,
        Self::PwriteChk,
        Self::Openat,
        Self::Creat,
        Self::MemfdCreate,
        Self::Getrandom,
        Self::Getrusage,
        Self::Getrlimit,
        Self::SchedGetaffinity,
        Self::SchedCpucount,
        Self::PthreadAttrGetstacksize,
        Self::Sigaddset,
        Self::Sigismember,
        Self::Div,
        Self::Arc4random,
        Self::Setlocale,
        Self::Getprogname,
        Self::Strsignal,
        Self::Putchar,
        Self::Rewind,
        Self::Isatty,
        Self::Fnmatch,
        Self::AStatusNewOk,
        Self::AStatusFromStatus,
        Self::AStatusIsOk,
        Self::LibmNanf,
        Self::LibmExpm1f,
        Self::LibmLog1p,
        Self::LibmLog1pf,
        Self::LibmAcosh,
        Self::LibmAcoshf,
        Self::LibmAsinh,
        Self::LibmAsinhf,
        Self::LibmAtanh,
        Self::LibmAtanhf,
        Self::LibmErf,
        Self::LibmHypot,
        Self::LibmRemainder,
        Self::LibmIlogbf,
        Self::LibmPowl,
        Self::JavaVmUnimplemented,
        Self::JavaVmDestroyJavaVm,
        Self::JavaVmAttachCurrentThread,
        Self::JavaVmDetachCurrentThread,
        Self::JavaVmGetEnv,
        Self::JavaVmAttachCurrentThreadAsDaemon,
        Self::JniGetJavaVm,
        Self::JniExceptionOccurred,
        Self::JniExceptionDescribe,
        Self::JniPushLocalFrame,
        Self::JniPopLocalFrame,
        Self::JniNewGlobalRef,
        Self::JniDeleteGlobalRef,
        Self::JniDeleteLocalRef,
        Self::JniIsSameObject,
        Self::JniNewLocalRef,
        Self::JniEnsureLocalCapacity,
        Self::JniGetObjectClass,
        Self::JniCallVoidMethod,
        Self::JniCallStaticVoidMethod,
        Self::JniGetFieldId,
        Self::JniGetField,
        Self::JniGetStaticFieldId,
        Self::JniGetStaticField,
        Self::JniGetStringUtfLength,
        Self::JniUnregisterNatives,
        Self::JniGetObjectRefType,
        Self::JniThrow,
        Self::JniSetField,
        Self::JniSetStaticField,
        Self::JniNewString,
        Self::JniGetStringLength,
        Self::JniGetStringChars,
        Self::JniReleaseStringChars,
        Self::JniGetStringRegion,
        Self::JniGetStringUtfRegion,
        Self::JniGetSuperclass,
        Self::JniIsAssignableFrom,
        Self::JniNewObject,
        Self::JniIsInstanceOf,
        Self::JniGetArrayLength,
        Self::JniNewObjectArray,
        Self::JniGetObjectArrayElement,
        Self::JniSetObjectArrayElement,
        Self::JniNewPrimArray1,
        Self::JniNewPrimArray2,
        Self::JniNewPrimArray4,
        Self::JniNewPrimArray8,
        Self::JniGetPrimArrayElements,
        Self::JniReleasePrimArrayElements,
        Self::JniGetPrimArrayRegion,
        Self::JniSetPrimArrayRegion,
        Self::JniMonitorOp,
        Self::JniNewDirectByteBuffer,
        Self::JniGetDirectBufferAddress,
        Self::JniGetDirectBufferCapacity,
        Self::AndroidLogVprint,
        Self::VfprintfStub,
        Self::JniAllocObject,
        Self::JniNewObjectV,
        Self::JniNewObjectA,
        Self::JniGetFloatField,
        Self::JniGetDoubleField,
        Self::JniSetFloatField,
        Self::JniSetDoubleField,
        Self::JniGetStaticFloatField,
        Self::JniGetStaticDoubleField,
        Self::JniSetStaticFloatField,
        Self::JniSetStaticDoubleField,
        Self::JniCallMethodV,
        Self::JniCallMethodA,
        Self::JniCallNonvirtualMethod,
        Self::JniCallNonvirtualMethodV,
        Self::JniCallNonvirtualMethodA,
        Self::JniCallStaticMethodV,
        Self::JniCallStaticMethodA,
    ];

    fn from_imm(imm: u16) -> Option<Self> {
        match imm {
            1 => Some(Self::Malloc),
            2 => Some(Self::Free),
            3 => Some(Self::Calloc),
            4 => Some(Self::Memcpy),
            5 => Some(Self::Memset),
            6 => Some(Self::Strlen),
            7 => Some(Self::JniGetVersion),
            8 => Some(Self::JniNewStringUtf),
            9 => Some(Self::JniGetStringUtfChars),
            10 => Some(Self::JniReleaseStringUtfChars),
            11 => Some(Self::JniUnimplemented),
            12 => Some(Self::Realloc),
            13 => Some(Self::Memmove),
            14 => Some(Self::Memcmp),
            15 => Some(Self::Strcmp),
            16 => Some(Self::Strncmp),
            17 => Some(Self::Strncpy),
            18 => Some(Self::Errno),
            19 => Some(Self::PthreadMutexInit),
            20 => Some(Self::PthreadMutexLock),
            21 => Some(Self::PthreadMutexUnlock),
            22 => Some(Self::PthreadMutexDestroy),
            23 => Some(Self::PthreadOnce),
            24 => Some(Self::PthreadKeyCreate),
            25 => Some(Self::PthreadGetSpecific),
            26 => Some(Self::PthreadSetSpecific),
            27 => Some(Self::DlOpen),
            28 => Some(Self::DlSym),
            29 => Some(Self::DlClose),
            30 => Some(Self::DlError),
            31 => Some(Self::Syscall),
            32 => Some(Self::SvcShim),
            33 => Some(Self::Strnlen),
            34 => Some(Self::Strchr),
            35 => Some(Self::Strstr),
            36 => Some(Self::Abort),
            37 => Some(Self::Assert2),
            38 => Some(Self::PthreadCondInit),
            39 => Some(Self::PthreadCondWait),
            40 => Some(Self::PthreadCondSignal),
            41 => Some(Self::PthreadCondBroadcast),
            42 => Some(Self::PthreadCondDestroy),
            43 => Some(Self::JniFindClass),
            44 => Some(Self::JniThrowNew),
            45 => Some(Self::JniExceptionClear),
            46 => Some(Self::JniGetMethodId),
            47 => Some(Self::JniCallIntMethod),
            48 => Some(Self::JniGetStaticMethodId),
            49 => Some(Self::JniCallStaticIntMethod),
            50 => Some(Self::JniRegisterNatives),
            51 => Some(Self::JniExceptionCheck),
            52 => Some(Self::AndroidLogPrint),
            53 => Some(Self::CxaAtExit),
            54 => Some(Self::CxaFinalize),
            55 => Some(Self::Strtol),
            56 => Some(Self::Atoi),
            57 => Some(Self::Memchr),
            58 => Some(Self::Strdup),
            59 => Some(Self::PthreadCreate),
            60 => Some(Self::PthreadJoin),
            61 => Some(Self::PthreadSelf),
            62 => Some(Self::PthreadEqual),
            63 => Some(Self::PthreadDetach),
            64 => Some(Self::LibmSqrt),
            65 => Some(Self::LibmFloor),
            66 => Some(Self::LibmCeil),
            67 => Some(Self::LibmFabs),
            68 => Some(Self::LibmSin),
            69 => Some(Self::LibmCos),
            70 => Some(Self::LibmPow),
            71 => Some(Self::LibmExp),
            72 => Some(Self::LibmLog),
            73 => Some(Self::Snprintf),
            74 => Some(Self::Qsort),
            75 => Some(Self::Sysconf),
            76 => Some(Self::Getauxval),
            77 => Some(Self::Gettimeofday),
            78 => Some(Self::PthreadRwlockInit),
            79 => Some(Self::PthreadRwlockRdlock),
            80 => Some(Self::PthreadRwlockWrlock),
            81 => Some(Self::PthreadRwlockUnlock),
            82 => Some(Self::PthreadRwlockDestroy),
            83 => Some(Self::DlIteratePhdr),
            84 => Some(Self::Madvise),
            85 => Some(Self::Prctl),
            86 => Some(Self::Strtoul),
            87 => Some(Self::Strtoll),
            88 => Some(Self::Strtoull),
            89 => Some(Self::Strtod),
            90 => Some(Self::Time),
            91 => Some(Self::GmtimeR),
            92 => Some(Self::PthreadKeyDelete),
            93 => Some(Self::SemInit),
            94 => Some(Self::SemWait),
            95 => Some(Self::SemTrywait),
            96 => Some(Self::SemPost),
            97 => Some(Self::SemGetvalue),
            98 => Some(Self::SemDestroy),
            99 => Some(Self::Strndup),
            100 => Some(Self::Strcasecmp),
            101 => Some(Self::Strncasecmp),
            102 => Some(Self::Getenv),
            103 => Some(Self::Setenv),
            104 => Some(Self::Unsetenv),
            105 => Some(Self::StrtokR),
            106 => Some(Self::Strpbrk),
            107 => Some(Self::Strspn),
            108 => Some(Self::Strcspn),
            109 => Some(Self::Usleep),
            110 => Some(Self::PthreadBarrierInit),
            111 => Some(Self::PthreadBarrierWait),
            112 => Some(Self::PthreadBarrierDestroy),
            113 => Some(Self::StackChkFail),
            114 => Some(Self::CxaPureVirtual),
            115 => Some(Self::PosixMemalign),
            116 => Some(Self::AlignedAlloc),
            117 => Some(Self::Memrchr),
            118 => Some(Self::Stpcpy),
            119 => Some(Self::MemcpyChk),
            120 => Some(Self::MemsetChk),
            121 => Some(Self::AndroidLogWrite),
            122 => Some(Self::AndroidLogAssert),
            123 => Some(Self::RegisterAtfork),
            124 => Some(Self::ALooperForThread),
            125 => Some(Self::ALooperPrepare),
            126 => Some(Self::ALooperAddFd),
            127 => Some(Self::ALooperRemoveFd),
            128 => Some(Self::ALooperPollOnce),
            129 => Some(Self::ALooperWake),
            130 => Some(Self::AConfigurationNew),
            131 => Some(Self::AConfigurationDelete),
            132 => Some(Self::AConfigurationGetDensity),
            133 => Some(Self::AConfigurationGetLanguage),
            134 => Some(Self::ANativeWindowAcquire),
            135 => Some(Self::ANativeWindowRelease),
            136 => Some(Self::ANativeWindowGetWidth),
            137 => Some(Self::ANativeWindowGetHeight),
            138 => Some(Self::ANativeWindowGetFormat),
            139 => Some(Self::ANativeWindowSetBuffersGeometry),
            140 => Some(Self::AAssetManagerFromJava),
            141 => Some(Self::AAssetManagerOpen),
            142 => Some(Self::AAssetRead),
            143 => Some(Self::AAssetGetLength),
            144 => Some(Self::AAssetSeek),
            145 => Some(Self::AAssetClose),
            146 => Some(Self::AndroidLogBufWrite),
            147 => Some(Self::Assert),
            148 => Some(Self::MemmoveChk),
            149 => Some(Self::StrlenChk),
            150 => Some(Self::StrcpyChk),
            151 => Some(Self::StrncpyChk),
            152 => Some(Self::StrchrChk),
            153 => Some(Self::StrcatChk),
            154 => Some(Self::ReadChk),
            155 => Some(Self::WriteChk),
            156 => Some(Self::CtypeGetMbCurMax),
            157 => Some(Self::Getpid),
            158 => Some(Self::Getppid),
            159 => Some(Self::Gettid),
            160 => Some(Self::Getuid),
            161 => Some(Self::Geteuid),
            162 => Some(Self::Getpagesize),
            163 => Some(Self::ClockGettime),
            164 => Some(Self::Nanosleep),
            165 => Some(Self::Uname),
            166 => Some(Self::SchedYield),
            167 => Some(Self::Open),
            168 => Some(Self::Close),
            169 => Some(Self::Read),
            170 => Some(Self::Write),
            171 => Some(Self::Lseek),
            172 => Some(Self::Fstat),
            173 => Some(Self::Fcntl),
            174 => Some(Self::Pipe),
            175 => Some(Self::Eventfd),
            176 => Some(Self::EpollCreate),
            177 => Some(Self::EpollCreate1),
            178 => Some(Self::EpollCtl),
            179 => Some(Self::EpollWait),
            180 => Some(Self::Mmap),
            181 => Some(Self::Munmap),
            182 => Some(Self::Mprotect),
            183 => Some(Self::Socketpair),
            184 => Some(Self::Sigaction),
            185 => Some(Self::Sigaltstack),
            186 => Some(Self::Strcpy),
            187 => Some(Self::Strcat),
            188 => Some(Self::Strncat),
            189 => Some(Self::Strrchr),
            190 => Some(Self::Atol),
            191 => Some(Self::Atoll),
            192 => Some(Self::Atof),
            193 => Some(Self::Strtof),
            194 => Some(Self::Isspace),
            195 => Some(Self::Tolower),
            196 => Some(Self::Ldiv),
            197 => Some(Self::Difftime),
            198 => Some(Self::Sigemptyset),
            199 => Some(Self::Sigfillset),
            200 => Some(Self::Access),
            201 => Some(Self::Unlink),
            202 => Some(Self::Stat),
            203 => Some(Self::Wcslen),
            204 => Some(Self::Wmemchr),
            205 => Some(Self::Wmemcmp),
            206 => Some(Self::LibmAcos),
            207 => Some(Self::LibmAsin),
            208 => Some(Self::LibmAtan),
            209 => Some(Self::LibmAtan2),
            210 => Some(Self::LibmCbrt),
            211 => Some(Self::LibmExp2),
            212 => Some(Self::LibmExpm1),
            213 => Some(Self::LibmFmod),
            214 => Some(Self::LibmLdexp),
            215 => Some(Self::LibmLog10),
            216 => Some(Self::LibmLog2),
            217 => Some(Self::LibmRound),
            218 => Some(Self::LibmSinh),
            219 => Some(Self::LibmCosh),
            220 => Some(Self::LibmTan),
            221 => Some(Self::LibmTanh),
            222 => Some(Self::LibmAcosf),
            223 => Some(Self::LibmAsinf),
            224 => Some(Self::LibmAtanf),
            225 => Some(Self::LibmAtan2f),
            226 => Some(Self::LibmCbrtf),
            227 => Some(Self::LibmCosf),
            228 => Some(Self::LibmCoshf),
            229 => Some(Self::LibmExpf),
            230 => Some(Self::LibmExp2f),
            231 => Some(Self::LibmFmodf),
            232 => Some(Self::LibmHypotf),
            233 => Some(Self::LibmLdexpf),
            234 => Some(Self::LibmLogf),
            235 => Some(Self::LibmLog10f),
            236 => Some(Self::LibmLog2f),
            237 => Some(Self::LibmPowf),
            238 => Some(Self::LibmRemainderf),
            239 => Some(Self::LibmSinf),
            240 => Some(Self::LibmSinhf),
            241 => Some(Self::LibmTanf),
            242 => Some(Self::LibmTanhf),
            243 => Some(Self::LibmFinitef),
            244 => Some(Self::PthreadMutexTrylock),
            245 => Some(Self::PthreadSigmask),
            246 => Some(Self::PthreadSetnameNp),
            247 => Some(Self::PthreadAttrInit),
            248 => Some(Self::PthreadAttrDestroy),
            249 => Some(Self::PthreadAttrSetdetachstate),
            250 => Some(Self::PthreadAttrSetstacksize),
            251 => Some(Self::PthreadMutexattrInit),
            252 => Some(Self::PthreadMutexattrDestroy),
            253 => Some(Self::PthreadMutexattrSettype),
            254 => Some(Self::ALooperAcquire),
            255 => Some(Self::ALooperRelease),
            256 => Some(Self::AConfigurationGetCountry),
            257 => Some(Self::AAssetGetBuffer),
            258 => Some(Self::Open2),
            259 => Some(Self::StrncpyChk2),
            260 => Some(Self::GnuStrerrorR),
            261 => Some(Self::FdSetChk),
            262 => Some(Self::FdClrChk),
            263 => Some(Self::FdIssetChk),
            264 => Some(Self::CxaThreadAtexitImpl),
            265 => Some(Self::PreadChk),
            266 => Some(Self::SystemPropertyGet),
            267 => Some(Self::GcovNoop),
            268 => Some(Self::PthreadCondattrInit),
            269 => Some(Self::PthreadCondattrDestroy),
            270 => Some(Self::PthreadCondattrSetclock),
            271 => Some(Self::PthreadAttrGetstack),
            272 => Some(Self::PthreadAttrSetschedparam),
            273 => Some(Self::PthreadGetattrNp),
            274 => Some(Self::PthreadGetschedparam),
            275 => Some(Self::PthreadSetschedparam),
            276 => Some(Self::PthreadCondTimedwait),
            277 => Some(Self::PthreadExit),
            278 => Some(Self::AConfigurationGetNavHidden),
            279 => Some(Self::AConfigurationGetScreenHeightDp),
            280 => Some(Self::AConfigurationGetScreenWidthDp),
            281 => Some(Self::AConfigurationGetScreenSize),
            282 => Some(Self::AConfigurationFromAssetManager),
            283 => Some(Self::ANativeWindowFromSurface),
            284 => Some(Self::AAssetOpenFileDescriptor),
            285 => Some(Self::Exit),
            286 => Some(Self::AndroidSetAbortMessage),
            287 => Some(Self::Raise),
            288 => Some(Self::Signal),
            289 => Some(Self::Strerror),
            290 => Some(Self::Getentropy),
            291 => Some(Self::Arc4randomBuf),
            292 => Some(Self::Rand),
            293 => Some(Self::Srand),
            294 => Some(Self::Clock),
            295 => Some(Self::Mktime),
            296 => Some(Self::Gmtime),
            297 => Some(Self::Tzset),
            298 => Some(Self::Getcwd),
            299 => Some(Self::Dladdr),
            300 => Some(Self::SchedGetcpu),
            301 => Some(Self::SchedGetPriorityMax),
            302 => Some(Self::SchedGetPriorityMin),
            303 => Some(Self::Getpriority),
            304 => Some(Self::Setpriority),
            305 => Some(Self::MlockMsync),
            306 => Some(Self::Mallinfo),
            307 => Some(Self::Pread),
            308 => Some(Self::Pwrite),
            309 => Some(Self::Ftruncate),
            310 => Some(Self::Fsync),
            311 => Some(Self::Rename),
            312 => Some(Self::Writev),
            313 => Some(Self::Fileno),
            314 => Some(Self::Fflush),
            315 => Some(Self::Feof),
            316 => Some(Self::Ferror),
            317 => Some(Self::Clearerr),
            318 => Some(Self::Fopen),
            319 => Some(Self::Fdopen),
            320 => Some(Self::Fclose),
            321 => Some(Self::Fread),
            322 => Some(Self::Fwrite),
            323 => Some(Self::Fseek),
            324 => Some(Self::Ftell),
            325 => Some(Self::Fputc),
            326 => Some(Self::Fputs),
            327 => Some(Self::Fgetc),
            328 => Some(Self::Fgets),
            329 => Some(Self::Puts),
            330 => Some(Self::Poll),
            331 => Some(Self::LibmNan),
            332 => Some(Self::LibmFrexp),
            333 => Some(Self::LibmFrexpf),
            334 => Some(Self::LibmModf),
            335 => Some(Self::LibmModff),
            336 => Some(Self::LibmScalbn),
            337 => Some(Self::LibmIlogb),
            338 => Some(Self::LibmSincos),
            339 => Some(Self::LibmSincosf),
            340 => Some(Self::LibmRoundl),
            341 => Some(Self::LibmLlroundl),
            342 => Some(Self::LibmNextafter),
            343 => Some(Self::LibmNextafterf),
            344 => Some(Self::LibmRemquof),
            345 => Some(Self::Btowc),
            346 => Some(Self::Wctob),
            347 => Some(Self::IswalphaL),
            348 => Some(Self::IswblankL),
            349 => Some(Self::IswcntrlL),
            350 => Some(Self::IswdigitL),
            351 => Some(Self::IswlowerL),
            352 => Some(Self::IswprintL),
            353 => Some(Self::IswpunctL),
            354 => Some(Self::IswspaceL),
            355 => Some(Self::IswupperL),
            356 => Some(Self::IswxdigitL),
            357 => Some(Self::TowlowerL),
            358 => Some(Self::TowupperL),
            359 => Some(Self::Bsearch),
            360 => Some(Self::AHardwareBufferAcquire),
            361 => Some(Self::AHardwareBufferRelease),
            362 => Some(Self::EglChooseConfig),
            363 => Some(Self::EglCreateContext),
            364 => Some(Self::EglCreatePbufferSurface),
            365 => Some(Self::EglCreateWindowSurface),
            366 => Some(Self::EglDestroyContext),
            367 => Some(Self::EglDestroySurface),
            368 => Some(Self::EglGetConfigAttrib),
            369 => Some(Self::EglGetCurrentContext),
            370 => Some(Self::EglGetDisplay),
            371 => Some(Self::EglGetError),
            372 => Some(Self::EglGetProcAddress),
            373 => Some(Self::EglInitialize),
            374 => Some(Self::EglMakeCurrent),
            375 => Some(Self::EglQuerySurface),
            376 => Some(Self::EglSwapBuffers),
            377 => Some(Self::EglSwapInterval),
            378 => Some(Self::EglTerminate),
            379 => Some(Self::GlActiveTexture),
            380 => Some(Self::GlAttachShader),
            381 => Some(Self::GlBindAttribLocation),
            382 => Some(Self::GlBindBuffer),
            383 => Some(Self::GlBindFramebuffer),
            384 => Some(Self::GlBindRenderbuffer),
            385 => Some(Self::GlBindTexture),
            386 => Some(Self::GlBlendFunc),
            387 => Some(Self::GlBlendFuncSeparate),
            388 => Some(Self::GlBufferData),
            389 => Some(Self::GlBufferSubData),
            390 => Some(Self::GlCheckFramebufferStatus),
            391 => Some(Self::GlClear),
            392 => Some(Self::GlClearColor),
            393 => Some(Self::GlClearDepthf),
            394 => Some(Self::GlClearStencil),
            395 => Some(Self::GlColorMask),
            396 => Some(Self::GlCompileShader),
            397 => Some(Self::GlCompressedTexImage2D),
            398 => Some(Self::GlCompressedTexSubImage2D),
            399 => Some(Self::GlCopyTexSubImage2D),
            400 => Some(Self::GlCreateProgram),
            401 => Some(Self::GlCreateShader),
            402 => Some(Self::GlCullFace),
            403 => Some(Self::GlDeleteBuffers),
            404 => Some(Self::GlDeleteFramebuffers),
            405 => Some(Self::GlDeleteProgram),
            406 => Some(Self::GlDeleteRenderbuffers),
            407 => Some(Self::GlDeleteShader),
            408 => Some(Self::GlDeleteTextures),
            409 => Some(Self::GlDepthFunc),
            410 => Some(Self::GlDepthMask),
            411 => Some(Self::GlDisable),
            412 => Some(Self::GlDisableVertexAttribArray),
            413 => Some(Self::GlDrawArrays),
            414 => Some(Self::GlDrawElements),
            415 => Some(Self::GlEnable),
            416 => Some(Self::GlEnableVertexAttribArray),
            417 => Some(Self::GlFramebufferRenderbuffer),
            418 => Some(Self::GlFramebufferTexture2D),
            419 => Some(Self::GlGenBuffers),
            420 => Some(Self::GlGenerateMipmap),
            421 => Some(Self::GlGenFramebuffers),
            422 => Some(Self::GlGenRenderbuffers),
            423 => Some(Self::GlGenTextures),
            424 => Some(Self::GlGetActiveUniform),
            425 => Some(Self::GlGetError),
            426 => Some(Self::GlGetIntegerv),
            427 => Some(Self::GlGetProgramInfoLog),
            428 => Some(Self::GlGetProgramiv),
            429 => Some(Self::GlGetShaderInfoLog),
            430 => Some(Self::GlGetShaderiv),
            431 => Some(Self::GlGetString),
            432 => Some(Self::GlGetUniformLocation),
            433 => Some(Self::GlLinkProgram),
            434 => Some(Self::GlPixelStorei),
            435 => Some(Self::GlPolygonOffset),
            436 => Some(Self::GlReadPixels),
            437 => Some(Self::GlReleaseShaderCompiler),
            438 => Some(Self::GlRenderbufferStorage),
            439 => Some(Self::GlScissor),
            440 => Some(Self::GlShaderSource),
            441 => Some(Self::GlStencilFunc),
            442 => Some(Self::GlStencilMask),
            443 => Some(Self::GlStencilOp),
            444 => Some(Self::GlTexImage2D),
            445 => Some(Self::GlTexParameterf),
            446 => Some(Self::GlTexParameterfv),
            447 => Some(Self::GlTexParameteri),
            448 => Some(Self::GlTexSubImage2D),
            449 => Some(Self::GlUniform1i),
            450 => Some(Self::GlUseProgram),
            451 => Some(Self::GlVertexAttribPointer),
            452 => Some(Self::GlViewport),
            453 => Some(Self::FreadChk),
            454 => Some(Self::FwriteChk),
            455 => Some(Self::VsnprintfChk),
            456 => Some(Self::VsprintfChk),
            457 => Some(Self::ReadlinkChk),
            458 => Some(Self::SendtoChk),
            459 => Some(Self::ReturnZero),
            460 => Some(Self::ReturnNeg1),
            461 => Some(Self::ReturnMediaUnsupported),
            462 => Some(Self::ReturnEnosysNeg1),
            463 => Some(Self::GaiStrerror),
            464 => Some(Self::GetaddrinfoFail),
            465 => Some(Self::Gethostname),
            466 => Some(Self::LocaleToken),
            467 => Some(Self::Localeconv),
            468 => Some(Self::Setvbuf),
            469 => Some(Self::Closedir),
            470 => Some(Self::PrintfStub),
            471 => Some(Self::FprintfStub),
            472 => Some(Self::StrcollL),
            473 => Some(Self::StrxfrmL),
            474 => Some(Self::WcscollL),
            475 => Some(Self::WcsxfrmL),
            476 => Some(Self::SchedGetscheduler),
            477 => Some(Self::VsnprintfPlain),
            478 => Some(Self::LibmErff),
            479 => Some(Self::LibmErfcf),
            480 => Some(Self::Fputwc),
            481 => Some(Self::Getwc),
            482 => Some(Self::GetoptLong),
            483 => Some(Self::Setjmp),
            484 => Some(Self::Longjmp),
            485 => Some(Self::Mbrlen),
            486 => Some(Self::Mbrtowc),
            487 => Some(Self::Mbsnrtowcs),
            488 => Some(Self::Mbsrtowcs),
            489 => Some(Self::Mbtowc),
            490 => Some(Self::Wcrtomb),
            491 => Some(Self::Wcsnrtombs),
            492 => Some(Self::Strftime),
            493 => Some(Self::GlUniform1f),
            494 => Some(Self::Dup),
            495 => Some(Self::ReturnOne),
            496 => Some(Self::ReturnEnosysPos),
            497 => Some(Self::ReturnNegEnosys),
            498 => Some(Self::ReturnAAudioUnavailable),
            499 => Some(Self::AndroidGetDeviceApiLevel),
            500 => Some(Self::OpensslMemoryGetSize),
            501 => Some(Self::Strlcpy),
            502 => Some(Self::MemchrChk),
            503 => Some(Self::PwriteChk),
            504 => Some(Self::Openat),
            505 => Some(Self::Creat),
            506 => Some(Self::MemfdCreate),
            507 => Some(Self::Getrandom),
            508 => Some(Self::Getrusage),
            509 => Some(Self::Getrlimit),
            510 => Some(Self::SchedGetaffinity),
            511 => Some(Self::SchedCpucount),
            512 => Some(Self::PthreadAttrGetstacksize),
            513 => Some(Self::Sigaddset),
            514 => Some(Self::Sigismember),
            515 => Some(Self::Div),
            516 => Some(Self::Arc4random),
            517 => Some(Self::Setlocale),
            518 => Some(Self::Getprogname),
            519 => Some(Self::Strsignal),
            520 => Some(Self::Putchar),
            521 => Some(Self::Rewind),
            522 => Some(Self::Isatty),
            523 => Some(Self::Fnmatch),
            524 => Some(Self::AStatusNewOk),
            525 => Some(Self::AStatusFromStatus),
            526 => Some(Self::AStatusIsOk),
            527 => Some(Self::LibmNanf),
            528 => Some(Self::LibmExpm1f),
            529 => Some(Self::LibmLog1p),
            530 => Some(Self::LibmLog1pf),
            531 => Some(Self::LibmAcosh),
            532 => Some(Self::LibmAcoshf),
            533 => Some(Self::LibmAsinh),
            534 => Some(Self::LibmAsinhf),
            535 => Some(Self::LibmAtanh),
            536 => Some(Self::LibmAtanhf),
            537 => Some(Self::LibmErf),
            538 => Some(Self::LibmHypot),
            539 => Some(Self::LibmRemainder),
            540 => Some(Self::LibmIlogbf),
            541 => Some(Self::LibmPowl),
            542 => Some(Self::JavaVmUnimplemented),
            543 => Some(Self::JavaVmDestroyJavaVm),
            544 => Some(Self::JavaVmAttachCurrentThread),
            545 => Some(Self::JavaVmDetachCurrentThread),
            546 => Some(Self::JavaVmGetEnv),
            547 => Some(Self::JavaVmAttachCurrentThreadAsDaemon),
            548 => Some(Self::JniGetJavaVm),
            549 => Some(Self::JniExceptionOccurred),
            550 => Some(Self::JniExceptionDescribe),
            551 => Some(Self::JniPushLocalFrame),
            552 => Some(Self::JniPopLocalFrame),
            553 => Some(Self::JniNewGlobalRef),
            554 => Some(Self::JniDeleteGlobalRef),
            555 => Some(Self::JniDeleteLocalRef),
            556 => Some(Self::JniIsSameObject),
            557 => Some(Self::JniNewLocalRef),
            558 => Some(Self::JniEnsureLocalCapacity),
            559 => Some(Self::JniGetObjectClass),
            560 => Some(Self::JniCallVoidMethod),
            561 => Some(Self::JniCallStaticVoidMethod),
            562 => Some(Self::JniGetFieldId),
            563 => Some(Self::JniGetField),
            564 => Some(Self::JniGetStaticFieldId),
            565 => Some(Self::JniGetStaticField),
            566 => Some(Self::JniGetStringUtfLength),
            567 => Some(Self::JniUnregisterNatives),
            568 => Some(Self::JniGetObjectRefType),
            569 => Some(Self::JniThrow),
            570 => Some(Self::JniSetField),
            571 => Some(Self::JniSetStaticField),
            572 => Some(Self::JniNewString),
            573 => Some(Self::JniGetStringLength),
            574 => Some(Self::JniGetStringChars),
            575 => Some(Self::JniReleaseStringChars),
            576 => Some(Self::JniGetStringRegion),
            577 => Some(Self::JniGetStringUtfRegion),
            578 => Some(Self::JniGetSuperclass),
            579 => Some(Self::JniIsAssignableFrom),
            580 => Some(Self::JniNewObject),
            581 => Some(Self::JniIsInstanceOf),
            582 => Some(Self::JniGetArrayLength),
            583 => Some(Self::JniNewObjectArray),
            584 => Some(Self::JniGetObjectArrayElement),
            585 => Some(Self::JniSetObjectArrayElement),
            586 => Some(Self::JniNewPrimArray1),
            587 => Some(Self::JniNewPrimArray2),
            588 => Some(Self::JniNewPrimArray4),
            589 => Some(Self::JniNewPrimArray8),
            590 => Some(Self::JniGetPrimArrayElements),
            591 => Some(Self::JniReleasePrimArrayElements),
            592 => Some(Self::JniGetPrimArrayRegion),
            593 => Some(Self::JniSetPrimArrayRegion),
            594 => Some(Self::JniMonitorOp),
            595 => Some(Self::JniNewDirectByteBuffer),
            596 => Some(Self::JniGetDirectBufferAddress),
            597 => Some(Self::JniGetDirectBufferCapacity),
            598 => Some(Self::AndroidLogVprint),
            599 => Some(Self::VfprintfStub),
            600 => Some(Self::JniAllocObject),
            601 => Some(Self::JniNewObjectV),
            602 => Some(Self::JniNewObjectA),
            603 => Some(Self::JniGetFloatField),
            604 => Some(Self::JniGetDoubleField),
            605 => Some(Self::JniSetFloatField),
            606 => Some(Self::JniSetDoubleField),
            607 => Some(Self::JniGetStaticFloatField),
            608 => Some(Self::JniGetStaticDoubleField),
            609 => Some(Self::JniSetStaticFloatField),
            610 => Some(Self::JniSetStaticDoubleField),
            611 => Some(Self::JniCallMethodV),
            612 => Some(Self::JniCallMethodA),
            613 => Some(Self::JniCallNonvirtualMethod),
            614 => Some(Self::JniCallNonvirtualMethodV),
            615 => Some(Self::JniCallNonvirtualMethodA),
            616 => Some(Self::JniCallStaticMethodV),
            617 => Some(Self::JniCallStaticMethodA),
            _ => None,
        }
    }

    const fn slot_index(self) -> usize {
        (self as u16 - 1) as usize
    }

    pub const fn stub_addr(self) -> u64 {
        TRAP_BASE + (self.slot_index() as u64) * 8
    }
}

#[derive(Debug)]
pub enum BridgeError {
    Dynlink(DynlinkError),
    Memory(MemError),
    Arena(ArenaError),
    CAbi(GuestCAbiError),
    Machine(MachineError),
    Pc(PcError),
    UnexpectedTrap { pc: u64, imm: u16 },
    UnimplementedJniSlot,
    UnimplementedJavaVmSlot,
    InvalidJniEnv(u64),
    InvalidJavaVm(u64),
    InvalidJniOnLoadVersion(u32),
    InvalidJString(u64),
    InvalidJClass(u64),
    InvalidMethodId(u64),
    InvalidFieldId(u64),
    InvalidReleaseChars { jstr: u64, ptr: u64 },
    InvalidUtf8,
    StringLimit,
    Aborted { msg: String },
    InvalidArgument(&'static str),
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dynlink(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Arena(e) => e.fmt(f),
            Self::CAbi(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::Pc(e) => write!(f, "invalid guest PC: {e:?}"),
            Self::UnexpectedTrap { pc, imm } => {
                write!(f, "unexpected guest BRK #{imm} at {pc:#x}")
            }
            Self::UnimplementedJniSlot => f.write_str("called unmodeled JNINativeInterface slot"),
            Self::UnimplementedJavaVmSlot => {
                f.write_str("called unmodeled JNIInvokeInterface slot")
            }
            Self::InvalidJniEnv(p) => write!(f, "invalid JNIEnv pointer {p:#x}"),
            Self::InvalidJavaVm(p) => write!(f, "invalid JavaVM pointer {p:#x}"),
            Self::InvalidJniOnLoadVersion(v) => {
                write!(f, "JNI_OnLoad returned unsupported JNI version {v:#x}")
            }
            Self::InvalidJString(h) => write!(f, "invalid jstring handle {h:#x}"),
            Self::InvalidJClass(h) => write!(f, "invalid jclass handle {h:#x}"),
            Self::InvalidMethodId(h) => write!(f, "invalid jmethodID handle {h:#x}"),
            Self::InvalidFieldId(h) => write!(f, "invalid jfieldID handle {h:#x}"),
            Self::InvalidReleaseChars { jstr, ptr } => {
                write!(
                    f,
                    "ReleaseStringUTFChars mismatch for jstring {jstr:#x} ptr {ptr:#x}"
                )
            }
            Self::InvalidUtf8 => f.write_str("guest string is not valid UTF-8"),
            Self::StringLimit => f.write_str("guest string exceeds bounded limit"),
            Self::Aborted { msg } => write!(f, "guest aborted: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid bridge argument: {msg}"),
        }
    }
}

impl std::error::Error for BridgeError {}

impl From<DynlinkError> for BridgeError {
    fn from(e: DynlinkError) -> Self {
        Self::Dynlink(e)
    }
}
impl From<MemError> for BridgeError {
    fn from(e: MemError) -> Self {
        Self::Memory(e)
    }
}
impl From<ArenaError> for BridgeError {
    fn from(e: ArenaError) -> Self {
        Self::Arena(e)
    }
}
impl From<GuestCAbiError> for BridgeError {
    fn from(e: GuestCAbiError) -> Self {
        Self::CAbi(e)
    }
}
impl From<MachineError> for BridgeError {
    fn from(e: MachineError) -> Self {
        Self::Machine(e)
    }
}
impl From<PcError> for BridgeError {
    fn from(e: PcError) -> Self {
        Self::Pc(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeOutcome {
    pub x0: u64,
    pub instructions: u64,
    pub trap_calls: u64,
    pub live_alloc_bytes: u64,
    pub live_alloc_count: usize,
}

#[derive(Debug, Clone)]
enum JArrayData {
    Objects(Vec<u64>),
    Prim {
        len: usize,
        elem_size: usize,
        bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MutexState {
    locked: bool,
    owner_tid: u64,
    recursive: bool,
    count: u32,
}

/// Host callback invoked by guest `CallIntMethod` / `CallStaticIntMethod`.
/// Arguments: `(receiver_or_class_handle, register_args[X3..X7])`.
/// Returning `Err((class_name, message))` records a pending JNI exception.
pub type JniIntCallback = Box<dyn Fn(u64, &[u64]) -> Result<i32, (String, String)> + 'static>;

/// Re-entrant Dalvik / framework VM host bridge for live `JNIEnv` object, class,
/// field, and method operations during guest ARM64 execution.
pub trait JniHostCallbacks {
    fn bridge_mut(&mut self, bridge_idx: usize) -> &mut BionicJniBridge;
    fn has_class(&mut self, class_name: &str) -> bool;
    fn is_dex_class(&mut self, class_name: &str) -> bool;
    fn get_object_class(&mut self, bridge_idx: usize, obj_handle: u64) -> Option<String>;
    fn get_superclass(&mut self, class_name: &str) -> Option<String>;
    fn is_assignable_from(&mut self, sub_cls: &str, sup_cls: &str) -> bool;
    fn is_instance_of(&mut self, bridge_idx: usize, obj_handle: u64, class_name: &str) -> bool;
    fn alloc_object(
        &mut self,
        bridge_idx: usize,
        class_name: &str,
    ) -> Result<u64, (String, String)>;
    fn has_field(&mut self, class_name: &str, name: &str, sig: &str, is_static: bool) -> bool;
    fn get_field(
        &mut self,
        bridge_idx: usize,
        target_handle: u64,
        class_name: &str,
        name: &str,
        sig: &str,
        is_static: bool,
    ) -> Result<u64, (String, String)>;
    #[allow(clippy::too_many_arguments)]
    fn set_field(
        &mut self,
        bridge_idx: usize,
        target_handle: u64,
        class_name: &str,
        name: &str,
        sig: &str,
        is_static: bool,
        raw_bits: u64,
    ) -> Result<(), (String, String)>;
    fn has_method(&mut self, class_name: &str, name: &str, sig: &str, is_static: bool) -> bool;
    #[allow(clippy::too_many_arguments)]
    fn call_method(
        &mut self,
        bridge_idx: usize,
        target_handle: u64,
        class_name: &str,
        name: &str,
        sig: &str,
        is_static: bool,
        nonvirtual: bool,
        raw_args: &[u64],
    ) -> Result<u64, (String, String)>;
    fn describe_throwable(
        &mut self,
        _bridge_idx: usize,
        _obj_handle: u64,
    ) -> Option<(String, String)> {
        None
    }
    fn pending_throwable_handle(&mut self, _bridge_idx: usize) -> Option<u64> {
        None
    }
    fn clear_pending_throwable(&mut self, _bridge_idx: usize) {}
    fn throw_new(
        &mut self,
        _bridge_idx: usize,
        class_name: &str,
        message: &str,
    ) -> (String, String) {
        (class_name.to_owned(), message.to_owned())
    }
}

enum BridgeRef<'a> {
    Direct(&'a mut BionicJniBridge),
    Hosted(&'a mut dyn JniHostCallbacks, usize),
}

impl<'a> BridgeRef<'a> {
    fn bridge(&mut self) -> &mut BionicJniBridge {
        match self {
            Self::Direct(b) => b,
            Self::Hosted(h, idx) => h.bridge_mut(*idx),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JniCallForm {
    Varargs,
    VaList,
    JValueArray,
}

struct JniMethodEntry {
    is_static: bool,
    class_handle: u64,
    name: String,
    sig: String,
    callback: Option<JniIntCallback>,
}

#[derive(Debug, Clone)]
struct JniFieldEntry {
    class_handle: u64,
    name: String,
    sig: String,
    is_static: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MmapRegion {
    len: usize,
    perms: Perms,
}

#[derive(Debug, Clone)]
struct VfsFile {
    data: Vec<u8>,
    readonly: bool,
    ino: u64,
}

#[derive(Debug, Clone)]
struct OpenFd {
    path: String,
    offset: usize,
    readable: bool,
    writable: bool,
    append: bool,
    refs: u32,
}

#[derive(Debug, Clone)]
enum FdKind {
    Vfs {
        open_id: u64,
    },
    Pipe {
        pipe_id: u64,
        is_write: bool,
        nonblock: bool,
    },
    EventFd {
        ev_id: u64,
        nonblock: bool,
        semaphore: bool,
    },
    Epoll {
        ep_id: u64,
    },
    Socket {
        sock_id: u64,
        end: usize,
        nonblock: bool,
    },
}

#[derive(Debug, Clone, Copy)]
struct EpollInterest {
    events: u32,
    data: u64,
}

#[derive(Debug, Clone, Default)]
struct EpollState {
    interests: BTreeMap<i32, EpollInterest>,
    refs: u32,
}

#[derive(Debug, Clone)]
struct PipeState {
    buf: VecDeque<u8>,
    readers: u32,
    writers: u32,
}

#[derive(Debug, Clone, Copy)]
struct EventFdState {
    counter: u64,
    refs: u32,
}

#[derive(Debug, Clone)]
struct SocketPairState {
    buf_0_to_1: VecDeque<u8>,
    buf_1_to_0: VecDeque<u8>,
    refs: [u32; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AtExitEntry {
    func_va: u64,
    arg: u64,
    dso_handle: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChildTls {
    tp: u64,
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ThreadRecord {
    detached: bool,
    joined: bool,
    ret_val: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RwLockState {
    readers: u32,
    writer_tid: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AtforkHandler {
    prepare: u64,
    parent: u64,
    child: u64,
    dso_handle: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ALooperFd {
    ident: i32,
    events: i32,
    callback: u64,
    data: u64,
}

#[derive(Debug, Clone)]
struct ALooperState {
    ep_id: u64,
    wake_ev_id: u64,
    refs: u32,
    fds: BTreeMap<i32, ALooperFd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AConfigState {
    density: u32,
    language: [u8; 2],
    country: [u8; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ANativeWindowState {
    width: i32,
    height: i32,
    format: i32,
    refs: u32,
}

#[derive(Debug, Clone)]
struct AAssetState {
    path: String,
    offset: usize,
    cached_buf: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StdioStream {
    fd: i32,
    eof: bool,
    err: bool,
    owned_fd: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JmpBufState {
    sp: u64,
    regs: [u64; 12], // X19..=X30
}

const EILSEQ: i32 = 84;

/// Clean-room Abramowitz & Stegun 7.1.26 error function (max |err| < 1.5e-7, exact for f32).
fn compute_erf_f64(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 {
        return x;
    }
    if x.is_infinite() {
        return if x.is_sign_positive() { 1.0 } else { -1.0 };
    }
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    sign * (1.0 - poly * (-ax * ax).exp())
}

/// Decode one UTF-8 scalar from `bytes`. Returns `Ok(Some((ch, consumed)))`,
/// `Ok(None)` if incomplete, or `Err(())` if invalid UTF-8.
fn decode_utf8_one(bytes: &[u8]) -> Result<Option<(char, usize)>, ()> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let b0 = bytes[0];
    let need = if b0 < 0x80 {
        return Ok(Some((b0 as char, 1)));
    } else if (0xc2..=0xdf).contains(&b0) {
        2
    } else if (0xe0..=0xef).contains(&b0) {
        3
    } else if (0xf0..=0xf4).contains(&b0) {
        4
    } else {
        return Err(());
    };
    if bytes.len() < need {
        // Check continuation bytes already present for early rejection.
        for &b in &bytes[1..] {
            if b & 0xc0 != 0x80 {
                return Err(());
            }
        }
        return Ok(None);
    }
    match std::str::from_utf8(&bytes[..need]) {
        Ok(s) => Ok(s.chars().next().map(|ch| (ch, need))),
        Err(_) => Err(()),
    }
}

fn format_strftime(fmt: &str, tm: &[u8; 56]) -> String {
    let sec = i32::from_le_bytes(tm[0..4].try_into().unwrap());
    let min = i32::from_le_bytes(tm[4..8].try_into().unwrap());
    let hour = i32::from_le_bytes(tm[8..12].try_into().unwrap());
    let mday = i32::from_le_bytes(tm[12..16].try_into().unwrap());
    let mon = i32::from_le_bytes(tm[16..20].try_into().unwrap());
    let year = i32::from_le_bytes(tm[20..24].try_into().unwrap()) + 1900;
    let wday = i32::from_le_bytes(tm[24..28].try_into().unwrap());
    let yday = i32::from_le_bytes(tm[28..32].try_into().unwrap());
    const WDAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const WDAYS_LONG: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONS_SHORT: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const MONS_LONG: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let mut out = String::new();
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('Y') => out.push_str(&format!("{year:04}")),
            Some('y') => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            Some('m') => out.push_str(&format!("{:02}", mon + 1)),
            Some('d') => out.push_str(&format!("{mday:02}")),
            Some('e') => out.push_str(&format!("{mday:2}")),
            Some('H') => out.push_str(&format!("{hour:02}")),
            Some('M') => out.push_str(&format!("{min:02}")),
            Some('S') => out.push_str(&format!("{sec:02}")),
            Some('j') => out.push_str(&format!("{:03}", yday + 1)),
            Some('w') => out.push_str(&format!("{}", wday.rem_euclid(7))),
            Some('u') => {
                let iso = if wday == 0 { 7 } else { wday };
                out.push_str(&format!("{iso}"));
            }
            Some('a') => out.push_str(WDAYS_SHORT[wday.rem_euclid(7) as usize]),
            Some('A') => out.push_str(WDAYS_LONG[wday.rem_euclid(7) as usize]),
            Some('b') | Some('h') => out.push_str(MONS_SHORT[mon.rem_euclid(12) as usize]),
            Some('B') => out.push_str(MONS_LONG[mon.rem_euclid(12) as usize]),
            Some('F') => out.push_str(&format!("{year:04}-{:02}-{mday:02}", mon + 1)),
            Some('T') => out.push_str(&format!("{hour:02}:{min:02}:{sec:02}")),
            Some('R') => out.push_str(&format!("{hour:02}:{min:02}")),
            Some('Z') => out.push_str("UTC"),
            Some('z') => out.push_str("+0000"),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

fn errno_message(err: i32) -> &'static str {
    match err {
        0 => "Success",
        EPERM => "Operation not permitted",
        ENOENT => "No such file or directory",
        ESRCH => "No such process",
        EBADF => "Bad file descriptor",
        EAGAIN => "Try again",
        ENOMEM => "Out of memory",
        EACCES => "Permission denied",
        EFAULT => "Bad address",
        EBUSY => "Device or resource busy",
        EEXIST => "File exists",
        EINVAL => "Invalid argument",
        EMFILE => "Too many open files",
        ENOSPC => "No space left on device",
        ESPIPE => "Illegal seek",
        EPIPE => "Broken pipe",
        ERANGE => "Result too large",
        EDEADLK => "Resource deadlock avoided",
        ENOSYS => "Function not implemented",
        EOVERFLOW => "Value too large",
        EPROTONOSUPPORT => "Protocol not supported",
        ENOTSUP => "Operation not supported",
        EAFNOSUPPORT => "Address family not supported",
        ETIMEDOUT => "Connection timed out",
        _ => "Unknown error",
    }
}

fn write_tm_fields(buf: &mut [u8; 56], t: i64) {
    let days = t.div_euclid(86_400);
    let sod = t.rem_euclid(86_400);
    let hour = (sod / 3600) as i32;
    let min = ((sod % 3600) / 60) as i32;
    let sec = (sod % 60) as i32;
    let (year, mon, mday, yday) = civil_from_days(days);
    let wday = (days + 4).rem_euclid(7) as i32;
    buf.fill(0);
    buf[0..4].copy_from_slice(&sec.to_le_bytes());
    buf[4..8].copy_from_slice(&min.to_le_bytes());
    buf[8..12].copy_from_slice(&hour.to_le_bytes());
    buf[12..16].copy_from_slice(&mday.to_le_bytes());
    buf[16..20].copy_from_slice(&mon.to_le_bytes());
    buf[20..24].copy_from_slice(&((year - 1900) as i32).to_le_bytes());
    buf[24..28].copy_from_slice(&wday.to_le_bytes());
    buf[28..32].copy_from_slice(&yday.to_le_bytes());
}

fn days_from_civil(year: i64, month0: i64, mday: i64) -> i64 {
    let m = month0 + 1;
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + mday - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlesFloatAbi {
    Legacy,
    ClearColor,
    ClearColorAndTexParameterF,
}

pub struct BionicJniBridge {
    arena: GuestArena,
    engine: DbtEngine,
    gles_float_abi: GlesFloatAbi,
    libm_aapcs64: bool,
    sinf_aapcs64: bool,
    fmodf_aapcs64: bool,
    uniform_1f_aapcs64: bool,
    dsos: Vec<elf_dynlink::LoadedDso>,
    exports: BTreeMap<String, u64>,
    dl_table: DlTable,
    tp: Option<u64>,
    tls_template: Option<elf_dynlink::LinkedTlsTemplate>,
    child_tls_cursor: u64,
    running_children: usize,
    #[cfg(test)]
    dbt_test_steps: (u64, u64, u64), // retired, native entries, interpreter
    jstrings: BTreeMap<u64, String>,
    next_jstring: u64,
    utf_pins: Vec<(u64, u64)>,
    utf16_pins: Vec<(u64, u64)>,
    jarrays: BTreeMap<u64, JArrayData>,
    next_jarray: u64,
    array_pins: Vec<(u64, u64)>,
    jobjects: BTreeMap<u64, u64>,
    next_jobject: u64,
    jdirect_bufs: BTreeMap<u64, (u64, u64)>,
    next_jdirect_buf: u64,
    jclasses: BTreeMap<u64, String>,
    jclass_by_name: BTreeMap<String, u64>,
    next_jclass: u64,
    jmethods: BTreeMap<u64, JniMethodEntry>,
    jmethod_lookup: BTreeMap<(u64, String, String, bool), u64>,
    next_jmethod: u64,
    jfields: BTreeMap<u64, JniFieldEntry>,
    jfield_lookup: BTreeMap<(u64, String, String, bool), u64>,
    jfield_values: BTreeMap<(u64, u64), u64>,
    next_jfield: u64,
    call_stack_floor: u64,
    global_refs: BTreeMap<u64, usize>,
    jvm_thread_attached: bool,
    auto_resolve_jni_metadata: bool,
    defer_background_pthreads: bool,
    allow_static_pthread_initializers: bool,
    deferred_threads: Vec<(u64, u64, u64)>,
    pending_exception: Option<(String, String)>,
    registered_natives: BTreeMap<(String, String, String), u64>,
    alloc_sizes: BTreeMap<u64, u64>,
    mutexes: BTreeMap<u64, MutexState>,
    conds: BTreeMap<u64, bool>,
    rwlocks: BTreeMap<u64, RwLockState>,
    threads: BTreeMap<u64, ThreadRecord>,
    next_thread_id: u64,
    thread_name: String,
    tsd_keys: BTreeSet<u32>,
    tsd_destructors: BTreeMap<u32, u64>,
    // Values belong to the current logical guest pthread, not to ELF PT_TLS.
    tsd_values: BTreeMap<u32, u64>,
    next_tls_key: u32,
    pid: u64,
    tid: u64,
    start_instant: Instant,
    brk_cur: u64,
    brk_mapped_end: u64,
    mmap_regions: BTreeMap<u64, MmapRegion>,
    mmap_cursor: u64,
    vfs_files: BTreeMap<String, VfsFile>,
    vfs_opens: BTreeMap<u64, OpenFd>,
    next_open_id: u64,
    open_fds: BTreeMap<i32, FdKind>,
    fd_cloexec: BTreeMap<i32, bool>,
    pipes: BTreeMap<u64, PipeState>,
    next_pipe_id: u64,
    eventfds: BTreeMap<u64, EventFdState>,
    next_ev_id: u64,
    epolls: BTreeMap<u64, EpollState>,
    next_ep_id: u64,
    sockets: BTreeMap<u64, SocketPairState>,
    next_sock_id: u64,
    sems: BTreeMap<u64, u32>,
    barriers: BTreeMap<u64, u32>,
    sigactions: [[u8; 32]; 64],
    sigmask: u64,
    sigaltstack: [u8; 24],
    env_vars: BTreeMap<String, String>,
    env_ptrs: BTreeMap<String, u64>,
    env_cursor: usize,
    next_ino: u64,
    logcat_entries: Vec<(i32, String, String)>,
    atexit_queue: Vec<AtExitEntry>,
    atfork_handlers: Vec<AtforkHandler>,
    loopers: BTreeMap<u64, ALooperState>,
    thread_loopers: BTreeMap<u64, u64>,
    next_looper: u64,
    aconfigs: BTreeMap<u64, AConfigState>,
    next_aconfig: u64,
    native_windows: BTreeMap<u64, ANativeWindowState>,
    next_native_window: u64,
    aassets: BTreeMap<u64, AAssetState>,
    next_aasset: u64,
    stdio_streams: BTreeMap<u64, StdioStream>,
    next_stdio: u64,
    rand_state: u32,
    test_rng_state: Option<u64>,
    gles: Option<GuestGlesContext>,
    gl_last_err: u32,
    egl_last_err: u32,
    gl_next_id: u32,
    gl_buf_map: BTreeMap<u32, u32>,
    gl_tex_map: BTreeMap<u32, u32>,
    gl_software_rgba8_base_textures: BTreeSet<u32>,
    gl_shader_src: BTreeMap<u32, (ShaderKind, Vec<u8>)>,
    gl_shader_map: BTreeMap<u32, u32>,
    gl_prog_attach: BTreeMap<u32, (Option<u32>, Option<u32>)>,
    gl_prog_map: BTreeMap<u32, u32>,
    gl_uniform_locs: BTreeMap<(u32, String), i32>,
    gl_uniform_names: BTreeMap<(u32, i32), String>,
    gl_tex_params: BTreeMap<u32, TextureParams>,
    gl_string_ptrs: BTreeMap<String, u64>,
    gl_active_vbo: Option<u32>,
    gl_active_ebo: Option<u32>,
    gl_active_tex: Option<u32>,
    gl_active_prog: Option<u32>,
    ahb_refs: BTreeMap<u64, u32>,
    jmp_bufs: BTreeMap<u64, JmpBufState>,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    exit_status: Option<i32>,
}

fn x(n: u8) -> Reg {
    Reg::new(n, Reg31Role::Zero).expect("valid GPR index")
}

fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).expect("valid SP register")
}

fn read_guest_cstr_bytes(mem: &GuestMemory, addr: u64) -> Result<Vec<u8>, BridgeError> {
    if addr == 0 {
        return Err(BridgeError::InvalidArgument("null string pointer"));
    }
    let mut bytes = Vec::new();
    for i in 0..MAX_STRLEN_BYTES {
        let mut b = [0u8; 1];
        let p = addr
            .checked_add(i as u64)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        mem.read(p, &mut b)?;
        if b[0] == 0 {
            return Ok(bytes);
        }
        bytes.push(b[0]);
    }
    Err(BridgeError::StringLimit)
}

fn read_guest_cstr(mem: &GuestMemory, addr: u64) -> Result<String, BridgeError> {
    let bytes = read_guest_cstr_bytes(mem, addr)?;
    String::from_utf8(bytes).map_err(|_| BridgeError::InvalidUtf8)
}

fn guest_strcmp(mem: &GuestMemory, a: u64, b: u64) -> Result<u64, BridgeError> {
    let s1 = read_guest_cstr_bytes(mem, a)?;
    let s2 = read_guest_cstr_bytes(mem, b)?;
    let min_len = s1.len().min(s2.len());
    for i in 0..min_len {
        if s1[i] != s2[i] {
            return Ok((i32::from(s1[i]) - i32::from(s2[i])) as i64 as u64);
        }
    }
    let b1 = s1.get(min_len).copied().unwrap_or(0);
    let b2 = s2.get(min_len).copied().unwrap_or(0);
    Ok((i32::from(b1) - i32::from(b2)) as i64 as u64)
}

fn guest_strncmp(mem: &GuestMemory, a: u64, b: u64, n: u64) -> Result<u64, BridgeError> {
    if n == 0 {
        return Ok(0);
    }
    if a == 0 || b == 0 {
        return Err(BridgeError::InvalidArgument("null strncmp pointer"));
    }
    let max_i = n.min(MAX_STRLEN_BYTES as u64);
    for i in 0..max_i {
        let mut c1 = [0u8; 1];
        let mut c2 = [0u8; 1];
        let p1 = a
            .checked_add(i)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        let p2 = b
            .checked_add(i)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        mem.read(p1, &mut c1)?;
        mem.read(p2, &mut c2)?;
        if c1[0] != c2[0] {
            return Ok((i32::from(c1[0]) - i32::from(c2[0])) as i64 as u64);
        }
        if c1[0] == 0 {
            return Ok(0);
        }
    }
    if n > MAX_STRLEN_BYTES as u64 {
        return Err(BridgeError::StringLimit);
    }
    Ok(0)
}

fn guest_strcasecmp(mem: &GuestMemory, a: u64, b: u64) -> Result<u64, BridgeError> {
    let s1 = read_guest_cstr_bytes(mem, a)?;
    let s2 = read_guest_cstr_bytes(mem, b)?;
    let min_len = s1.len().min(s2.len());
    for i in 0..min_len {
        let c1 = s1[i].to_ascii_lowercase();
        let c2 = s2[i].to_ascii_lowercase();
        if c1 != c2 {
            return Ok((i32::from(c1) - i32::from(c2)) as i64 as u64);
        }
    }
    let b1 = s1.get(min_len).copied().unwrap_or(0).to_ascii_lowercase();
    let b2 = s2.get(min_len).copied().unwrap_or(0).to_ascii_lowercase();
    Ok((i32::from(b1) - i32::from(b2)) as i64 as u64)
}

fn guest_strncasecmp(mem: &GuestMemory, a: u64, b: u64, n: u64) -> Result<u64, BridgeError> {
    if n == 0 {
        return Ok(0);
    }
    if a == 0 || b == 0 {
        return Err(BridgeError::InvalidArgument("null strncasecmp pointer"));
    }
    let max_i = n.min(MAX_STRLEN_BYTES as u64);
    for i in 0..max_i {
        let mut c1 = [0u8; 1];
        let mut c2 = [0u8; 1];
        let p1 = a
            .checked_add(i)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        let p2 = b
            .checked_add(i)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        mem.read(p1, &mut c1)?;
        mem.read(p2, &mut c2)?;
        let l1 = c1[0].to_ascii_lowercase();
        let l2 = c2[0].to_ascii_lowercase();
        if l1 != l2 {
            return Ok((i32::from(l1) - i32::from(l2)) as i64 as u64);
        }
        if l1 == 0 {
            return Ok(0);
        }
    }
    if n > MAX_STRLEN_BYTES as u64 {
        return Err(BridgeError::StringLimit);
    }
    Ok(0)
}

fn page_align_up(v: u64) -> Option<u64> {
    v.checked_add(PAGE - 1).map(|x| x & !(PAGE - 1))
}

fn prot_to_perms(prot: u64) -> Result<Perms, i32> {
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Err(EINVAL);
    }
    if prot & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC) {
        return Err(EACCES);
    }
    Perms::from_flags(
        prot & PROT_READ != 0,
        prot & PROT_WRITE != 0,
        prot & PROT_EXEC != 0,
    )
    .map_err(|_| EACCES)
}

fn normalize_vfs_path(raw: &str) -> Result<String, i32> {
    if raw.is_empty() || raw.len() > MAX_VFS_PATH_BYTES || raw.contains('\\') || raw.contains('\0')
    {
        return Err(EINVAL);
    }
    if !raw.starts_with('/') {
        return Err(EACCES);
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(EACCES);
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(EINVAL);
    }
    Ok(format!("/{}", parts.join("/")))
}

fn is_writable_vfs_prefix(norm_path: &str) -> bool {
    norm_path.starts_with("/data/")
        || norm_path.starts_with("/tmp/")
        || norm_path.starts_with("/cache/")
}

fn frexp_ieee_f64(x: f64) -> (f64, i32) {
    if x == 0.0 || !x.is_finite() {
        return (x, 0);
    }
    let mut bits = x.to_bits();
    let mut exp_bias = 1022i32;
    if ((bits >> 52) & 0x7ff) == 0 {
        bits = (x * f64::from_bits(0x4350_0000_0000_0000)).to_bits();
        exp_bias += 54;
    }
    let e = (((bits >> 52) & 0x7ff) as i32) - exp_bias;
    let mant_bits = (bits & 0x800f_ffff_ffff_ffff) | (0x3feu64 << 52);
    (f64::from_bits(mant_bits), e)
}

fn frexp_ieee_f32(x: f32) -> (f32, i32) {
    if x == 0.0 || !x.is_finite() {
        return (x, 0);
    }
    let mut bits = x.to_bits();
    let mut exp_bias = 126i32;
    if ((bits >> 23) & 0xff) == 0 {
        bits = (x * f32::from_bits(0x4c00_0000)).to_bits();
        exp_bias += 25;
    }
    let e = (((bits >> 23) & 0xff) as i32) - exp_bias;
    let mant_bits = (bits & 0x807f_ffff) | (0x7eu32 << 23);
    (f32::from_bits(mant_bits), e)
}

fn ldexp_ieee_f64(mut x: f64, exp: i32) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let mut n = exp.clamp(-2100, 2100);
    for _ in 0..3 {
        if n == 0 {
            break;
        }
        let step = n.clamp(-1022, 1023);
        let scale = f64::from_bits(((step + 1023) as u64) << 52);
        x *= scale;
        n -= step;
    }
    x
}

fn ldexp_ieee_f32(mut x: f32, exp: i32) -> f32 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let mut n = exp.clamp(-300, 300);
    for _ in 0..3 {
        if n == 0 {
            break;
        }
        let step = n.clamp(-126, 127);
        let scale = f32::from_bits(((step + 127) as u32) << 23);
        x *= scale;
        n -= step;
    }
    x
}

fn read_aarch64_va_list_args(mem: &GuestMemory, va_list_ptr: u64) -> Option<[u64; 6]> {
    if va_list_ptr == 0 {
        return None;
    }
    let mut raw = [0u8; 32];
    mem.read(va_list_ptr, &mut raw).ok()?;
    let mut stack = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let gr_top = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let mut gr_offs = i32::from_le_bytes(raw[24..28].try_into().unwrap());
    let mut out = [0u64; 6];
    for slot in &mut out {
        let addr = if gr_offs < 0 {
            let a = gr_top.wrapping_add(gr_offs as i64 as u64);
            gr_offs = gr_offs.saturating_add(8);
            a
        } else {
            let a = stack;
            stack = stack.wrapping_add(8);
            a
        };
        *slot = mem.read_u64(addr).unwrap_or(0);
    }
    Some(out)
}

fn format_android_log(mem: &GuestMemory, fmt: &str, args: &[u64]) -> String {
    let mut out = String::new();
    let mut arg_idx = 0usize;
    let bytes = fmt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_LOG_MSG_BYTES {
        if bytes[i] != b'%' {
            let ch = fmt[i..].chars().next().unwrap_or('?');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            out.push('%');
            break;
        }
        if bytes[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }
        // Skip optional length modifiers (`l`, `ll`, `z`).
        let mut is_long = false;
        while i < bytes.len() && matches!(bytes[i], b'l' | b'z') {
            is_long = true;
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        let Some(&val) = args.get(arg_idx) else {
            out.push_str("<missing>");
            continue;
        };
        arg_idx += 1;
        match spec {
            b's' => {
                if val == 0 {
                    out.push_str("(null)");
                } else {
                    match read_guest_cstr(mem, val) {
                        Ok(s) => out.push_str(&s),
                        Err(_) => out.push_str("<bad-str>"),
                    }
                }
            }
            b'd' | b'i' => {
                if is_long {
                    out.push_str(&(val as i64).to_string());
                } else {
                    out.push_str(&(val as i32).to_string());
                }
            }
            b'u' => {
                if is_long {
                    out.push_str(&val.to_string());
                } else {
                    out.push_str(&(val as u32).to_string());
                }
            }
            b'x' => {
                if is_long {
                    out.push_str(&format!("{val:x}"));
                } else {
                    out.push_str(&format!("{:x}", val as u32));
                }
            }
            b'X' => {
                if is_long {
                    out.push_str(&format!("{val:X}"));
                } else {
                    out.push_str(&format!("{:X}", val as u32));
                }
            }
            b'p' => out.push_str(&format!("{val:#x}")),
            _ => {
                out.push('%');
                out.push(spec as char);
            }
        }
    }
    if out.len() > MAX_LOG_MSG_BYTES {
        let mut end = MAX_LOG_MSG_BYTES;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// Pure bounded C `strtol` parser returning `(value, consumed_bytes, overflow, invalid_base)`.
fn parse_c_strtol(bytes: &[u8], base_in: i32) -> (i64, usize, bool, bool) {
    if base_in != 0 && !(2..=36).contains(&base_in) {
        return (0, 0, false, true);
    }
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            neg = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    let mut base = base_in;
    if (base == 0 || base == 16)
        && i + 1 < bytes.len()
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        && bytes.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit())
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if i < bytes.len() && bytes[i] == b'0' {
            8
        } else {
            10
        };
    }
    let radix = base as u64;
    let start_digits = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    let limit = if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    while i < bytes.len() {
        let d = match bytes[i] {
            b'0'..=b'9' => (bytes[i] - b'0') as u64,
            b'a'..=b'z' => (bytes[i] - b'a' + 10) as u64,
            b'A'..=b'Z' => (bytes[i] - b'A' + 10) as u64,
            _ => break,
        };
        if d >= radix {
            break;
        }
        i += 1;
        if !overflow {
            match acc.checked_mul(radix).and_then(|v| v.checked_add(d)) {
                Some(v) if v <= limit => acc = v,
                _ => overflow = true,
            }
        }
    }
    if i == start_digits {
        return (0, 0, false, false);
    }
    if overflow {
        return (if neg { i64::MIN } else { i64::MAX }, i, true, false);
    }
    let signed = if neg {
        if acc == (i64::MAX as u64) + 1 {
            i64::MIN
        } else {
            -(acc as i64)
        }
    } else {
        acc as i64
    };
    (signed, i, false, false)
}

/// Pure bounded C `strtoul` parser returning `(value, consumed_bytes, overflow, invalid_base)`.
fn parse_c_strtoul(bytes: &[u8], base_in: i32) -> (u64, usize, bool, bool) {
    if base_in != 0 && !(2..=36).contains(&base_in) {
        return (0, 0, false, true);
    }
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            neg = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    let mut base = base_in;
    if (base == 0 || base == 16)
        && i + 1 < bytes.len()
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        && bytes.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit())
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if i < bytes.len() && bytes[i] == b'0' {
            8
        } else {
            10
        };
    }
    let radix = base as u64;
    let start_digits = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    while i < bytes.len() {
        let d = match bytes[i] {
            b'0'..=b'9' => (bytes[i] - b'0') as u64,
            b'a'..=b'z' => (bytes[i] - b'a' + 10) as u64,
            b'A'..=b'Z' => (bytes[i] - b'A' + 10) as u64,
            _ => break,
        };
        if d >= radix {
            break;
        }
        i += 1;
        if !overflow {
            match acc.checked_mul(radix).and_then(|v| v.checked_add(d)) {
                Some(v) => acc = v,
                None => overflow = true,
            }
        }
    }
    if i == start_digits {
        return (0, 0, false, false);
    }
    if overflow {
        return (u64::MAX, i, true, false);
    }
    let val = if neg { acc.wrapping_neg() } else { acc };
    (val, i, false, false)
}

/// Pure bounded C `strtod` parser returning `(value, consumed_bytes)`.
fn parse_c_strtod(bytes: &[u8]) -> (f64, usize) {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return (0.0, 0);
    };
    let trimmed = s.trim_start();
    let ws = s.len() - trimmed.len();
    if trimmed.is_empty() {
        return (0.0, 0);
    }
    let mut i = 0usize;
    let b = trimmed.as_bytes();
    if matches!(b.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    let rest = &trimmed[i..];
    let lower = rest.to_ascii_lowercase();
    if lower.starts_with("infinity") {
        let sign = if b[0] == b'-' { -1.0 } else { 1.0 };
        return (sign * f64::INFINITY, ws + i + 8);
    }
    if lower.starts_with("inf") {
        let sign = if b[0] == b'-' { -1.0 } else { 1.0 };
        return (sign * f64::INFINITY, ws + i + 3);
    }
    if lower.starts_with("nan") {
        return (f64::NAN, ws + i + 3);
    }
    let mut saw_digit = false;
    while i < b.len() && b[i].is_ascii_digit() {
        saw_digit = true;
        i += 1;
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            saw_digit = true;
            i += 1;
        }
    }
    if !saw_digit {
        return (0.0, 0);
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let exp_start = i;
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let mut exp_digits = false;
        while i < b.len() && b[i].is_ascii_digit() {
            exp_digits = true;
            i += 1;
        }
        if !exp_digits {
            i = exp_start;
        }
    }
    match trimmed[..i].parse::<f64>() {
        Ok(v) => (v, ws + i),
        Err(_) => (0.0, 0),
    }
}

/// Convert Unix epoch days (0 = 1970-01-01) to `(year, month 0..=11, day 1..=31, yday 0..=365)`
/// using Howard Hinnant's proleptic Gregorian algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, i32, i32, i32) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    const CUM: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let yday = CUM[(m - 1) as usize] + (d as u32) - 1 + u32::from(leap && m > 2);
    (year, (m - 1) as i32, d as i32, yday as i32)
}

fn guest_strlen(mem: &GuestMemory, addr: u64) -> Result<u64, BridgeError> {
    if addr == 0 {
        return Err(BridgeError::InvalidArgument("null strlen pointer"));
    }
    for i in 0..MAX_STRLEN_BYTES {
        let mut b = [0u8; 1];
        let p = addr
            .checked_add(i as u64)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        mem.read(p, &mut b)?;
        if b[0] == 0 {
            return Ok(i as u64);
        }
    }
    Err(BridgeError::StringLimit)
}

fn guest_strnlen(mem: &GuestMemory, addr: u64, maxlen: u64) -> Result<u64, BridgeError> {
    if maxlen == 0 {
        return Ok(0);
    }
    if addr == 0 {
        return Err(BridgeError::InvalidArgument("null strnlen pointer"));
    }
    let limit = maxlen.min(MAX_STRLEN_BYTES as u64);
    for i in 0..limit {
        let mut b = [0u8; 1];
        let p = addr
            .checked_add(i)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
        mem.read(p, &mut b)?;
        if b[0] == 0 {
            return Ok(i);
        }
    }
    if maxlen > MAX_STRLEN_BYTES as u64 {
        return Err(BridgeError::StringLimit);
    }
    Ok(maxlen)
}

fn guest_strchr(mem: &GuestMemory, addr: u64, ch: u8) -> Result<u64, BridgeError> {
    let bytes = read_guest_cstr_bytes(mem, addr)?;
    if let Some(idx) = bytes.iter().position(|&b| b == ch) {
        return addr
            .checked_add(idx as u64)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow));
    }
    if ch == 0 {
        return addr
            .checked_add(bytes.len() as u64)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow));
    }
    Ok(0)
}

fn guest_strstr(
    mem: &GuestMemory,
    haystack_addr: u64,
    needle_addr: u64,
) -> Result<u64, BridgeError> {
    let haystack = read_guest_cstr_bytes(mem, haystack_addr)?;
    let needle = read_guest_cstr_bytes(mem, needle_addr)?;
    if needle.is_empty() {
        return Ok(haystack_addr);
    }
    if let Some(pos) = haystack
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
    {
        return haystack_addr
            .checked_add(pos as u64)
            .ok_or(BridgeError::Memory(MemError::AddressOverflow));
    }
    Ok(0)
}

impl BionicJniBridge {
    /// Host-trapped Bionic runtime symbol table for `elf_dynlink::link_dsos`.
    pub fn bionic_imports() -> BTreeMap<String, u64> {
        BTreeMap::from([
            ("malloc".to_owned(), TrapId::Malloc.stub_addr()),
            ("free".to_owned(), TrapId::Free.stub_addr()),
            ("calloc".to_owned(), TrapId::Calloc.stub_addr()),
            ("realloc".to_owned(), TrapId::Realloc.stub_addr()),
            ("memcpy".to_owned(), TrapId::Memcpy.stub_addr()),
            ("memmove".to_owned(), TrapId::Memmove.stub_addr()),
            ("memcmp".to_owned(), TrapId::Memcmp.stub_addr()),
            ("memset".to_owned(), TrapId::Memset.stub_addr()),
            ("strlen".to_owned(), TrapId::Strlen.stub_addr()),
            ("strnlen".to_owned(), TrapId::Strnlen.stub_addr()),
            ("strchr".to_owned(), TrapId::Strchr.stub_addr()),
            ("strstr".to_owned(), TrapId::Strstr.stub_addr()),
            ("strcmp".to_owned(), TrapId::Strcmp.stub_addr()),
            ("strncmp".to_owned(), TrapId::Strncmp.stub_addr()),
            ("strncpy".to_owned(), TrapId::Strncpy.stub_addr()),
            ("abort".to_owned(), TrapId::Abort.stub_addr()),
            ("__assert2".to_owned(), TrapId::Assert2.stub_addr()),
            ("__errno".to_owned(), TrapId::Errno.stub_addr()),
            (
                "pthread_mutex_init".to_owned(),
                TrapId::PthreadMutexInit.stub_addr(),
            ),
            (
                "pthread_mutex_lock".to_owned(),
                TrapId::PthreadMutexLock.stub_addr(),
            ),
            (
                "pthread_mutex_unlock".to_owned(),
                TrapId::PthreadMutexUnlock.stub_addr(),
            ),
            (
                "pthread_mutex_destroy".to_owned(),
                TrapId::PthreadMutexDestroy.stub_addr(),
            ),
            (
                "pthread_cond_init".to_owned(),
                TrapId::PthreadCondInit.stub_addr(),
            ),
            (
                "pthread_cond_wait".to_owned(),
                TrapId::PthreadCondWait.stub_addr(),
            ),
            (
                "pthread_cond_signal".to_owned(),
                TrapId::PthreadCondSignal.stub_addr(),
            ),
            (
                "pthread_cond_broadcast".to_owned(),
                TrapId::PthreadCondBroadcast.stub_addr(),
            ),
            (
                "pthread_cond_destroy".to_owned(),
                TrapId::PthreadCondDestroy.stub_addr(),
            ),
            ("pthread_once".to_owned(), TrapId::PthreadOnce.stub_addr()),
            (
                "pthread_key_create".to_owned(),
                TrapId::PthreadKeyCreate.stub_addr(),
            ),
            (
                "pthread_getspecific".to_owned(),
                TrapId::PthreadGetSpecific.stub_addr(),
            ),
            (
                "pthread_setspecific".to_owned(),
                TrapId::PthreadSetSpecific.stub_addr(),
            ),
            ("dlopen".to_owned(), TrapId::DlOpen.stub_addr()),
            ("dlsym".to_owned(), TrapId::DlSym.stub_addr()),
            ("dlclose".to_owned(), TrapId::DlClose.stub_addr()),
            ("dlerror".to_owned(), TrapId::DlError.stub_addr()),
            ("syscall".to_owned(), TrapId::Syscall.stub_addr()),
            ("__a64_svc".to_owned(), TrapId::SvcShim.stub_addr()),
            (
                "__android_log_print".to_owned(),
                TrapId::AndroidLogPrint.stub_addr(),
            ),
            ("__cxa_atexit".to_owned(), TrapId::CxaAtExit.stub_addr()),
            ("__cxa_finalize".to_owned(), TrapId::CxaFinalize.stub_addr()),
            ("strtol".to_owned(), TrapId::Strtol.stub_addr()),
            ("atoi".to_owned(), TrapId::Atoi.stub_addr()),
            ("memchr".to_owned(), TrapId::Memchr.stub_addr()),
            ("strdup".to_owned(), TrapId::Strdup.stub_addr()),
            (
                "pthread_create".to_owned(),
                TrapId::PthreadCreate.stub_addr(),
            ),
            ("pthread_join".to_owned(), TrapId::PthreadJoin.stub_addr()),
            ("pthread_self".to_owned(), TrapId::PthreadSelf.stub_addr()),
            ("pthread_equal".to_owned(), TrapId::PthreadEqual.stub_addr()),
            (
                "pthread_detach".to_owned(),
                TrapId::PthreadDetach.stub_addr(),
            ),
            ("sqrt".to_owned(), TrapId::LibmSqrt.stub_addr()),
            ("floor".to_owned(), TrapId::LibmFloor.stub_addr()),
            ("ceil".to_owned(), TrapId::LibmCeil.stub_addr()),
            ("fabs".to_owned(), TrapId::LibmFabs.stub_addr()),
            ("sin".to_owned(), TrapId::LibmSin.stub_addr()),
            ("cos".to_owned(), TrapId::LibmCos.stub_addr()),
            ("pow".to_owned(), TrapId::LibmPow.stub_addr()),
            ("exp".to_owned(), TrapId::LibmExp.stub_addr()),
            ("log".to_owned(), TrapId::LibmLog.stub_addr()),
            ("snprintf".to_owned(), TrapId::Snprintf.stub_addr()),
            ("qsort".to_owned(), TrapId::Qsort.stub_addr()),
            ("sysconf".to_owned(), TrapId::Sysconf.stub_addr()),
            ("getauxval".to_owned(), TrapId::Getauxval.stub_addr()),
            ("gettimeofday".to_owned(), TrapId::Gettimeofday.stub_addr()),
            (
                "pthread_rwlock_init".to_owned(),
                TrapId::PthreadRwlockInit.stub_addr(),
            ),
            (
                "pthread_rwlock_rdlock".to_owned(),
                TrapId::PthreadRwlockRdlock.stub_addr(),
            ),
            (
                "pthread_rwlock_wrlock".to_owned(),
                TrapId::PthreadRwlockWrlock.stub_addr(),
            ),
            (
                "pthread_rwlock_unlock".to_owned(),
                TrapId::PthreadRwlockUnlock.stub_addr(),
            ),
            (
                "pthread_rwlock_destroy".to_owned(),
                TrapId::PthreadRwlockDestroy.stub_addr(),
            ),
            (
                "dl_iterate_phdr".to_owned(),
                TrapId::DlIteratePhdr.stub_addr(),
            ),
            ("madvise".to_owned(), TrapId::Madvise.stub_addr()),
            ("prctl".to_owned(), TrapId::Prctl.stub_addr()),
            ("strtoul".to_owned(), TrapId::Strtoul.stub_addr()),
            ("strtoll".to_owned(), TrapId::Strtoll.stub_addr()),
            ("strtoull".to_owned(), TrapId::Strtoull.stub_addr()),
            ("strtod".to_owned(), TrapId::Strtod.stub_addr()),
            ("time".to_owned(), TrapId::Time.stub_addr()),
            ("gmtime_r".to_owned(), TrapId::GmtimeR.stub_addr()),
            (
                "pthread_key_delete".to_owned(),
                TrapId::PthreadKeyDelete.stub_addr(),
            ),
            ("sem_init".to_owned(), TrapId::SemInit.stub_addr()),
            ("sem_wait".to_owned(), TrapId::SemWait.stub_addr()),
            ("sem_trywait".to_owned(), TrapId::SemTrywait.stub_addr()),
            ("sem_post".to_owned(), TrapId::SemPost.stub_addr()),
            ("sem_getvalue".to_owned(), TrapId::SemGetvalue.stub_addr()),
            ("sem_destroy".to_owned(), TrapId::SemDestroy.stub_addr()),
            ("strndup".to_owned(), TrapId::Strndup.stub_addr()),
            ("strcasecmp".to_owned(), TrapId::Strcasecmp.stub_addr()),
            ("strncasecmp".to_owned(), TrapId::Strncasecmp.stub_addr()),
            ("getenv".to_owned(), TrapId::Getenv.stub_addr()),
            ("setenv".to_owned(), TrapId::Setenv.stub_addr()),
            ("unsetenv".to_owned(), TrapId::Unsetenv.stub_addr()),
            ("strtok_r".to_owned(), TrapId::StrtokR.stub_addr()),
            ("strpbrk".to_owned(), TrapId::Strpbrk.stub_addr()),
            ("strspn".to_owned(), TrapId::Strspn.stub_addr()),
            ("strcspn".to_owned(), TrapId::Strcspn.stub_addr()),
            ("usleep".to_owned(), TrapId::Usleep.stub_addr()),
            (
                "pthread_barrier_init".to_owned(),
                TrapId::PthreadBarrierInit.stub_addr(),
            ),
            (
                "pthread_barrier_wait".to_owned(),
                TrapId::PthreadBarrierWait.stub_addr(),
            ),
            (
                "pthread_barrier_destroy".to_owned(),
                TrapId::PthreadBarrierDestroy.stub_addr(),
            ),
            (
                "__stack_chk_fail".to_owned(),
                TrapId::StackChkFail.stub_addr(),
            ),
            (
                "__cxa_pure_virtual".to_owned(),
                TrapId::CxaPureVirtual.stub_addr(),
            ),
            (
                "posix_memalign".to_owned(),
                TrapId::PosixMemalign.stub_addr(),
            ),
            ("aligned_alloc".to_owned(), TrapId::AlignedAlloc.stub_addr()),
            ("memrchr".to_owned(), TrapId::Memrchr.stub_addr()),
            ("stpcpy".to_owned(), TrapId::Stpcpy.stub_addr()),
            ("__memcpy_chk".to_owned(), TrapId::MemcpyChk.stub_addr()),
            ("__memset_chk".to_owned(), TrapId::MemsetChk.stub_addr()),
            (
                "__android_log_write".to_owned(),
                TrapId::AndroidLogWrite.stub_addr(),
            ),
            (
                "__android_log_assert".to_owned(),
                TrapId::AndroidLogAssert.stub_addr(),
            ),
            (
                "__register_atfork".to_owned(),
                TrapId::RegisterAtfork.stub_addr(),
            ),
            (
                "ALooper_forThread".to_owned(),
                TrapId::ALooperForThread.stub_addr(),
            ),
            (
                "ALooper_prepare".to_owned(),
                TrapId::ALooperPrepare.stub_addr(),
            ),
            ("ALooper_addFd".to_owned(), TrapId::ALooperAddFd.stub_addr()),
            (
                "ALooper_removeFd".to_owned(),
                TrapId::ALooperRemoveFd.stub_addr(),
            ),
            (
                "ALooper_pollOnce".to_owned(),
                TrapId::ALooperPollOnce.stub_addr(),
            ),
            ("ALooper_wake".to_owned(), TrapId::ALooperWake.stub_addr()),
            (
                "AConfiguration_new".to_owned(),
                TrapId::AConfigurationNew.stub_addr(),
            ),
            (
                "AConfiguration_delete".to_owned(),
                TrapId::AConfigurationDelete.stub_addr(),
            ),
            (
                "AConfiguration_getDensity".to_owned(),
                TrapId::AConfigurationGetDensity.stub_addr(),
            ),
            (
                "AConfiguration_getLanguage".to_owned(),
                TrapId::AConfigurationGetLanguage.stub_addr(),
            ),
            (
                "ANativeWindow_acquire".to_owned(),
                TrapId::ANativeWindowAcquire.stub_addr(),
            ),
            (
                "ANativeWindow_release".to_owned(),
                TrapId::ANativeWindowRelease.stub_addr(),
            ),
            (
                "ANativeWindow_getWidth".to_owned(),
                TrapId::ANativeWindowGetWidth.stub_addr(),
            ),
            (
                "ANativeWindow_getHeight".to_owned(),
                TrapId::ANativeWindowGetHeight.stub_addr(),
            ),
            (
                "ANativeWindow_getFormat".to_owned(),
                TrapId::ANativeWindowGetFormat.stub_addr(),
            ),
            (
                "ANativeWindow_setBuffersGeometry".to_owned(),
                TrapId::ANativeWindowSetBuffersGeometry.stub_addr(),
            ),
            (
                "AAssetManager_fromJava".to_owned(),
                TrapId::AAssetManagerFromJava.stub_addr(),
            ),
            (
                "AAssetManager_open".to_owned(),
                TrapId::AAssetManagerOpen.stub_addr(),
            ),
            ("AAsset_read".to_owned(), TrapId::AAssetRead.stub_addr()),
            (
                "AAsset_getLength".to_owned(),
                TrapId::AAssetGetLength.stub_addr(),
            ),
            ("AAsset_seek".to_owned(), TrapId::AAssetSeek.stub_addr()),
            ("AAsset_close".to_owned(), TrapId::AAssetClose.stub_addr()),
            (
                "__android_log_buf_write".to_owned(),
                TrapId::AndroidLogBufWrite.stub_addr(),
            ),
            ("__assert".to_owned(), TrapId::Assert.stub_addr()),
            ("__memmove_chk".to_owned(), TrapId::MemmoveChk.stub_addr()),
            ("__strlen_chk".to_owned(), TrapId::StrlenChk.stub_addr()),
            ("__strcpy_chk".to_owned(), TrapId::StrcpyChk.stub_addr()),
            ("__strncpy_chk".to_owned(), TrapId::StrncpyChk.stub_addr()),
            ("__strchr_chk".to_owned(), TrapId::StrchrChk.stub_addr()),
            ("__strcat_chk".to_owned(), TrapId::StrcatChk.stub_addr()),
            ("__read_chk".to_owned(), TrapId::ReadChk.stub_addr()),
            ("__write_chk".to_owned(), TrapId::WriteChk.stub_addr()),
            (
                "__ctype_get_mb_cur_max".to_owned(),
                TrapId::CtypeGetMbCurMax.stub_addr(),
            ),
            ("getpid".to_owned(), TrapId::Getpid.stub_addr()),
            ("getppid".to_owned(), TrapId::Getppid.stub_addr()),
            ("gettid".to_owned(), TrapId::Gettid.stub_addr()),
            ("getuid".to_owned(), TrapId::Getuid.stub_addr()),
            ("geteuid".to_owned(), TrapId::Geteuid.stub_addr()),
            ("getpagesize".to_owned(), TrapId::Getpagesize.stub_addr()),
            ("clock_gettime".to_owned(), TrapId::ClockGettime.stub_addr()),
            ("nanosleep".to_owned(), TrapId::Nanosleep.stub_addr()),
            ("uname".to_owned(), TrapId::Uname.stub_addr()),
            ("sched_yield".to_owned(), TrapId::SchedYield.stub_addr()),
            ("open".to_owned(), TrapId::Open.stub_addr()),
            ("close".to_owned(), TrapId::Close.stub_addr()),
            ("dup".to_owned(), TrapId::Dup.stub_addr()),
            ("read".to_owned(), TrapId::Read.stub_addr()),
            ("write".to_owned(), TrapId::Write.stub_addr()),
            ("lseek".to_owned(), TrapId::Lseek.stub_addr()),
            ("fstat".to_owned(), TrapId::Fstat.stub_addr()),
            ("fcntl".to_owned(), TrapId::Fcntl.stub_addr()),
            ("pipe".to_owned(), TrapId::Pipe.stub_addr()),
            ("eventfd".to_owned(), TrapId::Eventfd.stub_addr()),
            ("epoll_create".to_owned(), TrapId::EpollCreate.stub_addr()),
            ("epoll_create1".to_owned(), TrapId::EpollCreate1.stub_addr()),
            ("epoll_ctl".to_owned(), TrapId::EpollCtl.stub_addr()),
            ("epoll_wait".to_owned(), TrapId::EpollWait.stub_addr()),
            ("mmap".to_owned(), TrapId::Mmap.stub_addr()),
            ("munmap".to_owned(), TrapId::Munmap.stub_addr()),
            ("mprotect".to_owned(), TrapId::Mprotect.stub_addr()),
            ("socketpair".to_owned(), TrapId::Socketpair.stub_addr()),
            ("sigaction".to_owned(), TrapId::Sigaction.stub_addr()),
            ("sigaltstack".to_owned(), TrapId::Sigaltstack.stub_addr()),
            ("strcpy".to_owned(), TrapId::Strcpy.stub_addr()),
            ("strcat".to_owned(), TrapId::Strcat.stub_addr()),
            ("strncat".to_owned(), TrapId::Strncat.stub_addr()),
            ("strrchr".to_owned(), TrapId::Strrchr.stub_addr()),
            ("atol".to_owned(), TrapId::Atol.stub_addr()),
            ("atoll".to_owned(), TrapId::Atoll.stub_addr()),
            ("atof".to_owned(), TrapId::Atof.stub_addr()),
            ("strtof".to_owned(), TrapId::Strtof.stub_addr()),
            ("isspace".to_owned(), TrapId::Isspace.stub_addr()),
            ("tolower".to_owned(), TrapId::Tolower.stub_addr()),
            ("ldiv".to_owned(), TrapId::Ldiv.stub_addr()),
            ("difftime".to_owned(), TrapId::Difftime.stub_addr()),
            ("sigemptyset".to_owned(), TrapId::Sigemptyset.stub_addr()),
            ("sigfillset".to_owned(), TrapId::Sigfillset.stub_addr()),
            ("access".to_owned(), TrapId::Access.stub_addr()),
            ("unlink".to_owned(), TrapId::Unlink.stub_addr()),
            ("stat".to_owned(), TrapId::Stat.stub_addr()),
            ("lstat".to_owned(), TrapId::Stat.stub_addr()),
            ("wcslen".to_owned(), TrapId::Wcslen.stub_addr()),
            ("wmemchr".to_owned(), TrapId::Wmemchr.stub_addr()),
            ("wmemcmp".to_owned(), TrapId::Wmemcmp.stub_addr()),
            ("acos".to_owned(), TrapId::LibmAcos.stub_addr()),
            ("asin".to_owned(), TrapId::LibmAsin.stub_addr()),
            ("atan".to_owned(), TrapId::LibmAtan.stub_addr()),
            ("atan2".to_owned(), TrapId::LibmAtan2.stub_addr()),
            ("cbrt".to_owned(), TrapId::LibmCbrt.stub_addr()),
            ("exp2".to_owned(), TrapId::LibmExp2.stub_addr()),
            ("expm1".to_owned(), TrapId::LibmExpm1.stub_addr()),
            ("fmod".to_owned(), TrapId::LibmFmod.stub_addr()),
            ("ldexp".to_owned(), TrapId::LibmLdexp.stub_addr()),
            ("log10".to_owned(), TrapId::LibmLog10.stub_addr()),
            ("log2".to_owned(), TrapId::LibmLog2.stub_addr()),
            ("round".to_owned(), TrapId::LibmRound.stub_addr()),
            ("sinh".to_owned(), TrapId::LibmSinh.stub_addr()),
            ("cosh".to_owned(), TrapId::LibmCosh.stub_addr()),
            ("tan".to_owned(), TrapId::LibmTan.stub_addr()),
            ("tanh".to_owned(), TrapId::LibmTanh.stub_addr()),
            ("acosf".to_owned(), TrapId::LibmAcosf.stub_addr()),
            ("asinf".to_owned(), TrapId::LibmAsinf.stub_addr()),
            ("atanf".to_owned(), TrapId::LibmAtanf.stub_addr()),
            ("atan2f".to_owned(), TrapId::LibmAtan2f.stub_addr()),
            ("cbrtf".to_owned(), TrapId::LibmCbrtf.stub_addr()),
            ("cosf".to_owned(), TrapId::LibmCosf.stub_addr()),
            ("coshf".to_owned(), TrapId::LibmCoshf.stub_addr()),
            ("expf".to_owned(), TrapId::LibmExpf.stub_addr()),
            ("exp2f".to_owned(), TrapId::LibmExp2f.stub_addr()),
            ("fmodf".to_owned(), TrapId::LibmFmodf.stub_addr()),
            ("hypotf".to_owned(), TrapId::LibmHypotf.stub_addr()),
            ("ldexpf".to_owned(), TrapId::LibmLdexpf.stub_addr()),
            ("logf".to_owned(), TrapId::LibmLogf.stub_addr()),
            ("log10f".to_owned(), TrapId::LibmLog10f.stub_addr()),
            ("log2f".to_owned(), TrapId::LibmLog2f.stub_addr()),
            ("powf".to_owned(), TrapId::LibmPowf.stub_addr()),
            ("remainderf".to_owned(), TrapId::LibmRemainderf.stub_addr()),
            ("sinf".to_owned(), TrapId::LibmSinf.stub_addr()),
            ("sinhf".to_owned(), TrapId::LibmSinhf.stub_addr()),
            ("tanf".to_owned(), TrapId::LibmTanf.stub_addr()),
            ("tanhf".to_owned(), TrapId::LibmTanhf.stub_addr()),
            ("finitef".to_owned(), TrapId::LibmFinitef.stub_addr()),
            (
                "pthread_mutex_trylock".to_owned(),
                TrapId::PthreadMutexTrylock.stub_addr(),
            ),
            (
                "pthread_sigmask".to_owned(),
                TrapId::PthreadSigmask.stub_addr(),
            ),
            (
                "pthread_setname_np".to_owned(),
                TrapId::PthreadSetnameNp.stub_addr(),
            ),
            (
                "pthread_attr_init".to_owned(),
                TrapId::PthreadAttrInit.stub_addr(),
            ),
            (
                "pthread_attr_destroy".to_owned(),
                TrapId::PthreadAttrDestroy.stub_addr(),
            ),
            (
                "pthread_attr_setdetachstate".to_owned(),
                TrapId::PthreadAttrSetdetachstate.stub_addr(),
            ),
            (
                "pthread_attr_setstacksize".to_owned(),
                TrapId::PthreadAttrSetstacksize.stub_addr(),
            ),
            (
                "pthread_mutexattr_init".to_owned(),
                TrapId::PthreadMutexattrInit.stub_addr(),
            ),
            (
                "pthread_mutexattr_destroy".to_owned(),
                TrapId::PthreadMutexattrDestroy.stub_addr(),
            ),
            (
                "pthread_mutexattr_settype".to_owned(),
                TrapId::PthreadMutexattrSettype.stub_addr(),
            ),
            (
                "ALooper_acquire".to_owned(),
                TrapId::ALooperAcquire.stub_addr(),
            ),
            (
                "ALooper_release".to_owned(),
                TrapId::ALooperRelease.stub_addr(),
            ),
            (
                "AConfiguration_getCountry".to_owned(),
                TrapId::AConfigurationGetCountry.stub_addr(),
            ),
            (
                "AAsset_getBuffer".to_owned(),
                TrapId::AAssetGetBuffer.stub_addr(),
            ),
            // Wave 13: data globals (stack guard, stdio, environ)
            ("__stack_chk_guard".to_owned(), STACK_CHK_GUARD_ADDR),
            ("__sF".to_owned(), STDIO_SF_ADDR),
            ("stdin".to_owned(), STDIN_PTR_ADDR),
            ("stdout".to_owned(), STDOUT_PTR_ADDR),
            ("stderr".to_owned(), STDERR_PTR_ADDR),
            ("environ".to_owned(), EMPTY_ENVIRON_ADDR),
            // Wave 13: remaining bionic_chk / compiler helpers
            ("__open_2".to_owned(), TrapId::Open2.stub_addr()),
            ("__strncpy_chk2".to_owned(), TrapId::StrncpyChk2.stub_addr()),
            (
                "__gnu_strerror_r".to_owned(),
                TrapId::GnuStrerrorR.stub_addr(),
            ),
            ("__FD_SET_chk".to_owned(), TrapId::FdSetChk.stub_addr()),
            ("__FD_CLR_chk".to_owned(), TrapId::FdClrChk.stub_addr()),
            ("__FD_ISSET_chk".to_owned(), TrapId::FdIssetChk.stub_addr()),
            (
                "__cxa_thread_atexit_impl".to_owned(),
                TrapId::CxaThreadAtexitImpl.stub_addr(),
            ),
            ("__pread_chk".to_owned(), TrapId::PreadChk.stub_addr()),
            (
                "__system_property_get".to_owned(),
                TrapId::SystemPropertyGet.stub_addr(),
            ),
            ("__gcov_dump".to_owned(), TrapId::GcovNoop.stub_addr()),
            ("__gcov_flush".to_owned(), TrapId::GcovNoop.stub_addr()),
            // Wave 13: remaining pthread
            (
                "pthread_condattr_init".to_owned(),
                TrapId::PthreadCondattrInit.stub_addr(),
            ),
            (
                "pthread_condattr_destroy".to_owned(),
                TrapId::PthreadCondattrDestroy.stub_addr(),
            ),
            (
                "pthread_condattr_setclock".to_owned(),
                TrapId::PthreadCondattrSetclock.stub_addr(),
            ),
            (
                "pthread_attr_getstack".to_owned(),
                TrapId::PthreadAttrGetstack.stub_addr(),
            ),
            (
                "pthread_attr_setschedparam".to_owned(),
                TrapId::PthreadAttrSetschedparam.stub_addr(),
            ),
            (
                "pthread_getattr_np".to_owned(),
                TrapId::PthreadGetattrNp.stub_addr(),
            ),
            (
                "pthread_getschedparam".to_owned(),
                TrapId::PthreadGetschedparam.stub_addr(),
            ),
            (
                "pthread_setschedparam".to_owned(),
                TrapId::PthreadSetschedparam.stub_addr(),
            ),
            (
                "pthread_cond_timedwait".to_owned(),
                TrapId::PthreadCondTimedwait.stub_addr(),
            ),
            ("pthread_exit".to_owned(), TrapId::PthreadExit.stub_addr()),
            // Wave 13: remaining AndroidNDK
            (
                "AConfiguration_getNavHidden".to_owned(),
                TrapId::AConfigurationGetNavHidden.stub_addr(),
            ),
            (
                "AConfiguration_getScreenHeightDp".to_owned(),
                TrapId::AConfigurationGetScreenHeightDp.stub_addr(),
            ),
            (
                "AConfiguration_getScreenWidthDp".to_owned(),
                TrapId::AConfigurationGetScreenWidthDp.stub_addr(),
            ),
            (
                "AConfiguration_getScreenSize".to_owned(),
                TrapId::AConfigurationGetScreenSize.stub_addr(),
            ),
            (
                "AConfiguration_fromAssetManager".to_owned(),
                TrapId::AConfigurationFromAssetManager.stub_addr(),
            ),
            (
                "ANativeWindow_fromSurface".to_owned(),
                TrapId::ANativeWindowFromSurface.stub_addr(),
            ),
            (
                "AAsset_openFileDescriptor".to_owned(),
                TrapId::AAssetOpenFileDescriptor.stub_addr(),
            ),
            // Wave 13: libc / process / time / dladdr / vfs / stdio / math / wctype
            ("_exit".to_owned(), TrapId::Exit.stub_addr()),
            ("_Exit".to_owned(), TrapId::Exit.stub_addr()),
            ("exit".to_owned(), TrapId::Exit.stub_addr()),
            (
                "android_set_abort_message".to_owned(),
                TrapId::AndroidSetAbortMessage.stub_addr(),
            ),
            ("raise".to_owned(), TrapId::Raise.stub_addr()),
            ("signal".to_owned(), TrapId::Signal.stub_addr()),
            ("strerror".to_owned(), TrapId::Strerror.stub_addr()),
            ("strerror_r".to_owned(), TrapId::GnuStrerrorR.stub_addr()),
            ("getentropy".to_owned(), TrapId::Getentropy.stub_addr()),
            (
                "arc4random_buf".to_owned(),
                TrapId::Arc4randomBuf.stub_addr(),
            ),
            ("rand".to_owned(), TrapId::Rand.stub_addr()),
            ("srand".to_owned(), TrapId::Srand.stub_addr()),
            ("clock".to_owned(), TrapId::Clock.stub_addr()),
            ("mktime".to_owned(), TrapId::Mktime.stub_addr()),
            ("gmtime".to_owned(), TrapId::Gmtime.stub_addr()),
            ("localtime".to_owned(), TrapId::Gmtime.stub_addr()),
            ("localtime_r".to_owned(), TrapId::GmtimeR.stub_addr()),
            ("tzset".to_owned(), TrapId::Tzset.stub_addr()),
            ("getcwd".to_owned(), TrapId::Getcwd.stub_addr()),
            ("dladdr".to_owned(), TrapId::Dladdr.stub_addr()),
            ("sched_getcpu".to_owned(), TrapId::SchedGetcpu.stub_addr()),
            (
                "sched_get_priority_max".to_owned(),
                TrapId::SchedGetPriorityMax.stub_addr(),
            ),
            (
                "sched_get_priority_min".to_owned(),
                TrapId::SchedGetPriorityMin.stub_addr(),
            ),
            ("getpriority".to_owned(), TrapId::Getpriority.stub_addr()),
            ("setpriority".to_owned(), TrapId::Setpriority.stub_addr()),
            ("mlock".to_owned(), TrapId::MlockMsync.stub_addr()),
            ("msync".to_owned(), TrapId::MlockMsync.stub_addr()),
            ("mallinfo".to_owned(), TrapId::Mallinfo.stub_addr()),
            ("pread".to_owned(), TrapId::Pread.stub_addr()),
            ("pread64".to_owned(), TrapId::Pread.stub_addr()),
            ("pwrite".to_owned(), TrapId::Pwrite.stub_addr()),
            ("ftruncate".to_owned(), TrapId::Ftruncate.stub_addr()),
            ("fsync".to_owned(), TrapId::Fsync.stub_addr()),
            ("remove".to_owned(), TrapId::Unlink.stub_addr()),
            ("rename".to_owned(), TrapId::Rename.stub_addr()),
            ("writev".to_owned(), TrapId::Writev.stub_addr()),
            ("fileno".to_owned(), TrapId::Fileno.stub_addr()),
            ("fflush".to_owned(), TrapId::Fflush.stub_addr()),
            ("feof".to_owned(), TrapId::Feof.stub_addr()),
            ("ferror".to_owned(), TrapId::Ferror.stub_addr()),
            ("clearerr".to_owned(), TrapId::Clearerr.stub_addr()),
            ("fopen".to_owned(), TrapId::Fopen.stub_addr()),
            ("fdopen".to_owned(), TrapId::Fdopen.stub_addr()),
            ("fclose".to_owned(), TrapId::Fclose.stub_addr()),
            ("fread".to_owned(), TrapId::Fread.stub_addr()),
            ("fwrite".to_owned(), TrapId::Fwrite.stub_addr()),
            ("fseek".to_owned(), TrapId::Fseek.stub_addr()),
            ("fseeko".to_owned(), TrapId::Fseek.stub_addr()),
            ("ftell".to_owned(), TrapId::Ftell.stub_addr()),
            ("ftello".to_owned(), TrapId::Ftell.stub_addr()),
            ("fputc".to_owned(), TrapId::Fputc.stub_addr()),
            ("fputs".to_owned(), TrapId::Fputs.stub_addr()),
            ("fgetc".to_owned(), TrapId::Fgetc.stub_addr()),
            ("getc".to_owned(), TrapId::Fgetc.stub_addr()),
            ("fgets".to_owned(), TrapId::Fgets.stub_addr()),
            ("puts".to_owned(), TrapId::Puts.stub_addr()),
            ("poll".to_owned(), TrapId::Poll.stub_addr()),
            ("nan".to_owned(), TrapId::LibmNan.stub_addr()),
            ("frexp".to_owned(), TrapId::LibmFrexp.stub_addr()),
            ("frexpf".to_owned(), TrapId::LibmFrexpf.stub_addr()),
            ("modf".to_owned(), TrapId::LibmModf.stub_addr()),
            ("modff".to_owned(), TrapId::LibmModff.stub_addr()),
            ("scalbn".to_owned(), TrapId::LibmScalbn.stub_addr()),
            ("ilogb".to_owned(), TrapId::LibmIlogb.stub_addr()),
            ("sincos".to_owned(), TrapId::LibmSincos.stub_addr()),
            ("sincosf".to_owned(), TrapId::LibmSincosf.stub_addr()),
            ("roundl".to_owned(), TrapId::LibmRoundl.stub_addr()),
            ("llroundl".to_owned(), TrapId::LibmLlroundl.stub_addr()),
            ("nextafter".to_owned(), TrapId::LibmNextafter.stub_addr()),
            ("nextafterf".to_owned(), TrapId::LibmNextafterf.stub_addr()),
            ("remquof".to_owned(), TrapId::LibmRemquof.stub_addr()),
            ("btowc".to_owned(), TrapId::Btowc.stub_addr()),
            ("wctob".to_owned(), TrapId::Wctob.stub_addr()),
            ("iswalpha_l".to_owned(), TrapId::IswalphaL.stub_addr()),
            ("iswblank_l".to_owned(), TrapId::IswblankL.stub_addr()),
            ("iswcntrl_l".to_owned(), TrapId::IswcntrlL.stub_addr()),
            ("iswdigit_l".to_owned(), TrapId::IswdigitL.stub_addr()),
            ("iswlower_l".to_owned(), TrapId::IswlowerL.stub_addr()),
            ("iswprint_l".to_owned(), TrapId::IswprintL.stub_addr()),
            ("iswpunct_l".to_owned(), TrapId::IswpunctL.stub_addr()),
            ("iswspace_l".to_owned(), TrapId::IswspaceL.stub_addr()),
            ("iswupper_l".to_owned(), TrapId::IswupperL.stub_addr()),
            ("iswxdigit_l".to_owned(), TrapId::IswxdigitL.stub_addr()),
            ("towlower_l".to_owned(), TrapId::TowlowerL.stub_addr()),
            ("towupper_l".to_owned(), TrapId::TowupperL.stub_addr()),
            ("bsearch".to_owned(), TrapId::Bsearch.stub_addr()),
            // Wave 14: remaining AndroidNDK
            (
                "AHardwareBuffer_acquire".to_owned(),
                TrapId::AHardwareBufferAcquire.stub_addr(),
            ),
            (
                "AHardwareBuffer_release".to_owned(),
                TrapId::AHardwareBufferRelease.stub_addr(),
            ),
            // Wave 14: libEGL.so (17)
            (
                "eglChooseConfig".to_owned(),
                TrapId::EglChooseConfig.stub_addr(),
            ),
            (
                "eglCreateContext".to_owned(),
                TrapId::EglCreateContext.stub_addr(),
            ),
            (
                "eglCreatePbufferSurface".to_owned(),
                TrapId::EglCreatePbufferSurface.stub_addr(),
            ),
            (
                "eglCreateWindowSurface".to_owned(),
                TrapId::EglCreateWindowSurface.stub_addr(),
            ),
            (
                "eglDestroyContext".to_owned(),
                TrapId::EglDestroyContext.stub_addr(),
            ),
            (
                "eglDestroySurface".to_owned(),
                TrapId::EglDestroySurface.stub_addr(),
            ),
            (
                "eglGetConfigAttrib".to_owned(),
                TrapId::EglGetConfigAttrib.stub_addr(),
            ),
            (
                "eglGetCurrentContext".to_owned(),
                TrapId::EglGetCurrentContext.stub_addr(),
            ),
            (
                "eglGetDisplay".to_owned(),
                TrapId::EglGetDisplay.stub_addr(),
            ),
            ("eglGetError".to_owned(), TrapId::EglGetError.stub_addr()),
            (
                "eglGetProcAddress".to_owned(),
                TrapId::EglGetProcAddress.stub_addr(),
            ),
            (
                "eglInitialize".to_owned(),
                TrapId::EglInitialize.stub_addr(),
            ),
            (
                "eglMakeCurrent".to_owned(),
                TrapId::EglMakeCurrent.stub_addr(),
            ),
            (
                "eglQuerySurface".to_owned(),
                TrapId::EglQuerySurface.stub_addr(),
            ),
            (
                "eglSwapBuffers".to_owned(),
                TrapId::EglSwapBuffers.stub_addr(),
            ),
            (
                "eglSwapInterval".to_owned(),
                TrapId::EglSwapInterval.stub_addr(),
            ),
            ("eglTerminate".to_owned(), TrapId::EglTerminate.stub_addr()),
            // Wave 14: libGLESv2.so (74)
            (
                "glActiveTexture".to_owned(),
                TrapId::GlActiveTexture.stub_addr(),
            ),
            (
                "glAttachShader".to_owned(),
                TrapId::GlAttachShader.stub_addr(),
            ),
            (
                "glBindAttribLocation".to_owned(),
                TrapId::GlBindAttribLocation.stub_addr(),
            ),
            ("glBindBuffer".to_owned(), TrapId::GlBindBuffer.stub_addr()),
            (
                "glBindFramebuffer".to_owned(),
                TrapId::GlBindFramebuffer.stub_addr(),
            ),
            (
                "glBindRenderbuffer".to_owned(),
                TrapId::GlBindRenderbuffer.stub_addr(),
            ),
            (
                "glBindTexture".to_owned(),
                TrapId::GlBindTexture.stub_addr(),
            ),
            ("glBlendFunc".to_owned(), TrapId::GlBlendFunc.stub_addr()),
            (
                "glBlendFuncSeparate".to_owned(),
                TrapId::GlBlendFuncSeparate.stub_addr(),
            ),
            ("glBufferData".to_owned(), TrapId::GlBufferData.stub_addr()),
            (
                "glBufferSubData".to_owned(),
                TrapId::GlBufferSubData.stub_addr(),
            ),
            (
                "glCheckFramebufferStatus".to_owned(),
                TrapId::GlCheckFramebufferStatus.stub_addr(),
            ),
            ("glClear".to_owned(), TrapId::GlClear.stub_addr()),
            ("glClearColor".to_owned(), TrapId::GlClearColor.stub_addr()),
            (
                "glClearDepthf".to_owned(),
                TrapId::GlClearDepthf.stub_addr(),
            ),
            (
                "glClearStencil".to_owned(),
                TrapId::GlClearStencil.stub_addr(),
            ),
            ("glColorMask".to_owned(), TrapId::GlColorMask.stub_addr()),
            (
                "glCompileShader".to_owned(),
                TrapId::GlCompileShader.stub_addr(),
            ),
            (
                "glCompressedTexImage2D".to_owned(),
                TrapId::GlCompressedTexImage2D.stub_addr(),
            ),
            (
                "glCompressedTexSubImage2D".to_owned(),
                TrapId::GlCompressedTexSubImage2D.stub_addr(),
            ),
            (
                "glCopyTexSubImage2D".to_owned(),
                TrapId::GlCopyTexSubImage2D.stub_addr(),
            ),
            (
                "glCreateProgram".to_owned(),
                TrapId::GlCreateProgram.stub_addr(),
            ),
            (
                "glCreateShader".to_owned(),
                TrapId::GlCreateShader.stub_addr(),
            ),
            ("glCullFace".to_owned(), TrapId::GlCullFace.stub_addr()),
            (
                "glDeleteBuffers".to_owned(),
                TrapId::GlDeleteBuffers.stub_addr(),
            ),
            (
                "glDeleteFramebuffers".to_owned(),
                TrapId::GlDeleteFramebuffers.stub_addr(),
            ),
            (
                "glDeleteProgram".to_owned(),
                TrapId::GlDeleteProgram.stub_addr(),
            ),
            (
                "glDeleteRenderbuffers".to_owned(),
                TrapId::GlDeleteRenderbuffers.stub_addr(),
            ),
            (
                "glDeleteShader".to_owned(),
                TrapId::GlDeleteShader.stub_addr(),
            ),
            (
                "glDeleteTextures".to_owned(),
                TrapId::GlDeleteTextures.stub_addr(),
            ),
            ("glDepthFunc".to_owned(), TrapId::GlDepthFunc.stub_addr()),
            ("glDepthMask".to_owned(), TrapId::GlDepthMask.stub_addr()),
            ("glDisable".to_owned(), TrapId::GlDisable.stub_addr()),
            (
                "glDisableVertexAttribArray".to_owned(),
                TrapId::GlDisableVertexAttribArray.stub_addr(),
            ),
            ("glDrawArrays".to_owned(), TrapId::GlDrawArrays.stub_addr()),
            (
                "glDrawElements".to_owned(),
                TrapId::GlDrawElements.stub_addr(),
            ),
            ("glEnable".to_owned(), TrapId::GlEnable.stub_addr()),
            (
                "glEnableVertexAttribArray".to_owned(),
                TrapId::GlEnableVertexAttribArray.stub_addr(),
            ),
            (
                "glFramebufferRenderbuffer".to_owned(),
                TrapId::GlFramebufferRenderbuffer.stub_addr(),
            ),
            (
                "glFramebufferTexture2D".to_owned(),
                TrapId::GlFramebufferTexture2D.stub_addr(),
            ),
            ("glGenBuffers".to_owned(), TrapId::GlGenBuffers.stub_addr()),
            (
                "glGenerateMipmap".to_owned(),
                TrapId::GlGenerateMipmap.stub_addr(),
            ),
            (
                "glGenFramebuffers".to_owned(),
                TrapId::GlGenFramebuffers.stub_addr(),
            ),
            (
                "glGenRenderbuffers".to_owned(),
                TrapId::GlGenRenderbuffers.stub_addr(),
            ),
            (
                "glGenTextures".to_owned(),
                TrapId::GlGenTextures.stub_addr(),
            ),
            (
                "glGetActiveUniform".to_owned(),
                TrapId::GlGetActiveUniform.stub_addr(),
            ),
            ("glGetError".to_owned(), TrapId::GlGetError.stub_addr()),
            (
                "glGetIntegerv".to_owned(),
                TrapId::GlGetIntegerv.stub_addr(),
            ),
            (
                "glGetProgramInfoLog".to_owned(),
                TrapId::GlGetProgramInfoLog.stub_addr(),
            ),
            (
                "glGetProgramiv".to_owned(),
                TrapId::GlGetProgramiv.stub_addr(),
            ),
            (
                "glGetShaderInfoLog".to_owned(),
                TrapId::GlGetShaderInfoLog.stub_addr(),
            ),
            (
                "glGetShaderiv".to_owned(),
                TrapId::GlGetShaderiv.stub_addr(),
            ),
            ("glGetString".to_owned(), TrapId::GlGetString.stub_addr()),
            (
                "glGetUniformLocation".to_owned(),
                TrapId::GlGetUniformLocation.stub_addr(),
            ),
            (
                "glLinkProgram".to_owned(),
                TrapId::GlLinkProgram.stub_addr(),
            ),
            (
                "glPixelStorei".to_owned(),
                TrapId::GlPixelStorei.stub_addr(),
            ),
            (
                "glPolygonOffset".to_owned(),
                TrapId::GlPolygonOffset.stub_addr(),
            ),
            ("glReadPixels".to_owned(), TrapId::GlReadPixels.stub_addr()),
            (
                "glReleaseShaderCompiler".to_owned(),
                TrapId::GlReleaseShaderCompiler.stub_addr(),
            ),
            (
                "glRenderbufferStorage".to_owned(),
                TrapId::GlRenderbufferStorage.stub_addr(),
            ),
            ("glScissor".to_owned(), TrapId::GlScissor.stub_addr()),
            (
                "glShaderSource".to_owned(),
                TrapId::GlShaderSource.stub_addr(),
            ),
            (
                "glStencilFunc".to_owned(),
                TrapId::GlStencilFunc.stub_addr(),
            ),
            (
                "glStencilMask".to_owned(),
                TrapId::GlStencilMask.stub_addr(),
            ),
            ("glStencilOp".to_owned(), TrapId::GlStencilOp.stub_addr()),
            ("glTexImage2D".to_owned(), TrapId::GlTexImage2D.stub_addr()),
            (
                "glTexParameterf".to_owned(),
                TrapId::GlTexParameterf.stub_addr(),
            ),
            (
                "glTexParameterfv".to_owned(),
                TrapId::GlTexParameterfv.stub_addr(),
            ),
            (
                "glTexParameteri".to_owned(),
                TrapId::GlTexParameteri.stub_addr(),
            ),
            (
                "glTexSubImage2D".to_owned(),
                TrapId::GlTexSubImage2D.stub_addr(),
            ),
            ("glUniform1i".to_owned(), TrapId::GlUniform1i.stub_addr()),
            ("glUseProgram".to_owned(), TrapId::GlUseProgram.stub_addr()),
            (
                "glVertexAttribPointer".to_owned(),
                TrapId::GlVertexAttribPointer.stub_addr(),
            ),
            ("glViewport".to_owned(), TrapId::GlViewport.stub_addr()),
            // Wave 15: remaining compiler/bionic_chk (11/11 -> 0 left!)
            ("__fread_chk".to_owned(), TrapId::FreadChk.stub_addr()),
            ("__fwrite_chk".to_owned(), TrapId::FwriteChk.stub_addr()),
            (
                "__vsnprintf_chk".to_owned(),
                TrapId::VsnprintfChk.stub_addr(),
            ),
            ("__vsprintf_chk".to_owned(), TrapId::VsprintfChk.stub_addr()),
            ("__readlink_chk".to_owned(), TrapId::ReadlinkChk.stub_addr()),
            ("__sendto_chk".to_owned(), TrapId::SendtoChk.stub_addr()),
            ("__cmsg_nxthdr".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("__start_ls_rbx_dyninit1".to_owned(), EMPTY_DYNINIT_ADDR),
            ("__stop_ls_rbx_dyninit1".to_owned(), EMPTY_DYNINIT_ADDR),
            ("__start_ls_rbx_dyninit4".to_owned(), EMPTY_DYNINIT_ADDR),
            ("__stop_ls_rbx_dyninit4".to_owned(), EMPTY_DYNINIT_ADDR),
            // Wave 15: MediaNDK (34/34 -> 0 left! Honest fail-closed unsupported)
            ("AMEDIAFORMAT_KEY_BIT_RATE".to_owned(), MEDIA_KEY_BASE),
            (
                "AMEDIAFORMAT_KEY_CHANNEL_COUNT".to_owned(),
                MEDIA_KEY_BASE + 16,
            ),
            (
                "AMEDIAFORMAT_KEY_COLOR_FORMAT".to_owned(),
                MEDIA_KEY_BASE + 32,
            ),
            (
                "AMEDIAFORMAT_KEY_FRAME_RATE".to_owned(),
                MEDIA_KEY_BASE + 48,
            ),
            ("AMEDIAFORMAT_KEY_HEIGHT".to_owned(), MEDIA_KEY_BASE + 64),
            (
                "AMEDIAFORMAT_KEY_I_FRAME_INTERVAL".to_owned(),
                MEDIA_KEY_BASE + 80,
            ),
            ("AMEDIAFORMAT_KEY_MIME".to_owned(), MEDIA_KEY_BASE + 112),
            (
                "AMEDIAFORMAT_KEY_SAMPLE_RATE".to_owned(),
                MEDIA_KEY_BASE + 128,
            ),
            ("AMEDIAFORMAT_KEY_STRIDE".to_owned(), MEDIA_KEY_BASE + 144),
            ("AMEDIAFORMAT_KEY_WIDTH".to_owned(), MEDIA_KEY_BASE + 160),
            (
                "AMediaCodec_createCodecByName".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_createDecoderByType".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_createEncoderByType".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_configure".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_delete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_dequeueInputBuffer".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "AMediaCodec_dequeueOutputBuffer".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "AMediaCodec_flush".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_getInputBuffer".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_getOutputBuffer".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_getOutputFormat".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_queueInputBuffer".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_releaseOutputBuffer".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_start".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_stop".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaFormat_new".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_delete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_getBuffer".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_getInt32".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_setBuffer".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_setFloat".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_setInt32".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_setString".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaFormat_toString".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // Wave 15: AImage / AImageReader (7/7 -> 0 left! Honest fail-closed unsupported)
            (
                "AImageReader_newWithUsage".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImageReader_acquireNextImage".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImageReader_getWindow".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImageReader_delete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            ("AImage_delete".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "AImage_getHardwareBuffer".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImage_getTimestamp".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            // Wave 15: libc data globals + sandboxed OS/net/locale/stdio stubs
            ("daylight".to_owned(), DAYLIGHT_ADDR),
            ("timezone".to_owned(), TIMEZONE_ADDR),
            ("tzname".to_owned(), TZNAME_ARRAY_ADDR),
            ("in6addr_any".to_owned(), IN6ADDR_ANY_ADDR),
            ("in6addr_loopback".to_owned(), IN6ADDR_LOOPBACK_ADDR),
            ("optarg".to_owned(), OPTARG_ADDR),
            ("optind".to_owned(), OPTIND_ADDR),
            // Sandboxed host-net / subprocess / terminal / dir stubs (strict ENOSYS)
            ("socket".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("bind".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("listen".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("accept".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("accept4".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("connect".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("sendto".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("recvfrom".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("sendmsg".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("recvmsg".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("sendmmsg".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("recvmmsg".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            (
                "getsockopt".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "setsockopt".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "getsockname".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "getpeername".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            ("shutdown".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("fork".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("execv".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("execve".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("waitpid".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("ptrace".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("system".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("ioctl".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("tcgetattr".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("tcsetattr".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("mremap".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            (
                "timerfd_create".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "timerfd_settime".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "posix_fallocate".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            ("statvfs".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("sysinfo".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("mkdir".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("rmdir".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("opendir".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("readdir".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("closedir".to_owned(), TrapId::Closedir.stub_addr()),
            ("readlink".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("realpath".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("fchmod".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("fchown".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("utime".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("utimes".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("inet_ntop".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("inet_pton".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("select".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            (
                "getaddrinfo".to_owned(),
                TrapId::GetaddrinfoFail.stub_addr(),
            ),
            ("freeaddrinfo".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "getnameinfo".to_owned(),
                TrapId::GetaddrinfoFail.stub_addr(),
            ),
            ("gethostbyname".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("gai_strerror".to_owned(), TrapId::GaiStrerror.stub_addr()),
            ("gethostname".to_owned(), TrapId::Gethostname.stub_addr()),
            ("if_indextoname".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("if_nametoindex".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("openlog".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("syslog".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("closelog".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("setvbuf".to_owned(), TrapId::Setvbuf.stub_addr()),
            ("ungetc".to_owned(), TrapId::ReturnNeg1.stub_addr()),
            ("ungetwc".to_owned(), TrapId::ReturnNeg1.stub_addr()),
            ("printf".to_owned(), TrapId::PrintfStub.stub_addr()),
            ("fprintf".to_owned(), TrapId::FprintfStub.stub_addr()),
            ("vfprintf".to_owned(), TrapId::VfprintfStub.stub_addr()),
            ("vsnprintf".to_owned(), TrapId::VsnprintfPlain.stub_addr()),
            ("sscanf".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("vsscanf".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("fscanf".to_owned(), TrapId::ReturnNeg1.stub_addr()),
            ("vasprintf".to_owned(), TrapId::ReturnNeg1.stub_addr()),
            ("newlocale".to_owned(), TrapId::LocaleToken.stub_addr()),
            ("uselocale".to_owned(), TrapId::LocaleToken.stub_addr()),
            ("freelocale".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("localeconv".to_owned(), TrapId::Localeconv.stub_addr()),
            ("strcoll_l".to_owned(), TrapId::StrcollL.stub_addr()),
            ("strxfrm_l".to_owned(), TrapId::StrxfrmL.stub_addr()),
            ("wcscoll_l".to_owned(), TrapId::WcscollL.stub_addr()),
            ("wcsxfrm_l".to_owned(), TrapId::WcsxfrmL.stub_addr()),
            ("strtoll_l".to_owned(), TrapId::Strtoll.stub_addr()),
            ("strtoull_l".to_owned(), TrapId::Strtoull.stub_addr()),
            ("strtold_l".to_owned(), TrapId::Strtod.stub_addr()),
            ("sched_getparam".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "sched_getscheduler".to_owned(),
                TrapId::SchedGetscheduler.stub_addr(),
            ),
            (
                "sched_setscheduler".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // Wave 16: final 16 libroblox.so UNDEF_SYMS -> 585 / 585 (100.0%!)
            ("erff".to_owned(), TrapId::LibmErff.stub_addr()),
            ("erfcf".to_owned(), TrapId::LibmErfcf.stub_addr()),
            ("fputwc".to_owned(), TrapId::Fputwc.stub_addr()),
            ("getwc".to_owned(), TrapId::Getwc.stub_addr()),
            ("getopt_long".to_owned(), TrapId::GetoptLong.stub_addr()),
            ("setjmp".to_owned(), TrapId::Setjmp.stub_addr()),
            ("longjmp".to_owned(), TrapId::Longjmp.stub_addr()),
            ("mbrlen".to_owned(), TrapId::Mbrlen.stub_addr()),
            ("mbrtowc".to_owned(), TrapId::Mbrtowc.stub_addr()),
            ("mbsnrtowcs".to_owned(), TrapId::Mbsnrtowcs.stub_addr()),
            ("mbsrtowcs".to_owned(), TrapId::Mbsrtowcs.stub_addr()),
            ("mbtowc".to_owned(), TrapId::Mbtowc.stub_addr()),
            ("wcrtomb".to_owned(), TrapId::Wcrtomb.stub_addr()),
            ("wcsnrtombs".to_owned(), TrapId::Wcsnrtombs.stub_addr()),
            ("strftime".to_owned(), TrapId::Strftime.stub_addr()),
            ("strftime_l".to_owned(), TrapId::Strftime.stub_addr()),
            // Wave 20: all 289 remaining libchrome.so imports -> 684 / 684 (100.0%!)
            ("__fe_dfl_env".to_owned(), FE_DFL_ENV_ADDR),
            ("AMEDIAFORMAT_KEY_PROFILE".to_owned(), MEDIA_KEY_BASE + 176),
            ("AMEDIAFORMAT_KEY_LEVEL".to_owned(), MEDIA_KEY_BASE + 200),
            ("AMEDIAFORMAT_KEY_LATENCY".to_owned(), MEDIA_KEY_BASE + 224),
            ("AMEDIAFORMAT_KEY_PRIORITY".to_owned(), MEDIA_KEY_BASE + 248),
            (
                "AMEDIAFORMAT_KEY_BITRATE_MODE".to_owned(),
                MEDIA_KEY_BASE + 272,
            ),
            (
                "AMEDIAFORMAT_KEY_TEMPORAL_LAYERING".to_owned(),
                MEDIA_KEY_BASE + 296,
            ),
            (
                "AMEDIAFORMAT_KEY_TEMPORAL_LAYER_ID".to_owned(),
                MEDIA_KEY_BASE + 320,
            ),
            (
                "AMEDIAFORMAT_KEY_SLICE_HEIGHT".to_owned(),
                MEDIA_KEY_BASE + 344,
            ),
            (
                "AMEDIAFORMAT_KEY_COLOR_STANDARD".to_owned(),
                MEDIA_KEY_BASE + 368,
            ),
            (
                "AMEDIAFORMAT_KEY_COLOR_TRANSFER".to_owned(),
                MEDIA_KEY_BASE + 392,
            ),
            (
                "AMEDIAFORMAT_KEY_COLOR_RANGE".to_owned(),
                MEDIA_KEY_BASE + 416,
            ),
            ("AMEDIAFORMAT_KEY_IS_ADTS".to_owned(), MEDIA_KEY_BASE + 440),
            (
                "AMEDIAFORMAT_KEY_MAX_INPUT_SIZE".to_owned(),
                MEDIA_KEY_BASE + 464,
            ),
            ("getgid".to_owned(), TrapId::Getuid.stub_addr()),
            ("getegid".to_owned(), TrapId::Getuid.stub_addr()),
            (
                "AIBinder_getCallingPid".to_owned(),
                TrapId::Getpid.stub_addr(),
            ),
            (
                "AParcel_writeBool".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAssetManager_openDir".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAssetDir_getNextFileName".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            ("AAssetDir_close".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "ASensorManager_getInstanceForPackage".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASensorManager_getDefaultSensor".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASensorManager_createEventQueue".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASensorManager_destroyEventQueue".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASensorEventQueue_enableSensor".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASensorEventQueue_disableSensor".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASensorEventQueue_setEventRate".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASensorEventQueue_getEvents".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASensor_getMinDelay".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "_ZTHN2v88internal12trap_handler16TrapHandlerGuard10is_active_E".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "_ZTHN2gl20gCurrentValidContextE".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "_ZTHN3egl14gCurrentThreadE".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            ("nanf".to_owned(), TrapId::LibmNanf.stub_addr()),
            ("expm1f".to_owned(), TrapId::LibmExpm1f.stub_addr()),
            ("log1p".to_owned(), TrapId::LibmLog1p.stub_addr()),
            ("log1pf".to_owned(), TrapId::LibmLog1pf.stub_addr()),
            ("acosh".to_owned(), TrapId::LibmAcosh.stub_addr()),
            ("acoshf".to_owned(), TrapId::LibmAcoshf.stub_addr()),
            ("asinh".to_owned(), TrapId::LibmAsinh.stub_addr()),
            ("asinhf".to_owned(), TrapId::LibmAsinhf.stub_addr()),
            ("atanh".to_owned(), TrapId::LibmAtanh.stub_addr()),
            ("atanhf".to_owned(), TrapId::LibmAtanhf.stub_addr()),
            ("erf".to_owned(), TrapId::LibmErf.stub_addr()),
            ("hypot".to_owned(), TrapId::LibmHypot.stub_addr()),
            ("remainder".to_owned(), TrapId::LibmRemainder.stub_addr()),
            ("ilogbf".to_owned(), TrapId::LibmIlogbf.stub_addr()),
            ("powl".to_owned(), TrapId::LibmPowl.stub_addr()),
            (
                "OPENSSL_memory_alloc".to_owned(),
                TrapId::Malloc.stub_addr(),
            ),
            ("OPENSSL_memory_free".to_owned(), TrapId::Free.stub_addr()),
            (
                "OPENSSL_memory_get_size".to_owned(),
                TrapId::OpensslMemoryGetSize.stub_addr(),
            ),
            (
                "android_get_device_api_level".to_owned(),
                TrapId::AndroidGetDeviceApiLevel.stub_addr(),
            ),
            (
                "android_fdsan_create_owner_tag".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "android_fdsan_exchange_owner_tag".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "android_fdsan_close_with_tag".to_owned(),
                TrapId::Close.stub_addr(),
            ),
            (
                "__system_property_find".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "__system_property_read_callback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "__android_log_vprint".to_owned(),
                TrapId::AndroidLogVprint.stub_addr(),
            ),
            ("strlcpy".to_owned(), TrapId::Strlcpy.stub_addr()),
            ("__memchr_chk".to_owned(), TrapId::MemchrChk.stub_addr()),
            ("__pread64_chk".to_owned(), TrapId::PreadChk.stub_addr()),
            ("__pwrite64_chk".to_owned(), TrapId::PwriteChk.stub_addr()),
            ("ftruncate64".to_owned(), TrapId::Ftruncate.stub_addr()),
            ("lseek64".to_owned(), TrapId::Lseek.stub_addr()),
            ("fdatasync".to_owned(), TrapId::Fsync.stub_addr()),
            ("openat".to_owned(), TrapId::Openat.stub_addr()),
            ("__openat_2".to_owned(), TrapId::Openat.stub_addr()),
            ("creat".to_owned(), TrapId::Creat.stub_addr()),
            ("ppoll".to_owned(), TrapId::Poll.stub_addr()),
            ("memfd_create".to_owned(), TrapId::MemfdCreate.stub_addr()),
            ("getrandom".to_owned(), TrapId::Getrandom.stub_addr()),
            ("getrusage".to_owned(), TrapId::Getrusage.stub_addr()),
            ("getrlimit".to_owned(), TrapId::Getrlimit.stub_addr()),
            ("setrlimit".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("arc4random".to_owned(), TrapId::Arc4random.stub_addr()),
            ("div".to_owned(), TrapId::Div.stub_addr()),
            ("towlower".to_owned(), TrapId::TowlowerL.stub_addr()),
            ("strtold".to_owned(), TrapId::Strtod.stub_addr()),
            ("timegm".to_owned(), TrapId::Mktime.stub_addr()),
            ("strptime".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("setlocale".to_owned(), TrapId::Setlocale.stub_addr()),
            ("getprogname".to_owned(), TrapId::Getprogname.stub_addr()),
            ("strsignal".to_owned(), TrapId::Strsignal.stub_addr()),
            ("putchar".to_owned(), TrapId::Putchar.stub_addr()),
            ("perror".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("rewind".to_owned(), TrapId::Rewind.stub_addr()),
            ("setbuf".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("tmpfile".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("funopen64".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("fesetenv".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("mallopt".to_owned(), TrapId::ReturnOne.stub_addr()),
            ("posix_madvise".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("mincore".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("sigaddset".to_owned(), TrapId::Sigaddset.stub_addr()),
            ("sigismember".to_owned(), TrapId::Sigismember.stub_addr()),
            ("pthread_gettid_np".to_owned(), TrapId::Gettid.stub_addr()),
            (
                "pthread_attr_getstacksize".to_owned(),
                TrapId::PthreadAttrGetstacksize.stub_addr(),
            ),
            (
                "pthread_mutexattr_setprotocol".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "pthread_kill".to_owned(),
                TrapId::ReturnEnosysPos.stub_addr(),
            ),
            (
                "sched_getaffinity".to_owned(),
                TrapId::SchedGetaffinity.stub_addr(),
            ),
            (
                "sched_setaffinity".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "__sched_cpucount".to_owned(),
                TrapId::SchedCpucount.stub_addr(),
            ),
            ("isatty".to_owned(), TrapId::Isatty.stub_addr()),
            ("fnmatch".to_owned(), TrapId::Fnmatch.stub_addr()),
            ("flock".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("chmod".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            (
                "inotify_init".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "inotify_add_watch".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "inotify_rm_watch".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            ("mkstemp".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("mkdtemp".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("setsid".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("chdir".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("kill".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("getpwuid".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("getgrgid".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "cfsetispeed".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "cfsetospeed".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            ("tcflush".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("tcdrain".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            (
                "cfgetispeed".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "cfgetospeed".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "process_vm_readv".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            ("fdopendir".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("dirfd".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("fstatat".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("unlinkat".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("futimes".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("statfs".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("symlink".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            ("pathconf".to_owned(), TrapId::ReturnNeg1.stub_addr()),
            ("sendfile".to_owned(), TrapId::ReturnEnosysNeg1.stub_addr()),
            (
                "getifaddrs".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            ("freeifaddrs".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "posix_spawn".to_owned(),
                TrapId::ReturnEnosysPos.stub_addr(),
            ),
            (
                "posix_spawnp".to_owned(),
                TrapId::ReturnEnosysPos.stub_addr(),
            ),
            (
                "android_res_nquery".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "android_res_nresult".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "ZSTD_trace_compress_begin".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ZSTD_trace_compress_end".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ZSTD_trace_decompress_begin".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ZSTD_trace_decompress_end".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // AAudio (30)
            (
                "AAudio_createStreamBuilder".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_openStream".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_delete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setChannelCount".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setChannelMask".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setDirection".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setSampleRate".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setFormat".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setUsage".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setPerformanceMode".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setFramesPerDataCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setDeviceId".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setInputPreset".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setDataCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStreamBuilder_setErrorCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_close".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_requestStart".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStream_requestStop".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStream_waitForStateChange".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStream_setBufferSizeInFrames".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStream_getTimestamp".to_owned(),
                TrapId::ReturnAAudioUnavailable.stub_addr(),
            ),
            (
                "AAudioStream_getFormat".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getChannelCount".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getDeviceId".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getFramesPerBurst".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getBufferSizeInFrames".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getFramesPerDataCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getXRunCount".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getFramesWritten".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AAudioStream_getFramesRead".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // libbinder_ndk (AIBinder / AParcel / AStatus / ANativeService)
            ("AStatus_newOk".to_owned(), TrapId::AStatusNewOk.stub_addr()),
            (
                "AStatus_fromStatus".to_owned(),
                TrapId::AStatusFromStatus.stub_addr(),
            ),
            ("AStatus_isOk".to_owned(), TrapId::AStatusIsOk.stub_addr()),
            ("AStatus_delete".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "AIBinder_Class_define".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_Class_setOnDump".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_Class_setTransactionCodeToFunctionNameMap".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            ("AIBinder_new".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "AIBinder_associateClass".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_getUserData".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_isRemote".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_incStrong".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_decStrong".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_Weak_new".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_Weak_delete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_Weak_promote".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AIBinder_prepareTransaction".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AIBinder_transact".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AIBinder_dump".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            ("AParcel_delete".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "AParcel_getDataPosition".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AParcel_setDataPosition".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readInt32".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readInt64".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readBool".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readString".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readStringArray".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readParcelableArray".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readStrongBinder".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readStatusHeader".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_readParcelFileDescriptor".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_writeInt32".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_writeInt64".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_writeString".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_writeStatusHeader".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AParcel_writeParcelFileDescriptor".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "ANativeService_setOnBindCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ANativeService_setOnUnbindCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ANativeService_setOnRebindCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ANativeService_setOnDestroyCallback".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // ASurfaceControl / ASurfaceTransaction / ANativeWindow
            (
                "ANativeWindow_toSurface".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceControl_create".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceControl_createFromWindow".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceControl_release".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_create".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_delete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_apply".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_reparent".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setOnComplete".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setOnCommit".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setBuffer".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setVisibility".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setZOrder".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setDamageRegion".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setDesiredPresentTime".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setBufferTransparency".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setBufferAlpha".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setCrop".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setPosition".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setScale".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setBufferTransform".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setBufferDataSpace".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setGeometry".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setFrameRateWithChangeStrategy".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransaction_setFrameRate".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransactionStats_getASurfaceControls".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASurfaceTransactionStats_getPreviousReleaseFenceFd".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASurfaceTransactionStats_releaseASurfaceControls".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // AInputEvent / AMotionEvent
            (
                "AInputEvent_getType".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AInputEvent_getSource".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AInputEvent_release".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getAction".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getEventTime".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getDownTime".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getHistorySize".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getHistoricalEventTime".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getX".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getY".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getRawX".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getRawY".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getPointerCount".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getPointerId".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getTouchMajor".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getTouchMinor".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getPressure".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getOrientation".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getAxisValue".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getToolType".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getClassification".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getButtonState".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getMetaState".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getHistoricalTouchMajor".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getHistoricalX".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMotionEvent_getHistoricalY".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            // AHardwareBuffer / ASharedMemory / AndroidBitmap / ASystemFont / MediaNDK extras
            (
                "AHardwareBuffer_allocate".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AHardwareBuffer_fromHardwareBuffer".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AHardwareBuffer_describe".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AHardwareBuffer_lock".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AHardwareBuffer_lockPlanes".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AHardwareBuffer_unlock".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AHardwareBuffer_sendHandleToUnixSocket".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "AHardwareBuffer_recvHandleFromUnixSocket".to_owned(),
                TrapId::ReturnNegEnosys.stub_addr(),
            ),
            (
                "ASharedMemory_dupFromJava".to_owned(),
                TrapId::ReturnEnosysNeg1.stub_addr(),
            ),
            (
                "ASharedMemory_getSize".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AndroidBitmap_getInfo".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "AndroidBitmap_lockPixels".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "AndroidBitmap_unlockPixels".to_owned(),
                TrapId::ReturnNeg1.stub_addr(),
            ),
            (
                "ASystemFontIterator_open".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASystemFontIterator_next".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ASystemFontIterator_close".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            ("AFont_close".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "AFont_getFontFilePath".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            ("AFont_getWeight".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("AFont_isItalic".to_owned(), TrapId::ReturnZero.stub_addr()),
            ("AFont_getLocale".to_owned(), TrapId::ReturnZero.stub_addr()),
            (
                "AFont_getCollectionIndex".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AFont_getAxisCount".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AFont_getAxisTag".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AFont_getAxisValue".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_setAsyncNotifyCallback".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodecStore_getCodecInfo".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodecInfo_getEncoderCapabilities".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "ACodecEncoderCapabilities_getSupportedLayeringSchemas".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_getName".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_releaseName".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_setParameters".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AMediaCodec_getBufferFormat".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AMediaCodec_getInputFormat".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AImageReader_setImageListener".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImageReader_acquireNextImageAsync".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImageReader_acquireLatestImageAsync".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImage_deleteAsync".to_owned(),
                TrapId::ReturnZero.stub_addr(),
            ),
            (
                "AImage_getCropRect".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImage_getWidth".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
            (
                "AImage_getHeight".to_owned(),
                TrapId::ReturnMediaUnsupported.stub_addr(),
            ),
        ])
    }

    /// Link ordered DSOs against Bionic trap stubs and initialize the runtime bridge.
    pub fn link(dsos: &[(&str, &[u8])]) -> Result<Self, BridgeError> {
        let imports = Self::bionic_imports();
        let linked = elf_dynlink::link_dsos(dsos, &imports)?;
        Self::from_linked(linked)
    }

    /// Link owned DSOs with AAPCS64 S0..S3 arguments for `glClearColor` only.
    ///
    /// The caller explicitly selects this convention for the whole guest. All
    /// other modeled trap signatures stay unchanged. `link` and `from_linked`
    /// retain the legacy GPR bit convention and APK entry points do not opt in.
    pub fn link_with_aapcs64_gl_clear_color(dsos: &[(&str, &[u8])]) -> Result<Self, BridgeError> {
        let mut bridge = Self::link(dsos)?;
        bridge.gles_float_abi = GlesFloatAbi::ClearColor;
        Ok(bridge)
    }

    /// Link owned DSOs with AAPCS64 float arguments for `glClearColor` and
    /// `glTexParameterf` only. The latter supports the existing modeled 2D
    /// texture LOD pnames; the two integer arguments still come from W0/W1.
    pub fn link_with_aapcs64_gl_clear_color_and_tex_parameter_f(
        dsos: &[(&str, &[u8])],
    ) -> Result<Self, BridgeError> {
        let mut bridge = Self::link(dsos)?;
        bridge.gles_float_abi = GlesFloatAbi::ClearColorAndTexParameterF;
        Ok(bridge)
    }

    /// Link an owned DSO with AAPCS64 S0 input and S0 result for `sinf` only.
    ///
    /// All other traps keep the legacy ABI. The default link path, other
    /// opt-ins and APK entry points do not select this convention.
    pub fn link_with_aapcs64_sinf(dsos: &[(&str, &[u8])]) -> Result<Self, BridgeError> {
        let mut bridge = Self::link(dsos)?;
        bridge.sinf_aapcs64 = true;
        Ok(bridge)
    }

    /// Link owned DSOs with the ordinary AAPCS64 `fmodf` S0/S1 arguments
    /// and S0 return, only for the already modeled `fmodf` import.
    /// The default link path and the other exact ABI opt-ins stay unchanged.
    pub fn link_with_aapcs64_fmodf(dsos: &[(&str, &[u8])]) -> Result<Self, BridgeError> {
        let mut bridge = Self::link(dsos)?;
        bridge.fmodf_aapcs64 = true;
        Ok(bridge)
    }

    /// Link owned DSOs with the three existing exact AAPCS64 conventions
    /// for `sinf`, `fmodf`, and `glClearColor` together.
    ///
    /// This does not change any other trap signatures or import visibility;
    /// the default, individual opt-ins, and APK paths are unchanged.
    pub fn link_with_aapcs64_sinf_fmodf_and_gl_clear_color(
        dsos: &[(&str, &[u8])],
    ) -> Result<Self, BridgeError> {
        let mut bridge = Self::link(dsos)?;
        bridge.sinf_aapcs64 = true;
        bridge.fmodf_aapcs64 = true;
        bridge.gles_float_abi = GlesFloatAbi::ClearColor;
        Ok(bridge)
    }

    /// Link an owned DSO with the software glUniform1f PLT import only.
    /// Uses signed W0 for the location and S0 for the float. This does not
    /// expose the symbol to default link, runtime name lookup, or APK paths.
    pub fn link_with_aapcs64_gl_uniform_1f(dsos: &[(&str, &[u8])]) -> Result<Self, BridgeError> {
        let mut imports = Self::bionic_imports();
        imports.insert("glUniform1f".into(), TrapId::GlUniform1f.stub_addr());
        Self::from_linked_with_owned_uniform_1f(elf_dynlink::link_dsos(dsos, &imports)?, true)
    }

    /// Construct a bridge from an already-linked `LinkedImage`.
    pub fn from_linked(image: LinkedImage) -> Result<Self, BridgeError> {
        Self::from_linked_with_owned_uniform_1f(image, false)
    }

    fn from_linked_with_owned_uniform_1f(
        mut image: LinkedImage,
        uniform_1f_aapcs64: bool,
    ) -> Result<Self, BridgeError> {
        // 1. Map TRAP_PAGE (Perms::EXECUTE) with [BRK #trap_id; RET] stubs.
        let mut trap_code = vec![0u8; TRAP_PAGE_LEN];
        for id in TrapId::ALL {
            if id == TrapId::GlUniform1f && !uniform_1f_aapcs64 {
                continue;
            }
            let off = id.slot_index() * 8;
            trap_code[off..off + 4].copy_from_slice(&encode_brk(id as u16).to_le_bytes());
            trap_code[off + 4..off + 8].copy_from_slice(&RET_X30.to_le_bytes());
        }
        image
            .memory
            .map(TRAP_BASE, TRAP_PAGE_LEN, Perms::EXECUTE, &trap_code)?;

        // 2. Map JNINativeInterface table, JNIEnv struct, JNIInvokeInterface table, JavaVM struct (Perms::READ), and runtime state page (RW).
        let unimpl = TrapId::JniUnimplemented.stub_addr();
        let mut table = Vec::with_capacity(JNI_TABLE_SLOTS * 8);
        for slot in 0..JNI_TABLE_SLOTS {
            let target = match slot {
                JNI_SLOT_GET_VERSION => TrapId::JniGetVersion.stub_addr(),
                JNI_SLOT_FIND_CLASS => TrapId::JniFindClass.stub_addr(),
                10 => TrapId::JniGetSuperclass.stub_addr(),
                11 => TrapId::JniIsAssignableFrom.stub_addr(),
                JNI_SLOT_THROW => TrapId::JniThrow.stub_addr(),
                JNI_SLOT_THROW_NEW => TrapId::JniThrowNew.stub_addr(),
                JNI_SLOT_EXCEPTION_OCCURRED => TrapId::JniExceptionOccurred.stub_addr(),
                JNI_SLOT_EXCEPTION_DESCRIBE => TrapId::JniExceptionDescribe.stub_addr(),
                JNI_SLOT_EXCEPTION_CLEAR => TrapId::JniExceptionClear.stub_addr(),
                JNI_SLOT_PUSH_LOCAL_FRAME => TrapId::JniPushLocalFrame.stub_addr(),
                JNI_SLOT_POP_LOCAL_FRAME => TrapId::JniPopLocalFrame.stub_addr(),
                JNI_SLOT_NEW_GLOBAL_REF | 226 => TrapId::JniNewGlobalRef.stub_addr(),
                JNI_SLOT_DELETE_GLOBAL_REF | 227 => TrapId::JniDeleteGlobalRef.stub_addr(),
                JNI_SLOT_DELETE_LOCAL_REF => TrapId::JniDeleteLocalRef.stub_addr(),
                JNI_SLOT_IS_SAME_OBJECT => TrapId::JniIsSameObject.stub_addr(),
                JNI_SLOT_NEW_LOCAL_REF => TrapId::JniNewLocalRef.stub_addr(),
                JNI_SLOT_ENSURE_LOCAL_CAPACITY => TrapId::JniEnsureLocalCapacity.stub_addr(),
                27 => TrapId::JniAllocObject.stub_addr(),
                28 => TrapId::JniNewObject.stub_addr(),
                29 => TrapId::JniNewObjectV.stub_addr(),
                30 => TrapId::JniNewObjectA.stub_addr(),
                JNI_SLOT_GET_OBJECT_CLASS => TrapId::JniGetObjectClass.stub_addr(),
                32 => TrapId::JniIsInstanceOf.stub_addr(),
                JNI_SLOT_GET_METHOD_ID => TrapId::JniGetMethodId.stub_addr(),
                34..=60 => match (slot - 34) % 3 {
                    0 => TrapId::JniCallIntMethod.stub_addr(),
                    1 => TrapId::JniCallMethodV.stub_addr(),
                    _ => TrapId::JniCallMethodA.stub_addr(),
                },
                61 => TrapId::JniCallVoidMethod.stub_addr(),
                62 => TrapId::JniCallMethodV.stub_addr(),
                63 => TrapId::JniCallMethodA.stub_addr(),
                64..=93 => match (slot - 64) % 3 {
                    0 => TrapId::JniCallNonvirtualMethod.stub_addr(),
                    1 => TrapId::JniCallNonvirtualMethodV.stub_addr(),
                    _ => TrapId::JniCallNonvirtualMethodA.stub_addr(),
                },
                JNI_SLOT_GET_FIELD_ID => TrapId::JniGetFieldId.stub_addr(),
                JNI_SLOT_GET_OBJECT_FIELD
                | JNI_SLOT_GET_BOOLEAN_FIELD
                | JNI_SLOT_GET_BYTE_FIELD
                | JNI_SLOT_GET_CHAR_FIELD
                | JNI_SLOT_GET_SHORT_FIELD
                | JNI_SLOT_GET_INT_FIELD
                | JNI_SLOT_GET_LONG_FIELD => TrapId::JniGetField.stub_addr(),
                JNI_SLOT_GET_FLOAT_FIELD => TrapId::JniGetFloatField.stub_addr(),
                JNI_SLOT_GET_DOUBLE_FIELD => TrapId::JniGetDoubleField.stub_addr(),
                JNI_SLOT_SET_OBJECT_FIELD
                | JNI_SLOT_SET_BOOLEAN_FIELD
                | JNI_SLOT_SET_BYTE_FIELD
                | JNI_SLOT_SET_CHAR_FIELD
                | JNI_SLOT_SET_SHORT_FIELD
                | JNI_SLOT_SET_INT_FIELD
                | JNI_SLOT_SET_LONG_FIELD => TrapId::JniSetField.stub_addr(),
                JNI_SLOT_SET_FLOAT_FIELD => TrapId::JniSetFloatField.stub_addr(),
                JNI_SLOT_SET_DOUBLE_FIELD => TrapId::JniSetDoubleField.stub_addr(),
                JNI_SLOT_GET_STATIC_METHOD_ID => TrapId::JniGetStaticMethodId.stub_addr(),
                114..=140 => match (slot - 114) % 3 {
                    0 => TrapId::JniCallStaticIntMethod.stub_addr(),
                    1 => TrapId::JniCallStaticMethodV.stub_addr(),
                    _ => TrapId::JniCallStaticMethodA.stub_addr(),
                },
                141 => TrapId::JniCallStaticVoidMethod.stub_addr(),
                142 => TrapId::JniCallStaticMethodV.stub_addr(),
                143 => TrapId::JniCallStaticMethodA.stub_addr(),
                JNI_SLOT_GET_STATIC_FIELD_ID => TrapId::JniGetStaticFieldId.stub_addr(),
                JNI_SLOT_GET_STATIC_OBJECT_FIELD
                | JNI_SLOT_GET_STATIC_BOOLEAN_FIELD
                | JNI_SLOT_GET_STATIC_BYTE_FIELD
                | JNI_SLOT_GET_STATIC_CHAR_FIELD
                | JNI_SLOT_GET_STATIC_SHORT_FIELD
                | JNI_SLOT_GET_STATIC_INT_FIELD
                | JNI_SLOT_GET_STATIC_LONG_FIELD => TrapId::JniGetStaticField.stub_addr(),
                JNI_SLOT_GET_STATIC_FLOAT_FIELD => TrapId::JniGetStaticFloatField.stub_addr(),
                JNI_SLOT_GET_STATIC_DOUBLE_FIELD => TrapId::JniGetStaticDoubleField.stub_addr(),
                JNI_SLOT_SET_STATIC_OBJECT_FIELD
                | JNI_SLOT_SET_STATIC_BOOLEAN_FIELD
                | JNI_SLOT_SET_STATIC_BYTE_FIELD
                | JNI_SLOT_SET_STATIC_CHAR_FIELD
                | JNI_SLOT_SET_STATIC_SHORT_FIELD
                | JNI_SLOT_SET_STATIC_INT_FIELD
                | JNI_SLOT_SET_STATIC_LONG_FIELD => TrapId::JniSetStaticField.stub_addr(),
                JNI_SLOT_SET_STATIC_FLOAT_FIELD => TrapId::JniSetStaticFloatField.stub_addr(),
                JNI_SLOT_SET_STATIC_DOUBLE_FIELD => TrapId::JniSetStaticDoubleField.stub_addr(),
                JNI_SLOT_NEW_STRING => TrapId::JniNewString.stub_addr(),
                JNI_SLOT_GET_STRING_LENGTH => TrapId::JniGetStringLength.stub_addr(),
                JNI_SLOT_GET_STRING_CHARS | 224 => TrapId::JniGetStringChars.stub_addr(),
                JNI_SLOT_RELEASE_STRING_CHARS | 225 => TrapId::JniReleaseStringChars.stub_addr(),
                JNI_SLOT_NEW_STRING_UTF => TrapId::JniNewStringUtf.stub_addr(),
                JNI_SLOT_GET_STRING_UTF_LENGTH => TrapId::JniGetStringUtfLength.stub_addr(),
                JNI_SLOT_GET_STRING_UTF_CHARS => TrapId::JniGetStringUtfChars.stub_addr(),
                JNI_SLOT_RELEASE_STRING_UTF_CHARS => TrapId::JniReleaseStringUtfChars.stub_addr(),
                171 => TrapId::JniGetArrayLength.stub_addr(),
                172 => TrapId::JniNewObjectArray.stub_addr(),
                173 => TrapId::JniGetObjectArrayElement.stub_addr(),
                174 => TrapId::JniSetObjectArrayElement.stub_addr(),
                175 | 176 => TrapId::JniNewPrimArray1.stub_addr(),
                177 | 178 => TrapId::JniNewPrimArray2.stub_addr(),
                179 | 181 => TrapId::JniNewPrimArray4.stub_addr(),
                180 | 182 => TrapId::JniNewPrimArray8.stub_addr(),
                183..=190 | 222 => TrapId::JniGetPrimArrayElements.stub_addr(),
                191..=198 | 223 => TrapId::JniReleasePrimArrayElements.stub_addr(),
                199..=206 => TrapId::JniGetPrimArrayRegion.stub_addr(),
                207..=214 => TrapId::JniSetPrimArrayRegion.stub_addr(),
                JNI_SLOT_REGISTER_NATIVES => TrapId::JniRegisterNatives.stub_addr(),
                JNI_SLOT_UNREGISTER_NATIVES => TrapId::JniUnregisterNatives.stub_addr(),
                217 | 218 => TrapId::JniMonitorOp.stub_addr(),
                JNI_SLOT_GET_JAVA_VM => TrapId::JniGetJavaVm.stub_addr(),
                JNI_SLOT_GET_STRING_REGION => TrapId::JniGetStringRegion.stub_addr(),
                JNI_SLOT_GET_STRING_UTF_REGION => TrapId::JniGetStringUtfRegion.stub_addr(),
                JNI_SLOT_EXCEPTION_CHECK => TrapId::JniExceptionCheck.stub_addr(),
                229 => TrapId::JniNewDirectByteBuffer.stub_addr(),
                230 => TrapId::JniGetDirectBufferAddress.stub_addr(),
                231 => TrapId::JniGetDirectBufferCapacity.stub_addr(),
                JNI_SLOT_GET_OBJECT_REF_TYPE => TrapId::JniGetObjectRefType.stub_addr(),
                _ => unimpl,
            };
            table.extend_from_slice(&target.to_le_bytes());
        }
        image
            .memory
            .map(JNI_TABLE_ADDR, table.len(), Perms::READ, &table)?;
        image.memory.map(
            JNI_ENV_ADDR,
            8,
            Perms::READ_WRITE,
            &JNI_TABLE_ADDR.to_le_bytes(),
        )?;

        let jvm_unimpl = TrapId::JavaVmUnimplemented.stub_addr();
        let mut jvm_table = Vec::with_capacity(JAVA_VM_TABLE_SLOTS * 8);
        for slot in 0..JAVA_VM_TABLE_SLOTS {
            let target = match slot {
                0..=2 => 0,
                JAVA_VM_SLOT_DESTROY_JAVA_VM => TrapId::JavaVmDestroyJavaVm.stub_addr(),
                JAVA_VM_SLOT_ATTACH_CURRENT_THREAD => TrapId::JavaVmAttachCurrentThread.stub_addr(),
                JAVA_VM_SLOT_DETACH_CURRENT_THREAD => TrapId::JavaVmDetachCurrentThread.stub_addr(),
                JAVA_VM_SLOT_GET_ENV => TrapId::JavaVmGetEnv.stub_addr(),
                JAVA_VM_SLOT_ATTACH_CURRENT_THREAD_AS_DAEMON => {
                    TrapId::JavaVmAttachCurrentThreadAsDaemon.stub_addr()
                }
                _ => jvm_unimpl,
            };
            jvm_table.extend_from_slice(&target.to_le_bytes());
        }
        image
            .memory
            .map(JAVA_VM_TABLE_ADDR, jvm_table.len(), Perms::READ, &jvm_table)?;
        image.memory.map(
            JAVA_VM_ADDR,
            8,
            Perms::READ_WRITE,
            &JAVA_VM_TABLE_ADDR.to_le_bytes(),
        )?;
        image
            .memory
            .map(RUNTIME_DATA_ADDR, RUNTIME_DATA_LEN, Perms::READ_WRITE, &[])?;
        image.memory.write(AT_RANDOM_ADDR, &DEFAULT_AT_RANDOM)?;
        image
            .memory
            .write_u64(STACK_CHK_GUARD_ADDR, STACK_CHK_GUARD_CANARY)?;
        image.memory.write_u32(STDIO_SF_ADDR, 0)?;
        image.memory.write_u32(STDIO_SF_ADDR + 16, 1)?;
        image.memory.write_u32(STDIO_SF_ADDR + 32, 2)?;
        image
            .memory
            .write_u32(STDIO_SF_ADDR + BIONIC_LP64_SFILE_STRIDE, 1)?;
        image
            .memory
            .write_u32(STDIO_SF_ADDR + BIONIC_LP64_SFILE_STRIDE * 2, 2)?;
        image.memory.write_u64(STDIN_PTR_ADDR, STDIO_SF_ADDR)?;
        image
            .memory
            .write_u64(STDOUT_PTR_ADDR, STDIO_SF_ADDR + 16)?;
        image
            .memory
            .write_u64(STDERR_PTR_ADDR, STDIO_SF_ADDR + 32)?;

        let mut ndk_const = vec![0u8; NDK_CONST_LEN];
        ndk_const[0x1f] = 1; // in6addr_loopback = ::1
        ndk_const[0x20..0x24].copy_from_slice(b"UTC\0");
        ndk_const[0x30..0x38].copy_from_slice(&TZNAME_UTC_ADDR.to_le_bytes());
        ndk_const[0x38..0x40].copy_from_slice(&TZNAME_UTC_ADDR.to_le_bytes());
        ndk_const[0x48..0x4c].copy_from_slice(&1u32.to_le_bytes()); // optind = 1
        ndk_const[0xB0..0xB2].copy_from_slice(b"C\0");
        ndk_const[0xB8..0xC4].copy_from_slice(b"a64_runtime\0");
        ndk_const[0xC8..0xCF].copy_from_slice(b"Signal\0");
        let media_keys: &[(usize, &[u8])] = &[
            (0, b"bitrate\0"),
            (16, b"channel-count\0"),
            (32, b"color-format\0"),
            (48, b"frame-rate\0"),
            (64, b"height\0"),
            (80, b"i-frame-interval\0"),
            (112, b"mime\0"),
            (128, b"sample-rate\0"),
            (144, b"stride\0"),
            (160, b"width\0"),
            (176, b"profile\0"),
            (200, b"level\0"),
            (224, b"latency\0"),
            (248, b"priority\0"),
            (272, b"bitrate-mode\0"),
            (296, b"ts-schema\0"),
            (320, b"ts-layer-id\0"),
            (344, b"slice-height\0"),
            (368, b"color-standard\0"),
            (392, b"color-transfer\0"),
            (416, b"color-range\0"),
            (440, b"is-adts\0"),
            (464, b"max-input-size\0"),
        ];
        for (off, s) in media_keys {
            ndk_const[0x100 + *off..0x100 + *off + s.len()].copy_from_slice(s);
        }
        image
            .memory
            .map(NDK_CONST_ADDR, NDK_CONST_LEN, Perms::READ_WRITE, &ndk_const)?;

        // 3. Map guest stack (Perms::READ_WRITE).
        image
            .memory
            .map(STACK_BASE, STACK_SIZE, Perms::READ_WRITE, &[])?;

        // 4. Verify brk and mmap address reservations are unmapped.
        image
            .memory
            .ensure_unmapped(BRK_BASE, BRK_MAX_SPAN as usize)?;
        image
            .memory
            .ensure_unmapped(MMAP_BASE, MMAP_SPAN as usize)?;

        // 5. Build dlopen/dlsym/dlclose handle table before moving image fields.
        let dl_table = DlTable::from_image(&image);

        // 6. Adopt GuestMemory into GuestArena for Bionic malloc/calloc/realloc/free & JNI UTF buffers.
        let arena = GuestArena::with_memory(image.memory, HEAP_BASE, HEAP_SPAN)?;

        Ok(Self {
            arena,
            engine: {
                let mut e = DbtEngine::new();
                e.set_extended_isa(true);
                e
            },
            gles_float_abi: GlesFloatAbi::Legacy,
            libm_aapcs64: false,
            sinf_aapcs64: false,
            fmodf_aapcs64: false,
            uniform_1f_aapcs64,
            dsos: image.dsos,
            exports: image.exports,
            dl_table,
            tp: image.tp,
            tls_template: image.tls_template,
            child_tls_cursor: CHILD_TLS_BASE,
            running_children: 0,
            #[cfg(test)]
            dbt_test_steps: (0, 0, 0),
            jstrings: BTreeMap::new(),
            next_jstring: JSTRING_HANDLE_BASE,
            utf_pins: Vec::new(),
            utf16_pins: Vec::new(),
            jarrays: BTreeMap::new(),
            next_jarray: JARRAY_HANDLE_BASE,
            array_pins: Vec::new(),
            jobjects: BTreeMap::new(),
            next_jobject: JOBJECT_HANDLE_BASE,
            jdirect_bufs: BTreeMap::new(),
            next_jdirect_buf: JDIRECT_BUF_HANDLE_BASE,
            jclasses: BTreeMap::new(),
            jclass_by_name: BTreeMap::new(),
            next_jclass: JCLASS_HANDLE_BASE,
            jmethods: BTreeMap::new(),
            jmethod_lookup: BTreeMap::new(),
            next_jmethod: JMETHOD_HANDLE_BASE,
            jfields: BTreeMap::new(),
            jfield_lookup: BTreeMap::new(),
            jfield_values: BTreeMap::new(),
            next_jfield: JFIELD_HANDLE_BASE,
            call_stack_floor: STACK_TOP,
            global_refs: BTreeMap::new(),
            jvm_thread_attached: true,
            auto_resolve_jni_metadata: false,
            defer_background_pthreads: false,
            allow_static_pthread_initializers: false,
            deferred_threads: Vec::new(),
            pending_exception: None,
            registered_natives: BTreeMap::new(),
            alloc_sizes: BTreeMap::new(),
            mutexes: BTreeMap::new(),
            conds: BTreeMap::new(),
            rwlocks: BTreeMap::new(),
            threads: BTreeMap::new(),
            next_thread_id: DEFAULT_TID + 1,
            thread_name: "main".to_owned(),
            tsd_keys: BTreeSet::new(),
            tsd_destructors: BTreeMap::new(),
            tsd_values: BTreeMap::new(),
            next_tls_key: 1,
            pid: DEFAULT_PID,
            tid: DEFAULT_TID,
            start_instant: Instant::now(),
            brk_cur: BRK_BASE,
            brk_mapped_end: BRK_BASE,
            mmap_regions: BTreeMap::new(),
            mmap_cursor: MMAP_BASE,
            vfs_files: BTreeMap::new(),
            vfs_opens: BTreeMap::new(),
            next_open_id: 1,
            open_fds: BTreeMap::new(),
            fd_cloexec: BTreeMap::new(),
            pipes: BTreeMap::new(),
            next_pipe_id: 1,
            eventfds: BTreeMap::new(),
            next_ev_id: 1,
            epolls: BTreeMap::new(),
            next_ep_id: 1,
            sockets: BTreeMap::new(),
            next_sock_id: 1,
            sems: BTreeMap::new(),
            barriers: BTreeMap::new(),
            sigactions: [[0u8; 32]; 64],
            sigmask: 0,
            sigaltstack: {
                let mut ss = [0u8; 24];
                ss[8..12].copy_from_slice(&SS_DISABLE.to_le_bytes());
                ss
            },
            env_vars: BTreeMap::new(),
            env_ptrs: BTreeMap::new(),
            env_cursor: 0,
            next_ino: 1,
            logcat_entries: Vec::new(),
            atexit_queue: Vec::new(),
            atfork_handlers: Vec::new(),
            loopers: BTreeMap::new(),
            thread_loopers: BTreeMap::new(),
            next_looper: LOOPER_HANDLE_BASE,
            aconfigs: BTreeMap::new(),
            next_aconfig: ACONFIG_HANDLE_BASE,
            native_windows: BTreeMap::new(),
            next_native_window: ANATIVE_WINDOW_HANDLE_BASE,
            aassets: BTreeMap::new(),
            next_aasset: AASSET_HANDLE_BASE,
            stdio_streams: BTreeMap::from([
                (
                    STDIO_SF_ADDR,
                    StdioStream {
                        fd: 0,
                        eof: false,
                        err: false,
                        owned_fd: false,
                    },
                ),
                (
                    STDIO_SF_ADDR + 16,
                    StdioStream {
                        fd: 1,
                        eof: false,
                        err: false,
                        owned_fd: false,
                    },
                ),
                (
                    STDIO_SF_ADDR + 32,
                    StdioStream {
                        fd: 2,
                        eof: false,
                        err: false,
                        owned_fd: false,
                    },
                ),
                (
                    STDIO_SF_ADDR + BIONIC_LP64_SFILE_STRIDE,
                    StdioStream {
                        fd: 1,
                        eof: false,
                        err: false,
                        owned_fd: false,
                    },
                ),
                (
                    STDIO_SF_ADDR + BIONIC_LP64_SFILE_STRIDE * 2,
                    StdioStream {
                        fd: 2,
                        eof: false,
                        err: false,
                        owned_fd: false,
                    },
                ),
            ]),
            next_stdio: STDIO_HANDLE_BASE,
            rand_state: 1,
            test_rng_state: None,
            gles: None,
            gl_last_err: 0,
            egl_last_err: 0x3000,
            gl_next_id: 1,
            gl_buf_map: BTreeMap::new(),
            gl_tex_map: BTreeMap::new(),
            gl_software_rgba8_base_textures: BTreeSet::new(),
            gl_shader_src: BTreeMap::new(),
            gl_shader_map: BTreeMap::new(),
            gl_prog_attach: BTreeMap::new(),
            gl_prog_map: BTreeMap::new(),
            gl_uniform_locs: BTreeMap::new(),
            gl_uniform_names: BTreeMap::new(),
            gl_tex_params: BTreeMap::new(),
            gl_string_ptrs: BTreeMap::new(),
            gl_active_vbo: None,
            gl_active_ebo: None,
            gl_active_tex: None,
            gl_active_prog: None,
            ahb_refs: BTreeMap::new(),
            jmp_bufs: BTreeMap::new(),
            stdout_buf: Vec::new(),
            stderr_buf: Vec::new(),
            exit_status: None,
        })
    }

    pub fn jni_env_ptr(&self) -> u64 {
        JNI_ENV_ADDR
    }

    pub fn lookup_symbol(&self, name: &str) -> Option<u64> {
        self.exports.get(name).copied()
    }

    pub fn dsos(&self) -> &[elf_dynlink::LoadedDso] {
        &self.dsos
    }

    pub fn thread_pointer(&self) -> Option<u64> {
        self.tp
    }

    pub fn init_array_entries(&self) -> Vec<u64> {
        self.dsos
            .iter()
            .flat_map(|d| d.init_array.iter().copied())
            .collect()
    }

    pub fn live_alloc_bytes(&self) -> u64 {
        self.arena.live_bytes()
    }

    pub fn live_alloc_count(&self) -> usize {
        self.arena.allocated_count()
    }

    pub fn memory(&self) -> &GuestMemory {
        self.arena.memory()
    }

    pub fn memory_mut(&mut self) -> &mut GuestMemory {
        self.arena.memory_mut()
    }

    pub fn load_order(&self) -> Vec<&str> {
        self.dsos.iter().map(|d| d.soname.as_str()).collect()
    }

    pub fn errno(&self) -> Result<i32, BridgeError> {
        Ok(self.arena.memory().read_u32(ERRNO_ADDR)? as i32)
    }

    pub fn set_errno(&mut self, err: i32) -> Result<(), BridgeError> {
        self.arena.memory_mut().write_u32(ERRNO_ADDR, err as u32)?;
        Ok(())
    }

    pub fn dlopen(&mut self, name: &str, flags: u32) -> Result<u64, elf_dynlink::DlError> {
        self.dl_table.dlopen(name, flags)
    }

    pub fn dlsym(&mut self, handle: u64, symbol: &str) -> Result<u64, elf_dynlink::DlError> {
        self.dl_table.dlsym(handle, symbol)
    }

    pub fn dlclose(&mut self, handle: u64) -> Result<(), elf_dynlink::DlError> {
        self.dl_table.dlclose(handle)
    }

    pub fn dlerror(&mut self) -> Option<String> {
        self.dl_table.dlerror()
    }

    pub fn pid(&self) -> u64 {
        self.pid
    }

    pub fn tid(&self) -> u64 {
        self.tid
    }

    pub fn set_pid_tid(&mut self, pid: u64, tid: u64) {
        // This host helper resets the synthetic identity; it does not resume
        // a previously retained pthread context.
        if (self.pid, self.tid) != (pid, tid) {
            self.tsd_values.clear();
        }
        self.pid = pid;
        self.tid = tid;
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout_buf
    }

    pub fn stderr(&self) -> &[u8] {
        &self.stderr_buf
    }

    pub fn clear_output(&mut self) {
        self.stdout_buf.clear();
        self.stderr_buf.clear();
    }

    pub fn exit_status(&self) -> Option<i32> {
        self.exit_status
    }

    pub fn brk_current(&self) -> u64 {
        self.brk_cur
    }

    pub fn mmap_region_count(&self) -> usize {
        self.mmap_regions.len()
    }

    pub fn register_class(&mut self, name: &str) -> u64 {
        if let Some(&existing) = self.jclass_by_name.get(name) {
            return existing;
        }
        let handle = self.next_jclass;
        self.next_jclass = self.next_jclass.saturating_add(1);
        self.jclasses.insert(handle, name.to_owned());
        self.jclass_by_name.insert(name.to_owned(), handle);
        handle
    }

    pub fn class_name_of(&self, handle: u64) -> Option<&str> {
        self.jclasses.get(&handle).map(String::as_str)
    }

    pub fn register_field(
        &mut self,
        class_name: &str,
        field_name: &str,
        sig: &str,
        is_static: bool,
    ) -> u64 {
        let class_handle = self.register_class(class_name);
        let key = (
            class_handle,
            field_name.to_owned(),
            sig.to_owned(),
            is_static,
        );
        if let Some(&existing) = self.jfield_lookup.get(&key) {
            return existing;
        }
        let fid = self.next_jfield;
        self.next_jfield = self.next_jfield.saturating_add(1);
        self.jfields.insert(
            fid,
            JniFieldEntry {
                class_handle,
                name: field_name.to_owned(),
                sig: sig.to_owned(),
                is_static,
            },
        );
        self.jfield_lookup.insert(key, fid);
        fid
    }

    fn register_host_method(
        &mut self,
        class_handle: u64,
        method_name: &str,
        sig: &str,
        is_static: bool,
    ) -> u64 {
        let key = (
            class_handle,
            method_name.to_owned(),
            sig.to_owned(),
            is_static,
        );
        if let Some(&existing) = self.jmethod_lookup.get(&key) {
            return existing;
        }
        let mid = self.next_jmethod;
        self.next_jmethod = self.next_jmethod.saturating_add(1);
        self.jmethods.insert(
            mid,
            JniMethodEntry {
                is_static,
                class_handle,
                name: method_name.to_owned(),
                sig: sig.to_owned(),
                callback: None,
            },
        );
        self.jmethod_lookup.insert(key, mid);
        mid
    }

    pub fn register_int_method(
        &mut self,
        class_name: &str,
        method_name: &str,
        sig: &str,
        is_static: bool,
        callback: JniIntCallback,
    ) -> u64 {
        let class_handle = self.register_class(class_name);
        let key = (
            class_handle,
            method_name.to_owned(),
            sig.to_owned(),
            is_static,
        );
        if let Some(&existing) = self.jmethod_lookup.get(&key) {
            self.jmethods.insert(
                existing,
                JniMethodEntry {
                    is_static,
                    class_handle,
                    name: method_name.to_owned(),
                    sig: sig.to_owned(),
                    callback: Some(callback),
                },
            );
            return existing;
        }
        let mid = self.next_jmethod;
        self.next_jmethod = self.next_jmethod.saturating_add(1);
        self.jmethods.insert(
            mid,
            JniMethodEntry {
                is_static,
                class_handle,
                name: method_name.to_owned(),
                sig: sig.to_owned(),
                callback: Some(callback),
            },
        );
        self.jmethod_lookup.insert(key, mid);
        mid
    }

    pub fn pending_exception(&self) -> Option<(&str, &str)> {
        self.pending_exception
            .as_ref()
            .map(|(c, m)| (c.as_str(), m.as_str()))
    }

    pub fn clear_pending_exception(&mut self) {
        self.pending_exception = None;
    }

    pub fn is_jvm_thread_attached(&self) -> bool {
        self.jvm_thread_attached
    }

    /// Enable or disable permissive JNI metadata resolution (`FindClass`, `GetMethodID`,
    /// `GetStaticMethodID`, `GetFieldID`, `GetStaticFieldID`) for guest DSO `JNI_OnLoad`
    /// and Dalvik-attached JNI libraries. Disabled (`false`) by default so unit tests
    /// verify strict `NoClassDefFoundError` / `NoSuchMethodError` semantics unless enabled.
    pub fn set_auto_resolve_jni_metadata(&mut self, enabled: bool) {
        self.auto_resolve_jni_metadata = enabled;
    }

    fn alloc_prim_jarray(&mut self, len: usize, elem_size: usize) -> Option<u64> {
        let byte_len = len.checked_mul(elem_size)?;
        if byte_len > MAX_JARRAY_BYTES || self.jarrays.len() >= MAX_JARRAYS {
            return None;
        }
        let h = self.next_jarray;
        self.next_jarray = self.next_jarray.saturating_add(1);
        self.jarrays.insert(
            h,
            JArrayData::Prim {
                len,
                elem_size,
                bytes: vec![0u8; byte_len],
            },
        );
        Some(h)
    }

    fn auto_resolve_return_handle(&mut self, ret_desc: &str) -> i32 {
        let h = match ret_desc {
            "Ljava/lang/String;" => self.alloc_jstring("").unwrap_or(0),
            "Ljava/lang/Class;" => self.register_class("java/lang/Object"),
            "[Z" | "[B" => self.alloc_prim_jarray(0, 1).unwrap_or(0),
            "[C" | "[S" => self.alloc_prim_jarray(0, 2).unwrap_or(0),
            "[I" | "[F" => self.alloc_prim_jarray(0, 4).unwrap_or(0),
            "[J" | "[D" => self.alloc_prim_jarray(0, 8).unwrap_or(0),
            d if d.starts_with('[') => {
                if self.jarrays.len() < MAX_JARRAYS {
                    let ah = self.next_jarray;
                    self.next_jarray = self.next_jarray.saturating_add(1);
                    self.jarrays.insert(ah, JArrayData::Objects(Vec::new()));
                    ah
                } else {
                    0
                }
            }
            d @ ("Ljava/lang/Object;" | "Ljava/lang/ClassLoader;") => {
                let cls_h = self.register_class(&d[1..d.len() - 1]);
                if self.jobjects.len() < MAX_JOBJECTS {
                    let oh = self.next_jobject;
                    self.next_jobject = self.next_jobject.saturating_add(1);
                    self.jobjects.insert(oh, cls_h);
                    oh
                } else {
                    0
                }
            }
            _ => 0,
        };
        h as i32
    }

    /// Queue `pthread_create` worker entries (including validated `pthread_attr_t*`) into
    /// a deferred background thread queue instead of running child loops synchronously
    /// on the caller stack. Disabled (`false`) by default so cooperative pthread unit tests
    /// keep strict synchronous run-to-completion and `attr != NULL -> ENOTSUP` semantics.
    pub fn set_defer_background_pthreads(&mut self, enabled: bool) {
        self.defer_background_pthreads = enabled;
    }

    /// Allow lazy initialization of Bionic static `PTHREAD_MUTEX_INITIALIZER` (`0` normal,
    /// `0x4000` recursive, `0x8000` errorcheck), `PTHREAD_COND_INITIALIZER` (`0`), and
    /// `PTHREAD_RWLOCK_INITIALIZER` (`0`) in C/C++ DSOs without weakening default strict
    /// uninitialized-mutex unit tests (`false` by default; destroyed magic words always fail).
    pub fn set_allow_static_pthread_initializers(&mut self, enabled: bool) {
        self.allow_static_pthread_initializers = enabled;
    }

    pub fn set_libm_aapcs64(&mut self, enabled: bool) {
        self.libm_aapcs64 = enabled;
    }

    fn ensure_static_mutex(&mut self, addr: u64) {
        if !self.allow_static_pthread_initializers
            || addr == 0
            || !addr.is_multiple_of(4)
            || self.mutexes.contains_key(&addr)
            || self.mutexes.len() >= MAX_MUTEXES
        {
            return;
        }
        if let Ok(raw) = self.arena.memory().read_u32(addr)
            && matches!(raw, 0 | 0x4000 | 0x8000)
            && self
                .arena
                .memory_mut()
                .write_u32(addr, MUTEX_MAGIC_UNLOCKED)
                .is_ok()
        {
            self.mutexes.insert(
                addr,
                MutexState {
                    locked: false,
                    owner_tid: 0,
                    recursive: raw == 0x4000,
                    count: 0,
                },
            );
        }
    }

    fn ensure_static_cond(&mut self, addr: u64) {
        if !self.allow_static_pthread_initializers
            || addr == 0
            || !addr.is_multiple_of(4)
            || self.conds.contains_key(&addr)
            || self.conds.len() >= MAX_CONDS
        {
            return;
        }
        if let Ok(0) = self.arena.memory().read_u32(addr)
            && self
                .arena
                .memory_mut()
                .write_u32(addr, COND_MAGIC_INIT)
                .is_ok()
        {
            self.conds.insert(addr, true);
        }
    }

    fn ensure_static_rwlock(&mut self, addr: u64) {
        if !self.allow_static_pthread_initializers
            || addr == 0
            || !addr.is_multiple_of(4)
            || self.rwlocks.contains_key(&addr)
            || self.rwlocks.len() >= MAX_RWLOCKS
        {
            return;
        }
        if let Ok(0) = self.arena.memory().read_u32(addr)
            && self
                .arena
                .memory_mut()
                .write_u32(addr, RWLOCK_MAGIC_UNLOCKED)
                .is_ok()
        {
            self.rwlocks.insert(
                addr,
                RwLockState {
                    readers: 0,
                    writer_tid: 0,
                },
            );
        }
    }

    pub fn deferred_thread_count(&self) -> usize {
        self.deferred_threads.len()
    }

    pub fn alloc_jstring(&mut self, text: &str) -> Result<u64, BridgeError> {
        if self.jstrings.len() >= MAX_JSTRINGS {
            return Err(BridgeError::StringLimit);
        }
        let handle = self.next_jstring;
        self.next_jstring = self
            .next_jstring
            .checked_add(1)
            .ok_or(BridgeError::StringLimit)?;
        self.jstrings.insert(handle, text.to_owned());
        Ok(handle)
    }

    pub fn update_prim_jarray_bytes(&mut self, handle: u64, new_bytes: &[u8]) -> bool {
        match self.jarrays.get_mut(&handle) {
            Some(JArrayData::Prim { bytes, .. }) if bytes.len() == new_bytes.len() => {
                bytes.copy_from_slice(new_bytes);
                true
            }
            _ => false,
        }
    }

    pub fn flush_pinned_prim_arrays_to_jarrays(&mut self) {
        let pins = self.array_pins.clone();
        for (h, buf) in pins {
            let byte_len = match self.jarrays.get(&h) {
                Some(JArrayData::Prim { bytes, .. }) => bytes.len(),
                _ => continue,
            };
            if byte_len == 0 {
                continue;
            }
            let mut tmp = vec![0u8; byte_len];
            if self.arena.memory().read(buf, &mut tmp).is_ok()
                && let Some(JArrayData::Prim { bytes, .. }) = self.jarrays.get_mut(&h)
            {
                *bytes = tmp;
            }
        }
    }

    pub fn refresh_pinned_prim_arrays_from_jarrays(&mut self) {
        let pins = self.array_pins.clone();
        for (h, buf) in pins {
            let Some(JArrayData::Prim { bytes, .. }) = self.jarrays.get(&h) else {
                continue;
            };
            if !bytes.is_empty() {
                let raw = bytes.clone();
                let _ = self.arena.write(buf, &raw);
            }
        }
    }

    pub fn update_object_jarray_elems(&mut self, handle: u64, new_elems: &[u64]) -> bool {
        match self.jarrays.get_mut(&handle) {
            Some(JArrayData::Objects(elems)) if elems.len() == new_elems.len() => {
                elems.copy_from_slice(new_elems);
                true
            }
            _ => false,
        }
    }

    pub fn read_jstring(&self, handle: u64) -> Option<&str> {
        self.jstrings.get(&handle).map(String::as_str)
    }

    pub fn alloc_prim_jarray_with_bytes(
        &mut self,
        len: usize,
        elem_size: usize,
        bytes: Vec<u8>,
    ) -> Result<u64, BridgeError> {
        let byte_len = len
            .checked_mul(elem_size)
            .filter(|&n| n == bytes.len() && n <= MAX_JARRAY_BYTES)
            .ok_or(BridgeError::InvalidArgument(
                "prim jarray byte size mismatch",
            ))?;
        let _ = byte_len;
        if len > MAX_JARRAY_ELEMS || self.jarrays.len() >= MAX_JARRAYS {
            return Err(BridgeError::InvalidArgument("JNI jarray table full"));
        }
        let h = self.next_jarray;
        self.next_jarray = self.next_jarray.saturating_add(1);
        self.jarrays.insert(
            h,
            JArrayData::Prim {
                len,
                elem_size,
                bytes,
            },
        );
        Ok(h)
    }

    pub fn read_prim_jarray_bytes(&self, handle: u64) -> Option<(usize, usize, &[u8])> {
        match self.jarrays.get(&handle) {
            Some(JArrayData::Prim {
                len,
                elem_size,
                bytes,
            }) => Some((*len, *elem_size, bytes.as_slice())),
            _ => None,
        }
    }

    pub fn alloc_object_jarray(&mut self, elems: Vec<u64>) -> Result<u64, BridgeError> {
        if elems.len() > MAX_JARRAY_ELEMS || self.jarrays.len() >= MAX_JARRAYS {
            return Err(BridgeError::InvalidArgument("JNI jarray table full"));
        }
        let h = self.next_jarray;
        self.next_jarray = self.next_jarray.saturating_add(1);
        self.jarrays.insert(h, JArrayData::Objects(elems));
        Ok(h)
    }

    pub fn read_object_jarray(&self, handle: u64) -> Option<&[u64]> {
        match self.jarrays.get(&handle) {
            Some(JArrayData::Objects(v)) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn global_ref_count(&self) -> usize {
        self.global_refs.values().copied().sum()
    }

    pub fn registered_natives_map(&self) -> &BTreeMap<(String, String, String), u64> {
        &self.registered_natives
    }

    /// Execute exported `JNI_OnLoad(JavaVM*, void*)` (if present in the linked DSOs)
    /// inside `DbtEngine` with `X0 = JAVA_VM_ADDR`, `X1 = 0`, validating the returned
    /// JNI version (`1.1`, `1.2`, `1.4`, or `1.6`).
    pub fn call_jni_onload_with_host(
        host: &mut dyn JniHostCallbacks,
        bridge_idx: usize,
        budget: u64,
    ) -> Result<Option<(u32, BridgeOutcome)>, BridgeError> {
        let Some(&onload_va) = host.bridge_mut(bridge_idx).exports.get("JNI_OnLoad") else {
            return Ok(None);
        };
        host.bridge_mut(bridge_idx).jvm_thread_attached = true;
        let (outcome, _) = Self::call_aapcs64_with_host(
            host,
            bridge_idx,
            onload_va,
            &[JAVA_VM_ADDR, 0],
            &[],
            &[],
            budget,
        )?;
        let version = outcome.x0 as u32;
        if !matches!(
            version,
            JNI_VERSION_1_1 | JNI_VERSION_1_2 | JNI_VERSION_1_4 | JNI_VERSION_1_6
        ) {
            return Err(BridgeError::InvalidJniOnLoadVersion(version));
        }
        Ok(Some((version, outcome)))
    }

    pub fn call_jni_onload(
        &mut self,
        budget: u64,
    ) -> Result<Option<(u32, BridgeOutcome)>, BridgeError> {
        let Some(&onload_va) = self.exports.get("JNI_OnLoad") else {
            return Ok(None);
        };
        self.jvm_thread_attached = true;
        let outcome = self.call(onload_va, &[JAVA_VM_ADDR, 0], budget)?;
        let version = outcome.x0 as u32;
        if !matches!(
            version,
            JNI_VERSION_1_1 | JNI_VERSION_1_2 | JNI_VERSION_1_4 | JNI_VERSION_1_6
        ) {
            return Err(BridgeError::InvalidJniOnLoadVersion(version));
        }
        Ok(Some((version, outcome)))
    }

    pub fn lookup_registered_native(&self, class_name: &str, name: &str, sig: &str) -> Option<u64> {
        self.registered_natives
            .get(&(class_name.to_owned(), name.to_owned(), sig.to_owned()))
            .copied()
    }

    pub fn registered_native_count(&self) -> usize {
        self.registered_natives.len()
    }

    pub fn vfs_add_readonly_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), BridgeError> {
        self.vfs_insert_file(path, bytes, true)
    }

    pub fn vfs_add_writable_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), BridgeError> {
        self.vfs_insert_file(path, bytes, false)
    }

    fn vfs_insert_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        readonly: bool,
    ) -> Result<(), BridgeError> {
        let norm = normalize_vfs_path(path)
            .map_err(|_| BridgeError::InvalidArgument("invalid VFS path"))?;
        if bytes.len() > MAX_VFS_FILE_BYTES {
            return Err(BridgeError::InvalidArgument("VFS file exceeds size cap"));
        }
        if !self.vfs_files.contains_key(&norm) && self.vfs_files.len() >= MAX_VFS_FILES {
            return Err(BridgeError::InvalidArgument("VFS file count limit reached"));
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.vfs_files.insert(
            norm,
            VfsFile {
                data: bytes.to_vec(),
                readonly,
                ino,
            },
        );
        Ok(())
    }

    pub fn vfs_read_file(&self, path: &str) -> Option<&[u8]> {
        let norm = normalize_vfs_path(path).ok()?;
        self.vfs_files.get(&norm).map(|f| f.data.as_slice())
    }

    pub fn vfs_open_fd_count(&self) -> usize {
        self.open_fds.len()
    }

    pub fn logcat(&self) -> &[(i32, String, String)] {
        &self.logcat_entries
    }

    pub fn clear_logcat(&mut self) {
        self.logcat_entries.clear();
    }

    pub fn atexit_count(&self) -> usize {
        self.atexit_queue.len()
    }

    pub fn attach_gles(&mut self, ctx: GuestGlesContext) {
        self.gles = Some(ctx);
    }

    pub fn gles(&self) -> Option<&GuestGlesContext> {
        self.gles.as_ref()
    }

    pub fn gles_mut(&mut self) -> Option<&mut GuestGlesContext> {
        self.gles.as_mut()
    }

    fn ensure_gles(&mut self) -> &mut GuestGlesContext {
        self.gles.get_or_insert_with(GuestGlesContext::new)
    }

    fn intern_gl_string(&mut self, text: &str) -> Result<u64, BridgeError> {
        if let Some(&ptr) = self.gl_string_ptrs.get(text) {
            return Ok(ptr);
        }
        let mut raw = text.as_bytes().to_vec();
        raw.push(0);
        let ptr = self.arena_malloc(raw.len() as u64)?;
        if ptr == 0 {
            return Ok(0);
        }
        if let Err(e) = self.arena.write(ptr, &raw) {
            let _ = self.arena_free(ptr);
            return Err(e.into());
        }
        self.gl_string_ptrs.insert(text.to_owned(), ptr);
        Ok(ptr)
    }

    fn exec_gl(&mut self, cmd: GlesCommand) -> Option<GlesCommandResult> {
        let gles = self.gles.get_or_insert_with(GuestGlesContext::new);
        match gles.dispatch_command(self.arena.memory_mut(), &cmd) {
            Ok(res) => {
                self.gl_last_err = 0;
                Some(res)
            }
            Err(_) => {
                self.gl_last_err = 0x0502; // GL_INVALID_OPERATION
                None
            }
        }
    }

    fn wrap_errno(&mut self, rc: i64) -> u64 {
        if rc < 0 {
            let _ = self.set_errno((-rc) as i32);
            (-1i64) as u64
        } else {
            rc as u64
        }
    }

    pub fn atfork_count(&self) -> usize {
        self.atfork_handlers.len()
    }

    pub fn looper_count(&self) -> usize {
        self.loopers.len()
    }

    pub fn aconfig_count(&self) -> usize {
        self.aconfigs.len()
    }

    pub fn aasset_open_count(&self) -> usize {
        self.aassets.len()
    }

    pub fn create_native_window(
        &mut self,
        width: i32,
        height: i32,
        format: i32,
    ) -> Result<u64, BridgeError> {
        if !(1..=MAX_WINDOW_DIM).contains(&width) || !(1..=MAX_WINDOW_DIM).contains(&height) {
            return Err(BridgeError::InvalidArgument(
                "native window dimensions out of range",
            ));
        }
        if self.native_windows.len() >= MAX_NATIVE_WINDOWS {
            return Err(BridgeError::InvalidArgument("native window limit reached"));
        }
        let handle = self.next_native_window;
        self.next_native_window = self.next_native_window.saturating_add(1);
        self.native_windows.insert(
            handle,
            ANativeWindowState {
                width,
                height,
                format,
                refs: 1,
            },
        );
        Ok(handle)
    }

    /// Seed deterministic non-cryptographic test entropy for `SYS_GETRANDOM`.
    /// When unseeded (the default), `SYS_GETRANDOM` fails closed with `-ENOSYS`.
    pub fn seed_test_rng(&mut self, seed: u64) {
        self.test_rng_state = Some(seed);
    }

    pub fn active_thread_count(&self) -> usize {
        self.threads
            .values()
            .filter(|t| !t.detached && !t.joined)
            .count()
    }

    pub fn thread_name(&self) -> &str {
        &self.thread_name
    }

    /// Sandboxed in-memory environment map (never reads or exposes host env vars).
    pub fn set_env(&mut self, key: &str, value: &str) -> Result<(), BridgeError> {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(BridgeError::InvalidArgument("invalid env key or value"));
        }
        if value.len() > MAX_ENV_VALUE_BYTES {
            return Err(BridgeError::InvalidArgument("env value exceeds size cap"));
        }
        if !self.env_vars.contains_key(key) && self.env_vars.len() >= MAX_ENV_VARS {
            return Err(BridgeError::InvalidArgument("env var count limit reached"));
        }
        self.env_vars.insert(key.to_owned(), value.to_owned());
        self.env_ptrs.remove(key);
        Ok(())
    }

    pub fn get_env(&self, key: &str) -> Option<&str> {
        self.env_vars.get(key).map(String::as_str)
    }

    pub fn unset_env(&mut self, key: &str) -> bool {
        self.env_ptrs.remove(key);
        self.env_vars.remove(key).is_some()
    }

    fn materialize_env_cstr(&mut self, key: &str) -> Result<u64, BridgeError> {
        let Some(val) = self.env_vars.get(key).cloned() else {
            return Ok(0);
        };
        if let Some(&ptr) = self.env_ptrs.get(key) {
            return Ok(ptr);
        }
        let need = val.len() + 1;
        if self.env_cursor.saturating_add(need) > ENV_BUF_LEN {
            // Re-pack live cached env strings? Resetting invalidates old pointers only when full.
            self.env_ptrs.clear();
            self.env_cursor = 0;
        }
        if need > ENV_BUF_LEN {
            return Ok(0);
        }
        let ptr = ENV_BUF_ADDR + (self.env_cursor as u64);
        let mut raw = val.into_bytes();
        raw.push(0);
        self.arena.memory_mut().write(ptr, &raw)?;
        self.env_cursor += raw.len();
        self.env_ptrs.insert(key.to_owned(), ptr);
        Ok(ptr)
    }

    pub fn run_cxa_finalize(&mut self, dso_handle: u64, budget: u64) -> Result<u64, BridgeError> {
        let mut remaining = budget;
        let mut total_insns = 0u64;
        let mut trap_calls = 0u64;
        self.execute_cxa_finalize(
            dso_handle,
            STACK_TOP,
            &mut remaining,
            &mut total_insns,
            &mut trap_calls,
        )?;
        Ok(total_insns)
    }

    fn execute_cxa_finalize(
        &mut self,
        dso_handle: u64,
        stack_ptr: u64,
        remaining: &mut u64,
        total_instructions: &mut u64,
        trap_calls: &mut u64,
    ) -> Result<(), BridgeError> {
        let mut pending = Vec::new();
        let mut kept = Vec::new();
        for entry in self.atexit_queue.drain(..) {
            if dso_handle == 0 || entry.dso_handle == dso_handle {
                pending.push(entry);
            } else {
                kept.push(entry);
            }
        }
        self.atexit_queue = kept;
        // LIFO execution order per Itanium C++ ABI __cxa_finalize.
        for entry in pending.into_iter().rev() {
            if self.exit_status.is_some() {
                break;
            }
            let outcome = self.call_with_sp(entry.func_va, &[entry.arg], stack_ptr, *remaining)?;
            *total_instructions = total_instructions.saturating_add(outcome.instructions);
            *remaining = remaining.saturating_sub(outcome.instructions);
            *trap_calls = trap_calls.saturating_add(outcome.trap_calls);
        }
        Ok(())
    }

    fn arena_malloc(&mut self, n: u64) -> Result<u64, BridgeError> {
        let ptr = self.arena.malloc(n)?;
        if ptr != 0 {
            self.alloc_sizes.insert(ptr, n);
        }
        Ok(ptr)
    }

    fn arena_free(&mut self, ptr: u64) -> Result<(), BridgeError> {
        self.arena.free(ptr)?;
        if ptr != 0 {
            self.alloc_sizes.remove(&ptr);
        }
        Ok(())
    }

    fn alloc_child_tls(&mut self) -> Result<Option<ChildTls>, MemError> {
        let Some(template) = &self.tls_template else {
            return Ok(None);
        };
        let tp = self.child_tls_cursor;
        // This cursor is page aligned, including at inception. The linker
        // already bounded and validated the ELF alignment.
        debug_assert!(tp.is_multiple_of(template.alignment));
        let offset = usize::try_from(template.tp_offset).map_err(|_| MemError::AddressOverflow)?;
        let len = offset
            .checked_add(template.mem_len)
            .ok_or(MemError::AddressOverflow)?;
        let init_addr = tp
            .checked_add(template.tp_offset)
            .ok_or(MemError::AddressOverflow)?;
        let end = tp
            .checked_add(u64::try_from(len).map_err(|_| MemError::AddressOverflow)?)
            .ok_or(MemError::AddressOverflow)?;
        let next = page_align_up(end)
            .filter(|end| *end <= CHILD_TLS_BASE + CHILD_TLS_SPAN)
            .ok_or(MemError::MemoryLimit)?;
        let memory = self.arena.memory_mut();
        memory.map(tp, len, Perms::READ_WRITE, &[])?;
        // Fresh zero-filled TCB, padding and BSS; never copy the mutable
        // image of the parent or a completed child.
        if let Err(e) = memory.write(init_addr, template.bytes()) {
            memory.unmap_exact(tp, len)?;
            return Err(e);
        }
        self.child_tls_cursor = next;
        Ok(Some(ChildTls { tp, len }))
    }

    fn free_child_resources(
        &mut self,
        stack_base: u64,
        child_tls: Option<ChildTls>,
    ) -> Result<(), BridgeError> {
        let tls = child_tls
            .map(|block| self.arena.memory_mut().unmap_exact(block.tp, block.len))
            .unwrap_or(Ok(()));
        let stack = self.arena_free(stack_base);
        // Both cleanup paths were attempted before propagating either error.
        tls?;
        stack
    }

    fn write_dlerror_slot(&mut self, msg: &str) -> Result<u64, BridgeError> {
        let mut buf = [0u8; DLERROR_BUF_LEN];
        let copy_len = msg.len().min(DLERROR_BUF_LEN - 1);
        buf[..copy_len].copy_from_slice(&msg.as_bytes()[..copy_len]);
        self.arena.memory_mut().write(DLERROR_BUF_ADDR, &buf)?;
        Ok(DLERROR_BUF_ADDR)
    }

    /// Execute all `DT_INIT_ARRAY` constructors in order with the supplied total budget.
    pub fn run_init_arrays(&mut self, mut budget: u64) -> Result<u64, BridgeError> {
        let entries = self.init_array_entries();
        let mut total = 0u64;
        for entry in entries {
            if self.exit_status.is_some() {
                break;
            }
            let outcome = self.call(entry, &[], budget)?;
            total = total.saturating_add(outcome.instructions);
            budget = budget.saturating_sub(outcome.instructions);
        }
        Ok(total)
    }

    /// Call a guest AArch64 function at `entry_va` with up to 8 AAPCS64 arguments (`X0..X7`).
    pub fn call(
        &mut self,
        entry_va: u64,
        args: &[u64],
        budget: u64,
    ) -> Result<BridgeOutcome, BridgeError> {
        let sp_val = if self.call_stack_floor < STACK_TOP {
            let next_sp = (self.call_stack_floor.saturating_sub(256)) & !15;
            if next_sp < STACK_BASE + 4096 {
                return Err(BridgeError::InvalidArgument(
                    "re-entrant guest JNI stack exhausted",
                ));
            }
            next_sp
        } else {
            STACK_TOP
        };
        self.call_with_sp(entry_va, args, sp_val, budget)
    }

    /// Call a guest AArch64 function with full AAPCS64 GPR (`X0..X7`), FP/SIMD (`D0..D7`),
    /// and 8-byte stack overflow slots, returning `(BridgeOutcome, d0_bits)`.
    pub fn call_aapcs64(
        &mut self,
        entry_va: u64,
        gpr_args: &[u64],
        fp_args: &[u64],
        stack_args: &[u64],
        budget: u64,
    ) -> Result<(BridgeOutcome, u64), BridgeError> {
        if gpr_args.len() > 8 || fp_args.len() > 8 || stack_args.len() > 64 {
            return Err(BridgeError::InvalidArgument(
                "AAPCS64 call argument count exceeds bounded cap",
            ));
        }
        let stack_frame = ((stack_args.len() * 8 + 15) & !15) as u64;
        let base_top = if self.call_stack_floor < STACK_TOP {
            (self.call_stack_floor.saturating_sub(256)) & !15
        } else {
            STACK_TOP
        };
        if base_top.saturating_sub(stack_frame) < STACK_BASE + 4096 {
            return Err(BridgeError::InvalidArgument(
                "re-entrant guest JNI stack exhausted",
            ));
        }
        let sp_val = base_top - stack_frame;
        for (i, &slot) in stack_args.iter().enumerate() {
            self.arena
                .memory_mut()
                .write_u64(sp_val + (i as u64) * 8, slot)?;
        }
        self.call_with_sp_and_fp(entry_va, gpr_args, fp_args, sp_val, budget)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn call_aapcs64_with_host(
        host: &mut dyn JniHostCallbacks,
        bridge_idx: usize,
        entry_va: u64,
        gpr_args: &[u64],
        fp_args: &[u64],
        stack_args: &[u64],
        budget: u64,
    ) -> Result<(BridgeOutcome, u64), BridgeError> {
        if gpr_args.len() > 8 || fp_args.len() > 8 || stack_args.len() > 64 {
            return Err(BridgeError::InvalidArgument(
                "AAPCS64 call argument count exceeds bounded cap",
            ));
        }
        let stack_frame = ((stack_args.len() * 8 + 15) & !15) as u64;
        let floor = host.bridge_mut(bridge_idx).call_stack_floor;
        let base_top = if floor < STACK_TOP {
            (floor.saturating_sub(256)) & !15
        } else {
            STACK_TOP
        };
        if base_top.saturating_sub(stack_frame) < STACK_BASE + 4096 {
            return Err(BridgeError::InvalidArgument(
                "re-entrant guest JNI stack exhausted",
            ));
        }
        let sp_val = base_top - stack_frame;
        {
            let b = host.bridge_mut(bridge_idx);
            for (i, &slot) in stack_args.iter().enumerate() {
                b.arena
                    .memory_mut()
                    .write_u64(sp_val + (i as u64) * 8, slot)?;
            }
        }
        Self::run_guest_call(
            BridgeRef::Hosted(host, bridge_idx),
            entry_va,
            gpr_args,
            fp_args,
            sp_val,
            budget,
        )
    }

    fn call_with_sp(
        &mut self,
        entry_va: u64,
        args: &[u64],
        stack_ptr: u64,
        budget: u64,
    ) -> Result<BridgeOutcome, BridgeError> {
        self.call_with_sp_and_fp(entry_va, args, &[], stack_ptr, budget)
            .map(|(out, _)| out)
    }

    fn call_with_sp_and_fp(
        &mut self,
        entry_va: u64,
        args: &[u64],
        fp_args: &[u64],
        stack_ptr: u64,
        budget: u64,
    ) -> Result<(BridgeOutcome, u64), BridgeError> {
        Self::run_guest_call(
            BridgeRef::Direct(self),
            entry_va,
            args,
            fp_args,
            stack_ptr,
            budget,
        )
    }

    fn run_guest_call(
        mut bref: BridgeRef<'_>,
        entry_va: u64,
        args: &[u64],
        fp_args: &[u64],
        stack_ptr: u64,
        budget: u64,
    ) -> Result<(BridgeOutcome, u64), BridgeError> {
        if args.len() > 8 || fp_args.len() > 8 {
            return Err(BridgeError::InvalidArgument(
                "AAPCS64 register arguments capped at 8",
            ));
        }
        let prev_floor = bref.bridge().call_stack_floor;
        let mut cpu = CpuState::default();
        cpu.set_pc(entry_va)?;
        cpu.write(sp(), Width::X64, stack_ptr);
        cpu.write(x(30), Width::X64, RETURN_SENTINEL);
        if let Some(tp) = bref.bridge().tp {
            cpu.set_thread_pointer(tp);
        }
        for (i, &val) in args.iter().enumerate() {
            cpu.write(x(i as u8), Width::X64, val);
        }

        const MAX_BRIDGE_CALL_BUDGET: u64 = 128_000_000;
        if budget > MAX_BRIDGE_CALL_BUDGET {
            return Err(BridgeError::Machine(MachineError::ExcessiveBudget(budget)));
        }
        let mut remaining = budget;
        let mut total_instructions = 0u64;
        let mut trap_calls = 0u64;
        let mut vecs = VecRegs::default();
        for (i, &fval) in fp_args.iter().enumerate() {
            vecs.lo[i] = fval;
        }

        let res = (|| -> Result<(BridgeOutcome, u64), BridgeError> {
            loop {
                let slice_budget = remaining.min(crate::guest_machine::MAX_STEPS);
                let run_res = {
                    let b = bref.bridge();
                    let engine = &mut b.engine;
                    let mem = b.arena.memory_mut();
                    engine.run_with_traps_with_vec(
                        &mut cpu,
                        mem,
                        RETURN_SENTINEL,
                        slice_budget,
                        &mut vecs,
                    )
                };
                let stop = match run_res {
                    Ok(s) => s,
                    Err(MachineError::BudgetExhausted { retired, pc })
                        if remaining > slice_budget && slice_budget > 0 =>
                    {
                        #[cfg(test)]
                        {
                            bref.bridge().dbt_test_steps.0 += retired;
                        }
                        total_instructions = total_instructions.saturating_add(retired);
                        remaining = remaining.saturating_sub(retired);
                        let _ = pc;
                        continue;
                    }
                    Err(MachineError::BudgetExhausted { retired, pc }) => {
                        return Err(BridgeError::Machine(MachineError::BudgetExhausted {
                            retired: total_instructions.saturating_add(retired),
                            pc,
                        }));
                    }
                    Err(e) => return Err(BridgeError::Machine(e)),
                };
                #[cfg(test)]
                {
                    let report = match &stop {
                        DbtStop::Returned(report) | DbtStop::Trap { report, .. } => report,
                    };
                    let b = bref.bridge();
                    b.dbt_test_steps.0 += report.instructions;
                    b.dbt_test_steps.1 += report.native_entries;
                    b.dbt_test_steps.2 += report.interpreter_steps;
                }
                match stop {
                    DbtStop::Returned(report) => {
                        total_instructions = total_instructions.saturating_add(report.instructions);
                        let b = bref.bridge();
                        return Ok((
                            BridgeOutcome {
                                x0: report.x0,
                                instructions: total_instructions,
                                trap_calls,
                                live_alloc_bytes: b.arena.live_bytes(),
                                live_alloc_count: b.arena.allocated_count(),
                            },
                            vecs.lo[0],
                        ));
                    }
                    DbtStop::Trap { imm, pc, report } => {
                        total_instructions = total_instructions.saturating_add(report.instructions);
                        remaining = remaining.saturating_sub(report.instructions);
                        let trap_id =
                            TrapId::from_imm(imm).ok_or(BridgeError::UnexpectedTrap { pc, imm })?;
                        if pc != trap_id.stub_addr() {
                            return Err(BridgeError::UnexpectedTrap { pc, imm });
                        }
                        trap_calls = trap_calls.saturating_add(1);
                        let cur_sp = cpu.read(sp(), Width::X64).min(stack_ptr);
                        bref.bridge().call_stack_floor = cur_sp;

                        let ret = if let Some(hosted_ret) =
                            Self::try_dispatch_hosted_jni_trap(&mut bref, trap_id, &cpu, &mut vecs)?
                        {
                            hosted_ret
                        } else {
                            let b = bref.bridge();
                            let is_jni_fp_or_call = matches!(
                                trap_id,
                                TrapId::JniGetFloatField
                                    | TrapId::JniGetDoubleField
                                    | TrapId::JniSetFloatField
                                    | TrapId::JniSetDoubleField
                                    | TrapId::JniGetStaticFloatField
                                    | TrapId::JniGetStaticDoubleField
                                    | TrapId::JniSetStaticFloatField
                                    | TrapId::JniSetStaticDoubleField
                                    | TrapId::JniCallIntMethod
                                    | TrapId::JniCallVoidMethod
                                    | TrapId::JniCallStaticIntMethod
                                    | TrapId::JniCallStaticVoidMethod
                                    | TrapId::JniCallMethodV
                                    | TrapId::JniCallMethodA
                                    | TrapId::JniCallNonvirtualMethod
                                    | TrapId::JniCallNonvirtualMethodV
                                    | TrapId::JniCallNonvirtualMethodA
                                    | TrapId::JniCallStaticMethodV
                                    | TrapId::JniCallStaticMethodA
                                    | TrapId::JniNewObject
                                    | TrapId::JniNewObjectV
                                    | TrapId::JniNewObjectA
                            );
                            let expose_fp = b.gles_float_abi != GlesFloatAbi::Legacy
                                || b.libm_aapcs64
                                || is_jni_fp_or_call
                                || (b.sinf_aapcs64 && trap_id == TrapId::LibmSinf)
                                || (b.fmodf_aapcs64 && trap_id == TrapId::LibmFmodf)
                                || (b.uniform_1f_aapcs64 && trap_id == TrapId::GlUniform1f);
                            b.dispatch_trap(
                                trap_id,
                                &mut cpu,
                                if expose_fp { Some(&mut vecs) } else { None },
                                &mut remaining,
                                &mut total_instructions,
                                &mut trap_calls,
                            )?
                        };
                        if let Some(status) = bref.bridge().exit_status {
                            let b = bref.bridge();
                            return Ok((
                                BridgeOutcome {
                                    x0: (status as u32) as u64,
                                    instructions: total_instructions,
                                    trap_calls,
                                    live_alloc_bytes: b.arena.live_bytes(),
                                    live_alloc_count: b.arena.allocated_count(),
                                },
                                vecs.lo[0],
                            ));
                        }
                        cpu.write(x(0), Width::X64, ret);
                        let lr = cpu.read(x(30), Width::X64);
                        cpu.set_pc(lr)?;
                        if lr == RETURN_SENTINEL {
                            let b = bref.bridge();
                            return Ok((
                                BridgeOutcome {
                                    x0: ret,
                                    instructions: total_instructions,
                                    trap_calls,
                                    live_alloc_bytes: b.arena.live_bytes(),
                                    live_alloc_count: b.arena.allocated_count(),
                                },
                                vecs.lo[0],
                            ));
                        }
                    }
                }
            }
        })();
        bref.bridge().call_stack_floor = prev_floor;
        res
    }

    fn parse_jni_sig_params(sig: &str) -> Option<(Vec<&str>, &str)> {
        let body = sig.strip_prefix('(')?;
        let close = body.find(')')?;
        let params_str = &body[..close];
        let ret_str = &body[close + 1..];
        if ret_str.is_empty() {
            return None;
        }
        let bytes = params_str.as_bytes();
        let mut params = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i] == b'[' {
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' => {
                    i += 1;
                    params.push(&params_str[start..i]);
                }
                b'L' => {
                    let semi = params_str[i..].find(';')?;
                    i += semi + 1;
                    params.push(&params_str[start..i]);
                }
                _ => return None,
            }
        }
        Some((params, ret_str))
    }

    fn demote_variadic_f32(raw: u64) -> u64 {
        if (raw >> 32) != 0 {
            u64::from((f64::from_bits(raw) as f32).to_bits())
        } else {
            raw & 0xffff_ffff
        }
    }

    fn unpack_jni_call_args(
        mem: &GuestMemory,
        cpu: &CpuState,
        vecs: &VecRegs,
        sig: &str,
        form: JniCallForm,
        first_gpr_reg: u8,
    ) -> Result<Vec<u64>, BridgeError> {
        let Some((params, _)) = Self::parse_jni_sig_params(sig) else {
            return Ok(Vec::new());
        };
        if params.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(params.len());
        match form {
            JniCallForm::Varargs => {
                let mut gpr_idx = usize::from(first_gpr_reg);
                let mut fp_idx = 0usize;
                let mut stack_cur = cpu.read(sp(), Width::X64);
                for pdesc in params {
                    match pdesc {
                        "F" => {
                            let raw = if fp_idx < 8 {
                                let v = vecs.lo[fp_idx];
                                fp_idx += 1;
                                v
                            } else {
                                let v = mem.read_u64(stack_cur)?;
                                stack_cur = stack_cur.wrapping_add(8);
                                v
                            };
                            out.push(Self::demote_variadic_f32(raw));
                        }
                        "D" => {
                            let raw = if fp_idx < 8 {
                                let v = vecs.lo[fp_idx];
                                fp_idx += 1;
                                v
                            } else {
                                let v = mem.read_u64(stack_cur)?;
                                stack_cur = stack_cur.wrapping_add(8);
                                v
                            };
                            out.push(raw);
                        }
                        _ => {
                            let raw = if gpr_idx < 8 {
                                let v = cpu.read(x(gpr_idx as u8), Width::X64);
                                gpr_idx += 1;
                                v
                            } else {
                                let v = mem.read_u64(stack_cur)?;
                                stack_cur = stack_cur.wrapping_add(8);
                                v
                            };
                            out.push(raw);
                        }
                    }
                }
            }
            JniCallForm::VaList => {
                let va_ptr = cpu.read(x(first_gpr_reg), Width::X64);
                if va_ptr == 0 {
                    return Err(BridgeError::InvalidArgument("null JNI va_list pointer"));
                }
                let mut raw_va = [0u8; 32];
                mem.read(va_ptr, &mut raw_va)?;
                let mut stack = u64::from_le_bytes(raw_va[0..8].try_into().unwrap());
                let gr_top = u64::from_le_bytes(raw_va[8..16].try_into().unwrap());
                let vr_top = u64::from_le_bytes(raw_va[16..24].try_into().unwrap());
                let mut gr_offs = i32::from_le_bytes(raw_va[24..28].try_into().unwrap());
                let mut vr_offs = i32::from_le_bytes(raw_va[28..32].try_into().unwrap());
                for pdesc in params {
                    match pdesc {
                        "F" | "D" => {
                            let addr = if vr_offs < 0 {
                                let a = vr_top.wrapping_add(vr_offs as i64 as u64);
                                vr_offs = vr_offs.saturating_add(16);
                                a
                            } else {
                                let a = stack;
                                stack = stack.wrapping_add(8);
                                a
                            };
                            let v = mem.read_u64(addr)?;
                            out.push(if pdesc == "F" {
                                Self::demote_variadic_f32(v)
                            } else {
                                v
                            });
                        }
                        _ => {
                            let addr = if gr_offs < 0 {
                                let a = gr_top.wrapping_add(gr_offs as i64 as u64);
                                gr_offs = gr_offs.saturating_add(8);
                                a
                            } else {
                                let a = stack;
                                stack = stack.wrapping_add(8);
                                a
                            };
                            out.push(mem.read_u64(addr)?);
                        }
                    }
                }
            }
            JniCallForm::JValueArray => {
                let arr_ptr = cpu.read(x(first_gpr_reg), Width::X64);
                if arr_ptr == 0 {
                    return Err(BridgeError::InvalidArgument("null JNI jvalue* pointer"));
                }
                for (idx, pdesc) in params.into_iter().enumerate() {
                    let slot_addr = arr_ptr
                        .checked_add((idx as u64) * 8)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    let v = mem.read_u64(slot_addr)?;
                    out.push(if pdesc == "F" { v & 0xffff_ffff } else { v });
                }
            }
        }
        Ok(out)
    }

    fn try_dispatch_hosted_jni_trap(
        bref: &mut BridgeRef<'_>,
        trap: TrapId,
        cpu: &CpuState,
        vecs: &mut VecRegs,
    ) -> Result<Option<u64>, BridgeError> {
        let BridgeRef::Hosted(host, b_idx) = bref else {
            return Ok(None);
        };
        let b_idx = *b_idx;
        let a0 = cpu.read(x(0), Width::X64);
        let a1 = cpu.read(x(1), Width::X64);
        let a2 = cpu.read(x(2), Width::X64);

        match trap {
            TrapId::JniFindClass => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let raw_name = read_guest_cstr(host.bridge_mut(b_idx).arena.memory(), a1)?;
                let norm = raw_name
                    .strip_prefix('L')
                    .and_then(|s| s.strip_suffix(';'))
                    .unwrap_or(&raw_name)
                    .to_owned();
                if let Some(&h) = host.bridge_mut(b_idx).jclass_by_name.get(&norm) {
                    return Ok(Some(h));
                }
                let auto_res = host.bridge_mut(b_idx).auto_resolve_jni_metadata;
                if host.has_class(&norm) || (auto_res && !norm.is_empty() && !norm.contains(' ')) {
                    return Ok(Some(host.bridge_mut(b_idx).register_class(&norm)));
                }
                host.bridge_mut(b_idx).pending_exception =
                    Some(("java/lang/NoClassDefFoundError".to_owned(), norm));
                Ok(Some(0))
            }
            TrapId::JniThrow => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    return Ok(Some(i64::from(JNI_ERR) as u64));
                }
                if let Some(pair) = host.describe_throwable(b_idx, a1) {
                    host.bridge_mut(b_idx).pending_exception = Some(pair);
                    return Ok(Some(0));
                }
                Ok(None)
            }
            TrapId::JniThrowNew => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let (cls_name, msg) = {
                    let b = host.bridge_mut(b_idx);
                    let cls = b
                        .jclasses
                        .get(&a1)
                        .ok_or(BridgeError::InvalidJClass(a1))?
                        .clone();
                    let m = if a2 == 0 {
                        String::new()
                    } else {
                        read_guest_cstr(b.arena.memory(), a2)?
                    };
                    (cls, m)
                };
                let pair = host.throw_new(b_idx, &cls_name, &msg);
                host.bridge_mut(b_idx).pending_exception = Some(pair);
                Ok(Some(0))
            }
            TrapId::JniExceptionClear => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                host.bridge_mut(b_idx).pending_exception = None;
                host.clear_pending_throwable(b_idx);
                Ok(Some(0))
            }
            TrapId::JniExceptionOccurred => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if host.bridge_mut(b_idx).pending_exception.is_none() {
                    return Ok(Some(0));
                }
                if let Some(h) = host.pending_throwable_handle(b_idx) {
                    return Ok(Some(h));
                }
                Ok(Some(JTHROWABLE_HANDLE_BASE))
            }
            TrapId::JniGetObjectClass => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    if host.bridge_mut(b_idx).auto_resolve_jni_metadata {
                        return Ok(Some(
                            host.bridge_mut(b_idx).register_class("java/lang/Object"),
                        ));
                    }
                    return Err(BridgeError::InvalidArgument(
                        "GetObjectClass called with null jobject",
                    ));
                }
                if let Some(cname) = host.get_object_class(b_idx, a1) {
                    return Ok(Some(host.bridge_mut(b_idx).register_class(&cname)));
                }
                Ok(None)
            }
            TrapId::JniGetSuperclass => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let cname = {
                    let b = host.bridge_mut(b_idx);
                    if a1 == 0 || (!b.jclasses.contains_key(&a1) && !b.auto_resolve_jni_metadata) {
                        return Err(BridgeError::InvalidJClass(a1));
                    }
                    b.jclasses.get(&a1).cloned()
                };
                let Some(cname) = cname else {
                    return Ok(Some(0));
                };
                if let Some(sup) = host.get_superclass(&cname) {
                    Ok(Some(host.bridge_mut(b_idx).register_class(&sup)))
                } else {
                    Ok(Some(0))
                }
            }
            TrapId::JniIsAssignableFrom => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let (sub_cls, sup_cls) = {
                    let b = host.bridge_mut(b_idx);
                    if a1 == 0 || a2 == 0 {
                        return Err(BridgeError::InvalidJClass(if a1 == 0 { a1 } else { a2 }));
                    }
                    let Some(s1) = b.jclasses.get(&a1).cloned() else {
                        return if b.auto_resolve_jni_metadata {
                            Ok(Some(1))
                        } else {
                            Err(BridgeError::InvalidJClass(a1))
                        };
                    };
                    let Some(s2) = b.jclasses.get(&a2).cloned() else {
                        return if b.auto_resolve_jni_metadata {
                            Ok(Some(1))
                        } else {
                            Err(BridgeError::InvalidJClass(a2))
                        };
                    };
                    (s1, s2)
                };
                Ok(Some(u64::from(host.is_assignable_from(&sub_cls, &sup_cls))))
            }
            TrapId::JniIsInstanceOf => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let target_cls = {
                    let b = host.bridge_mut(b_idx);
                    if a2 == 0 || (!b.jclasses.contains_key(&a2) && !b.auto_resolve_jni_metadata) {
                        return Err(BridgeError::InvalidJClass(a2));
                    }
                    b.jclasses.get(&a2).cloned()
                };
                if a1 == 0 {
                    return Ok(Some(0));
                }
                let Some(cls_name) = target_cls else {
                    return Ok(Some(1));
                };
                Ok(Some(u64::from(host.is_instance_of(b_idx, a1, &cls_name))))
            }
            TrapId::JniAllocObject
            | TrapId::JniNewObject
            | TrapId::JniNewObjectV
            | TrapId::JniNewObjectA => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if host.bridge_mut(b_idx).pending_exception.is_some() {
                    return Err(BridgeError::InvalidArgument(
                        "JNI object allocation issued with pending exception",
                    ));
                }
                let cls_name = host
                    .bridge_mut(b_idx)
                    .jclasses
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJClass(a1))?
                    .clone();
                if trap == TrapId::JniAllocObject {
                    return match host.alloc_object(b_idx, &cls_name) {
                        Ok(h) => Ok(Some(h)),
                        Err((ec, em)) => {
                            host.bridge_mut(b_idx).pending_exception = Some((ec, em));
                            Ok(Some(0))
                        }
                    };
                }
                let form = match trap {
                    TrapId::JniNewObjectV => JniCallForm::VaList,
                    TrapId::JniNewObjectA => JniCallForm::JValueArray,
                    _ => JniCallForm::Varargs,
                };
                let ctor_info = {
                    let b = host.bridge_mut(b_idx);
                    b.jmethods.get(&a2).and_then(|e| {
                        let c_cls = b.jclasses.get(&e.class_handle)?.clone();
                        Some((e.is_static, c_cls, e.name.clone(), e.sig.clone()))
                    })
                };
                let Some((is_static, ctor_cls, ctor_name, ctor_sig)) = ctor_info else {
                    return Err(BridgeError::InvalidMethodId(a2));
                };
                if is_static
                    || ctor_name != "<init>"
                    || !host.is_assignable_from(&cls_name, &ctor_cls)
                {
                    return Err(BridgeError::InvalidMethodId(a2));
                }
                let unpacked = {
                    let b = host.bridge_mut(b_idx);
                    Self::unpack_jni_call_args(b.arena.memory(), cpu, vecs, &ctor_sig, form, 3)?
                };
                let obj_h = match host.alloc_object(b_idx, &cls_name) {
                    Ok(h) => h,
                    Err((ec, em)) => {
                        host.bridge_mut(b_idx).pending_exception = Some((ec, em));
                        return Ok(Some(0));
                    }
                };
                match host.call_method(
                    b_idx, obj_h, &cls_name, &ctor_name, &ctor_sig, false, true, &unpacked,
                ) {
                    Ok(_) => Ok(Some(obj_h)),
                    Err((ec, em)) => {
                        host.bridge_mut(b_idx).pending_exception = Some((ec, em));
                        Ok(Some(0))
                    }
                }
            }
            TrapId::JniGetFieldId | TrapId::JniGetStaticFieldId => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = trap == TrapId::JniGetStaticFieldId;
                let (cls_name, name, sig, existing, auto_res) = {
                    let b = host.bridge_mut(b_idx);
                    let cls_name = b
                        .jclasses
                        .get(&a1)
                        .ok_or(BridgeError::InvalidJClass(a1))?
                        .clone();
                    let name = read_guest_cstr(b.arena.memory(), a2)?;
                    let sig = read_guest_cstr(b.arena.memory(), cpu.read(x(3), Width::X64))?;
                    let existing = b
                        .jfield_lookup
                        .get(&(a1, name.clone(), sig.clone(), is_static))
                        .copied();
                    (cls_name, name, sig, existing, b.auto_resolve_jni_metadata)
                };
                if let Some(fid) = existing {
                    return Ok(Some(fid));
                }
                if host.has_field(&cls_name, &name, &sig, is_static)
                    || (!host.is_dex_class(&cls_name)
                        && auto_res
                        && !name.is_empty()
                        && !sig.is_empty())
                {
                    let fid = host
                        .bridge_mut(b_idx)
                        .register_field(&cls_name, &name, &sig, is_static);
                    return Ok(Some(fid));
                }
                host.bridge_mut(b_idx).pending_exception = Some((
                    "java/lang/NoSuchFieldError".to_owned(),
                    format!("{name}:{sig}"),
                ));
                Ok(Some(0))
            }
            TrapId::JniGetField
            | TrapId::JniGetStaticField
            | TrapId::JniGetFloatField
            | TrapId::JniGetDoubleField
            | TrapId::JniGetStaticFloatField
            | TrapId::JniGetStaticDoubleField => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = matches!(
                    trap,
                    TrapId::JniGetStaticField
                        | TrapId::JniGetStaticFloatField
                        | TrapId::JniGetStaticDoubleField
                );
                let (cls_name, caller_cls, fname, fsig) = {
                    let b = host.bridge_mut(b_idx);
                    let entry = b
                        .jfields
                        .get(&a2)
                        .ok_or(BridgeError::InvalidFieldId(a2))?
                        .clone();
                    if entry.is_static != is_static {
                        return Err(BridgeError::InvalidFieldId(a2));
                    }
                    let cls_name = b
                        .jclasses
                        .get(&entry.class_handle)
                        .ok_or(BridgeError::InvalidJClass(entry.class_handle))?
                        .clone();
                    let caller_cls = if is_static {
                        Some(
                            b.jclasses
                                .get(&a1)
                                .ok_or(BridgeError::InvalidJClass(a1))?
                                .clone(),
                        )
                    } else {
                        None
                    };
                    (cls_name, caller_cls, entry.name, entry.sig)
                };
                if let Some(ref ccls) = caller_cls
                    && ccls != &cls_name
                    && !host.is_assignable_from(ccls, &cls_name)
                {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                if !is_static && a1 == 0 {
                    host.bridge_mut(b_idx).pending_exception = Some((
                        "java/lang/NullPointerException".to_owned(),
                        format!("GetField {fname} on null jobject"),
                    ));
                    return Ok(Some(0));
                }
                match host.get_field(b_idx, a1, &cls_name, &fname, &fsig, is_static) {
                    Ok(val) => {
                        if matches!(
                            trap,
                            TrapId::JniGetFloatField | TrapId::JniGetStaticFloatField
                        ) {
                            vecs.lo[0] = val & 0xffff_ffff;
                            vecs.hi[0] = 0;
                        } else if matches!(
                            trap,
                            TrapId::JniGetDoubleField | TrapId::JniGetStaticDoubleField
                        ) {
                            vecs.lo[0] = val;
                            vecs.hi[0] = 0;
                        }
                        Ok(Some(val))
                    }
                    Err((ec, em)) => {
                        host.bridge_mut(b_idx).pending_exception = Some((ec, em));
                        Ok(Some(0))
                    }
                }
            }
            TrapId::JniSetField
            | TrapId::JniSetStaticField
            | TrapId::JniSetFloatField
            | TrapId::JniSetDoubleField
            | TrapId::JniSetStaticFloatField
            | TrapId::JniSetStaticDoubleField => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = matches!(
                    trap,
                    TrapId::JniSetStaticField
                        | TrapId::JniSetStaticFloatField
                        | TrapId::JniSetStaticDoubleField
                );
                let (cls_name, caller_cls, fname, fsig) = {
                    let b = host.bridge_mut(b_idx);
                    let entry = b
                        .jfields
                        .get(&a2)
                        .ok_or(BridgeError::InvalidFieldId(a2))?
                        .clone();
                    if entry.is_static != is_static {
                        return Err(BridgeError::InvalidFieldId(a2));
                    }
                    let cls_name = b
                        .jclasses
                        .get(&entry.class_handle)
                        .ok_or(BridgeError::InvalidJClass(entry.class_handle))?
                        .clone();
                    let caller_cls = if is_static {
                        Some(
                            b.jclasses
                                .get(&a1)
                                .ok_or(BridgeError::InvalidJClass(a1))?
                                .clone(),
                        )
                    } else {
                        None
                    };
                    (cls_name, caller_cls, entry.name, entry.sig)
                };
                if let Some(ref ccls) = caller_cls
                    && ccls != &cls_name
                    && !host.is_assignable_from(ccls, &cls_name)
                {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                if !is_static && a1 == 0 {
                    host.bridge_mut(b_idx).pending_exception = Some((
                        "java/lang/NullPointerException".to_owned(),
                        format!("SetField {fname} on null jobject"),
                    ));
                    return Ok(Some(0));
                }
                let raw_val = if matches!(
                    trap,
                    TrapId::JniSetFloatField | TrapId::JniSetStaticFloatField
                ) {
                    vecs.lo[0] & 0xffff_ffff
                } else if matches!(
                    trap,
                    TrapId::JniSetDoubleField | TrapId::JniSetStaticDoubleField
                ) {
                    vecs.lo[0]
                } else {
                    cpu.read(x(3), Width::X64)
                };
                if let Err((ec, em)) =
                    host.set_field(b_idx, a1, &cls_name, &fname, &fsig, is_static, raw_val)
                {
                    host.bridge_mut(b_idx).pending_exception = Some((ec, em));
                }
                Ok(Some(0))
            }
            TrapId::JniGetMethodId | TrapId::JniGetStaticMethodId => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = trap == TrapId::JniGetStaticMethodId;
                let (cls_name, name, sig, existing, auto_res) = {
                    let b = host.bridge_mut(b_idx);
                    let cls_name = b
                        .jclasses
                        .get(&a1)
                        .ok_or(BridgeError::InvalidJClass(a1))?
                        .clone();
                    let name = read_guest_cstr(b.arena.memory(), a2)?;
                    let sig = read_guest_cstr(b.arena.memory(), cpu.read(x(3), Width::X64))?;
                    let existing = b
                        .jmethod_lookup
                        .get(&(a1, name.clone(), sig.clone(), is_static))
                        .copied();
                    (cls_name, name, sig, existing, b.auto_resolve_jni_metadata)
                };
                if let Some(mid) = existing {
                    return Ok(Some(mid));
                }
                if host.has_method(&cls_name, &name, &sig, is_static) {
                    let mid = host
                        .bridge_mut(b_idx)
                        .register_host_method(a1, &name, &sig, is_static);
                    return Ok(Some(mid));
                }
                if !host.is_dex_class(&cls_name)
                    && auto_res
                    && !name.is_empty()
                    && sig.starts_with('(')
                {
                    return Ok(None);
                }
                host.bridge_mut(b_idx).pending_exception = Some((
                    "java/lang/NoSuchMethodError".to_owned(),
                    format!("{name}{sig}"),
                ));
                Ok(Some(0))
            }
            TrapId::JniCallIntMethod
            | TrapId::JniCallVoidMethod
            | TrapId::JniCallStaticIntMethod
            | TrapId::JniCallStaticVoidMethod
            | TrapId::JniCallMethodV
            | TrapId::JniCallMethodA
            | TrapId::JniCallNonvirtualMethod
            | TrapId::JniCallNonvirtualMethodV
            | TrapId::JniCallNonvirtualMethodA
            | TrapId::JniCallStaticMethodV
            | TrapId::JniCallStaticMethodA => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = matches!(
                    trap,
                    TrapId::JniCallStaticIntMethod
                        | TrapId::JniCallStaticVoidMethod
                        | TrapId::JniCallStaticMethodV
                        | TrapId::JniCallStaticMethodA
                );
                let nonvirt = matches!(
                    trap,
                    TrapId::JniCallNonvirtualMethod
                        | TrapId::JniCallNonvirtualMethodV
                        | TrapId::JniCallNonvirtualMethodA
                );
                let form = match trap {
                    TrapId::JniCallMethodV
                    | TrapId::JniCallNonvirtualMethodV
                    | TrapId::JniCallStaticMethodV => JniCallForm::VaList,
                    TrapId::JniCallMethodA
                    | TrapId::JniCallNonvirtualMethodA
                    | TrapId::JniCallStaticMethodA => JniCallForm::JValueArray,
                    _ => JniCallForm::Varargs,
                };
                let (mid, has_custom_cb, target_cls_name, static_caller_cls, mname, msig, unpacked) = {
                    let b = host.bridge_mut(b_idx);
                    if b.pending_exception.is_some() {
                        return Err(BridgeError::InvalidArgument(
                            "JNI call issued with pending exception",
                        ));
                    }
                    let mid = if nonvirt {
                        if !b.jclasses.contains_key(&a2) {
                            return Err(BridgeError::InvalidJClass(a2));
                        }
                        cpu.read(x(3), Width::X64)
                    } else {
                        a2
                    };
                    let entry = b
                        .jmethods
                        .get(&mid)
                        .ok_or(BridgeError::InvalidMethodId(mid))?;
                    if entry.is_static != is_static {
                        return Err(BridgeError::InvalidMethodId(mid));
                    }
                    let static_caller_cls = if is_static {
                        Some(
                            b.jclasses
                                .get(&a1)
                                .ok_or(BridgeError::InvalidJClass(a1))?
                                .clone(),
                        )
                    } else {
                        None
                    };
                    if entry.callback.is_some() {
                        if is_static && entry.class_handle != a1 {
                            return Err(BridgeError::InvalidJClass(a1));
                        }
                        return Ok(None);
                    }
                    let cls_h = if nonvirt { a2 } else { entry.class_handle };
                    let cls_name = b
                        .jclasses
                        .get(&cls_h)
                        .ok_or(BridgeError::InvalidJClass(cls_h))?
                        .clone();
                    let mname = entry.name.clone();
                    let msig = entry.sig.clone();
                    let first_reg = if nonvirt { 4u8 } else { 3u8 };
                    let unpacked = Self::unpack_jni_call_args(
                        b.arena.memory(),
                        cpu,
                        vecs,
                        &msig,
                        form,
                        first_reg,
                    )?;
                    (
                        mid,
                        false,
                        cls_name,
                        static_caller_cls,
                        mname,
                        msig,
                        unpacked,
                    )
                };
                let _ = (mid, has_custom_cb);
                if let Some(ref ccls) = static_caller_cls
                    && ccls != &target_cls_name
                    && !host.is_assignable_from(ccls, &target_cls_name)
                {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                if !is_static && a1 == 0 {
                    host.bridge_mut(b_idx).pending_exception = Some((
                        "java/lang/NullPointerException".to_owned(),
                        format!("CallMethod {mname} on null jobject"),
                    ));
                    return Ok(Some(0));
                }
                let ret_desc = msig.rsplit(')').next().unwrap_or("V").to_owned();
                match host.call_method(
                    b_idx,
                    a1,
                    &target_cls_name,
                    &mname,
                    &msig,
                    is_static,
                    nonvirt,
                    &unpacked,
                ) {
                    Ok(bits) => {
                        if ret_desc == "F" {
                            vecs.lo[0] = bits & 0xffff_ffff;
                            vecs.hi[0] = 0;
                        } else if ret_desc == "D" {
                            vecs.lo[0] = bits;
                            vecs.hi[0] = 0;
                        }
                        Ok(Some(if ret_desc == "V" { 0 } else { bits }))
                    }
                    Err((ec, em)) => {
                        host.bridge_mut(b_idx).pending_exception = Some((ec, em));
                        Ok(Some(0))
                    }
                }
            }
            _ => Ok(None),
        }
    }

    fn try_dispatch_libm_aapcs64(
        &mut self,
        trap: TrapId,
        a0: u64,
        a1: u64,
        vecs: Option<&mut VecRegs>,
    ) -> Result<Option<u64>, BridgeError> {
        let Some(regs) = vecs else {
            return Ok(None);
        };
        let d0 = f64::from_bits(regs.lo[0]);
        let d1 = f64::from_bits(regs.lo[1]);
        let s0 = f32::from_bits(regs.lo[0] as u32);
        let s1 = f32::from_bits(regs.lo[1] as u32);
        let set_d0 = |r: &mut VecRegs, v: f64| {
            r.lo[0] = v.to_bits();
            r.hi[0] = 0;
        };
        let set_s0 = |r: &mut VecRegs, v: f32| {
            r.lo[0] = u64::from(v.to_bits());
            r.hi[0] = 0;
        };
        match trap {
            TrapId::LibmSqrt => set_d0(regs, d0.sqrt()),
            TrapId::LibmFloor => set_d0(regs, d0.floor()),
            TrapId::LibmCeil => set_d0(regs, d0.ceil()),
            TrapId::LibmFabs => set_d0(regs, d0.abs()),
            TrapId::LibmSin => set_d0(regs, d0.sin()),
            TrapId::LibmCos => set_d0(regs, d0.cos()),
            TrapId::LibmPow | TrapId::LibmPowl => set_d0(regs, d0.powf(d1)),
            TrapId::LibmExp => set_d0(regs, d0.exp()),
            TrapId::LibmLog => set_d0(regs, d0.ln()),
            TrapId::LibmAcos => set_d0(regs, d0.acos()),
            TrapId::LibmAsin => set_d0(regs, d0.asin()),
            TrapId::LibmAtan => set_d0(regs, d0.atan()),
            TrapId::LibmAtan2 => set_d0(regs, d0.atan2(d1)),
            TrapId::LibmCbrt => set_d0(regs, d0.cbrt()),
            TrapId::LibmExp2 => set_d0(regs, d0.exp2()),
            TrapId::LibmExpm1 => set_d0(regs, d0.exp_m1()),
            TrapId::LibmFmod => set_d0(regs, d0 % d1),
            TrapId::LibmLdexp | TrapId::LibmScalbn => set_d0(regs, ldexp_ieee_f64(d0, a0 as i32)),
            TrapId::LibmLog10 => set_d0(regs, d0.log10()),
            TrapId::LibmLog2 => set_d0(regs, d0.log2()),
            TrapId::LibmRound | TrapId::LibmRoundl => set_d0(regs, d0.round()),
            TrapId::LibmSinh => set_d0(regs, d0.sinh()),
            TrapId::LibmCosh => set_d0(regs, d0.cosh()),
            TrapId::LibmTan => set_d0(regs, d0.tan()),
            TrapId::LibmTanh => set_d0(regs, d0.tanh()),
            TrapId::LibmLog1p => set_d0(regs, d0.ln_1p()),
            TrapId::LibmAcosh => set_d0(regs, d0.acosh()),
            TrapId::LibmAsinh => set_d0(regs, d0.asinh()),
            TrapId::LibmAtanh => set_d0(regs, d0.atanh()),
            TrapId::LibmErf => set_d0(regs, compute_erf_f64(d0)),
            TrapId::LibmHypot => set_d0(regs, d0.hypot(d1)),
            TrapId::LibmRemainder => {
                let r = if d0.is_nan() || d1.is_nan() || d0.is_infinite() || d1 == 0.0 {
                    f64::NAN
                } else if d1.is_infinite() {
                    d0
                } else {
                    d0 - (d0 / d1).round_ties_even() * d1
                };
                set_d0(regs, r);
            }
            TrapId::LibmNextafter => {
                let r = if d0.is_nan() || d1.is_nan() {
                    f64::NAN
                } else if d0 == d1 {
                    d1
                } else if d0 < d1 {
                    d0.next_up()
                } else {
                    d0.next_down()
                };
                set_d0(regs, r);
            }
            TrapId::LibmNan => set_d0(regs, f64::NAN),
            TrapId::LibmFrexp => {
                let (m, exp) = frexp_ieee_f64(d0);
                if a0 != 0 {
                    self.arena.memory_mut().write_u32(a0, exp as u32)?;
                }
                set_d0(regs, m);
            }
            TrapId::LibmModf => {
                let ip = d0.trunc();
                if a0 != 0 {
                    self.arena.memory_mut().write_u64(a0, ip.to_bits())?;
                }
                set_d0(regs, d0 - ip);
            }
            TrapId::LibmSincos => {
                if a0 != 0 {
                    self.arena.memory_mut().write_u64(a0, d0.sin().to_bits())?;
                }
                if a1 != 0 {
                    self.arena.memory_mut().write_u64(a1, d0.cos().to_bits())?;
                }
                return Ok(Some(0));
            }
            TrapId::LibmIlogb => {
                let res = if d0 == 0.0 {
                    i64::from(i32::MIN) as u64
                } else if !d0.is_finite() {
                    u64::from(i32::MAX as u32)
                } else {
                    i64::from(frexp_ieee_f64(d0).1 - 1) as u64
                };
                return Ok(Some(res));
            }
            TrapId::LibmLlroundl => return Ok(Some((d0.round() as i64) as u64)),
            TrapId::LibmAcosf => set_s0(regs, s0.acos()),
            TrapId::LibmAsinf => set_s0(regs, s0.asin()),
            TrapId::LibmAtanf => set_s0(regs, s0.atan()),
            TrapId::LibmAtan2f => set_s0(regs, s0.atan2(s1)),
            TrapId::LibmCbrtf => set_s0(regs, s0.cbrt()),
            TrapId::LibmCosf => set_s0(regs, s0.cos()),
            TrapId::LibmCoshf => set_s0(regs, s0.cosh()),
            TrapId::LibmExpf => set_s0(regs, s0.exp()),
            TrapId::LibmExp2f => set_s0(regs, s0.exp2()),
            TrapId::LibmExpm1f => set_s0(regs, s0.exp_m1()),
            TrapId::LibmFmodf => set_s0(regs, s0 % s1),
            TrapId::LibmHypotf => set_s0(regs, s0.hypot(s1)),
            TrapId::LibmLdexpf => set_s0(regs, ldexp_ieee_f32(s0, a0 as i32)),
            TrapId::LibmLogf => set_s0(regs, s0.ln()),
            TrapId::LibmLog10f => set_s0(regs, s0.log10()),
            TrapId::LibmLog2f => set_s0(regs, s0.log2()),
            TrapId::LibmLog1pf => set_s0(regs, s0.ln_1p()),
            TrapId::LibmPowf => set_s0(regs, s0.powf(s1)),
            TrapId::LibmRemainderf => {
                let r = if s0.is_nan() || s1.is_nan() || s0.is_infinite() || s1 == 0.0 {
                    f32::NAN
                } else if s1.is_infinite() {
                    s0
                } else {
                    s0 - (s0 / s1).round_ties_even() * s1
                };
                set_s0(regs, r);
            }
            TrapId::LibmSinf => set_s0(regs, s0.sin()),
            TrapId::LibmSinhf => set_s0(regs, s0.sinh()),
            TrapId::LibmTanf => set_s0(regs, s0.tan()),
            TrapId::LibmTanhf => set_s0(regs, s0.tanh()),
            TrapId::LibmAcoshf => set_s0(regs, s0.acosh()),
            TrapId::LibmAsinhf => set_s0(regs, s0.asinh()),
            TrapId::LibmAtanhf => set_s0(regs, s0.atanh()),
            TrapId::LibmErff => set_s0(regs, compute_erf_f64(s0 as f64) as f32),
            TrapId::LibmErfcf => set_s0(regs, (1.0 - compute_erf_f64(s0 as f64)) as f32),
            TrapId::LibmNanf => set_s0(regs, f32::NAN),
            TrapId::LibmNextafterf => {
                let r = if s0.is_nan() || s1.is_nan() {
                    f32::NAN
                } else if s0 == s1 {
                    s1
                } else if s0 < s1 {
                    s0.next_up()
                } else {
                    s0.next_down()
                };
                set_s0(regs, r);
            }
            TrapId::LibmRemquof => {
                let (r, q_i32) = if s0.is_nan() || s1.is_nan() || s0.is_infinite() || s1 == 0.0 {
                    (f32::NAN, 0i32)
                } else if s1.is_infinite() {
                    (s0, 0i32)
                } else {
                    let q = (s0 / s1).round_ties_even();
                    (s0 - q * s1, q as i32)
                };
                if a0 != 0 {
                    self.arena.memory_mut().write_u32(a0, q_i32 as u32)?;
                }
                set_s0(regs, r);
            }
            TrapId::LibmFrexpf => {
                let (m, exp) = frexp_ieee_f32(s0);
                if a0 != 0 {
                    self.arena.memory_mut().write_u32(a0, exp as u32)?;
                }
                set_s0(regs, m);
            }
            TrapId::LibmModff => {
                let ip = s0.trunc();
                if a0 != 0 {
                    self.arena.memory_mut().write_u32(a0, ip.to_bits())?;
                }
                set_s0(regs, s0 - ip);
            }
            TrapId::LibmSincosf => {
                if a0 != 0 {
                    self.arena.memory_mut().write_u32(a0, s0.sin().to_bits())?;
                }
                if a1 != 0 {
                    self.arena.memory_mut().write_u32(a1, s0.cos().to_bits())?;
                }
                return Ok(Some(0));
            }
            TrapId::LibmFinitef => return Ok(Some(u64::from(s0.is_finite()))),
            TrapId::LibmIlogbf => {
                let res = if s0 == 0.0 {
                    i64::from(i32::MIN) as u64
                } else if !s0.is_finite() {
                    u64::from(i32::MAX as u32)
                } else {
                    i64::from(frexp_ieee_f32(s0).1 - 1) as u64
                };
                return Ok(Some(res));
            }
            _ => return Ok(None),
        }
        Ok(Some(a0))
    }

    /// Bounded Linux AArch64 syscall dispatcher (`X8` = `nr`, `X0..X5` = `args`).
    /// Unsupported syscall numbers fail closed with `-ENOSYS` (`-38`).
    pub fn syscall_dispatch(&mut self, nr: u64, args: [u64; 6]) -> i64 {
        match nr {
            SYS_GETPID => self.pid as i64,
            SYS_GETPPID => DEFAULT_PPID as i64,
            SYS_GETUID | SYS_GETEUID => DEFAULT_UID as i64,
            SYS_GETGID | SYS_GETEGID => DEFAULT_GID as i64,
            SYS_GETTID => self.tid as i64,
            SYS_SCHED_YIELD => 0,
            SYS_GETRUSAGE => self.sys_getrusage(args[0], args[1]),
            SYS_PRCTL => self.sys_prctl(args[0], args[1]),
            SYS_GETTIMEOFDAY => self.sys_gettimeofday(args[0], args[1]),
            SYS_MADVISE => self.sys_madvise(args[0], args[1], args[2]),
            SYS_UNAME => self.sys_uname(args[0]),
            SYS_SIGALTSTACK => self.sys_sigaltstack(args[0], args[1]),
            SYS_RT_SIGACTION => self.sys_rt_sigaction(args[0], args[1], args[2], args[3]),
            SYS_RT_SIGPROCMASK => self.sys_rt_sigprocmask(args[0], args[1], args[2], args[3]),
            SYS_NANOSLEEP => self.sys_nanosleep(args[0], args[1]),
            SYS_GETRANDOM => self.sys_getrandom(args[0], args[1], args[2]),
            SYS_MEMFD_CREATE => self.sys_memfd_create(args[0], args[1]),
            SYS_FUTEX => self.sys_futex(args[0], args[1], args[2], args[3]),
            SYS_EVENTFD2 => self.sys_eventfd2(args[0], args[1]),
            SYS_EPOLL_CREATE1 => self.sys_epoll_create1(args[0]),
            SYS_EPOLL_CTL => self.sys_epoll_ctl(args[0], args[1], args[2], args[3]),
            SYS_EPOLL_PWAIT => {
                self.sys_epoll_pwait(args[0], args[1], args[2], args[3], args[4], args[5])
            }
            SYS_DUP => self.sys_dup(args[0]),
            SYS_DUP3 => self.sys_dup3(args[0], args[1], args[2]),
            SYS_FCNTL => self.sys_fcntl(args[0], args[1], args[2]),
            SYS_SOCKETPAIR => self.sys_socketpair(args[0], args[1], args[2], args[3]),
            SYS_OPENAT => self.sys_openat(args[0], args[1], args[2], args[3]),
            SYS_CLOSE => self.sys_close(args[0]),
            SYS_PIPE2 => self.sys_pipe2(args[0], args[1]),
            SYS_LSEEK => self.sys_lseek(args[0], args[1] as i64, args[2]),
            SYS_READ => self.sys_read(args[0], args[1], args[2]),
            SYS_FSTAT => self.sys_fstat(args[0], args[1]),
            SYS_CLOCK_GETTIME => self.sys_clock_gettime(args[0], args[1]),
            SYS_BRK => self.sys_brk(args[0]),
            SYS_MMAP => self.sys_mmap(args[0], args[1], args[2], args[3], args[4], args[5]),
            SYS_MUNMAP => self.sys_munmap(args[0], args[1]),
            SYS_MPROTECT => self.sys_mprotect(args[0], args[1], args[2]),
            SYS_WRITE => self.sys_write(args[0], args[1], args[2]),
            SYS_EXIT_GROUP => {
                let status = (args[0] & 0xff) as i32;
                self.exit_status = Some(status);
                i64::from(status)
            }
            _ => -i64::from(ENOSYS),
        }
    }

    fn sys_getrusage(&mut self, who: u64, usage_ptr: u64) -> i64 {
        let who_i32 = who as i32;
        if who_i32 != RUSAGE_SELF && who_i32 != RUSAGE_CHILDREN && who_i32 != RUSAGE_THREAD {
            return -i64::from(EINVAL);
        }
        if usage_ptr == 0 {
            return -i64::from(EFAULT);
        }
        // Linux AArch64 struct rusage is 144 bytes (honest zeroed stub).
        match self.arena.memory_mut().write(usage_ptr, &[0u8; 144]) {
            Ok(()) => 0,
            Err(_) => -i64::from(EFAULT),
        }
    }

    fn sys_prctl(&mut self, option: u64, arg2: u64) -> i64 {
        match option {
            PR_SET_NAME => {
                let Ok(bytes) = read_guest_cstr_bytes(self.arena.memory(), arg2) else {
                    return -i64::from(EFAULT);
                };
                let capped = &bytes[..bytes.len().min(15)];
                let Ok(name) = std::str::from_utf8(capped) else {
                    return -i64::from(EINVAL);
                };
                self.thread_name = name.to_owned();
                0
            }
            PR_GET_NAME => {
                if arg2 == 0 {
                    return -i64::from(EFAULT);
                }
                let mut out = [0u8; 16];
                let raw = self.thread_name.as_bytes();
                let n = raw.len().min(15);
                out[..n].copy_from_slice(&raw[..n]);
                match self.arena.memory_mut().write(arg2, &out) {
                    Ok(()) => 0,
                    Err(_) => -i64::from(EFAULT),
                }
            }
            // Advisory THP disable query/set and Android Bionic PR_SET_VMA anonymous VMA naming.
            41 | 42 | 0x5356_4d41 => 0,
            _ => -i64::from(EINVAL),
        }
    }

    fn sys_gettimeofday(&mut self, tv_ptr: u64, tz_ptr: u64) -> i64 {
        if tv_ptr != 0 {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let mut tv = [0u8; 16];
            tv[..8].copy_from_slice(&(dur.as_secs() as i64).to_le_bytes());
            tv[8..16].copy_from_slice(&i64::from(dur.subsec_micros()).to_le_bytes());
            if self.arena.memory_mut().write(tv_ptr, &tv).is_err() {
                return -i64::from(EFAULT);
            }
        }
        if tz_ptr != 0 && self.arena.memory_mut().write(tz_ptr, &[0u8; 8]).is_err() {
            return -i64::from(EFAULT);
        }
        0
    }

    fn sys_madvise(&self, addr: u64, length: u64, advice: u64) -> i64 {
        if addr == 0 || !addr.is_multiple_of(PAGE) || length == 0 {
            return -i64::from(EINVAL);
        }
        match advice {
            MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_DONTNEED
            | MADV_FREE
            | 9..=21 => 0,
            _ => -i64::from(EINVAL),
        }
    }

    fn sys_uname(&mut self, buf_ptr: u64) -> i64 {
        if buf_ptr == 0 {
            return -i64::from(EFAULT);
        }
        // Linux AArch64 struct utsname: 6 x 65-byte fields = 390 bytes.
        let mut uts = [0u8; 6 * 65];
        let fields: [&[u8]; 6] = [
            b"Linux",
            b"a64_runtime",
            b"6.1.0-a64_runtime",
            b"#1 a64_runtime",
            b"aarch64",
            b"(none)",
        ];
        for (i, val) in fields.iter().enumerate() {
            let off = i * 65;
            uts[off..off + val.len()].copy_from_slice(val);
        }
        match self.arena.memory_mut().write(buf_ptr, &uts) {
            Ok(()) => 0,
            Err(_) => -i64::from(EFAULT),
        }
    }

    /// Validated non-blocking nanosleep stub: rejects negative/invalid `timespec`,
    /// zeroes `rem` if non-null, and returns `0` without stalling execution.
    fn sys_nanosleep(&mut self, req_ptr: u64, rem_ptr: u64) -> i64 {
        if req_ptr == 0 {
            return -i64::from(EFAULT);
        }
        let mut ts = [0u8; 16];
        if self.arena.memory().read(req_ptr, &mut ts).is_err() {
            return -i64::from(EFAULT);
        }
        let sec = i64::from_le_bytes(ts[..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return -i64::from(EINVAL);
        }
        if rem_ptr != 0 && self.arena.memory_mut().write(rem_ptr, &[0u8; 16]).is_err() {
            return -i64::from(EFAULT);
        }
        0
    }

    /// Deterministic non-cryptographic test entropy via SplitMix64 when explicitly
    /// seeded with `seed_test_rng`; fails closed with `-ENOSYS` when unseeded.
    fn sys_getrandom(&mut self, buf_ptr: u64, buflen: u64, flags: u64) -> i64 {
        let Some(mut state) = self.test_rng_state else {
            return -i64::from(ENOSYS);
        };
        if flags & !(GRND_NONBLOCK | GRND_RANDOM) != 0 {
            return -i64::from(EINVAL);
        }
        if buflen == 0 {
            return 0;
        }
        if buf_ptr == 0 {
            return -i64::from(EFAULT);
        }
        if buflen > MAX_WRITE_BYTES as u64 {
            return -i64::from(EINVAL);
        }
        let n = buflen as usize;
        let mut out = vec![0u8; n];
        for chunk in out.chunks_mut(8) {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        if self.arena.memory_mut().write(buf_ptr, &out).is_err() {
            return -i64::from(EFAULT);
        }
        self.test_rng_state = Some(state);
        n as i64
    }

    fn sys_futex(&mut self, uaddr: u64, op: u64, val: u64, timeout: u64) -> i64 {
        let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
        if uaddr == 0 || !uaddr.is_multiple_of(4) {
            return -i64::from(EINVAL);
        }
        let Ok(cur) = self.arena.memory().read_u32(uaddr) else {
            return -i64::from(EFAULT);
        };
        match cmd {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                if cur != val as u32 {
                    -i64::from(EAGAIN)
                } else if timeout != 0 {
                    // Single-threaded runtime has no peer thread to wake this futex.
                    -i64::from(ETIMEDOUT)
                } else {
                    -i64::from(EDEADLK)
                }
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => 0,
            _ => -i64::from(ENOSYS),
        }
    }

    fn sys_clock_gettime(&mut self, clk_id: u64, tp_ptr: u64) -> i64 {
        let dur = match clk_id {
            CLOCK_REALTIME | 5 => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
            CLOCK_MONOTONIC | 2 | 3 | CLOCK_MONOTONIC_RAW | 6 | CLOCK_BOOTTIME => {
                self.start_instant.elapsed()
            }
            _ => return -i64::from(EINVAL),
        };
        if tp_ptr == 0 {
            return -i64::from(EFAULT);
        }
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&(dur.as_secs() as i64).to_le_bytes());
        ts[8..16].copy_from_slice(&i64::from(dur.subsec_nanos()).to_le_bytes());
        match self.arena.memory_mut().write(tp_ptr, &ts) {
            Ok(()) => 0,
            Err(_) => -i64::from(EFAULT),
        }
    }

    fn sys_brk(&mut self, addr: u64) -> i64 {
        let max_end = BRK_BASE + BRK_MAX_SPAN;
        if addr == 0 || addr < BRK_BASE || addr > max_end {
            return self.brk_cur as i64;
        }
        let Some(new_mapped_end) = page_align_up(addr) else {
            return self.brk_cur as i64;
        };
        if new_mapped_end > max_end {
            return self.brk_cur as i64;
        }
        if new_mapped_end > self.brk_mapped_end {
            let old_mapped_end = self.brk_mapped_end;
            let mut cursor = old_mapped_end;
            while cursor < new_mapped_end {
                if self
                    .arena
                    .memory_mut()
                    .map(cursor, PAGE as usize, Perms::READ_WRITE, &[])
                    .is_err()
                {
                    while cursor > old_mapped_end {
                        cursor -= PAGE;
                        let _ = self.arena.memory_mut().unmap_exact(cursor, PAGE as usize);
                    }
                    return self.brk_cur as i64;
                }
                cursor += PAGE;
            }
            self.brk_mapped_end = cursor;
        } else if new_mapped_end < self.brk_mapped_end {
            let mut cursor = self.brk_mapped_end;
            while cursor > new_mapped_end {
                let page_base = cursor - PAGE;
                if self
                    .arena
                    .memory_mut()
                    .unmap_exact(page_base, PAGE as usize)
                    .is_err()
                {
                    break;
                }
                cursor = page_base;
            }
            self.brk_mapped_end = cursor;
        }
        self.brk_cur = addr;
        self.brk_cur as i64
    }

    fn sys_mmap(
        &mut self,
        addr: u64,
        length: u64,
        prot: u64,
        flags: u64,
        fd: u64,
        offset: u64,
    ) -> i64 {
        if flags & MAP_ANONYMOUS == 0 || flags & MAP_PRIVATE == 0 {
            return -i64::from(ENOSYS);
        }
        if flags & !(MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE) != 0 {
            return -i64::from(EINVAL);
        }
        // Reject file-backed fd or nonzero offset on anonymous mappings (Linux ignores fd=-1 or fd=0 on MAP_ANONYMOUS).
        let fd_i32 = fd as i32;
        if (fd_i32 != -1 && fd_i32 != 0) || offset != 0 {
            return -i64::from(EINVAL);
        }
        if length == 0 || length > MAX_MMAP_SINGLE_BYTES {
            return -i64::from(EINVAL);
        }
        let perms = match prot_to_perms(prot) {
            Ok(p) => p,
            Err(e) => return -i64::from(e),
        };
        let Some(aligned_len) = page_align_up(length) else {
            return -i64::from(ENOMEM);
        };
        let Ok(len_usize) = usize::try_from(aligned_len) else {
            return -i64::from(ENOMEM);
        };
        let max_end = MMAP_BASE + MMAP_SPAN;
        let base = if flags & MAP_FIXED != 0 {
            if addr == 0 || !addr.is_multiple_of(PAGE) || addr < MMAP_BASE {
                return -i64::from(EINVAL);
            }
            let Some(end) = addr.checked_add(aligned_len) else {
                return -i64::from(ENOMEM);
            };
            if end > max_end {
                return -i64::from(ENOMEM);
            }
            // POSIX MAP_FIXED replaces any existing mmap sub-range at [addr, addr + aligned_len).
            let _ = self.sys_munmap(addr, aligned_len);
            addr
        } else {
            let Some(end) = self.mmap_cursor.checked_add(aligned_len) else {
                return -i64::from(ENOMEM);
            };
            if end > max_end {
                return -i64::from(ENOMEM);
            }
            self.mmap_cursor
        };
        if self
            .arena
            .memory_mut()
            .ensure_unmapped(base, len_usize)
            .is_err()
        {
            return -i64::from(ENOMEM);
        }
        if self
            .arena
            .memory_mut()
            .map(base, len_usize, perms, &[])
            .is_err()
        {
            return -i64::from(ENOMEM);
        }
        self.mmap_regions.insert(
            base,
            MmapRegion {
                len: len_usize,
                perms,
            },
        );
        if flags & MAP_FIXED == 0 {
            self.mmap_cursor = base + aligned_len;
        }
        base as i64
    }

    fn sys_munmap(&mut self, addr: u64, length: u64) -> i64 {
        if addr == 0 || !addr.is_multiple_of(PAGE) || length == 0 {
            return -i64::from(EINVAL);
        }
        let Some(aligned_len) = page_align_up(length) else {
            return -i64::from(EINVAL);
        };
        let Ok(len_usize) = usize::try_from(aligned_len) else {
            return -i64::from(EINVAL);
        };
        let Some(req_end) = addr.checked_add(aligned_len) else {
            return -i64::from(EINVAL);
        };
        if let Some(region) = self.mmap_regions.get(&addr).copied()
            && region.len == len_usize
        {
            if self
                .arena
                .memory_mut()
                .unmap_exact(addr, len_usize)
                .is_err()
            {
                return -i64::from(EINVAL);
            }
            self.mmap_regions.remove(&addr);
            return 0;
        }
        // Page-aligned sub-range or multi-region unmap across contiguous mmap_regions.
        let overlaps: Vec<(u64, MmapRegion)> = self
            .mmap_regions
            .iter()
            .filter_map(|(&b, &r)| {
                let r_end = b.checked_add(r.len as u64)?;
                (b < req_end && r_end > addr).then_some((b, r))
            })
            .collect();
        if overlaps.is_empty() {
            return -i64::from(EINVAL);
        }
        if overlaps[0].0 > addr {
            return -i64::from(EINVAL);
        }
        let last = overlaps[overlaps.len() - 1];
        if last.0 + (last.1.len as u64) < req_end {
            return -i64::from(EINVAL);
        }
        for pair in overlaps.windows(2) {
            if pair[0].0 + (pair[0].1.len as u64) != pair[1].0 {
                return -i64::from(EINVAL);
            }
        }
        for (r_base, region) in overlaps {
            let r_end = r_base + region.len as u64;
            let mut saved = vec![0u8; region.len];
            let had_data =
                region.perms != Perms::NONE && self.arena.memory().read(r_base, &mut saved).is_ok();
            if self
                .arena
                .memory_mut()
                .unmap_exact(r_base, region.len)
                .is_err()
            {
                return -i64::from(EINVAL);
            }
            self.mmap_regions.remove(&r_base);
            if r_base < addr {
                let head_len = (addr - r_base) as usize;
                let init = if had_data { &saved[..head_len] } else { &[] };
                if self
                    .arena
                    .memory_mut()
                    .map(r_base, head_len, region.perms, init)
                    .is_err()
                {
                    return -i64::from(ENOMEM);
                }
                self.mmap_regions.insert(
                    r_base,
                    MmapRegion {
                        len: head_len,
                        perms: region.perms,
                    },
                );
            }
            if r_end > req_end {
                let tail_len = (r_end - req_end) as usize;
                let tail_off = (req_end - r_base) as usize;
                let init = if had_data {
                    &saved[tail_off..tail_off + tail_len]
                } else {
                    &[]
                };
                if self
                    .arena
                    .memory_mut()
                    .map(req_end, tail_len, region.perms, init)
                    .is_err()
                {
                    return -i64::from(ENOMEM);
                }
                self.mmap_regions.insert(
                    req_end,
                    MmapRegion {
                        len: tail_len,
                        perms: region.perms,
                    },
                );
            }
        }
        0
    }

    fn sys_mprotect(&mut self, addr: u64, length: u64, prot: u64) -> i64 {
        if addr == 0 || !addr.is_multiple_of(PAGE) || length == 0 {
            return -i64::from(EINVAL);
        }
        let new_perms = match prot_to_perms(prot) {
            Ok(p) => p,
            Err(e) => return -i64::from(e),
        };
        let Some(aligned_len) = page_align_up(length) else {
            return -i64::from(EINVAL);
        };
        let Ok(len_usize) = usize::try_from(aligned_len) else {
            return -i64::from(EINVAL);
        };
        let Some(req_end) = addr.checked_add(aligned_len) else {
            return -i64::from(EINVAL);
        };
        let overlaps: Vec<(u64, MmapRegion)> = self
            .mmap_regions
            .iter()
            .filter_map(|(&b, &r)| {
                let r_end = b.checked_add(r.len as u64)?;
                (b < req_end && r_end > addr).then_some((b, r))
            })
            .collect();
        if overlaps.is_empty() {
            return -i64::from(EINVAL);
        }
        if overlaps[0].0 > addr {
            return -i64::from(EINVAL);
        }
        let last = overlaps[overlaps.len() - 1];
        if last.0 + (last.1.len as u64) < req_end {
            return -i64::from(EINVAL);
        }
        for pair in overlaps.windows(2) {
            if pair[0].0 + (pair[0].1.len as u64) != pair[1].0 {
                return -i64::from(EINVAL);
            }
        }
        if overlaps.len() == 1 && overlaps[0].1.perms == new_perms {
            return 0;
        }
        let mut mid_buf = vec![0u8; len_usize];
        for (r_base, region) in overlaps {
            let r_end = r_base + region.len as u64;
            let mut saved = vec![0u8; region.len];
            let had_data = if region.perms != Perms::NONE {
                if self.arena.memory().read(r_base, &mut saved).is_err() {
                    return -i64::from(EACCES);
                }
                true
            } else {
                false
            };
            if self
                .arena
                .memory_mut()
                .unmap_exact(r_base, region.len)
                .is_err()
            {
                return -i64::from(EINVAL);
            }
            self.mmap_regions.remove(&r_base);
            if r_base < addr {
                let head_len = (addr - r_base) as usize;
                let init = if had_data { &saved[..head_len] } else { &[] };
                if self
                    .arena
                    .memory_mut()
                    .map(r_base, head_len, region.perms, init)
                    .is_err()
                {
                    return -i64::from(ENOMEM);
                }
                self.mmap_regions.insert(
                    r_base,
                    MmapRegion {
                        len: head_len,
                        perms: region.perms,
                    },
                );
            }
            if had_data {
                let ov_start = r_base.max(addr);
                let ov_end = r_end.min(req_end);
                let src_off = (ov_start - r_base) as usize;
                let dst_off = (ov_start - addr) as usize;
                let ov_len = (ov_end - ov_start) as usize;
                mid_buf[dst_off..dst_off + ov_len]
                    .copy_from_slice(&saved[src_off..src_off + ov_len]);
            }
            if r_end > req_end {
                let tail_len = (r_end - req_end) as usize;
                let tail_off = (req_end - r_base) as usize;
                let init = if had_data {
                    &saved[tail_off..tail_off + tail_len]
                } else {
                    &[]
                };
                if self
                    .arena
                    .memory_mut()
                    .map(req_end, tail_len, region.perms, init)
                    .is_err()
                {
                    return -i64::from(ENOMEM);
                }
                self.mmap_regions.insert(
                    req_end,
                    MmapRegion {
                        len: tail_len,
                        perms: region.perms,
                    },
                );
            }
        }
        if self
            .arena
            .memory_mut()
            .map(addr, len_usize, new_perms, &mid_buf)
            .is_err()
        {
            return -i64::from(ENOMEM);
        }
        self.mmap_regions.insert(
            addr,
            MmapRegion {
                len: len_usize,
                perms: new_perms,
            },
        );
        0
    }

    fn sys_sigaltstack(&mut self, ss_ptr: u64, old_ss_ptr: u64) -> i64 {
        if old_ss_ptr != 0
            && self
                .arena
                .memory_mut()
                .write(old_ss_ptr, &self.sigaltstack)
                .is_err()
        {
            return -i64::from(EFAULT);
        }
        if ss_ptr != 0 {
            let mut raw = [0u8; 24];
            if self.arena.memory().read(ss_ptr, &mut raw).is_err() {
                return -i64::from(EFAULT);
            }
            let sp = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let flags = i32::from_le_bytes(raw[8..12].try_into().unwrap());
            let size = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            if flags != 0 && flags != SS_DISABLE {
                return -i64::from(EINVAL);
            }
            if flags & SS_DISABLE == 0 && (sp == 0 || size < MIN_SIGSTKSZ) {
                return -i64::from(ENOMEM);
            }
            self.sigaltstack = raw;
        }
        0
    }

    /// Bounded in-memory signal action table (never installs host Windows handlers).
    fn sys_rt_sigaction(
        &mut self,
        signum: u64,
        act_ptr: u64,
        oldact_ptr: u64,
        sigsetsize: u64,
    ) -> i64 {
        if sigsetsize != 8 || !(1..=64).contains(&signum) {
            return -i64::from(EINVAL);
        }
        if act_ptr != 0 && (signum == SIGKILL || signum == SIGSTOP) {
            return -i64::from(EINVAL);
        }
        let idx = (signum - 1) as usize;
        if oldact_ptr != 0
            && self
                .arena
                .memory_mut()
                .write(oldact_ptr, &self.sigactions[idx])
                .is_err()
        {
            return -i64::from(EFAULT);
        }
        if act_ptr != 0 {
            let mut raw = [0u8; 32];
            if self.arena.memory().read(act_ptr, &mut raw).is_err() {
                return -i64::from(EFAULT);
            }
            self.sigactions[idx] = raw;
        }
        0
    }

    fn sys_rt_sigprocmask(
        &mut self,
        how: u64,
        set_ptr: u64,
        oldset_ptr: u64,
        sigsetsize: u64,
    ) -> i64 {
        if sigsetsize != 8 {
            return -i64::from(EINVAL);
        }
        if oldset_ptr != 0
            && self
                .arena
                .memory_mut()
                .write_u64(oldset_ptr, self.sigmask)
                .is_err()
        {
            return -i64::from(EFAULT);
        }
        if set_ptr != 0 {
            let Ok(raw_set) = self.arena.memory().read_u64(set_ptr) else {
                return -i64::from(EFAULT);
            };
            let uncatchable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
            let set = raw_set & !uncatchable;
            match how {
                SIG_BLOCK => self.sigmask |= set,
                SIG_UNBLOCK => self.sigmask &= !set,
                SIG_SETMASK => self.sigmask = set,
                _ => return -i64::from(EINVAL),
            }
        }
        0
    }

    fn sys_memfd_create(&mut self, name_ptr: u64, flags: u64) -> i64 {
        if flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING) != 0 {
            return -i64::from(EINVAL);
        }
        let Ok(name) = read_guest_cstr(self.arena.memory(), name_ptr) else {
            return -i64::from(EFAULT);
        };
        if name.is_empty() || name.len() > 249 || name.contains('/') || name.contains('\\') {
            return -i64::from(EINVAL);
        }
        if self.open_fds.len() >= MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        if self.vfs_files.len() >= MAX_VFS_FILES {
            return -i64::from(ENOSPC);
        }
        let Some(fd) = (3..=i32::MAX).find(|cand| !self.open_fds.contains_key(cand)) else {
            return -i64::from(EMFILE);
        };
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        let path = format!("{MEMFD_PREFIX}{ino}_{name}");
        self.vfs_files.insert(
            path.clone(),
            VfsFile {
                data: Vec::new(),
                readonly: false,
                ino,
            },
        );
        let open_id = self.next_open_id;
        self.next_open_id = self.next_open_id.saturating_add(1);
        self.vfs_opens.insert(
            open_id,
            OpenFd {
                path,
                offset: 0,
                readable: true,
                writable: true,
                append: false,
                refs: 1,
            },
        );
        self.fd_cloexec.insert(fd, flags & MFD_CLOEXEC != 0);
        self.open_fds.insert(fd, FdKind::Vfs { open_id });
        i64::from(fd)
    }

    fn sys_openat(&mut self, dirfd: u64, pathname_ptr: u64, flags: u64, _mode: u64) -> i64 {
        if (dirfd as i32) != AT_FDCWD {
            return -i64::from(EBADF);
        }
        let supported = O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC;
        if flags & !supported != 0 {
            return -i64::from(EINVAL);
        }
        let Ok(raw_path) = read_guest_cstr(self.arena.memory(), pathname_ptr) else {
            return -i64::from(EFAULT);
        };
        let norm = match normalize_vfs_path(&raw_path) {
            Ok(p) => p,
            Err(e) => return -i64::from(e),
        };
        if norm.starts_with(MEMFD_PREFIX) {
            return -i64::from(EACCES);
        }
        let acc = flags & O_ACCMODE;
        let (readable, writable) = match acc {
            O_RDONLY => (true, false),
            O_WRONLY => (false, true),
            O_RDWR => (true, true),
            _ => return -i64::from(EINVAL),
        };
        let wants_write = writable || (flags & (O_TRUNC | O_CREAT) != 0);
        if self.open_fds.len() >= MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        if let Some(file) = self.vfs_files.get_mut(&norm) {
            if file.readonly && wants_write {
                return -i64::from(EACCES);
            }
            if flags & O_TRUNC != 0 {
                file.data.clear();
            }
        } else if flags & O_CREAT != 0 {
            if !is_writable_vfs_prefix(&norm) {
                return -i64::from(EACCES);
            }
            if self.vfs_files.len() >= MAX_VFS_FILES {
                return -i64::from(ENOSPC);
            }
            let ino = self.next_ino;
            self.next_ino = self.next_ino.saturating_add(1);
            self.vfs_files.insert(
                norm.clone(),
                VfsFile {
                    data: Vec::new(),
                    readonly: false,
                    ino,
                },
            );
        } else {
            return -i64::from(ENOENT);
        }
        let fd = (3..=i32::MAX)
            .find(|cand| !self.open_fds.contains_key(cand))
            .unwrap_or(-1);
        if fd < 3 {
            return -i64::from(EMFILE);
        }
        let open_id = self.next_open_id;
        self.next_open_id = self.next_open_id.saturating_add(1);
        self.vfs_opens.insert(
            open_id,
            OpenFd {
                path: norm,
                offset: 0,
                readable,
                writable,
                append: flags & O_APPEND != 0,
                refs: 1,
            },
        );
        self.fd_cloexec.insert(fd, flags & O_CLOEXEC != 0);
        self.open_fds.insert(fd, FdKind::Vfs { open_id });
        i64::from(fd)
    }

    fn sys_pipe2(&mut self, pipefd_ptr: u64, flags: u64) -> i64 {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return -i64::from(EINVAL);
        }
        if pipefd_ptr == 0 {
            return -i64::from(EFAULT);
        }
        if self.open_fds.len() + 2 > MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        let mut fds = Vec::with_capacity(2);
        for cand in 3..=i32::MAX {
            if !self.open_fds.contains_key(&cand) {
                fds.push(cand);
                if fds.len() == 2 {
                    break;
                }
            }
        }
        if fds.len() != 2 {
            return -i64::from(EMFILE);
        }
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&fds[0].to_le_bytes());
        raw[4..8].copy_from_slice(&fds[1].to_le_bytes());
        if self.arena.memory_mut().write(pipefd_ptr, &raw).is_err() {
            return -i64::from(EFAULT);
        }
        let pipe_id = self.next_pipe_id;
        self.next_pipe_id = self.next_pipe_id.saturating_add(1);
        let nonblock = flags & O_NONBLOCK != 0;
        self.pipes.insert(
            pipe_id,
            PipeState {
                buf: VecDeque::new(),
                readers: 1,
                writers: 1,
            },
        );
        let cloexec = flags & O_CLOEXEC != 0;
        self.fd_cloexec.insert(fds[0], cloexec);
        self.fd_cloexec.insert(fds[1], cloexec);
        self.open_fds.insert(
            fds[0],
            FdKind::Pipe {
                pipe_id,
                is_write: false,
                nonblock,
            },
        );
        self.open_fds.insert(
            fds[1],
            FdKind::Pipe {
                pipe_id,
                is_write: true,
                nonblock,
            },
        );
        0
    }

    fn sys_eventfd2(&mut self, initval: u64, flags: u64) -> i64 {
        if flags & !(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC) != 0 {
            return -i64::from(EINVAL);
        }
        if initval == u64::MAX {
            return -i64::from(EINVAL);
        }
        if self.open_fds.len() >= MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        let Some(fd) = (3..=i32::MAX).find(|cand| !self.open_fds.contains_key(cand)) else {
            return -i64::from(EMFILE);
        };
        let ev_id = self.next_ev_id;
        self.next_ev_id = self.next_ev_id.saturating_add(1);
        self.eventfds.insert(
            ev_id,
            EventFdState {
                counter: initval,
                refs: 1,
            },
        );
        self.fd_cloexec.insert(fd, flags & EFD_CLOEXEC != 0);
        self.open_fds.insert(
            fd,
            FdKind::EventFd {
                ev_id,
                nonblock: flags & EFD_NONBLOCK != 0,
                semaphore: flags & EFD_SEMAPHORE != 0,
            },
        );
        i64::from(fd)
    }

    fn sys_epoll_create1(&mut self, flags: u64) -> i64 {
        if flags & !EPOLL_CLOEXEC != 0 {
            return -i64::from(EINVAL);
        }
        if self.open_fds.len() >= MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        let Some(fd) = (3..=i32::MAX).find(|cand| !self.open_fds.contains_key(cand)) else {
            return -i64::from(EMFILE);
        };
        let ep_id = self.next_ep_id;
        self.next_ep_id = self.next_ep_id.saturating_add(1);
        self.epolls.insert(
            ep_id,
            EpollState {
                interests: BTreeMap::new(),
                refs: 1,
            },
        );
        self.fd_cloexec.insert(fd, flags & EPOLL_CLOEXEC != 0);
        self.open_fds.insert(fd, FdKind::Epoll { ep_id });
        i64::from(fd)
    }

    fn sys_epoll_ctl(&mut self, epfd: u64, op: u64, fd: u64, event_ptr: u64) -> i64 {
        let epfd_i32 = epfd as i32;
        let fd_i32 = fd as i32;
        if epfd_i32 == fd_i32 {
            return -i64::from(EINVAL);
        }
        let Some(&FdKind::Epoll { ep_id }) = self.open_fds.get(&epfd_i32) else {
            return -i64::from(EBADF);
        };
        if !self.open_fds.contains_key(&fd_i32) {
            return -i64::from(EBADF);
        }
        if op == EPOLL_CTL_DEL {
            let Some(ep) = self.epolls.get_mut(&ep_id) else {
                return -i64::from(EBADF);
            };
            return if ep.interests.remove(&fd_i32).is_some() {
                0
            } else {
                -i64::from(ENOENT)
            };
        }
        if op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD {
            return -i64::from(EINVAL);
        }
        if event_ptr == 0 {
            return -i64::from(EFAULT);
        }
        let mut raw = [0u8; EPOLL_EVENT_SIZE];
        if self.arena.memory().read(event_ptr, &mut raw).is_err() {
            return -i64::from(EFAULT);
        }
        let events = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let data = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let Some(ep) = self.epolls.get_mut(&ep_id) else {
            return -i64::from(EBADF);
        };
        if op == EPOLL_CTL_ADD {
            if ep.interests.contains_key(&fd_i32) {
                return -i64::from(EEXIST);
            }
            if ep.interests.len() >= MAX_EPOLL_INTERESTS {
                return -i64::from(ENOMEM);
            }
            ep.interests.insert(fd_i32, EpollInterest { events, data });
            0
        } else {
            if !ep.interests.contains_key(&fd_i32) {
                return -i64::from(ENOENT);
            }
            ep.interests.insert(fd_i32, EpollInterest { events, data });
            0
        }
    }

    fn bump_fd_ref(&mut self, kind: &FdKind) {
        match *kind {
            FdKind::Vfs { open_id } => {
                if let Some(o) = self.vfs_opens.get_mut(&open_id) {
                    o.refs = o.refs.saturating_add(1);
                }
            }
            FdKind::Pipe {
                pipe_id, is_write, ..
            } => {
                if let Some(p) = self.pipes.get_mut(&pipe_id) {
                    if is_write {
                        p.writers = p.writers.saturating_add(1);
                    } else {
                        p.readers = p.readers.saturating_add(1);
                    }
                }
            }
            FdKind::EventFd { ev_id, .. } => {
                if let Some(e) = self.eventfds.get_mut(&ev_id) {
                    e.refs = e.refs.saturating_add(1);
                }
            }
            FdKind::Epoll { ep_id } => {
                if let Some(e) = self.epolls.get_mut(&ep_id) {
                    e.refs = e.refs.saturating_add(1);
                }
            }
            FdKind::Socket { sock_id, end, .. } => {
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.refs[end] = s.refs[end].saturating_add(1);
                }
            }
        }
    }

    fn sys_dup(&mut self, oldfd: u64) -> i64 {
        let old_i32 = oldfd as i32;
        let Some(kind) = self.open_fds.get(&old_i32).cloned() else {
            return -i64::from(EBADF);
        };
        if self.open_fds.len() >= MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        let Some(new_fd) = (3..=i32::MAX).find(|cand| !self.open_fds.contains_key(cand)) else {
            return -i64::from(EMFILE);
        };
        self.bump_fd_ref(&kind);
        self.fd_cloexec.insert(new_fd, false);
        self.open_fds.insert(new_fd, kind);
        i64::from(new_fd)
    }

    fn sys_dup3(&mut self, oldfd: u64, newfd: u64, flags: u64) -> i64 {
        if flags & !O_CLOEXEC != 0 {
            return -i64::from(EINVAL);
        }
        let old_i32 = oldfd as i32;
        let new_i32 = newfd as i32;
        if old_i32 == new_i32 {
            return -i64::from(EINVAL);
        }
        if new_i32 < 3 || (new_i32 as usize) >= MAX_OPEN_FDS + 3 {
            return -i64::from(EBADF);
        }
        let Some(kind) = self.open_fds.get(&old_i32).cloned() else {
            return -i64::from(EBADF);
        };
        if self.open_fds.contains_key(&new_i32) {
            let _ = self.sys_close(new_i32 as u64);
        }
        self.bump_fd_ref(&kind);
        self.fd_cloexec.insert(new_i32, flags & O_CLOEXEC != 0);
        self.open_fds.insert(new_i32, kind);
        i64::from(new_i32)
    }

    fn sys_socketpair(&mut self, domain: u64, sock_type: u64, protocol: u64, sv_ptr: u64) -> i64 {
        if domain != AF_UNIX {
            return -i64::from(EAFNOSUPPORT);
        }
        let base_type = sock_type & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
        if base_type != SOCK_STREAM || protocol != 0 {
            return -i64::from(EPROTONOSUPPORT);
        }
        if sv_ptr == 0 {
            return -i64::from(EFAULT);
        }
        if self.open_fds.len() + 2 > MAX_OPEN_FDS {
            return -i64::from(EMFILE);
        }
        let mut fds = Vec::with_capacity(2);
        for cand in 3..=i32::MAX {
            if !self.open_fds.contains_key(&cand) {
                fds.push(cand);
                if fds.len() == 2 {
                    break;
                }
            }
        }
        if fds.len() != 2 {
            return -i64::from(EMFILE);
        }
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&fds[0].to_le_bytes());
        raw[4..8].copy_from_slice(&fds[1].to_le_bytes());
        if self.arena.memory_mut().write(sv_ptr, &raw).is_err() {
            return -i64::from(EFAULT);
        }
        let sock_id = self.next_sock_id;
        self.next_sock_id = self.next_sock_id.saturating_add(1);
        let nonblock = sock_type & SOCK_NONBLOCK != 0;
        let cloexec = sock_type & SOCK_CLOEXEC != 0;
        self.sockets.insert(
            sock_id,
            SocketPairState {
                buf_0_to_1: VecDeque::new(),
                buf_1_to_0: VecDeque::new(),
                refs: [1, 1],
            },
        );
        self.fd_cloexec.insert(fds[0], cloexec);
        self.fd_cloexec.insert(fds[1], cloexec);
        self.open_fds.insert(
            fds[0],
            FdKind::Socket {
                sock_id,
                end: 0,
                nonblock,
            },
        );
        self.open_fds.insert(
            fds[1],
            FdKind::Socket {
                sock_id,
                end: 1,
                nonblock,
            },
        );
        0
    }

    fn fd_readiness(&self, target_fd: i32) -> Option<u32> {
        let kind = self.open_fds.get(&target_fd)?;
        let avail = match kind {
            FdKind::Pipe {
                pipe_id, is_write, ..
            } => {
                let pipe = self.pipes.get(pipe_id)?;
                if *is_write {
                    let mut m = 0u32;
                    if pipe.buf.len() < MAX_PIPE_BYTES && pipe.readers > 0 {
                        m |= EPOLLOUT;
                    }
                    if pipe.readers == 0 {
                        m |= EPOLLERR;
                    }
                    m
                } else {
                    let mut m = 0u32;
                    if !pipe.buf.is_empty() {
                        m |= EPOLLIN;
                    }
                    if pipe.writers == 0 {
                        m |= EPOLLHUP;
                    }
                    m
                }
            }
            FdKind::EventFd { ev_id, .. } => {
                let ev = self.eventfds.get(ev_id)?;
                let mut m = 0u32;
                if ev.counter > 0 {
                    m |= EPOLLIN;
                }
                if ev.counter < u64::MAX - 1 {
                    m |= EPOLLOUT;
                }
                m
            }
            FdKind::Vfs { open_id } => {
                let open = self.vfs_opens.get(open_id)?;
                let mut m = 0u32;
                if open.readable {
                    m |= EPOLLIN;
                }
                if open.writable {
                    m |= EPOLLOUT;
                }
                m
            }
            FdKind::Socket { sock_id, end, .. } => {
                let sock = self.sockets.get(sock_id)?;
                let (rx, tx) = if *end == 0 {
                    (&sock.buf_1_to_0, &sock.buf_0_to_1)
                } else {
                    (&sock.buf_0_to_1, &sock.buf_1_to_0)
                };
                let peer_alive = sock.refs[1 - *end] > 0;
                let mut m = 0u32;
                if !rx.is_empty() {
                    m |= EPOLLIN;
                }
                if tx.len() < MAX_PIPE_BYTES && peer_alive {
                    m |= EPOLLOUT;
                }
                if !peer_alive {
                    m |= EPOLLHUP;
                }
                m
            }
            FdKind::Epoll { .. } => 0,
        };
        Some(avail)
    }

    fn sys_epoll_pwait(
        &mut self,
        epfd: u64,
        events_ptr: u64,
        maxevents: u64,
        timeout_ms: u64,
        sigmask_ptr: u64,
        _sigsetsize: u64,
    ) -> i64 {
        let epfd_i32 = epfd as i32;
        let max_i32 = maxevents as i32;
        if !(1..=MAX_EPOLL_EVENTS as i32).contains(&max_i32) {
            return -i64::from(EINVAL);
        }
        if events_ptr == 0 {
            return -i64::from(EFAULT);
        }
        if sigmask_ptr != 0 {
            return -i64::from(ENOSYS);
        }
        let Some(&FdKind::Epoll { ep_id }) = self.open_fds.get(&epfd_i32) else {
            return -i64::from(EBADF);
        };
        let Some(interests) = self.epolls.get(&ep_id).map(|e| e.interests.clone()) else {
            return -i64::from(EBADF);
        };
        let max_out = max_i32 as usize;
        let mut ready = Vec::new();
        for (target_fd, interest) in interests {
            if ready.len() >= max_out {
                break;
            }
            let Some(avail) = self.fd_readiness(target_fd) else {
                continue;
            };
            let reported = (avail & interest.events) | (avail & (EPOLLERR | EPOLLHUP));
            if reported != 0 {
                ready.push((reported, interest.data));
            }
        }
        if ready.is_empty() {
            return if (timeout_ms as i32) == 0 {
                0
            } else {
                -i64::from(EDEADLK)
            };
        }
        let mut out = vec![0u8; ready.len() * EPOLL_EVENT_SIZE];
        for (i, (ev, data)) in ready.iter().enumerate() {
            let off = i * EPOLL_EVENT_SIZE;
            out[off..off + 4].copy_from_slice(&ev.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&data.to_le_bytes());
        }
        if self.arena.memory_mut().write(events_ptr, &out).is_err() {
            return -i64::from(EFAULT);
        }
        ready.len() as i64
    }

    fn sys_fcntl(&mut self, fd: u64, cmd: u64, arg: u64) -> i64 {
        let fd_i32 = fd as i32;
        if !self.open_fds.contains_key(&fd_i32) {
            return -i64::from(EBADF);
        }
        match cmd {
            F_GETFD => i64::from(self.fd_cloexec.get(&fd_i32).copied().unwrap_or(false)),
            F_SETFD => {
                if arg & !FD_CLOEXEC != 0 {
                    return -i64::from(EINVAL);
                }
                self.fd_cloexec.insert(fd_i32, arg & FD_CLOEXEC != 0);
                0
            }
            F_GETFL => match self.open_fds.get(&fd_i32) {
                Some(FdKind::Vfs { open_id }) => {
                    let Some(open) = self.vfs_opens.get(open_id) else {
                        return -i64::from(EBADF);
                    };
                    let mut fl = match (open.readable, open.writable) {
                        (true, true) => O_RDWR,
                        (false, true) => O_WRONLY,
                        _ => O_RDONLY,
                    };
                    if open.append {
                        fl |= O_APPEND;
                    }
                    fl as i64
                }
                Some(FdKind::Socket { nonblock, .. }) => {
                    let mut fl = O_RDWR;
                    if *nonblock {
                        fl |= O_NONBLOCK;
                    }
                    fl as i64
                }
                Some(FdKind::Pipe {
                    is_write, nonblock, ..
                }) => {
                    let mut fl = if *is_write { O_WRONLY } else { O_RDONLY };
                    if *nonblock {
                        fl |= O_NONBLOCK;
                    }
                    fl as i64
                }
                Some(FdKind::EventFd { nonblock, .. }) => {
                    let mut fl = O_RDWR;
                    if *nonblock {
                        fl |= O_NONBLOCK;
                    }
                    fl as i64
                }
                Some(FdKind::Epoll { .. }) => O_RDWR as i64,
                None => -i64::from(EBADF),
            },
            F_SETFL => {
                let allowed = O_ACCMODE | O_NONBLOCK | O_APPEND;
                if arg & !allowed != 0 {
                    return -i64::from(EINVAL);
                }
                match self.open_fds.get_mut(&fd_i32) {
                    Some(FdKind::Vfs { open_id }) => {
                        let open_id = *open_id;
                        if let Some(open) = self.vfs_opens.get_mut(&open_id) {
                            open.append = arg & O_APPEND != 0;
                        }
                        0
                    }
                    Some(FdKind::Pipe { nonblock, .. })
                    | Some(FdKind::EventFd { nonblock, .. })
                    | Some(FdKind::Socket { nonblock, .. }) => {
                        *nonblock = arg & O_NONBLOCK != 0;
                        0
                    }
                    Some(FdKind::Epoll { .. }) => 0,
                    None => -i64::from(EBADF),
                }
            }
            _ => -i64::from(ENOSYS),
        }
    }

    fn sys_close(&mut self, fd: u64) -> i64 {
        let fd_i32 = fd as i32;
        let Some(kind) = self.open_fds.remove(&fd_i32) else {
            return -i64::from(EBADF);
        };
        self.fd_cloexec.remove(&fd_i32);
        for ep in self.epolls.values_mut() {
            ep.interests.remove(&fd_i32);
        }
        match kind {
            FdKind::Vfs { open_id } => {
                if let Some(o) = self.vfs_opens.get_mut(&open_id) {
                    o.refs = o.refs.saturating_sub(1);
                    if o.refs == 0 {
                        let path = o.path.clone();
                        self.vfs_opens.remove(&open_id);
                        if path.starts_with(MEMFD_PREFIX)
                            && !self.vfs_opens.values().any(|other| other.path == path)
                        {
                            self.vfs_files.remove(&path);
                        }
                    }
                }
            }
            FdKind::Pipe {
                pipe_id, is_write, ..
            } => {
                if let Some(p) = self.pipes.get_mut(&pipe_id) {
                    if is_write {
                        p.writers = p.writers.saturating_sub(1);
                    } else {
                        p.readers = p.readers.saturating_sub(1);
                    }
                    if p.readers == 0 && p.writers == 0 {
                        self.pipes.remove(&pipe_id);
                    }
                }
            }
            FdKind::EventFd { ev_id, .. } => {
                if let Some(e) = self.eventfds.get_mut(&ev_id) {
                    e.refs = e.refs.saturating_sub(1);
                    if e.refs == 0 {
                        self.eventfds.remove(&ev_id);
                    }
                }
            }
            FdKind::Epoll { ep_id } => {
                if let Some(e) = self.epolls.get_mut(&ep_id) {
                    e.refs = e.refs.saturating_sub(1);
                    if e.refs == 0 {
                        self.epolls.remove(&ep_id);
                    }
                }
            }
            FdKind::Socket { sock_id, end, .. } => {
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.refs[end] = s.refs[end].saturating_sub(1);
                    if s.refs == [0, 0] {
                        self.sockets.remove(&sock_id);
                    }
                }
            }
        }
        0
    }

    fn sys_lseek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        let fd_i32 = fd as i32;
        let Some(kind) = self.open_fds.get_mut(&fd_i32) else {
            return -i64::from(EBADF);
        };
        let FdKind::Vfs { open_id } = *kind else {
            return -i64::from(ESPIPE);
        };
        let Some(open) = self.vfs_opens.get_mut(&open_id) else {
            return -i64::from(EBADF);
        };
        let Some(file) = self.vfs_files.get(&open.path) else {
            return -i64::from(EBADF);
        };
        let base = match whence {
            SEEK_SET => 0i64,
            SEEK_CUR => open.offset as i64,
            SEEK_END => file.data.len() as i64,
            _ => return -i64::from(EINVAL),
        };
        let Some(new_off) = base.checked_add(offset) else {
            return -i64::from(EINVAL);
        };
        if new_off < 0 || new_off as u64 > MAX_VFS_FILE_BYTES as u64 {
            return -i64::from(EINVAL);
        }
        open.offset = new_off as usize;
        new_off
    }

    fn sys_read(&mut self, fd: u64, buf_ptr: u64, count: u64) -> i64 {
        let fd_i32 = fd as i32;
        let Some(kind) = self.open_fds.get(&fd_i32).cloned() else {
            return -i64::from(EBADF);
        };
        match kind {
            FdKind::Pipe {
                pipe_id,
                is_write,
                nonblock,
            } => {
                if is_write {
                    return -i64::from(EBADF);
                }
                if count == 0 {
                    return 0;
                }
                if buf_ptr == 0 {
                    return -i64::from(EFAULT);
                }
                let Some(pipe) = self.pipes.get(&pipe_id) else {
                    return -i64::from(EBADF);
                };
                if pipe.buf.is_empty() {
                    return if pipe.writers == 0 {
                        0
                    } else if nonblock {
                        -i64::from(EAGAIN)
                    } else {
                        -i64::from(EDEADLK)
                    };
                }
                let n = (count as usize).min(pipe.buf.len()).min(MAX_WRITE_BYTES);
                let chunk: Vec<u8> = pipe.buf.iter().take(n).copied().collect();
                if self.arena.memory_mut().write(buf_ptr, &chunk).is_err() {
                    return -i64::from(EFAULT);
                }
                if let Some(p) = self.pipes.get_mut(&pipe_id) {
                    p.buf.drain(..n);
                }
                n as i64
            }
            FdKind::EventFd {
                ev_id,
                nonblock,
                semaphore,
            } => {
                if count < 8 {
                    return -i64::from(EINVAL);
                }
                if buf_ptr == 0 {
                    return -i64::from(EFAULT);
                }
                let Some(ev) = self.eventfds.get(&ev_id).copied() else {
                    return -i64::from(EBADF);
                };
                if ev.counter == 0 {
                    return if nonblock {
                        -i64::from(EAGAIN)
                    } else {
                        -i64::from(EDEADLK)
                    };
                }
                let (val, new_counter) = if semaphore {
                    (1u64, ev.counter - 1)
                } else {
                    (ev.counter, 0u64)
                };
                if self
                    .arena
                    .memory_mut()
                    .write(buf_ptr, &val.to_le_bytes())
                    .is_err()
                {
                    return -i64::from(EFAULT);
                }
                if let Some(slot) = self.eventfds.get_mut(&ev_id) {
                    slot.counter = new_counter;
                }
                8
            }
            FdKind::Vfs { open_id } => {
                let Some(open) = self.vfs_opens.get(&open_id).cloned() else {
                    return -i64::from(EBADF);
                };
                if !open.readable {
                    return -i64::from(EBADF);
                }
                if count == 0 {
                    return 0;
                }
                if buf_ptr == 0 {
                    return -i64::from(EFAULT);
                }
                if count > MAX_WRITE_BYTES as u64 {
                    return -i64::from(EINVAL);
                }
                let Some(file) = self.vfs_files.get(&open.path) else {
                    return -i64::from(EBADF);
                };
                if open.offset >= file.data.len() {
                    return 0;
                }
                let avail = file.data.len() - open.offset;
                let n = (count as usize).min(avail);
                let chunk = file.data[open.offset..open.offset + n].to_vec();
                if self.arena.memory_mut().write(buf_ptr, &chunk).is_err() {
                    return -i64::from(EFAULT);
                }
                if let Some(entry) = self.vfs_opens.get_mut(&open_id) {
                    entry.offset += n;
                }
                n as i64
            }
            FdKind::Socket {
                sock_id,
                end,
                nonblock,
            } => {
                if count == 0 {
                    return 0;
                }
                if buf_ptr == 0 {
                    return -i64::from(EFAULT);
                }
                let Some(sock) = self.sockets.get(&sock_id) else {
                    return -i64::from(EBADF);
                };
                let rx = if end == 0 {
                    &sock.buf_1_to_0
                } else {
                    &sock.buf_0_to_1
                };
                if rx.is_empty() {
                    return if sock.refs[1 - end] == 0 {
                        0
                    } else if nonblock {
                        -i64::from(EAGAIN)
                    } else {
                        -i64::from(EDEADLK)
                    };
                }
                let n = (count as usize).min(rx.len()).min(MAX_WRITE_BYTES);
                let chunk: Vec<u8> = rx.iter().take(n).copied().collect();
                if self.arena.memory_mut().write(buf_ptr, &chunk).is_err() {
                    return -i64::from(EFAULT);
                }
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    let rx_mut = if end == 0 {
                        &mut s.buf_1_to_0
                    } else {
                        &mut s.buf_0_to_1
                    };
                    rx_mut.drain(..n);
                }
                n as i64
            }
            FdKind::Epoll { .. } => -i64::from(EINVAL),
        }
    }

    fn sys_fstat(&mut self, fd: u64, statbuf_ptr: u64) -> i64 {
        let fd_i32 = fd as i32;
        let Some(kind) = self.open_fds.get(&fd_i32) else {
            return -i64::from(EBADF);
        };
        if statbuf_ptr == 0 {
            return -i64::from(EFAULT);
        }
        // Linux AArch64 struct stat (128 bytes).
        let mut st = [0u8; 128];
        match kind {
            FdKind::Vfs { open_id } => {
                let Some(open) = self.vfs_opens.get(open_id) else {
                    return -i64::from(EBADF);
                };
                let Some(file) = self.vfs_files.get(&open.path) else {
                    return -i64::from(EBADF);
                };
                let mode = S_IFREG | if file.readonly { 0o444 } else { 0o644 };
                let len = file.data.len() as i64;
                let blocks = (len + 511) / 512;
                st[8..16].copy_from_slice(&file.ino.to_le_bytes());
                st[16..20].copy_from_slice(&mode.to_le_bytes());
                st[20..24].copy_from_slice(&1u32.to_le_bytes());
                st[48..56].copy_from_slice(&len.to_le_bytes());
                st[56..60].copy_from_slice(&4096i32.to_le_bytes());
                st[64..72].copy_from_slice(&blocks.to_le_bytes());
            }
            FdKind::Socket { .. } => {
                let mode = S_IFSOCK | 0o600;
                st[16..20].copy_from_slice(&mode.to_le_bytes());
                st[20..24].copy_from_slice(&1u32.to_le_bytes());
                st[56..60].copy_from_slice(&4096i32.to_le_bytes());
            }
            FdKind::Pipe { .. } | FdKind::EventFd { .. } | FdKind::Epoll { .. } => {
                let mode = S_IFIFO | 0o600;
                st[16..20].copy_from_slice(&mode.to_le_bytes());
                st[20..24].copy_from_slice(&1u32.to_le_bytes());
                st[56..60].copy_from_slice(&4096i32.to_le_bytes());
            }
        }
        match self.arena.memory_mut().write(statbuf_ptr, &st) {
            Ok(()) => 0,
            Err(_) => -i64::from(EFAULT),
        }
    }

    fn sys_write(&mut self, fd: u64, buf_ptr: u64, count: u64) -> i64 {
        let fd_i32 = fd as i32;
        if fd_i32 != 1 && fd_i32 != 2 {
            let Some(kind) = self.open_fds.get(&fd_i32).cloned() else {
                return -i64::from(EBADF);
            };
            match kind {
                FdKind::Pipe {
                    pipe_id,
                    is_write,
                    nonblock,
                } => {
                    if !is_write {
                        return -i64::from(EBADF);
                    }
                    let Some(pipe) = self.pipes.get(&pipe_id) else {
                        return -i64::from(EBADF);
                    };
                    if pipe.readers == 0 {
                        return -i64::from(EPIPE);
                    }
                    if count == 0 {
                        return 0;
                    }
                    if buf_ptr == 0 {
                        return -i64::from(EFAULT);
                    }
                    let avail = MAX_PIPE_BYTES.saturating_sub(pipe.buf.len());
                    if avail == 0 {
                        return if nonblock {
                            -i64::from(EAGAIN)
                        } else {
                            -i64::from(EDEADLK)
                        };
                    }
                    let n = (count as usize).min(avail).min(MAX_WRITE_BYTES);
                    let mut scratch = [0u8; MAX_WRITE_BYTES];
                    if self
                        .arena
                        .memory()
                        .read(buf_ptr, &mut scratch[..n])
                        .is_err()
                    {
                        return -i64::from(EFAULT);
                    }
                    if let Some(p) = self.pipes.get_mut(&pipe_id) {
                        p.buf.extend(&scratch[..n]);
                    }
                    return n as i64;
                }
                FdKind::EventFd {
                    ev_id, nonblock, ..
                } => {
                    if count < 8 {
                        return -i64::from(EINVAL);
                    }
                    if buf_ptr == 0 {
                        return -i64::from(EFAULT);
                    }
                    let mut raw = [0u8; 8];
                    if self.arena.memory().read(buf_ptr, &mut raw).is_err() {
                        return -i64::from(EFAULT);
                    }
                    let val = u64::from_le_bytes(raw);
                    if val == u64::MAX {
                        return -i64::from(EINVAL);
                    }
                    let Some(ev) = self.eventfds.get_mut(&ev_id) else {
                        return -i64::from(EBADF);
                    };
                    match ev.counter.checked_add(val) {
                        Some(sum) if sum < u64::MAX => {
                            ev.counter = sum;
                            return 8;
                        }
                        _ => {
                            return if nonblock {
                                -i64::from(EAGAIN)
                            } else {
                                -i64::from(EDEADLK)
                            };
                        }
                    }
                }
                FdKind::Vfs { open_id } => {
                    let Some(open) = self.vfs_opens.get(&open_id).cloned() else {
                        return -i64::from(EBADF);
                    };
                    if !open.writable {
                        return -i64::from(EBADF);
                    }
                    if count == 0 {
                        return 0;
                    }
                    if buf_ptr == 0 {
                        return -i64::from(EFAULT);
                    }
                    if count > MAX_WRITE_BYTES as u64 {
                        return -i64::from(EINVAL);
                    }
                    let n = count as usize;
                    let mut scratch = [0u8; MAX_WRITE_BYTES];
                    if self
                        .arena
                        .memory()
                        .read(buf_ptr, &mut scratch[..n])
                        .is_err()
                    {
                        return -i64::from(EFAULT);
                    }
                    let Some(file) = self.vfs_files.get_mut(&open.path) else {
                        return -i64::from(EBADF);
                    };
                    if file.readonly {
                        return -i64::from(EACCES);
                    }
                    let pos = if open.append {
                        file.data.len()
                    } else {
                        open.offset
                    };
                    let Some(end) = pos.checked_add(n) else {
                        return -i64::from(ENOSPC);
                    };
                    if end > MAX_VFS_FILE_BYTES {
                        return -i64::from(ENOSPC);
                    }
                    if end > file.data.len() {
                        file.data.resize(end, 0);
                    }
                    file.data[pos..end].copy_from_slice(&scratch[..n]);
                    if let Some(entry) = self.vfs_opens.get_mut(&open_id) {
                        entry.offset = end;
                    }
                    return n as i64;
                }
                FdKind::Socket {
                    sock_id,
                    end,
                    nonblock,
                } => {
                    let Some(sock) = self.sockets.get(&sock_id) else {
                        return -i64::from(EBADF);
                    };
                    if sock.refs[1 - end] == 0 {
                        return -i64::from(EPIPE);
                    }
                    if count == 0 {
                        return 0;
                    }
                    if buf_ptr == 0 {
                        return -i64::from(EFAULT);
                    }
                    let tx_len = if end == 0 {
                        sock.buf_0_to_1.len()
                    } else {
                        sock.buf_1_to_0.len()
                    };
                    let avail = MAX_PIPE_BYTES.saturating_sub(tx_len);
                    if avail == 0 {
                        return if nonblock {
                            -i64::from(EAGAIN)
                        } else {
                            -i64::from(EDEADLK)
                        };
                    }
                    let n = (count as usize).min(avail).min(MAX_WRITE_BYTES);
                    let mut scratch = [0u8; MAX_WRITE_BYTES];
                    if self
                        .arena
                        .memory()
                        .read(buf_ptr, &mut scratch[..n])
                        .is_err()
                    {
                        return -i64::from(EFAULT);
                    }
                    if let Some(s) = self.sockets.get_mut(&sock_id) {
                        let tx_mut = if end == 0 {
                            &mut s.buf_0_to_1
                        } else {
                            &mut s.buf_1_to_0
                        };
                        tx_mut.extend(&scratch[..n]);
                    }
                    return n as i64;
                }
                FdKind::Epoll { .. } => return -i64::from(EINVAL),
            }
        }
        if count == 0 {
            return 0;
        }
        if buf_ptr == 0 {
            return -i64::from(EFAULT);
        }
        if count > MAX_WRITE_BYTES as u64 {
            return -i64::from(EINVAL);
        }
        let n = count as usize;
        let current_len = if fd_i32 == 1 {
            self.stdout_buf.len()
        } else {
            self.stderr_buf.len()
        };
        if current_len.saturating_add(n) > MAX_CAPTURE_BYTES {
            return -i64::from(ENOMEM);
        }
        let mut scratch = [0u8; MAX_WRITE_BYTES];
        if self
            .arena
            .memory()
            .read(buf_ptr, &mut scratch[..n])
            .is_err()
        {
            return -i64::from(EFAULT);
        }
        if fd_i32 == 1 {
            self.stdout_buf.extend_from_slice(&scratch[..n]);
        } else {
            self.stderr_buf.extend_from_slice(&scratch[..n]);
        }
        n as i64
    }

    fn dispatch_trap(
        &mut self,
        trap: TrapId,
        cpu: &mut CpuState,
        mut vecs: Option<&mut VecRegs>,
        remaining: &mut u64,
        total_instructions: &mut u64,
        trap_calls: &mut u64,
    ) -> Result<u64, BridgeError> {
        let a0 = cpu.read(x(0), Width::X64);
        let a1 = cpu.read(x(1), Width::X64);
        let a2 = cpu.read(x(2), Width::X64);

        if self.libm_aapcs64
            && let Some(ret) = self.try_dispatch_libm_aapcs64(trap, a0, a1, vecs.as_deref_mut())?
        {
            return Ok(ret);
        }

        match trap {
            TrapId::Malloc => self.arena_malloc(a0),
            TrapId::Free => {
                self.arena_free(a0)?;
                Ok(0)
            }
            TrapId::Calloc => {
                let total = match a0.checked_mul(a1) {
                    Some(n) => n,
                    None => return Ok(0),
                };
                self.arena_malloc(total)
            }
            TrapId::Realloc => {
                if a0 == 0 {
                    return self.arena_malloc(a1);
                }
                if a1 == 0 {
                    self.arena_free(a0)?;
                    return Ok(0);
                }
                let old_size = *self
                    .alloc_sizes
                    .get(&a0)
                    .ok_or(BridgeError::Arena(ArenaError::InvalidFree))?;
                if a1 > MAX_ALLOC_BYTES {
                    // C realloc contract: failure leaves old allocation intact.
                    return Ok(0);
                }
                let new_ptr = self.arena_malloc(a1)?;
                if new_ptr == 0 {
                    return Ok(0);
                }
                let copy_len = old_size.min(a1) as usize;
                let mut scratch = [0u8; MAX_MEMCPY_BYTES];
                if let Err(e) = self
                    .arena
                    .memory()
                    .read(a0, &mut scratch[..copy_len])
                    .and_then(|()| self.arena.memory_mut().write(new_ptr, &scratch[..copy_len]))
                {
                    let _ = self.arena_free(new_ptr);
                    return Err(e.into());
                }
                self.arena_free(a0)?;
                Ok(new_ptr)
            }
            TrapId::Memcpy => {
                if a2 <= MAX_MEMCPY_BYTES as u64 {
                    let dst = guest_c_abi::guest_memcpy(self.arena.memory_mut(), a0, a1, a2)?;
                    Ok(dst)
                } else {
                    if a2 > MAX_MEMSET_BYTES as u64 {
                        return Err(BridgeError::CAbi(GuestCAbiError::CopyLimit { count: a2 }));
                    }
                    let src_end = a1
                        .checked_add(a2)
                        .ok_or(BridgeError::CAbi(GuestCAbiError::AddressOverflow))?;
                    let dst_end = a0
                        .checked_add(a2)
                        .ok_or(BridgeError::CAbi(GuestCAbiError::AddressOverflow))?;
                    if a0 < src_end && a1 < dst_end {
                        return Err(BridgeError::CAbi(GuestCAbiError::Overlap));
                    }
                    let mut buf = vec![0u8; a2 as usize];
                    self.arena.memory().read(a1, &mut buf)?;
                    self.arena.memory_mut().write(a0, &buf)?;
                    Ok(a0)
                }
            }
            TrapId::Memmove => {
                if a2 == 0 {
                    return Ok(a0);
                }
                if a2 > MAX_MEMSET_BYTES as u64 {
                    return Err(BridgeError::CAbi(GuestCAbiError::CopyLimit { count: a2 }));
                }
                a1.checked_add(a2)
                    .ok_or(BridgeError::CAbi(GuestCAbiError::AddressOverflow))?;
                a0.checked_add(a2)
                    .ok_or(BridgeError::CAbi(GuestCAbiError::AddressOverflow))?;
                let mut buf = vec![0u8; a2 as usize];
                self.arena.memory().read(a1, &mut buf)?;
                self.arena.memory_mut().write(a0, &buf)?;
                Ok(a0)
            }
            TrapId::Memcmp => {
                if a2 == 0 {
                    return Ok(0);
                }
                if a2 > MAX_MEMCPY_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("memcmp exceeds bounded cap"));
                }
                let n = a2 as usize;
                let mut b1 = [0u8; MAX_MEMCPY_BYTES];
                let mut b2 = [0u8; MAX_MEMCPY_BYTES];
                self.arena.memory().read(a0, &mut b1[..n])?;
                self.arena.memory().read(a1, &mut b2[..n])?;
                for i in 0..n {
                    if b1[i] != b2[i] {
                        return Ok((i32::from(b1[i]) - i32::from(b2[i])) as i64 as u64);
                    }
                }
                Ok(0)
            }
            TrapId::Memset => {
                if a2 == 0 {
                    return Ok(a0);
                }
                if a2 > MAX_MEMSET_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("memset exceeds bounded cap"));
                }
                let byte = (a1 & 0xff) as u8;
                let buf = vec![byte; a2 as usize];
                self.arena.memory_mut().write(a0, &buf)?;
                Ok(a0)
            }
            TrapId::Strlen => guest_strlen(self.arena.memory(), a0),
            TrapId::Strnlen => guest_strnlen(self.arena.memory(), a0, a1),
            TrapId::Strchr => guest_strchr(self.arena.memory(), a0, (a1 & 0xff) as u8),
            TrapId::Strstr => guest_strstr(self.arena.memory(), a0, a1),
            TrapId::Abort => Err(BridgeError::Aborted {
                msg: format!(
                    "guest called abort() (lr={:#x})",
                    cpu.read(x(30), Width::X64)
                ),
            }),
            TrapId::Assert2 => {
                let file = read_guest_cstr(self.arena.memory(), a0)
                    .unwrap_or_else(|_| "<invalid>".to_owned());
                let line = a1 as i32;
                let func = read_guest_cstr(self.arena.memory(), a2)
                    .unwrap_or_else(|_| "<invalid>".to_owned());
                let expr = read_guest_cstr(self.arena.memory(), cpu.read(x(3), Width::X64))
                    .unwrap_or_else(|_| "<invalid>".to_owned());
                Err(BridgeError::Aborted {
                    msg: format!("assertion failed at {file}:{line} ({func}): {expr}"),
                })
            }
            TrapId::Strcmp => guest_strcmp(self.arena.memory(), a0, a1),
            TrapId::Strncmp => guest_strncmp(self.arena.memory(), a0, a1, a2),
            TrapId::Strncpy => {
                if a2 == 0 {
                    return Ok(a0);
                }
                if a0 == 0 || a1 == 0 {
                    return Err(BridgeError::InvalidArgument("null strncpy pointer"));
                }
                if a2 > MAX_MEMCPY_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("strncpy exceeds bounded cap"));
                }
                let n = a2 as usize;
                let mut out = [0u8; MAX_MEMCPY_BYTES];
                for (i, slot) in out[..n].iter_mut().enumerate() {
                    let mut b = [0u8; 1];
                    let p = a1
                        .checked_add(i as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory().read(p, &mut b)?;
                    if b[0] == 0 {
                        break;
                    }
                    *slot = b[0];
                }
                self.arena.memory_mut().write(a0, &out[..n])?;
                Ok(a0)
            }
            TrapId::AndroidLogPrint => {
                let prio = a0 as i32;
                let tag = if a1 == 0 {
                    String::new()
                } else {
                    read_guest_cstr(self.arena.memory(), a1)?
                };
                let fmt = read_guest_cstr(self.arena.memory(), a2)?;
                let varargs = [
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                    cpu.read(x(6), Width::X64),
                    cpu.read(x(7), Width::X64),
                ];
                let msg = format_android_log(self.arena.memory(), &fmt, &varargs);
                let len = msg.len() as u64;
                if self.logcat_entries.len() < MAX_LOG_ENTRIES {
                    self.logcat_entries.push((prio, tag, msg));
                }
                Ok(len)
            }
            TrapId::AndroidLogVprint => {
                let prio = a0 as i32;
                let tag = if a1 == 0 {
                    String::new()
                } else {
                    read_guest_cstr(self.arena.memory(), a1)?
                };
                let fmt = read_guest_cstr(self.arena.memory(), a2)?;
                let va_ptr = cpu.read(x(3), Width::X64);
                let msg = if let Some(args) = read_aarch64_va_list_args(self.arena.memory(), va_ptr)
                {
                    format_android_log(self.arena.memory(), &fmt, &args)
                } else {
                    fmt
                };
                let len = msg.len() as u64;
                if self.logcat_entries.len() < MAX_LOG_ENTRIES {
                    self.logcat_entries.push((prio, tag, msg));
                }
                Ok(len)
            }
            TrapId::CxaAtExit => {
                if a0 == 0 || !a0.is_multiple_of(4) || self.atexit_queue.len() >= MAX_ATEXIT_ENTRIES
                {
                    return Ok((-1i64) as u64);
                }
                self.atexit_queue.push(AtExitEntry {
                    func_va: a0,
                    arg: a1,
                    dso_handle: a2,
                });
                Ok(0)
            }
            TrapId::CxaFinalize => {
                let nested_sp = cpu.read(sp(), Width::X64) & !0xf;
                self.execute_cxa_finalize(
                    a0,
                    nested_sp,
                    remaining,
                    total_instructions,
                    trap_calls,
                )?;
                Ok(0)
            }
            TrapId::Strtol => {
                let raw = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, consumed, overflow, invalid_base) = parse_c_strtol(&raw, a2 as i32);
                if invalid_base {
                    let _ = self.set_errno(EINVAL);
                    return Ok(0);
                }
                if overflow {
                    let _ = self.set_errno(ERANGE);
                }
                if a1 != 0 {
                    let end_addr = a0
                        .checked_add(consumed as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory_mut().write_u64(a1, end_addr)?;
                }
                Ok(val as u64)
            }
            TrapId::Atoi => {
                let raw = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, _, _, _) = parse_c_strtol(&raw, 10);
                Ok(i64::from(val as i32) as u64)
            }
            TrapId::Memchr => {
                if a2 == 0 {
                    return Ok(0);
                }
                if a2 > MAX_MEMCPY_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("memchr exceeds bounded cap"));
                }
                let n = a2 as usize;
                let mut scratch = [0u8; MAX_MEMCPY_BYTES];
                self.arena.memory().read(a0, &mut scratch[..n])?;
                let needle = (a1 & 0xff) as u8;
                match scratch[..n].iter().position(|&b| b == needle) {
                    Some(idx) => Ok(a0
                        .checked_add(idx as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?),
                    None => Ok(0),
                }
            }
            TrapId::Strdup => {
                let mut raw = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                raw.push(0);
                if raw.len() as u64 > MAX_ALLOC_BYTES {
                    return Ok(0);
                }
                let ptr = self.arena_malloc(raw.len() as u64)?;
                if ptr == 0 {
                    return Ok(0);
                }
                if let Err(e) = self.arena.write(ptr, &raw) {
                    let _ = self.arena_free(ptr);
                    return Err(e.into());
                }
                Ok(ptr)
            }
            TrapId::PthreadCreate => {
                let attr_ptr = a1;
                let start_va = a2;
                let arg = cpu.read(x(3), Width::X64);
                if a0 == 0 || !a0.is_multiple_of(8) || start_va == 0 || !start_va.is_multiple_of(4)
                {
                    return Ok(u64::from(EINVAL as u32));
                }
                if self.defer_background_pthreads {
                    let mut detached = false;
                    if attr_ptr != 0 {
                        if !attr_ptr.is_multiple_of(8) {
                            return Ok(u64::from(EINVAL as u32));
                        }
                        detached = self.arena.memory().read_u32(attr_ptr)? == 1;
                    }
                    if self.deferred_threads.len() >= 64 {
                        return Ok(u64::from(EAGAIN as u32));
                    }
                    let tid = self.next_thread_id;
                    let Some(next_tid) = self.next_thread_id.checked_add(1) else {
                        return Ok(u64::from(EAGAIN as u32));
                    };
                    self.arena.memory_mut().write_u64(a0, tid)?;
                    self.next_thread_id = next_tid;
                    self.deferred_threads.push((tid, start_va, arg));
                    self.threads.insert(
                        tid,
                        ThreadRecord {
                            detached,
                            joined: false,
                            ret_val: 0,
                        },
                    );
                    return Ok(0);
                }
                if attr_ptr != 0 {
                    return Ok(u64::from(ENOTSUP as u32));
                }
                if self.running_children + self.active_thread_count() >= MAX_THREADS {
                    return Ok(u64::from(EAGAIN as u32));
                }
                self.arena.memory().ensure_writable(a0, 8)?;
                let stack_base = self.arena_malloc(THREAD_STACK_BYTES)?;
                if stack_base == 0 {
                    return Ok(u64::from(EAGAIN as u32));
                }
                let tid = self.next_thread_id;
                let Some(next_tid) = self.next_thread_id.checked_add(1) else {
                    let _ = self.arena_free(stack_base);
                    return Ok(u64::from(EAGAIN as u32));
                };
                let child_tls = match self.alloc_child_tls() {
                    Ok(block) => block,
                    Err(
                        MemError::Overlap
                        | MemError::RegionLimit
                        | MemError::MemoryLimit
                        | MemError::AllocationFailed,
                    ) => {
                        self.arena_free(stack_base)?;
                        return Ok(u64::from(EAGAIN as u32));
                    }
                    Err(e) => {
                        self.arena_free(stack_base)?;
                        return Err(e.into());
                    }
                };
                if let Err(e) = self.arena.memory_mut().write_u64(a0, tid) {
                    self.free_child_resources(stack_base, child_tls)?;
                    return Err(e.into());
                }
                self.next_thread_id = next_tid;
                let parent_tid = std::mem::replace(&mut self.tid, tid);
                let parent_tp = std::mem::replace(&mut self.tp, child_tls.map(|block| block.tp));
                let parent_tsd = std::mem::take(&mut self.tsd_values);
                self.running_children += 1;
                let mut res = self.call_with_sp(
                    start_va,
                    &[arg],
                    stack_base + THREAD_STACK_BYTES,
                    *remaining,
                );
                let mut dtor_insns = 0u64;
                let mut dtor_traps = 0u64;
                if let Ok(ref main_out) = res {
                    let mut rem_dtor = remaining.saturating_sub(main_out.instructions);
                    for _ in 0..4 {
                        let batch: Vec<(u32, u64, u64)> = self
                            .tsd_values
                            .iter()
                            .filter_map(|(&k, &v)| {
                                if v != 0 && self.tsd_keys.contains(&k) {
                                    self.tsd_destructors.get(&k).map(|&fn_va| (k, v, fn_va))
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if batch.is_empty() {
                            break;
                        }
                        for (k, v, fn_va) in batch {
                            self.tsd_values.remove(&k);
                            match self.call_with_sp(
                                fn_va,
                                &[v],
                                stack_base + THREAD_STACK_BYTES,
                                rem_dtor,
                            ) {
                                Ok(dout) => {
                                    dtor_insns = dtor_insns.saturating_add(dout.instructions);
                                    dtor_traps = dtor_traps.saturating_add(dout.trap_calls);
                                    rem_dtor = rem_dtor.saturating_sub(dout.instructions);
                                }
                                Err(e) => {
                                    res = Err(e);
                                    break;
                                }
                            }
                        }
                        if res.is_err() {
                            break;
                        }
                    }
                }
                self.running_children -= 1;
                self.tid = parent_tid;
                self.tp = parent_tp;
                self.tsd_values = parent_tsd;
                // A child may delete a process-wide key while this parent is
                // suspended. IDs are not reissued, so ignore all deleted slots.
                self.tsd_values.retain(|key, _| self.tsd_keys.contains(key));
                // The task is synchronous: lifetime ends now, not when the
                // parent joins. Join retains only an opaque scalar result.
                self.free_child_resources(stack_base, child_tls)?;
                let outcome = res?;
                let used_insns = outcome.instructions.saturating_add(dtor_insns);
                *total_instructions = total_instructions.saturating_add(used_insns);
                *remaining = remaining.saturating_sub(used_insns);
                *trap_calls = trap_calls
                    .saturating_add(outcome.trap_calls)
                    .saturating_add(dtor_traps);
                self.threads.insert(
                    tid,
                    ThreadRecord {
                        detached: false,
                        joined: false,
                        ret_val: outcome.x0,
                    },
                );
                Ok(0)
            }
            TrapId::PthreadJoin => {
                if a0 == self.tid {
                    return Ok(u64::from(EDEADLK as u32));
                }
                let Some(&rec) = self.threads.get(&a0) else {
                    return Ok(u64::from(ESRCH as u32));
                };
                if rec.detached || rec.joined {
                    return Ok(u64::from(EINVAL as u32));
                }
                if a1 != 0 {
                    if !a1.is_multiple_of(8) {
                        return Ok(u64::from(EINVAL as u32));
                    }
                    self.arena.memory_mut().write_u64(a1, rec.ret_val)?;
                }
                if let Some(slot) = self.threads.get_mut(&a0) {
                    slot.joined = true;
                }
                Ok(0)
            }
            TrapId::PthreadSelf => Ok(self.tid),
            TrapId::PthreadEqual => Ok(u64::from(a0 == a1)),
            TrapId::PthreadDetach => {
                let Some(rec) = self.threads.get_mut(&a0) else {
                    return Ok(u64::from(ESRCH as u32));
                };
                if rec.detached || rec.joined {
                    return Ok(u64::from(EINVAL as u32));
                }
                rec.detached = true;
                Ok(0)
            }
            // IEEE-754 f64 bit-pattern ABI in X0/X1 (compatible with integer-only CpuState).
            TrapId::LibmSqrt => Ok(f64::from_bits(a0).sqrt().to_bits()),
            TrapId::LibmFloor => Ok(f64::from_bits(a0).floor().to_bits()),
            TrapId::LibmCeil => Ok(f64::from_bits(a0).ceil().to_bits()),
            TrapId::LibmFabs => Ok(f64::from_bits(a0).abs().to_bits()),
            TrapId::LibmSin => Ok(f64::from_bits(a0).sin().to_bits()),
            TrapId::LibmCos => Ok(f64::from_bits(a0).cos().to_bits()),
            TrapId::LibmPow => Ok(f64::from_bits(a0).powf(f64::from_bits(a1)).to_bits()),
            TrapId::LibmExp => Ok(f64::from_bits(a0).exp().to_bits()),
            TrapId::LibmLog => Ok(f64::from_bits(a0).ln().to_bits()),
            TrapId::Snprintf => {
                let size = a1;
                if size > MAX_MEMSET_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("snprintf exceeds bounded cap"));
                }
                let fmt = read_guest_cstr(self.arena.memory(), a2)?;
                let varargs = [
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                    cpu.read(x(6), Width::X64),
                    cpu.read(x(7), Width::X64),
                ];
                let formatted = format_android_log(self.arena.memory(), &fmt, &varargs);
                let total_len = formatted.len();
                if size > 0 {
                    if a0 == 0 {
                        return Err(BridgeError::InvalidArgument("null snprintf buffer"));
                    }
                    let max_copy = (size as usize) - 1;
                    let copy_len = total_len.min(max_copy);
                    let mut out = Vec::with_capacity(copy_len + 1);
                    out.extend_from_slice(&formatted.as_bytes()[..copy_len]);
                    out.push(0);
                    self.arena.memory_mut().write(a0, &out)?;
                }
                Ok(total_len as u64)
            }
            TrapId::Qsort => {
                let compar_va = cpu.read(x(3), Width::X64);
                if a1 == 0 || a2 == 0 {
                    return Ok(0);
                }
                if a0 == 0 || compar_va == 0 || !compar_va.is_multiple_of(4) {
                    return Err(BridgeError::InvalidArgument("invalid qsort argument"));
                }
                if a1 > MAX_QSORT_ITEMS as u64 || a2 > MAX_QSORT_ELEM_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("qsort exceeds bounded cap"));
                }
                let Some(total_bytes) =
                    a1.checked_mul(a2).filter(|&b| b <= MAX_MEMCPY_BYTES as u64)
                else {
                    return Err(BridgeError::InvalidArgument("qsort byte span overflow"));
                };
                a0.checked_add(total_bytes)
                    .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                let nmemb = a1 as usize;
                let elem_sz = a2 as usize;
                let nested_sp = cpu.read(sp(), Width::X64) & !0xf;
                let mut a_buf = [0u8; MAX_QSORT_ELEM_BYTES];
                let mut b_buf = [0u8; MAX_QSORT_ELEM_BYTES];
                for i in 1..nmemb {
                    let mut j = i;
                    while j > 0 {
                        let addr_prev = a0 + ((j - 1) * elem_sz) as u64;
                        let addr_cur = a0 + (j * elem_sz) as u64;
                        let outcome = self.call_with_sp(
                            compar_va,
                            &[addr_prev, addr_cur],
                            nested_sp,
                            *remaining,
                        )?;
                        *total_instructions =
                            total_instructions.saturating_add(outcome.instructions);
                        *remaining = remaining.saturating_sub(outcome.instructions);
                        *trap_calls = trap_calls.saturating_add(outcome.trap_calls);
                        if self.exit_status.is_some() {
                            return Ok(0);
                        }
                        if (outcome.x0 as i32) <= 0 {
                            break;
                        }
                        self.arena.memory().read(addr_prev, &mut a_buf[..elem_sz])?;
                        self.arena.memory().read(addr_cur, &mut b_buf[..elem_sz])?;
                        self.arena
                            .memory_mut()
                            .write(addr_prev, &b_buf[..elem_sz])?;
                        self.arena.memory_mut().write(addr_cur, &a_buf[..elem_sz])?;
                        j -= 1;
                    }
                }
                Ok(0)
            }
            TrapId::Sysconf => match a0 {
                _SC_PAGESIZE => Ok(PAGE),
                _SC_CLK_TCK => Ok(100),
                _SC_NPROCESSORS_CONF | _SC_NPROCESSORS_ONLN => Ok(1),
                _SC_OPEN_MAX => Ok(MAX_OPEN_FDS as u64),
                _SC_PHYS_PAGES | _SC_AVPHYS_PAGES => {
                    Ok((crate::guest_mem::MAX_MAPPED_BYTES as u64) / PAGE)
                }
                _ => {
                    let _ = self.set_errno(EINVAL);
                    Ok((-1i64) as u64)
                }
            },
            TrapId::Getauxval => match a0 {
                AT_PAGESZ => Ok(PAGE),
                AT_CLKTCK => Ok(100),
                AT_HWCAP | AT_HWCAP2 | AT_SECURE => Ok(0),
                AT_RANDOM => Ok(AT_RANDOM_ADDR),
                _ => {
                    let _ = self.set_errno(ENOENT);
                    Ok(0)
                }
            },
            TrapId::Gettimeofday => {
                let rc = self.sys_gettimeofday(a0, a1);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(0)
                }
            }
            TrapId::PthreadRwlockInit => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                if a1 != 0 {
                    return Ok(u64::from(ENOTSUP as u32));
                }
                if !self.rwlocks.contains_key(&a0) && self.rwlocks.len() >= MAX_RWLOCKS {
                    return Ok(u64::from(ENOMEM as u32));
                }
                self.arena
                    .memory_mut()
                    .write_u32(a0, RWLOCK_MAGIC_UNLOCKED)?;
                self.rwlocks.insert(
                    a0,
                    RwLockState {
                        readers: 0,
                        writer_tid: 0,
                    },
                );
                Ok(0)
            }
            TrapId::PthreadRwlockRdlock => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_rwlock(a0);
                let Some(st) = self.rwlocks.get_mut(&a0) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if st.writer_tid != 0 {
                    return Ok(u64::from(EDEADLK as u32));
                }
                st.readers = st.readers.saturating_add(1);
                self.arena
                    .memory_mut()
                    .write_u32(a0, RWLOCK_MAGIC_RDLOCKED)?;
                Ok(0)
            }
            TrapId::PthreadRwlockWrlock => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_rwlock(a0);
                let Some(st) = self.rwlocks.get_mut(&a0) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if st.writer_tid != 0 || st.readers > 0 {
                    return Ok(u64::from(EDEADLK as u32));
                }
                st.writer_tid = self.tid;
                self.arena
                    .memory_mut()
                    .write_u32(a0, RWLOCK_MAGIC_WRLOCKED)?;
                Ok(0)
            }
            TrapId::PthreadRwlockUnlock => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let Some(st) = self.rwlocks.get_mut(&a0) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                let new_magic = if st.writer_tid == self.tid {
                    st.writer_tid = 0;
                    RWLOCK_MAGIC_UNLOCKED
                } else if st.readers > 0 {
                    st.readers -= 1;
                    if st.readers == 0 {
                        RWLOCK_MAGIC_UNLOCKED
                    } else {
                        RWLOCK_MAGIC_RDLOCKED
                    }
                } else {
                    return Ok(u64::from(EPERM as u32));
                };
                self.arena.memory_mut().write_u32(a0, new_magic)?;
                Ok(0)
            }
            TrapId::PthreadRwlockDestroy => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_rwlock(a0);
                let Some(st) = self.rwlocks.get(&a0).copied() else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if st.readers > 0 || st.writer_tid != 0 {
                    return Ok(u64::from(EBUSY as u32));
                }
                self.rwlocks.remove(&a0);
                self.arena
                    .memory_mut()
                    .write_u32(a0, RWLOCK_MAGIC_DESTROYED)?;
                Ok(0)
            }
            TrapId::DlIteratePhdr => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Err(BridgeError::InvalidArgument(
                        "invalid dl_iterate_phdr callback",
                    ));
                }
                let snapshot: Vec<(String, u64)> = self
                    .dsos
                    .iter()
                    .map(|d| (d.soname.clone(), d.load_bias))
                    .collect();
                let nested_sp = cpu.read(sp(), Width::X64) & !0xf;
                for (name, bias) in snapshot {
                    let mut name_buf = [0u8; DL_PHDR_NAME_LEN];
                    let raw = name.as_bytes();
                    let n = raw.len().min(DL_PHDR_NAME_LEN - 1);
                    name_buf[..n].copy_from_slice(&raw[..n]);
                    self.arena
                        .memory_mut()
                        .write(DL_PHDR_NAME_ADDR, &name_buf)?;
                    let mut info = [0u8; 64];
                    info[0..8].copy_from_slice(&bias.to_le_bytes());
                    info[8..16].copy_from_slice(&DL_PHDR_NAME_ADDR.to_le_bytes());
                    self.arena.memory_mut().write(DL_PHDR_INFO_ADDR, &info)?;
                    let outcome =
                        self.call_with_sp(a0, &[DL_PHDR_INFO_ADDR, 64, a1], nested_sp, *remaining)?;
                    *total_instructions = total_instructions.saturating_add(outcome.instructions);
                    *remaining = remaining.saturating_sub(outcome.instructions);
                    *trap_calls = trap_calls.saturating_add(outcome.trap_calls);
                    if self.exit_status.is_some() {
                        return Ok(0);
                    }
                    let rc = outcome.x0 as i32;
                    if rc != 0 {
                        return Ok(i64::from(rc) as u64);
                    }
                }
                Ok(0)
            }
            TrapId::Madvise => {
                let rc = self.sys_madvise(a0, a1, a2);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(0)
                }
            }
            TrapId::Prctl => {
                let rc = self.sys_prctl(a0, a1);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(0)
                }
            }
            TrapId::Strtoll => {
                let raw = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, consumed, overflow, invalid_base) = parse_c_strtol(&raw, a2 as i32);
                if invalid_base {
                    let _ = self.set_errno(EINVAL);
                    return Ok(0);
                }
                if overflow {
                    let _ = self.set_errno(ERANGE);
                }
                if a1 != 0 {
                    let end_addr = a0
                        .checked_add(consumed as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory_mut().write_u64(a1, end_addr)?;
                }
                Ok(val as u64)
            }
            TrapId::Strtoul | TrapId::Strtoull => {
                let raw = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, consumed, overflow, invalid_base) = parse_c_strtoul(&raw, a2 as i32);
                if invalid_base {
                    let _ = self.set_errno(EINVAL);
                    return Ok(0);
                }
                if overflow {
                    let _ = self.set_errno(ERANGE);
                }
                if a1 != 0 {
                    let end_addr = a0
                        .checked_add(consumed as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory_mut().write_u64(a1, end_addr)?;
                }
                Ok(val)
            }
            TrapId::Strtod => {
                let raw = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, consumed) = parse_c_strtod(&raw);
                if a1 != 0 {
                    let end_addr = a0
                        .checked_add(consumed as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory_mut().write_u64(a1, end_addr)?;
                }
                Ok(val.to_bits())
            }
            TrapId::Time => {
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                if a0 != 0 {
                    self.arena.memory_mut().write_u64(a0, secs as u64)?;
                }
                Ok(secs as u64)
            }
            TrapId::GmtimeR => {
                if a0 == 0 || a1 == 0 {
                    let _ = self.set_errno(EFAULT);
                    return Ok(0);
                }
                let t = self.arena.memory().read_u64(a0)? as i64;
                let days = t.div_euclid(86_400);
                let sod = t.rem_euclid(86_400);
                let hour = (sod / 3600) as i32;
                let min = ((sod % 3600) / 60) as i32;
                let sec = (sod % 60) as i32;
                let (year, mon, mday, yday) = civil_from_days(days);
                // 1970-01-01 was Thursday (4).
                let wday = (days + 4).rem_euclid(7) as i32;
                let mut tm = [0u8; 56];
                tm[0..4].copy_from_slice(&sec.to_le_bytes());
                tm[4..8].copy_from_slice(&min.to_le_bytes());
                tm[8..12].copy_from_slice(&hour.to_le_bytes());
                tm[12..16].copy_from_slice(&mday.to_le_bytes());
                tm[16..20].copy_from_slice(&mon.to_le_bytes());
                tm[20..24].copy_from_slice(&((year - 1900) as i32).to_le_bytes());
                tm[24..28].copy_from_slice(&wday.to_le_bytes());
                tm[28..32].copy_from_slice(&yday.to_le_bytes());
                self.arena.memory_mut().write(a1, &tm)?;
                Ok(a1)
            }
            TrapId::PthreadKeyDelete => {
                let key = a0 as u32;
                if self.tsd_keys.remove(&key) {
                    self.tsd_destructors.remove(&key);
                    self.tsd_values.remove(&key);
                    Ok(0)
                } else {
                    Ok(u64::from(EINVAL as u32))
                }
            }
            TrapId::SemInit => {
                let pshared = a1 as i32;
                let value = a2 as u32;
                if a0 == 0 || !a0.is_multiple_of(4) || value > SEM_VALUE_MAX {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                if pshared != 0 {
                    let _ = self.set_errno(ENOTSUP);
                    return Ok((-1i64) as u64);
                }
                if !self.sems.contains_key(&a0) && self.sems.len() >= MAX_SEMS {
                    let _ = self.set_errno(ENOMEM);
                    return Ok((-1i64) as u64);
                }
                self.arena.memory_mut().write_u32(a0, SEM_MAGIC_ACTIVE)?;
                self.sems.insert(a0, value);
                Ok(0)
            }
            TrapId::SemWait => {
                let Some(cnt) = self.sems.get_mut(&a0) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                if *cnt == 0 {
                    // Single-threaded bridge cannot block waiting for another thread's sem_post.
                    let _ = self.set_errno(EDEADLK);
                    return Ok((-1i64) as u64);
                }
                *cnt -= 1;
                Ok(0)
            }
            TrapId::SemTrywait => {
                let Some(cnt) = self.sems.get_mut(&a0) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                if *cnt == 0 {
                    let _ = self.set_errno(EAGAIN);
                    return Ok((-1i64) as u64);
                }
                *cnt -= 1;
                Ok(0)
            }
            TrapId::SemPost => {
                let Some(cnt) = self.sems.get_mut(&a0) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                if *cnt >= SEM_VALUE_MAX {
                    let _ = self.set_errno(EOVERFLOW);
                    return Ok((-1i64) as u64);
                }
                *cnt += 1;
                Ok(0)
            }
            TrapId::SemGetvalue => {
                let Some(&cnt) = self.sems.get(&a0) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                if a1 == 0 || !a1.is_multiple_of(4) {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                self.arena.memory_mut().write_u32(a1, cnt)?;
                Ok(0)
            }
            TrapId::SemDestroy => {
                if self.sems.remove(&a0).is_none() {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                self.arena.memory_mut().write_u32(a0, SEM_MAGIC_DESTROYED)?;
                Ok(0)
            }
            TrapId::Strndup => {
                let limit = a1.min(MAX_ALLOC_BYTES.saturating_sub(1));
                if a0 == 0 {
                    return Err(BridgeError::InvalidArgument("null strndup pointer"));
                }
                let mut raw = Vec::new();
                for i in 0..limit {
                    let mut b = [0u8; 1];
                    let p = a0
                        .checked_add(i)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory().read(p, &mut b)?;
                    if b[0] == 0 {
                        break;
                    }
                    raw.push(b[0]);
                }
                raw.push(0);
                let ptr = self.arena_malloc(raw.len() as u64)?;
                if ptr == 0 {
                    return Ok(0);
                }
                if let Err(e) = self.arena.write(ptr, &raw) {
                    let _ = self.arena_free(ptr);
                    return Err(e.into());
                }
                Ok(ptr)
            }
            TrapId::Strcasecmp => guest_strcasecmp(self.arena.memory(), a0, a1),
            TrapId::Strncasecmp => guest_strncasecmp(self.arena.memory(), a0, a1, a2),
            TrapId::Getenv => {
                if a0 == 0 {
                    return Ok(0);
                }
                let Ok(name) = read_guest_cstr(self.arena.memory(), a0) else {
                    return Ok(0);
                };
                self.materialize_env_cstr(&name)
            }
            TrapId::Setenv => {
                let Ok(name) = read_guest_cstr(self.arena.memory(), a0) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                let Ok(val) = read_guest_cstr(self.arena.memory(), a1) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                if name.is_empty() || name.contains('=') {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                if (a2 as i32) == 0 && self.env_vars.contains_key(&name) {
                    return Ok(0);
                }
                match self.set_env(&name, &val) {
                    Ok(()) => Ok(0),
                    Err(_) => {
                        let _ = self.set_errno(ENOMEM);
                        Ok((-1i64) as u64)
                    }
                }
            }
            TrapId::Unsetenv => {
                let Ok(name) = read_guest_cstr(self.arena.memory(), a0) else {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                };
                if name.is_empty() || name.contains('=') {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                self.unset_env(&name);
                Ok(0)
            }
            TrapId::StrtokR => {
                if a1 == 0 || a2 == 0 {
                    return Err(BridgeError::InvalidArgument("null strtok_r arg"));
                }
                let delim = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                let mut cur = if a0 != 0 {
                    a0
                } else {
                    self.arena.memory().read_u64(a2)?
                };
                if cur == 0 {
                    return Ok(0);
                }
                // Skip leading delimiters.
                let mut scanned = 0usize;
                loop {
                    if scanned >= MAX_STRLEN_BYTES {
                        return Err(BridgeError::StringLimit);
                    }
                    let mut b = [0u8; 1];
                    self.arena.memory().read(cur, &mut b)?;
                    if b[0] == 0 {
                        self.arena.memory_mut().write_u64(a2, 0)?;
                        return Ok(0);
                    }
                    if !delim.contains(&b[0]) {
                        break;
                    }
                    cur = cur
                        .checked_add(1)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    scanned += 1;
                }
                let tok_start = cur;
                // Advance to next delimiter or NUL.
                loop {
                    if scanned >= MAX_STRLEN_BYTES {
                        return Err(BridgeError::StringLimit);
                    }
                    let mut b = [0u8; 1];
                    self.arena.memory().read(cur, &mut b)?;
                    if b[0] == 0 {
                        self.arena.memory_mut().write_u64(a2, 0)?;
                        return Ok(tok_start);
                    }
                    if delim.contains(&b[0]) {
                        self.arena.memory_mut().write(cur, &[0u8])?;
                        let next = cur
                            .checked_add(1)
                            .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                        self.arena.memory_mut().write_u64(a2, next)?;
                        return Ok(tok_start);
                    }
                    cur = cur
                        .checked_add(1)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    scanned += 1;
                }
            }
            TrapId::Strpbrk => {
                let s = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let accept = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                match s.iter().position(|b| accept.contains(b)) {
                    Some(idx) => Ok(a0
                        .checked_add(idx as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?),
                    None => Ok(0),
                }
            }
            TrapId::Strspn => {
                let s = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let accept = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                Ok(s.iter().take_while(|b| accept.contains(b)).count() as u64)
            }
            TrapId::Strcspn => {
                let s = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let reject = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                Ok(s.iter().take_while(|b| !reject.contains(b)).count() as u64)
            }
            TrapId::Usleep => {
                if (a0 as u32) >= 1_000_000 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                Ok(0)
            }
            TrapId::PthreadBarrierInit => {
                let count = a2 as u32;
                if a0 == 0 || !a0.is_multiple_of(4) || count == 0 {
                    return Ok(u64::from(EINVAL as u32));
                }
                if a1 != 0 {
                    return Ok(u64::from(ENOTSUP as u32));
                }
                if !self.barriers.contains_key(&a0) && self.barriers.len() >= MAX_BARRIERS {
                    return Ok(u64::from(ENOMEM as u32));
                }
                self.arena
                    .memory_mut()
                    .write_u32(a0, BARRIER_MAGIC_ACTIVE)?;
                self.barriers.insert(a0, count);
                Ok(0)
            }
            TrapId::PthreadBarrierWait => {
                let Some(&count) = self.barriers.get(&a0) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if count == 1 {
                    Ok(i64::from(PTHREAD_BARRIER_SERIAL_THREAD) as u64)
                } else {
                    // Single-threaded bridge cannot wait for peer threads to arrive.
                    Ok(u64::from(EDEADLK as u32))
                }
            }
            TrapId::PthreadBarrierDestroy => {
                if self.barriers.remove(&a0).is_none() {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena
                    .memory_mut()
                    .write_u32(a0, BARRIER_MAGIC_DESTROYED)?;
                Ok(0)
            }
            TrapId::StackChkFail => Err(BridgeError::Aborted {
                msg: "stack smashing detected (__stack_chk_fail)".to_owned(),
            }),
            TrapId::CxaPureVirtual => Err(BridgeError::Aborted {
                msg: "pure virtual function called (__cxa_pure_virtual)".to_owned(),
            }),
            TrapId::PosixMemalign => {
                if a0 == 0 || !a0.is_multiple_of(8) {
                    return Ok(u64::from(EINVAL as u32));
                }
                if !a1.is_power_of_two() || a1 < 8 {
                    return Ok(u64::from(EINVAL as u32));
                }
                if a1 > 16 {
                    // GuestArena guarantees 16-byte alignment; fail closed above 16B.
                    return Ok(u64::from(ENOTSUP as u32));
                }
                if a2 == 0 {
                    self.arena.memory_mut().write_u64(a0, 0)?;
                    return Ok(0);
                }
                let ptr = self.arena_malloc(a2)?;
                if ptr == 0 {
                    return Ok(u64::from(ENOMEM as u32));
                }
                if let Err(e) = self.arena.memory_mut().write_u64(a0, ptr) {
                    let _ = self.arena_free(ptr);
                    return Err(e.into());
                }
                Ok(0)
            }
            TrapId::AlignedAlloc => {
                if !a0.is_power_of_two() || a0 == 0 || a0 > 16 || !a1.is_multiple_of(a0) {
                    let _ = self.set_errno(EINVAL);
                    return Ok(0);
                }
                self.arena_malloc(a1)
            }
            TrapId::Memrchr => {
                if a2 == 0 {
                    return Ok(0);
                }
                if a2 > MAX_MEMCPY_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("memrchr exceeds bounded cap"));
                }
                let n = a2 as usize;
                let mut scratch = [0u8; MAX_MEMCPY_BYTES];
                self.arena.memory().read(a0, &mut scratch[..n])?;
                let needle = (a1 & 0xff) as u8;
                match scratch[..n].iter().rposition(|&b| b == needle) {
                    Some(idx) => Ok(a0
                        .checked_add(idx as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?),
                    None => Ok(0),
                }
            }
            TrapId::Stpcpy => {
                if a0 == 0 || a1 == 0 {
                    return Err(BridgeError::InvalidArgument("null stpcpy pointer"));
                }
                let mut raw = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                let content_len = raw.len() as u64;
                raw.push(0);
                self.arena.memory_mut().write(a0, &raw)?;
                a0.checked_add(content_len)
                    .ok_or(BridgeError::Memory(MemError::AddressOverflow))
            }
            TrapId::MemcpyChk => {
                let dstlen = cpu.read(x(3), Width::X64);
                if a2 > dstlen {
                    return Err(BridgeError::Aborted {
                        msg: "buffer overflow detected (__memcpy_chk)".to_owned(),
                    });
                }
                if a2 <= MAX_MEMCPY_BYTES as u64 {
                    guest_c_abi::guest_memcpy(self.arena.memory_mut(), a0, a1, a2)
                        .map_err(Into::into)
                } else {
                    if a2 > MAX_MEMSET_BYTES as u64 {
                        return Err(BridgeError::CAbi(GuestCAbiError::CopyLimit { count: a2 }));
                    }
                    let src_end = a1
                        .checked_add(a2)
                        .ok_or(BridgeError::CAbi(GuestCAbiError::AddressOverflow))?;
                    let dst_end = a0
                        .checked_add(a2)
                        .ok_or(BridgeError::CAbi(GuestCAbiError::AddressOverflow))?;
                    if a0 < src_end && a1 < dst_end {
                        return Err(BridgeError::CAbi(GuestCAbiError::Overlap));
                    }
                    let mut buf = vec![0u8; a2 as usize];
                    self.arena.memory().read(a1, &mut buf)?;
                    self.arena.memory_mut().write(a0, &buf)?;
                    Ok(a0)
                }
            }
            TrapId::MemsetChk => {
                let dstlen = cpu.read(x(3), Width::X64);
                if a2 > dstlen {
                    return Err(BridgeError::Aborted {
                        msg: "buffer overflow detected (__memset_chk)".to_owned(),
                    });
                }
                if a2 == 0 {
                    return Ok(a0);
                }
                if a2 > MAX_MEMSET_BYTES as u64 {
                    return Err(BridgeError::InvalidArgument("memset exceeds bounded cap"));
                }
                let byte = (a1 & 0xff) as u8;
                let buf = vec![byte; a2 as usize];
                self.arena.memory_mut().write(a0, &buf)?;
                Ok(a0)
            }
            TrapId::AndroidLogWrite => {
                let prio = a0 as i32;
                let tag = if a1 == 0 {
                    String::new()
                } else {
                    read_guest_cstr(self.arena.memory(), a1)?
                };
                let text = read_guest_cstr(self.arena.memory(), a2)?;
                let len = text.len() as u64;
                if self.logcat_entries.len() < MAX_LOG_ENTRIES {
                    self.logcat_entries.push((prio, tag, text));
                }
                Ok(len)
            }
            TrapId::AndroidLogAssert => {
                let tag = if a1 == 0 {
                    String::new()
                } else {
                    read_guest_cstr(self.arena.memory(), a1)
                        .unwrap_or_else(|_| "<invalid>".to_owned())
                };
                let fmt = if a2 == 0 {
                    String::new()
                } else {
                    read_guest_cstr(self.arena.memory(), a2)
                        .unwrap_or_else(|_| "<invalid>".to_owned())
                };
                let varargs = [
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                    cpu.read(x(6), Width::X64),
                    cpu.read(x(7), Width::X64),
                ];
                let msg = format_android_log(self.arena.memory(), &fmt, &varargs);
                if self.logcat_entries.len() < MAX_LOG_ENTRIES {
                    self.logcat_entries.push((7, tag.clone(), msg.clone()));
                }
                Err(BridgeError::Aborted {
                    msg: format!("android_log_assert [{tag}]: {msg}"),
                })
            }
            TrapId::RegisterAtfork => {
                if self.atfork_handlers.len() >= MAX_ATFORK_HANDLERS {
                    return Ok(u64::from(ENOMEM as u32));
                }
                let dso_handle = cpu.read(x(3), Width::X64);
                self.atfork_handlers.push(AtforkHandler {
                    prepare: a0,
                    parent: a1,
                    child: a2,
                    dso_handle,
                });
                Ok(0)
            }
            TrapId::ALooperForThread => {
                Ok(self.thread_loopers.get(&self.tid).copied().unwrap_or(0))
            }
            TrapId::ALooperPrepare => {
                let opts = a0 as u32;
                if opts & !ALOOPER_PREPARE_ALLOW_NON_CALLBACKS != 0 {
                    return Ok(0);
                }
                if let Some(&existing) = self.thread_loopers.get(&self.tid) {
                    return Ok(existing);
                }
                if self.loopers.len() >= MAX_LOOPERS {
                    return Ok(0);
                }
                let ep_id = self.next_ep_id;
                self.next_ep_id = self.next_ep_id.saturating_add(1);
                self.epolls.insert(
                    ep_id,
                    EpollState {
                        interests: BTreeMap::new(),
                        refs: 1,
                    },
                );
                let wake_ev_id = self.next_ev_id;
                self.next_ev_id = self.next_ev_id.saturating_add(1);
                self.eventfds.insert(
                    wake_ev_id,
                    EventFdState {
                        counter: 0,
                        refs: 1,
                    },
                );
                let handle = self.next_looper;
                self.next_looper = self.next_looper.saturating_add(1);
                self.loopers.insert(
                    handle,
                    ALooperState {
                        ep_id,
                        wake_ev_id,
                        refs: 1,
                        fds: BTreeMap::new(),
                    },
                );
                self.thread_loopers.insert(self.tid, handle);
                Ok(handle)
            }
            TrapId::ALooperAddFd => {
                let fd = a1 as i32;
                let ident = a2 as i32;
                let events = cpu.read(x(3), Width::X64) as i32;
                let callback = cpu.read(x(4), Width::X64);
                let data = cpu.read(x(5), Width::X64);
                if !self.open_fds.contains_key(&fd) {
                    return Ok((-1i64) as u64);
                }
                let Some(ep_id) = self.loopers.get(&a0).map(|l| l.ep_id) else {
                    return Ok((-1i64) as u64);
                };
                let mut ep_events = 0u32;
                if events & ALOOPER_EVENT_INPUT != 0 {
                    ep_events |= EPOLLIN;
                }
                if events & ALOOPER_EVENT_OUTPUT != 0 {
                    ep_events |= EPOLLOUT;
                }
                let Some(ep) = self.epolls.get_mut(&ep_id) else {
                    return Ok((-1i64) as u64);
                };
                if !ep.interests.contains_key(&fd) && ep.interests.len() >= MAX_EPOLL_INTERESTS {
                    return Ok((-1i64) as u64);
                }
                ep.interests.insert(
                    fd,
                    EpollInterest {
                        events: ep_events,
                        data: ident as i64 as u64,
                    },
                );
                if let Some(looper) = self.loopers.get_mut(&a0) {
                    looper.fds.insert(
                        fd,
                        ALooperFd {
                            ident,
                            events,
                            callback,
                            data,
                        },
                    );
                }
                Ok(1)
            }
            TrapId::ALooperRemoveFd => {
                let fd = a1 as i32;
                let Some(looper) = self.loopers.get_mut(&a0) else {
                    return Ok((-1i64) as u64);
                };
                let ep_id = looper.ep_id;
                let removed = looper.fds.remove(&fd).is_some();
                if let Some(ep) = self.epolls.get_mut(&ep_id) {
                    ep.interests.remove(&fd);
                }
                Ok(u64::from(removed))
            }
            TrapId::ALooperPollOnce => {
                let _timeout_ms = a0 as i32;
                let out_fd = a1;
                let out_events = a2;
                let out_data = cpu.read(x(3), Width::X64);
                let Some(&handle) = self.thread_loopers.get(&self.tid) else {
                    return Ok(i64::from(ALOOPER_POLL_ERROR) as u64);
                };
                let Some((ep_id, wake_ev_id, fds_snap)) = self
                    .loopers
                    .get(&handle)
                    .map(|l| (l.ep_id, l.wake_ev_id, l.fds.clone()))
                else {
                    return Ok(i64::from(ALOOPER_POLL_ERROR) as u64);
                };
                if let Some(ev) = self.eventfds.get_mut(&wake_ev_id)
                    && ev.counter > 0
                {
                    ev.counter = 0;
                    return Ok(i64::from(ALOOPER_POLL_WAKE) as u64);
                }
                let Some(interests) = self.epolls.get(&ep_id).map(|e| e.interests.clone()) else {
                    return Ok(i64::from(ALOOPER_POLL_ERROR) as u64);
                };
                for (fd, interest) in interests {
                    let Some(avail) = self.fd_readiness(fd) else {
                        continue;
                    };
                    let reported = (avail & interest.events) | (avail & (EPOLLERR | EPOLLHUP));
                    if reported == 0 {
                        continue;
                    }
                    let mut al_events = 0i32;
                    if reported & EPOLLIN != 0 {
                        al_events |= ALOOPER_EVENT_INPUT;
                    }
                    if reported & EPOLLOUT != 0 {
                        al_events |= ALOOPER_EVENT_OUTPUT;
                    }
                    if reported & EPOLLERR != 0 {
                        al_events |= ALOOPER_EVENT_ERROR;
                    }
                    if reported & EPOLLHUP != 0 {
                        al_events |= ALOOPER_EVENT_HANGUP;
                    }
                    let Some(meta) = fds_snap.get(&fd).copied() else {
                        continue;
                    };
                    if out_fd != 0 {
                        self.arena.memory_mut().write_u32(out_fd, fd as u32)?;
                    }
                    if out_events != 0 {
                        self.arena
                            .memory_mut()
                            .write_u32(out_events, al_events as u32)?;
                    }
                    if out_data != 0 {
                        self.arena.memory_mut().write_u64(out_data, meta.data)?;
                    }
                    if meta.callback != 0 {
                        let nested_sp = cpu.read(sp(), Width::X64) & !0xf;
                        let outcome = self.call_with_sp(
                            meta.callback,
                            &[fd as i64 as u64, al_events as i64 as u64, meta.data],
                            nested_sp,
                            *remaining,
                        )?;
                        *total_instructions =
                            total_instructions.saturating_add(outcome.instructions);
                        *remaining = remaining.saturating_sub(outcome.instructions);
                        *trap_calls = trap_calls.saturating_add(outcome.trap_calls);
                        if outcome.x0 as i32 == 0 {
                            if let Some(looper) = self.loopers.get_mut(&handle) {
                                looper.fds.remove(&fd);
                            }
                            if let Some(ep) = self.epolls.get_mut(&ep_id) {
                                ep.interests.remove(&fd);
                            }
                        }
                        return Ok(i64::from(ALOOPER_POLL_CALLBACK) as u64);
                    }
                    return Ok(i64::from(meta.ident) as u64);
                }
                Ok(i64::from(ALOOPER_POLL_TIMEOUT) as u64)
            }
            TrapId::ALooperWake => {
                if let Some(wake_ev_id) = self.loopers.get(&a0).map(|l| l.wake_ev_id)
                    && let Some(ev) = self.eventfds.get_mut(&wake_ev_id)
                {
                    ev.counter = ev.counter.saturating_add(1).min(u64::MAX - 1);
                }
                Ok(0)
            }
            TrapId::AConfigurationNew => {
                if self.aconfigs.len() >= MAX_ACONFIGS {
                    return Ok(0);
                }
                let handle = self.next_aconfig;
                self.next_aconfig = self.next_aconfig.saturating_add(1);
                self.aconfigs.insert(
                    handle,
                    AConfigState {
                        density: ACONFIGURATION_DENSITY_420,
                        language: *b"en",
                        country: *b"US",
                    },
                );
                Ok(handle)
            }
            TrapId::AConfigurationDelete => {
                self.aconfigs.remove(&a0);
                Ok(0)
            }
            TrapId::AConfigurationGetDensity => Ok(self
                .aconfigs
                .get(&a0)
                .map(|c| u64::from(c.density))
                .unwrap_or(0)),
            TrapId::AConfigurationGetLanguage => {
                if a1 != 0
                    && let Some(cfg) = self.aconfigs.get(&a0)
                {
                    self.arena.memory_mut().write(a1, &cfg.language)?;
                }
                Ok(0)
            }
            TrapId::ANativeWindowAcquire => {
                if let Some(win) = self.native_windows.get_mut(&a0) {
                    win.refs = win.refs.saturating_add(1);
                }
                Ok(0)
            }
            TrapId::ANativeWindowRelease => {
                let remove = if let Some(win) = self.native_windows.get_mut(&a0) {
                    win.refs = win.refs.saturating_sub(1);
                    win.refs == 0
                } else {
                    false
                };
                if remove {
                    self.native_windows.remove(&a0);
                }
                Ok(0)
            }
            TrapId::ANativeWindowGetWidth => Ok(self
                .native_windows
                .get(&a0)
                .map(|w| i64::from(w.width) as u64)
                .unwrap_or(0)),
            TrapId::ANativeWindowGetHeight => Ok(self
                .native_windows
                .get(&a0)
                .map(|w| i64::from(w.height) as u64)
                .unwrap_or(0)),
            TrapId::ANativeWindowGetFormat => Ok(self
                .native_windows
                .get(&a0)
                .map(|w| i64::from(w.format) as u64)
                .unwrap_or(0)),
            TrapId::ANativeWindowSetBuffersGeometry => {
                let width = a1 as i32;
                let height = a2 as i32;
                let format = cpu.read(x(3), Width::X64) as i32;
                let Some(win) = self.native_windows.get_mut(&a0) else {
                    return Ok(i64::from(-EINVAL) as u64);
                };
                if width < 0 || height < 0 || width > MAX_WINDOW_DIM || height > MAX_WINDOW_DIM {
                    return Ok(i64::from(-EINVAL) as u64);
                }
                if width > 0 {
                    win.width = width;
                }
                if height > 0 {
                    win.height = height;
                }
                if format > 0 {
                    win.format = format;
                }
                Ok(0)
            }
            TrapId::AAssetManagerFromJava => {
                if a0 != JNI_ENV_ADDR || a1 == 0 {
                    return Ok(0);
                }
                Ok(AASSET_MANAGER_HANDLE)
            }
            TrapId::AAssetManagerOpen => {
                if a0 != AASSET_MANAGER_HANDLE || a1 == 0 {
                    return Ok(0);
                }
                if self.aassets.len() >= MAX_AASSETS {
                    return Ok(0);
                }
                let Ok(name) = read_guest_cstr(self.arena.memory(), a1) else {
                    return Ok(0);
                };
                if name.is_empty()
                    || name.starts_with('/')
                    || name.contains('\\')
                    || name
                        .split('/')
                        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    return Ok(0);
                }
                let vfs_path = format!("/assets/{name}");
                if !self.vfs_files.contains_key(&vfs_path) {
                    return Ok(0);
                }
                let handle = self.next_aasset;
                self.next_aasset = self.next_aasset.saturating_add(1);
                self.aassets.insert(
                    handle,
                    AAssetState {
                        path: vfs_path,
                        offset: 0,
                        cached_buf: None,
                    },
                );
                Ok(handle)
            }
            TrapId::AAssetRead => {
                let count = a2;
                let Some(asset) = self.aassets.get(&a0).cloned() else {
                    return Ok((-1i64) as u64);
                };
                let Some(file) = self.vfs_files.get(&asset.path) else {
                    return Ok((-1i64) as u64);
                };
                if count == 0 {
                    return Ok(0);
                }
                if a1 == 0 {
                    return Ok((-1i64) as u64);
                }
                let avail = file.data.len().saturating_sub(asset.offset);
                let to_read = (count as usize).min(avail).min(MAX_WRITE_BYTES);
                let slice = file.data[asset.offset..asset.offset + to_read].to_vec();
                if !slice.is_empty() && self.arena.memory_mut().write(a1, &slice).is_err() {
                    return Ok((-1i64) as u64);
                }
                if let Some(st) = self.aassets.get_mut(&a0) {
                    st.offset += to_read;
                }
                Ok(to_read as u64)
            }
            TrapId::AAssetGetLength => {
                let Some(asset) = self.aassets.get(&a0) else {
                    return Ok(0);
                };
                let len = self
                    .vfs_files
                    .get(&asset.path)
                    .map(|f| f.data.len() as u64)
                    .unwrap_or(0);
                Ok(len)
            }
            TrapId::AAssetSeek => {
                let off = a1 as i64;
                let whence = a2;
                let Some(asset) = self.aassets.get(&a0).cloned() else {
                    return Ok((-1i64) as u64);
                };
                let Some(len) = self.vfs_files.get(&asset.path).map(|f| f.data.len() as i64) else {
                    return Ok((-1i64) as u64);
                };
                let base = match whence {
                    SEEK_SET => 0i64,
                    SEEK_CUR => asset.offset as i64,
                    SEEK_END => len,
                    _ => return Ok((-1i64) as u64),
                };
                let Some(new_off) = base.checked_add(off) else {
                    return Ok((-1i64) as u64);
                };
                if new_off < 0 || new_off > len {
                    return Ok((-1i64) as u64);
                }
                if let Some(st) = self.aassets.get_mut(&a0) {
                    st.offset = new_off as usize;
                }
                Ok(new_off as u64)
            }
            TrapId::AAssetClose => {
                if let Some(asset) = self.aassets.remove(&a0)
                    && let Some(ptr) = asset.cached_buf
                {
                    let _ = self.arena_free(ptr);
                }
                Ok(0)
            }
            TrapId::AndroidLogBufWrite => {
                let prio = a1 as i32;
                let tag = if a2 == 0 {
                    String::new()
                } else {
                    read_guest_cstr(self.arena.memory(), a2)?
                };
                let text = read_guest_cstr(self.arena.memory(), cpu.read(x(3), Width::X64))?;
                let len = text.len() as u64;
                if self.logcat_entries.len() < MAX_LOG_ENTRIES {
                    self.logcat_entries.push((prio, tag, text));
                }
                Ok(len)
            }
            TrapId::Assert => {
                let file = if a0 == 0 {
                    "<null>".to_owned()
                } else {
                    read_guest_cstr(self.arena.memory(), a0)
                        .unwrap_or_else(|_| "<invalid>".to_owned())
                };
                let line = a1 as i32;
                let expr = if a2 == 0 {
                    "<null>".to_owned()
                } else {
                    read_guest_cstr(self.arena.memory(), a2)
                        .unwrap_or_else(|_| "<invalid>".to_owned())
                };
                Err(BridgeError::Aborted {
                    msg: format!("assert failed at {file}:{line}: {expr}"),
                })
            }
            TrapId::MemmoveChk => {
                let dstlen = cpu.read(x(3), Width::X64);
                if a2 > dstlen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__memmove_chk overflow: len={a2} > dstlen={dstlen}"),
                    });
                }
                if a2 == 0 {
                    return Ok(a0);
                }
                if a2 > MAX_MEMCPY_BYTES as u64 {
                    return Err(BridgeError::CAbi(GuestCAbiError::CopyLimit { count: a2 }));
                }
                let mut scratch = [0u8; MAX_MEMCPY_BYTES];
                let n = a2 as usize;
                self.arena.memory().read(a1, &mut scratch[..n])?;
                self.arena.memory_mut().write(a0, &scratch[..n])?;
                Ok(a0)
            }
            TrapId::StrlenChk => {
                let len = guest_strlen(self.arena.memory(), a0)?;
                if len >= a1 {
                    return Err(BridgeError::Aborted {
                        msg: format!("__strlen_chk overflow: len={len} >= dstlen={a1}"),
                    });
                }
                Ok(len)
            }
            TrapId::StrcpyChk => {
                let mut bytes = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                bytes.push(0);
                if bytes.len() as u64 > a2 {
                    return Err(BridgeError::Aborted {
                        msg: format!("__strcpy_chk overflow: need={} > dstlen={a2}", bytes.len()),
                    });
                }
                self.arena.memory_mut().write(a0, &bytes)?;
                Ok(a0)
            }
            TrapId::StrncpyChk => {
                let dstlen = cpu.read(x(3), Width::X64);
                if a2 > dstlen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__strncpy_chk overflow: n={a2} > dstlen={dstlen}"),
                    });
                }
                if a2 > MAX_STRLEN_BYTES as u64 {
                    return Err(BridgeError::StringLimit);
                }
                let n = a2 as usize;
                let src = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                let mut out = vec![0u8; n];
                let copy_n = src.len().min(n);
                out[..copy_n].copy_from_slice(&src[..copy_n]);
                self.arena.memory_mut().write(a0, &out)?;
                Ok(a0)
            }
            TrapId::StrchrChk => {
                let len = guest_strlen(self.arena.memory(), a0)?;
                if len >= a2 {
                    return Err(BridgeError::Aborted {
                        msg: format!("__strchr_chk overflow: len={len} >= dstlen={a2}"),
                    });
                }
                guest_strchr(self.arena.memory(), a0, (a1 & 0xff) as u8)
            }
            TrapId::StrcatChk => {
                let mut dst = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let src = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                let need = dst.len() + src.len() + 1;
                if need as u64 > a2 {
                    return Err(BridgeError::Aborted {
                        msg: format!("__strcat_chk overflow: need={need} > dstlen={a2}"),
                    });
                }
                if need > MAX_STRLEN_BYTES {
                    return Err(BridgeError::StringLimit);
                }
                dst.extend_from_slice(&src);
                dst.push(0);
                self.arena.memory_mut().write(a0, &dst)?;
                Ok(a0)
            }
            TrapId::ReadChk => {
                let buflen = cpu.read(x(3), Width::X64);
                if a2 > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__read_chk overflow: nbytes={a2} > buflen={buflen}"),
                    });
                }
                let rc = self.sys_read(a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::WriteChk => {
                let buflen = cpu.read(x(3), Width::X64);
                if a2 > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__write_chk overflow: nbytes={a2} > buflen={buflen}"),
                    });
                }
                let rc = self.sys_write(a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::CtypeGetMbCurMax => Ok(1),
            TrapId::Getpid => Ok(self.pid),
            TrapId::Getppid => Ok(DEFAULT_PPID),
            TrapId::Gettid => Ok(self.tid),
            TrapId::Getuid | TrapId::Geteuid => Ok(DEFAULT_UID),
            TrapId::Getpagesize => Ok(PAGE),
            TrapId::ClockGettime => {
                let rc = self.sys_clock_gettime(a0, a1);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Nanosleep => {
                let rc = self.sys_nanosleep(a0, a1);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Uname => {
                let rc = self.sys_uname(a0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::SchedYield => Ok(0),
            TrapId::Open => {
                let rc = self.sys_openat(AT_FDCWD as i64 as u64, a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Close => {
                let rc = self.sys_close(a0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Dup => {
                let rc = self.sys_dup(a0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Read => {
                let rc = self.sys_read(a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Write => {
                let rc = self.sys_write(a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Lseek => {
                let rc = self.sys_lseek(a0, a1 as i64, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Fstat => {
                let rc = self.sys_fstat(a0, a1);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Fcntl => {
                let rc = self.sys_fcntl(a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Pipe => {
                let rc = self.sys_pipe2(a0, 0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Eventfd => {
                let rc = self.sys_eventfd2(a0, a1);
                Ok(self.wrap_errno(rc))
            }
            TrapId::EpollCreate => {
                if (a0 as i32) <= 0 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let rc = self.sys_epoll_create1(0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::EpollCreate1 => {
                let rc = self.sys_epoll_create1(a0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::EpollCtl => {
                let rc = self.sys_epoll_ctl(a0, a1, a2, cpu.read(x(3), Width::X64));
                Ok(self.wrap_errno(rc))
            }
            TrapId::EpollWait => {
                let rc = self.sys_epoll_pwait(a0, a1, a2, cpu.read(x(3), Width::X64), 0, 0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Mmap => {
                let rc = self.sys_mmap(
                    a0,
                    a1,
                    a2,
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                );
                Ok(self.wrap_errno(rc))
            }
            TrapId::Munmap => {
                let rc = self.sys_munmap(a0, a1);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Mprotect => {
                let rc = self.sys_mprotect(a0, a1, a2);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Socketpair => {
                let rc = self.sys_socketpair(a0, a1, a2, cpu.read(x(3), Width::X64));
                Ok(self.wrap_errno(rc))
            }
            TrapId::Sigaction => {
                let rc = self.sys_rt_sigaction(a0, a1, a2, 8);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Sigaltstack => {
                let rc = self.sys_sigaltstack(a0, a1);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Strcpy => {
                let mut bytes = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                bytes.push(0);
                self.arena.memory_mut().write(a0, &bytes)?;
                Ok(a0)
            }
            TrapId::Strcat => {
                let mut dst = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let src = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                if dst.len() + src.len() + 1 > MAX_STRLEN_BYTES {
                    return Err(BridgeError::StringLimit);
                }
                dst.extend_from_slice(&src);
                dst.push(0);
                self.arena.memory_mut().write(a0, &dst)?;
                Ok(a0)
            }
            TrapId::Strncat => {
                let mut dst = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let src = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                let take = (a2 as usize).min(src.len());
                if dst.len() + take + 1 > MAX_STRLEN_BYTES {
                    return Err(BridgeError::StringLimit);
                }
                dst.extend_from_slice(&src[..take]);
                dst.push(0);
                self.arena.memory_mut().write(a0, &dst)?;
                Ok(a0)
            }
            TrapId::Strrchr => {
                let ch = (a1 & 0xff) as u8;
                let bytes = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                if ch == 0 {
                    return Ok(a0 + bytes.len() as u64);
                }
                Ok(bytes
                    .iter()
                    .rposition(|&b| b == ch)
                    .map(|idx| a0 + idx as u64)
                    .unwrap_or(0))
            }
            TrapId::Atol | TrapId::Atoll => {
                let bytes = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, _, _, _) = parse_c_strtol(&bytes, 10);
                Ok(val as u64)
            }
            TrapId::Atof => {
                let bytes = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let s = String::from_utf8_lossy(&bytes);
                let val = s.trim_start().parse::<f64>().unwrap_or(0.0);
                Ok(val.to_bits())
            }
            TrapId::Strtof => {
                let bytes = read_guest_cstr_bytes(self.arena.memory(), a0)?;
                let (val, consumed) = parse_c_strtod(&bytes);
                if a1 != 0 {
                    let end_ptr = a0
                        .checked_add(consumed as u64)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    self.arena.memory_mut().write_u64(a1, end_ptr)?;
                }
                Ok(u64::from((val as f32).to_bits()))
            }
            TrapId::Isspace => {
                let c = a0 as i32;
                let ok = matches!(c, 0x20 | 0x09 | 0x0a | 0x0b | 0x0c | 0x0d);
                Ok(u64::from(ok))
            }
            TrapId::Tolower => {
                let c = a0 as i32;
                if (b'A' as i32..=b'Z' as i32).contains(&c) {
                    Ok((c + 32) as u64)
                } else {
                    Ok(a0 & 0xff)
                }
            }
            TrapId::Ldiv => {
                let numer = a0 as i64;
                let denom = a1 as i64;
                if denom == 0 {
                    return Err(BridgeError::Aborted {
                        msg: "ldiv divide by zero".to_owned(),
                    });
                }
                let q = numer.wrapping_div(denom);
                let r = numer.wrapping_rem(denom);
                cpu.write(x(1), Width::X64, r as u64);
                Ok(q as u64)
            }
            TrapId::Difftime => {
                let diff = (a0 as i64).saturating_sub(a1 as i64) as f64;
                Ok(diff.to_bits())
            }
            TrapId::Sigemptyset => {
                if a0 == 0 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                self.arena.memory_mut().write_u64(a0, 0)?;
                Ok(0)
            }
            TrapId::Sigfillset => {
                if a0 == 0 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                self.arena.memory_mut().write_u64(a0, u64::MAX)?;
                Ok(0)
            }
            TrapId::Access => {
                let Ok(raw_path) = read_guest_cstr(self.arena.memory(), a0) else {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                };
                let norm = match normalize_vfs_path(&raw_path) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = self.set_errno(e);
                        return Ok((-1i64) as u64);
                    }
                };
                let Some(file) = self.vfs_files.get(&norm) else {
                    let _ = self.set_errno(ENOENT);
                    return Ok((-1i64) as u64);
                };
                let mode = a1 as u32;
                if mode & 2 != 0 && file.readonly {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                }
                Ok(0)
            }
            TrapId::Unlink => {
                let Ok(raw_path) = read_guest_cstr(self.arena.memory(), a0) else {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                };
                let norm = match normalize_vfs_path(&raw_path) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = self.set_errno(e);
                        return Ok((-1i64) as u64);
                    }
                };
                let Some(file) = self.vfs_files.get(&norm) else {
                    let _ = self.set_errno(ENOENT);
                    return Ok((-1i64) as u64);
                };
                if file.readonly {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                }
                self.vfs_files.remove(&norm);
                Ok(0)
            }
            TrapId::Stat => {
                if a1 == 0 {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                }
                let Ok(raw_path) = read_guest_cstr(self.arena.memory(), a0) else {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                };
                let norm = match normalize_vfs_path(&raw_path) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = self.set_errno(e);
                        return Ok((-1i64) as u64);
                    }
                };
                let Some(file) = self.vfs_files.get(&norm) else {
                    let _ = self.set_errno(ENOENT);
                    return Ok((-1i64) as u64);
                };
                let mut st = [0u8; 128];
                let mode = S_IFREG | if file.readonly { 0o444 } else { 0o644 };
                st[8..16].copy_from_slice(&file.ino.to_le_bytes());
                st[16..20].copy_from_slice(&mode.to_le_bytes());
                st[20..24].copy_from_slice(&1u32.to_le_bytes());
                st[48..56].copy_from_slice(&(file.data.len() as i64).to_le_bytes());
                st[56..60].copy_from_slice(&(PAGE as i32).to_le_bytes());
                if self.arena.memory_mut().write(a1, &st).is_err() {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                }
                Ok(0)
            }
            TrapId::Wcslen => {
                if a0 == 0 {
                    return Err(BridgeError::InvalidArgument("null wcslen pointer"));
                }
                let mut len = 0u64;
                for i in 0..MAX_STRLEN_BYTES as u64 {
                    let ch = self.arena.memory().read_u32(a0 + i * 4)?;
                    if ch == 0 {
                        return Ok(len);
                    }
                    len += 1;
                }
                Err(BridgeError::StringLimit)
            }
            TrapId::Wmemchr => {
                let needle = a1 as u32;
                let n = a2.min(MAX_STRLEN_BYTES as u64);
                for i in 0..n {
                    let addr = a0 + i * 4;
                    if self.arena.memory().read_u32(addr)? == needle {
                        return Ok(addr);
                    }
                }
                Ok(0)
            }
            TrapId::Wmemcmp => {
                let n = a2.min(MAX_STRLEN_BYTES as u64);
                for i in 0..n {
                    let c1 = self.arena.memory().read_u32(a0 + i * 4)?;
                    let c2 = self.arena.memory().read_u32(a1 + i * 4)?;
                    if c1 != c2 {
                        return Ok(if c1 < c2 { (-1i64) as u64 } else { 1 });
                    }
                }
                Ok(0)
            }
            TrapId::LibmAcos => Ok(f64::from_bits(a0).acos().to_bits()),
            TrapId::LibmAsin => Ok(f64::from_bits(a0).asin().to_bits()),
            TrapId::LibmAtan => Ok(f64::from_bits(a0).atan().to_bits()),
            TrapId::LibmAtan2 => Ok(f64::from_bits(a0).atan2(f64::from_bits(a1)).to_bits()),
            TrapId::LibmCbrt => Ok(f64::from_bits(a0).cbrt().to_bits()),
            TrapId::LibmExp2 => Ok(f64::from_bits(a0).exp2().to_bits()),
            TrapId::LibmExpm1 => Ok(f64::from_bits(a0).exp_m1().to_bits()),
            TrapId::LibmFmod => Ok((f64::from_bits(a0) % f64::from_bits(a1)).to_bits()),
            TrapId::LibmLdexp => Ok((f64::from_bits(a0) * 2.0f64.powi(a1 as i32)).to_bits()),
            TrapId::LibmLog10 => Ok(f64::from_bits(a0).log10().to_bits()),
            TrapId::LibmLog2 => Ok(f64::from_bits(a0).log2().to_bits()),
            TrapId::LibmRound => Ok(f64::from_bits(a0).round().to_bits()),
            TrapId::LibmSinh => Ok(f64::from_bits(a0).sinh().to_bits()),
            TrapId::LibmCosh => Ok(f64::from_bits(a0).cosh().to_bits()),
            TrapId::LibmTan => Ok(f64::from_bits(a0).tan().to_bits()),
            TrapId::LibmTanh => Ok(f64::from_bits(a0).tanh().to_bits()),
            TrapId::LibmAcosf => Ok(u64::from(f32::from_bits(a0 as u32).acos().to_bits())),
            TrapId::LibmAsinf => Ok(u64::from(f32::from_bits(a0 as u32).asin().to_bits())),
            TrapId::LibmAtanf => Ok(u64::from(f32::from_bits(a0 as u32).atan().to_bits())),
            TrapId::LibmAtan2f => Ok(u64::from(
                f32::from_bits(a0 as u32)
                    .atan2(f32::from_bits(a1 as u32))
                    .to_bits(),
            )),
            TrapId::LibmCbrtf => Ok(u64::from(f32::from_bits(a0 as u32).cbrt().to_bits())),
            TrapId::LibmCosf => Ok(u64::from(f32::from_bits(a0 as u32).cos().to_bits())),
            TrapId::LibmCoshf => Ok(u64::from(f32::from_bits(a0 as u32).cosh().to_bits())),
            TrapId::LibmExpf => Ok(u64::from(f32::from_bits(a0 as u32).exp().to_bits())),
            TrapId::LibmExp2f => Ok(u64::from(f32::from_bits(a0 as u32).exp2().to_bits())),
            TrapId::LibmFmodf if self.fmodf_aapcs64 => {
                let regs = vecs.ok_or(BridgeError::InvalidArgument("missing guest FP bank"))?;
                let result = f32::from_bits(regs.lo[0] as u32) % f32::from_bits(regs.lo[1] as u32);
                regs.lo[0] = u64::from(result.to_bits());
                regs.hi[0] = 0;
                // Only S0 is the AAPCS64 result. The dispatcher still writes X0.
                Ok(a0)
            }
            TrapId::LibmFmodf => Ok(u64::from(
                (f32::from_bits(a0 as u32) % f32::from_bits(a1 as u32)).to_bits(),
            )),
            TrapId::LibmHypotf => Ok(u64::from(
                f32::from_bits(a0 as u32)
                    .hypot(f32::from_bits(a1 as u32))
                    .to_bits(),
            )),
            TrapId::LibmLdexpf => Ok(u64::from(
                (f32::from_bits(a0 as u32) * 2.0f32.powi(a1 as i32)).to_bits(),
            )),
            TrapId::LibmLogf => Ok(u64::from(f32::from_bits(a0 as u32).ln().to_bits())),
            TrapId::LibmLog10f => Ok(u64::from(f32::from_bits(a0 as u32).log10().to_bits())),
            TrapId::LibmLog2f => Ok(u64::from(f32::from_bits(a0 as u32).log2().to_bits())),
            TrapId::LibmPowf => Ok(u64::from(
                f32::from_bits(a0 as u32)
                    .powf(f32::from_bits(a1 as u32))
                    .to_bits(),
            )),
            TrapId::LibmRemainderf => {
                let x = f32::from_bits(a0 as u32);
                let y = f32::from_bits(a1 as u32);
                let r = x - (x / y).round_ties_even() * y;
                Ok(u64::from(r.to_bits()))
            }
            TrapId::LibmSinf if self.sinf_aapcs64 => {
                let regs = vecs.ok_or(BridgeError::InvalidArgument("missing guest FP bank"))?;
                let result = f32::from_bits(regs.lo[0] as u32).sin();
                regs.lo[0] = u64::from(result.to_bits());
                regs.hi[0] = 0;
                // The dispatcher returns an X0 value for legacy traps; leave
                // X0 alone here and expose this FP result in guest S0 only.
                Ok(a0)
            }
            TrapId::LibmSinf => Ok(u64::from(f32::from_bits(a0 as u32).sin().to_bits())),
            TrapId::LibmSinhf => Ok(u64::from(f32::from_bits(a0 as u32).sinh().to_bits())),
            TrapId::LibmTanf => Ok(u64::from(f32::from_bits(a0 as u32).tan().to_bits())),
            TrapId::LibmTanhf => Ok(u64::from(f32::from_bits(a0 as u32).tanh().to_bits())),
            TrapId::LibmFinitef => Ok(u64::from(f32::from_bits(a0 as u32).is_finite())),
            TrapId::PthreadMutexTrylock => {
                self.ensure_static_mutex(a0);
                let Some(state) = self.mutexes.get_mut(&a0) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if state.locked {
                    if state.recursive && state.owner_tid == self.tid {
                        state.count = state.count.saturating_add(1);
                        return Ok(0);
                    }
                    return Ok(u64::from(EBUSY as u32));
                }
                state.locked = true;
                state.owner_tid = self.tid;
                state.count = 1;
                self.arena.memory_mut().write_u32(a0, MUTEX_MAGIC_LOCKED)?;
                Ok(0)
            }
            TrapId::PthreadSigmask => {
                let rc = self.sys_rt_sigprocmask(a0, a1, a2, 8);
                if rc < 0 {
                    Ok(u64::from((-rc) as u32))
                } else {
                    Ok(0)
                }
            }
            TrapId::PthreadSetnameNp => {
                if a0 != self.tid {
                    return Ok(u64::from(ESRCH as u32));
                }
                let Ok(name) = read_guest_cstr(self.arena.memory(), a1) else {
                    return Ok(u64::from(EFAULT as u32));
                };
                if name.len() >= 16 {
                    return Ok(u64::from(ERANGE as u32));
                }
                self.thread_name = name;
                Ok(0)
            }
            TrapId::PthreadAttrInit => {
                if a0 == 0 || !a0.is_multiple_of(8) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write(a0, &[0u8; 56])?;
                Ok(0)
            }
            TrapId::PthreadAttrDestroy => {
                if a0 == 0 || !a0.is_multiple_of(8) {
                    return Ok(u64::from(EINVAL as u32));
                }
                Ok(0)
            }
            TrapId::PthreadAttrSetdetachstate => {
                if a0 == 0 || !a0.is_multiple_of(8) || (a1 != 0 && a1 != 1) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u32(a0, a1 as u32)?;
                Ok(0)
            }
            TrapId::PthreadAttrSetstacksize => {
                if a0 == 0 || !a0.is_multiple_of(8) || a1 < 16_384 {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u64(a0 + 16, a1)?;
                Ok(0)
            }
            TrapId::PthreadMutexattrInit => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u32(a0, 0)?;
                Ok(0)
            }
            TrapId::PthreadMutexattrDestroy => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                Ok(0)
            }
            TrapId::PthreadMutexattrSettype => {
                if a0 == 0 || !a0.is_multiple_of(4) || a1 > 3 {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u32(a0, a1 as u32)?;
                Ok(0)
            }
            TrapId::ALooperAcquire => {
                if let Some(looper) = self.loopers.get_mut(&a0) {
                    looper.refs = looper.refs.saturating_add(1);
                }
                Ok(0)
            }
            TrapId::ALooperRelease => {
                if let Some(looper) = self.loopers.get_mut(&a0) {
                    looper.refs = looper.refs.saturating_sub(1);
                }
                Ok(0)
            }
            TrapId::AConfigurationGetCountry => {
                if a1 != 0
                    && let Some(cfg) = self.aconfigs.get(&a0)
                {
                    self.arena.memory_mut().write(a1, &cfg.country)?;
                }
                Ok(0)
            }
            TrapId::AAssetGetBuffer => {
                let Some(asset) = self.aassets.get(&a0).cloned() else {
                    return Ok(0);
                };
                if let Some(ptr) = asset.cached_buf {
                    return Ok(ptr);
                }
                let Some(data) = self.vfs_files.get(&asset.path).map(|f| f.data.clone()) else {
                    return Ok(0);
                };
                if data.is_empty() {
                    return Ok(0);
                }
                let ptr = self.arena_malloc(data.len() as u64)?;
                if ptr == 0 {
                    return Ok(0);
                }
                if let Err(e) = self.arena.write(ptr, &data) {
                    let _ = self.arena_free(ptr);
                    return Err(e.into());
                }
                if let Some(st) = self.aassets.get_mut(&a0) {
                    st.cached_buf = Some(ptr);
                }
                Ok(ptr)
            }
            TrapId::Open2 => {
                if a1 & O_CREAT != 0 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let rc = self.sys_openat(AT_FDCWD as i64 as u64, a0, a1, 0);
                Ok(self.wrap_errno(rc))
            }
            TrapId::StrncpyChk2 => {
                let dstlen = cpu.read(x(3), Width::X64);
                let srclen = cpu.read(x(4), Width::X64);
                if a2 > dstlen {
                    return Err(BridgeError::Aborted {
                        msg: format!(
                            "__strncpy_chk2 overflow: n={a2} dstlen={dstlen} srclen={srclen}"
                        ),
                    });
                }
                if a2 > MAX_STRLEN_BYTES as u64 {
                    return Err(BridgeError::StringLimit);
                }
                let slen = guest_strnlen(self.arena.memory(), a1, a2)?;
                let actual_src_read = if slen < a2 { slen + 1 } else { a2 };
                if actual_src_read > srclen {
                    return Err(BridgeError::Aborted {
                        msg: format!(
                            "__strncpy_chk2 overflow: n={a2} dstlen={dstlen} srclen={srclen}"
                        ),
                    });
                }
                let n = a2 as usize;
                let copy_n = slen as usize;
                let mut out = vec![0u8; n];
                if copy_n > 0 {
                    self.arena.memory().read(a1, &mut out[..copy_n])?;
                }
                self.arena.memory_mut().write(a0, &out)?;
                Ok(a0)
            }
            TrapId::GnuStrerrorR => {
                let msg = errno_message(a0 as i32).as_bytes();
                if a1 == 0 || a2 == 0 {
                    return Ok(0);
                }
                let max_n = (a2 as usize).min(64);
                let copy_n = msg.len().min(max_n.saturating_sub(1));
                let mut buf = vec![0u8; copy_n + 1];
                buf[..copy_n].copy_from_slice(&msg[..copy_n]);
                self.arena.memory_mut().write(a1, &buf)?;
                Ok(a1)
            }
            TrapId::FdSetChk => {
                let fd = a0 as i32;
                let set_ptr = a1;
                let setsize = a2;
                if fd < 0 || (fd as u64) >= setsize.saturating_mul(8) {
                    return Err(BridgeError::Aborted {
                        msg: format!("__FD_SET_chk out of bounds: fd={fd}"),
                    });
                }
                let byte_addr = set_ptr + (fd as u64 / 8);
                let mut b = [0u8; 1];
                self.arena.memory().read(byte_addr, &mut b)?;
                b[0] |= 1u8 << (fd % 8);
                self.arena.memory_mut().write(byte_addr, &b)?;
                Ok(0)
            }
            TrapId::FdClrChk => {
                let fd = a0 as i32;
                let set_ptr = a1;
                let setsize = a2;
                if fd < 0 || (fd as u64) >= setsize.saturating_mul(8) {
                    return Err(BridgeError::Aborted {
                        msg: format!("__FD_CLR_chk out of bounds: fd={fd}"),
                    });
                }
                let byte_addr = set_ptr + (fd as u64 / 8);
                let mut b = [0u8; 1];
                self.arena.memory().read(byte_addr, &mut b)?;
                b[0] &= !(1u8 << (fd % 8));
                self.arena.memory_mut().write(byte_addr, &b)?;
                Ok(0)
            }
            TrapId::FdIssetChk => {
                let fd = a0 as i32;
                let set_ptr = a1;
                let setsize = a2;
                if fd < 0 || (fd as u64) >= setsize.saturating_mul(8) {
                    return Err(BridgeError::Aborted {
                        msg: format!("__FD_ISSET_chk out of bounds: fd={fd}"),
                    });
                }
                let byte_addr = set_ptr + (fd as u64 / 8);
                let mut b = [0u8; 1];
                self.arena.memory().read(byte_addr, &mut b)?;
                Ok(u64::from((b[0] & (1u8 << (fd % 8))) != 0))
            }
            TrapId::CxaThreadAtexitImpl => {
                if self.atexit_queue.len() >= MAX_ATEXIT_ENTRIES {
                    return Ok(u64::from(ENOMEM as u32));
                }
                self.atexit_queue.push(AtExitEntry {
                    func_va: a0,
                    arg: a1,
                    dso_handle: a2,
                });
                Ok(0)
            }
            TrapId::PreadChk => {
                let offset = cpu.read(x(3), Width::X64) as i64;
                let buflen = cpu.read(x(4), Width::X64);
                if a2 > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__pread_chk overflow: nbytes={a2} > buflen={buflen}"),
                    });
                }
                let cur = self.sys_lseek(a0, 0, SEEK_CUR);
                if cur < 0 {
                    return Ok(self.wrap_errno(cur));
                }
                let s = self.sys_lseek(a0, offset, SEEK_SET);
                if s < 0 {
                    return Ok(self.wrap_errno(s));
                }
                let rd = self.sys_read(a0, a1, a2);
                let _ = self.sys_lseek(a0, cur, SEEK_SET);
                Ok(self.wrap_errno(rd))
            }
            TrapId::SystemPropertyGet => {
                // Honest empty response: never spoof Android device identity/properties.
                if a1 != 0 {
                    self.arena.memory_mut().write(a1, &[0u8])?;
                }
                Ok(0)
            }
            TrapId::GcovNoop => Ok(0),
            TrapId::PthreadCondattrInit => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u32(a0, 0)?;
                Ok(0)
            }
            TrapId::PthreadCondattrDestroy => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                Ok(0)
            }
            TrapId::PthreadCondattrSetclock => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let clk = a1 & 0xffff_ffff;
                if clk != CLOCK_REALTIME && clk != CLOCK_MONOTONIC {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u32(a0, clk as u32)?;
                Ok(0)
            }
            TrapId::PthreadAttrGetstack => {
                if a0 == 0 || a1 == 0 || a2 == 0 {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u64(a1, STACK_BASE)?;
                self.arena.memory_mut().write_u64(a2, STACK_SIZE as u64)?;
                Ok(0)
            }
            TrapId::PthreadAttrSetschedparam => {
                if a0 == 0 || a1 == 0 {
                    return Ok(u64::from(EINVAL as u32));
                }
                Ok(0)
            }
            TrapId::PthreadGetattrNp => {
                if a0 != self.tid {
                    return Ok(u64::from(ESRCH as u32));
                }
                if a1 == 0 || !a1.is_multiple_of(8) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write(a1, &[0u8; 56])?;
                self.arena.memory_mut().write_u64(a1 + 8, STACK_BASE)?;
                self.arena
                    .memory_mut()
                    .write_u64(a1 + 16, STACK_SIZE as u64)?;
                Ok(0)
            }
            TrapId::PthreadGetschedparam => {
                if a0 != self.tid {
                    return Ok(u64::from(ESRCH as u32));
                }
                if a1 != 0 {
                    self.arena.memory_mut().write_u32(a1, 0)?; // SCHED_OTHER
                }
                if a2 != 0 {
                    self.arena.memory_mut().write_u32(a2, 0)?;
                }
                Ok(0)
            }
            TrapId::PthreadSetschedparam => {
                if a0 != self.tid {
                    return Ok(u64::from(ESRCH as u32));
                }
                Ok(0)
            }
            TrapId::PthreadCondTimedwait => {
                self.ensure_static_cond(a0);
                if !self.conds.contains_key(&a0) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let Some(m) = self.mutexes.get(&a1) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if !m.locked || m.owner_tid != self.tid {
                    return Ok(u64::from(EPERM as u32));
                }
                if a2 == 0 {
                    return Ok(u64::from(EINVAL as u32));
                }
                Ok(u64::from(ETIMEDOUT as u32))
            }
            TrapId::PthreadExit => {
                self.exit_status = Some(a0 as i32);
                Ok(0)
            }
            TrapId::AConfigurationGetNavHidden => Ok(1), // ACONFIGURATION_NAVHIDDEN_YES
            TrapId::AConfigurationGetScreenHeightDp => Ok(640),
            TrapId::AConfigurationGetScreenWidthDp => Ok(360),
            TrapId::AConfigurationGetScreenSize => Ok(2), // ACONFIGURATION_SCREENSIZE_NORMAL
            TrapId::AConfigurationFromAssetManager => {
                if a0 == 0 || a1 != AASSET_MANAGER_HANDLE {
                    return Ok(0);
                }
                if let Some(cfg) = self.aconfigs.get_mut(&a0) {
                    cfg.density = ACONFIGURATION_DENSITY_420;
                    cfg.language = *b"en";
                    cfg.country = *b"US";
                }
                Ok(0)
            }
            TrapId::ANativeWindowFromSurface => {
                if a0 != JNI_ENV_ADDR || a1 == 0 {
                    return Ok(0);
                }
                Ok(self
                    .create_native_window(1280, 720, WINDOW_FORMAT_RGBA_8888)
                    .unwrap_or(0))
            }
            TrapId::AAssetOpenFileDescriptor => {
                let Some(asset) = self.aassets.get(&a0).cloned() else {
                    return Ok((-1i64) as u64);
                };
                let Some(len) = self.vfs_files.get(&asset.path).map(|f| f.data.len() as u64) else {
                    return Ok((-1i64) as u64);
                };
                if a1 == 0 || a2 == 0 {
                    return Ok((-1i64) as u64);
                }
                if self.open_fds.len() >= MAX_OPEN_FDS {
                    return Ok((-1i64) as u64);
                }
                let Some(fd) = (3..=i32::MAX).find(|cand| !self.open_fds.contains_key(cand)) else {
                    return Ok((-1i64) as u64);
                };
                let open_id = self.next_open_id;
                self.next_open_id = self.next_open_id.saturating_add(1);
                self.vfs_opens.insert(
                    open_id,
                    OpenFd {
                        path: asset.path,
                        offset: 0,
                        readable: true,
                        writable: false,
                        append: false,
                        refs: 1,
                    },
                );
                self.fd_cloexec.insert(fd, false);
                self.open_fds.insert(fd, FdKind::Vfs { open_id });
                self.arena.memory_mut().write_u64(a1, 0)?;
                self.arena.memory_mut().write_u64(a2, len)?;
                Ok(i64::from(fd) as u64)
            }
            TrapId::Exit => {
                self.exit_status = Some(a0 as i32);
                Ok(0)
            }
            TrapId::AndroidSetAbortMessage => {
                if a0 != 0
                    && let Ok(msg) = read_guest_cstr(self.arena.memory(), a0)
                    && self.logcat_entries.len() < MAX_LOG_ENTRIES
                {
                    self.logcat_entries.push((7, "abort".to_owned(), msg));
                }
                Ok(0)
            }
            TrapId::Raise => {
                let sig = a0 as i32;
                if sig == 6 || sig == 9 {
                    return Err(BridgeError::Aborted {
                        msg: format!("guest raised signal {sig}"),
                    });
                }
                Ok(0)
            }
            TrapId::Signal => {
                let sig = a0 as usize;
                if sig == 0 || sig >= 64 || a0 == SIGKILL || a0 == SIGSTOP {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let prev = u64::from_le_bytes(self.sigactions[sig][0..8].try_into().unwrap());
                self.sigactions[sig][0..8].copy_from_slice(&a1.to_le_bytes());
                Ok(prev)
            }
            TrapId::Strerror => {
                let msg = errno_message(a0 as i32).as_bytes();
                let copy_n = msg.len().min(63);
                let mut buf = [0u8; 64];
                buf[..copy_n].copy_from_slice(&msg[..copy_n]);
                self.arena.memory_mut().write(STATIC_STRERROR_ADDR, &buf)?;
                Ok(STATIC_STRERROR_ADDR)
            }
            TrapId::Getentropy => {
                if a1 > 256 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let rc = self.sys_getrandom(a0, a1, 0);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(0)
                }
            }
            TrapId::Arc4randomBuf => {
                let rc = self.sys_getrandom(a0, a1, 0);
                if rc < 0 {
                    return Err(BridgeError::InvalidArgument(
                        "arc4random_buf called with unseeded RNG (call seed_test_rng first)",
                    ));
                }
                Ok(0)
            }
            TrapId::Rand => {
                self.rand_state = self
                    .rand_state
                    .wrapping_mul(1_103_515_245)
                    .wrapping_add(12_345);
                Ok(u64::from((self.rand_state >> 16) & 0x7fff))
            }
            TrapId::Srand => {
                self.rand_state = a0 as u32;
                Ok(0)
            }
            TrapId::Clock => {
                let us = self.start_instant.elapsed().as_micros();
                Ok(us.min(i64::MAX as u128) as u64)
            }
            TrapId::Mktime => {
                if a0 == 0 {
                    return Ok((-1i64) as u64);
                }
                let mut tm = [0u8; 56];
                self.arena.memory().read(a0, &mut tm)?;
                let sec = i64::from(i32::from_le_bytes(tm[0..4].try_into().unwrap()));
                let min = i64::from(i32::from_le_bytes(tm[4..8].try_into().unwrap()));
                let hour = i64::from(i32::from_le_bytes(tm[8..12].try_into().unwrap()));
                let mday = i64::from(i32::from_le_bytes(tm[12..16].try_into().unwrap()));
                let mon = i64::from(i32::from_le_bytes(tm[16..20].try_into().unwrap()));
                let year = i64::from(i32::from_le_bytes(tm[20..24].try_into().unwrap())) + 1900;
                let days = days_from_civil(year, mon, mday);
                let t = days * 86_400 + hour * 3600 + min * 60 + sec;
                Ok(t as u64)
            }
            TrapId::Gmtime => {
                if a0 == 0 {
                    let _ = self.set_errno(EFAULT);
                    return Ok(0);
                }
                let t = self.arena.memory().read_u64(a0)? as i64;
                let mut tm = [0u8; 56];
                write_tm_fields(&mut tm, t);
                self.arena.memory_mut().write(STATIC_TM_ADDR, &tm)?;
                Ok(STATIC_TM_ADDR)
            }
            TrapId::Tzset => Ok(0),
            TrapId::Getcwd => {
                if a0 == 0 || a1 < 2 {
                    let _ = self.set_errno(if a0 == 0 { EINVAL } else { ERANGE });
                    return Ok(0);
                }
                self.arena.memory_mut().write(a0, b"/\0")?;
                Ok(a0)
            }
            TrapId::Dladdr => {
                if a1 == 0 {
                    return Ok(0);
                }
                let mut out = [0u8; 32];
                if let Some((sym_name, sym_addr)) = self
                    .exports
                    .iter()
                    .find(|(_, addr)| **addr == a0)
                    .map(|(k, v)| (k.clone(), *v))
                {
                    let mut nbuf = [0u8; DL_PHDR_NAME_LEN];
                    let raw = sym_name.as_bytes();
                    let n = raw.len().min(DL_PHDR_NAME_LEN - 1);
                    nbuf[..n].copy_from_slice(&raw[..n]);
                    self.arena.memory_mut().write(DL_PHDR_NAME_ADDR, &nbuf)?;
                    let fbase = self
                        .dsos
                        .iter()
                        .map(|d| d.load_bias)
                        .filter(|&b| b <= sym_addr)
                        .max()
                        .unwrap_or(sym_addr);
                    out[0..8].copy_from_slice(&DL_PHDR_NAME_ADDR.to_le_bytes());
                    out[8..16].copy_from_slice(&fbase.to_le_bytes());
                    out[16..24].copy_from_slice(&DL_PHDR_NAME_ADDR.to_le_bytes());
                    out[24..32].copy_from_slice(&sym_addr.to_le_bytes());
                    self.arena.memory_mut().write(a1, &out)?;
                    return Ok(1);
                }
                self.arena.memory_mut().write(a1, &out)?;
                Ok(0)
            }
            TrapId::SchedGetcpu => Ok(0),
            TrapId::SchedGetPriorityMax => Ok(99),
            TrapId::SchedGetPriorityMin => Ok(1),
            TrapId::Getpriority => Ok(0),
            TrapId::Setpriority => {
                if (a2 as i32) == 0 {
                    Ok(0)
                } else {
                    let _ = self.set_errno(EPERM);
                    Ok((-1i64) as u64)
                }
            }
            TrapId::MlockMsync => Ok(0),
            TrapId::Mallinfo => {
                // Struct mallinfo has 10 u32/i32 fields (40 B) — AAPCS64 indirect return via X8.
                let sret = cpu.read(x(8), Width::X64);
                if sret != 0 {
                    let live = self.arena.live_bytes() as u32;
                    let mut info = [0u8; 40];
                    info[0..4].copy_from_slice(&(HEAP_SPAN as u32).to_le_bytes());
                    info[28..32].copy_from_slice(&live.to_le_bytes());
                    info[32..36]
                        .copy_from_slice(&((HEAP_SPAN as u32).saturating_sub(live)).to_le_bytes());
                    self.arena.memory_mut().write(sret, &info)?;
                }
                Ok(0)
            }
            TrapId::Pread => {
                let offset = cpu.read(x(3), Width::X64) as i64;
                let cur = self.sys_lseek(a0, 0, SEEK_CUR);
                if cur < 0 {
                    return Ok(self.wrap_errno(cur));
                }
                let s = self.sys_lseek(a0, offset, SEEK_SET);
                if s < 0 {
                    return Ok(self.wrap_errno(s));
                }
                let rd = self.sys_read(a0, a1, a2);
                let _ = self.sys_lseek(a0, cur, SEEK_SET);
                Ok(self.wrap_errno(rd))
            }
            TrapId::Pwrite => {
                let offset = cpu.read(x(3), Width::X64) as i64;
                let cur = self.sys_lseek(a0, 0, SEEK_CUR);
                if cur < 0 {
                    return Ok(self.wrap_errno(cur));
                }
                let s = self.sys_lseek(a0, offset, SEEK_SET);
                if s < 0 {
                    return Ok(self.wrap_errno(s));
                }
                let wr = self.sys_write(a0, a1, a2);
                let _ = self.sys_lseek(a0, cur, SEEK_SET);
                Ok(self.wrap_errno(wr))
            }
            TrapId::Ftruncate => {
                let fd_i32 = a0 as i32;
                let new_len = a1 as i64;
                if new_len < 0 || (new_len as usize) > MAX_VFS_FILE_BYTES {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let Some(&FdKind::Vfs { open_id }) = self.open_fds.get(&fd_i32) else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let Some(open) = self.vfs_opens.get(&open_id).cloned() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                if !open.writable {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                }
                let Some(file) = self.vfs_files.get_mut(&open.path) else {
                    let _ = self.set_errno(ENOENT);
                    return Ok((-1i64) as u64);
                };
                if file.readonly {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                }
                file.data.resize(new_len as usize, 0);
                Ok(0)
            }
            TrapId::Fsync => {
                let fd_i32 = a0 as i32;
                if fd_i32 >= 0 && (fd_i32 <= 2 || self.open_fds.contains_key(&fd_i32)) {
                    Ok(0)
                } else {
                    let _ = self.set_errno(EBADF);
                    Ok((-1i64) as u64)
                }
            }
            TrapId::Rename => {
                let Ok(old_raw) = read_guest_cstr(self.arena.memory(), a0) else {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                };
                let Ok(new_raw) = read_guest_cstr(self.arena.memory(), a1) else {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                };
                let (Ok(old_p), Ok(new_p)) =
                    (normalize_vfs_path(&old_raw), normalize_vfs_path(&new_raw))
                else {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                };
                let Some(src) = self.vfs_files.get(&old_p) else {
                    let _ = self.set_errno(ENOENT);
                    return Ok((-1i64) as u64);
                };
                if src.readonly {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                }
                if self.vfs_files.get(&new_p).is_some_and(|f| f.readonly) {
                    let _ = self.set_errno(EACCES);
                    return Ok((-1i64) as u64);
                }
                let file = self.vfs_files.remove(&old_p).unwrap();
                self.vfs_files.insert(new_p, file);
                Ok(0)
            }
            TrapId::Writev => {
                let iovcnt = (a2 as i32).min(64);
                if iovcnt < 0 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let mut total = 0i64;
                for i in 0..iovcnt as u64 {
                    let base = self.arena.memory().read_u64(a1 + i * 16)?;
                    let len = self.arena.memory().read_u64(a1 + i * 16 + 8)?;
                    if len == 0 {
                        continue;
                    }
                    let wr = self.sys_write(a0, base, len);
                    if wr < 0 {
                        return Ok(if total > 0 {
                            total as u64
                        } else {
                            self.wrap_errno(wr)
                        });
                    }
                    total += wr;
                }
                Ok(total as u64)
            }
            TrapId::Fileno => Ok(self
                .stdio_streams
                .get(&a0)
                .map(|s| i64::from(s.fd) as u64)
                .unwrap_or_else(|| {
                    let _ = self.set_errno(EBADF);
                    (-1i64) as u64
                })),
            TrapId::Fflush => Ok(0),
            TrapId::Feof => Ok(self
                .stdio_streams
                .get(&a0)
                .map(|s| u64::from(s.eof))
                .unwrap_or(0)),
            TrapId::Ferror => Ok(self
                .stdio_streams
                .get(&a0)
                .map(|s| u64::from(s.err))
                .unwrap_or(0)),
            TrapId::Clearerr => {
                if let Some(s) = self.stdio_streams.get_mut(&a0) {
                    s.eof = false;
                    s.err = false;
                }
                Ok(0)
            }
            TrapId::Fopen => {
                if self.stdio_streams.len() >= MAX_STDIO_STREAMS {
                    let _ = self.set_errno(EMFILE);
                    return Ok(0);
                }
                let Ok(mode) = read_guest_cstr(self.arena.memory(), a1) else {
                    let _ = self.set_errno(EFAULT);
                    return Ok(0);
                };
                let plus = mode.contains('+');
                let flags = if mode.starts_with('r') {
                    if plus { O_RDWR } else { O_RDONLY }
                } else if mode.starts_with('w') {
                    (if plus { O_RDWR } else { O_WRONLY }) | O_CREAT | O_TRUNC
                } else if mode.starts_with('a') {
                    (if plus { O_RDWR } else { O_WRONLY }) | O_CREAT | O_APPEND
                } else {
                    let _ = self.set_errno(EINVAL);
                    return Ok(0);
                };
                let fd = self.sys_openat(AT_FDCWD as i64 as u64, a0, flags, 0o644);
                if fd < 0 {
                    let _ = self.set_errno((-fd) as i32);
                    return Ok(0);
                }
                let handle = self.next_stdio;
                self.next_stdio = self.next_stdio.saturating_add(1);
                self.stdio_streams.insert(
                    handle,
                    StdioStream {
                        fd: fd as i32,
                        eof: false,
                        err: false,
                        owned_fd: true,
                    },
                );
                Ok(handle)
            }
            TrapId::Fdopen => {
                let fd = a0 as i32;
                if fd < 0 || (fd > 2 && !self.open_fds.contains_key(&fd)) {
                    let _ = self.set_errno(EBADF);
                    return Ok(0);
                }
                if self.stdio_streams.len() >= MAX_STDIO_STREAMS {
                    let _ = self.set_errno(EMFILE);
                    return Ok(0);
                }
                let handle = self.next_stdio;
                self.next_stdio = self.next_stdio.saturating_add(1);
                self.stdio_streams.insert(
                    handle,
                    StdioStream {
                        fd,
                        eof: false,
                        err: false,
                        owned_fd: false,
                    },
                );
                Ok(handle)
            }
            TrapId::Fclose => {
                let Some(s) = self.stdio_streams.remove(&a0) else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                if s.owned_fd {
                    let rc = self.sys_close(s.fd as u64);
                    return Ok(if rc < 0 {
                        let _ = self.set_errno((-rc) as i32);
                        (-1i64) as u64
                    } else {
                        0
                    });
                }
                Ok(0)
            }
            TrapId::Fread => {
                let size = a1;
                let nmemb = a2;
                let stream_h = cpu.read(x(3), Width::X64);
                let Some(s) = self.stdio_streams.get(&stream_h).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok(0);
                };
                if size == 0 || nmemb == 0 {
                    return Ok(0);
                }
                let total = size.saturating_mul(nmemb).min(MAX_WRITE_BYTES as u64);
                let rd = self.sys_read(s.fd as u64, a0, total);
                if rd < 0 {
                    if let Some(st) = self.stdio_streams.get_mut(&stream_h) {
                        st.err = true;
                    }
                    let _ = self.set_errno((-rd) as i32);
                    return Ok(0);
                }
                if (rd as u64) < total
                    && let Some(st) = self.stdio_streams.get_mut(&stream_h)
                {
                    st.eof = true;
                }
                Ok((rd as u64) / size)
            }
            TrapId::Fwrite => {
                let size = a1;
                let nmemb = a2;
                let stream_h = cpu.read(x(3), Width::X64);
                let Some(s) = self.stdio_streams.get(&stream_h).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok(0);
                };
                if size == 0 || nmemb == 0 {
                    return Ok(0);
                }
                let total = size.saturating_mul(nmemb).min(MAX_WRITE_BYTES as u64);
                let wr = self.sys_write(s.fd as u64, a0, total);
                if wr < 0 {
                    if let Some(st) = self.stdio_streams.get_mut(&stream_h) {
                        st.err = true;
                    }
                    let _ = self.set_errno((-wr) as i32);
                    return Ok(0);
                }
                Ok((wr as u64) / size)
            }
            TrapId::Fseek => {
                let Some(s) = self.stdio_streams.get(&a0).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let rc = self.sys_lseek(s.fd as u64, a1 as i64, a2);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    return Ok((-1i64) as u64);
                }
                if let Some(st) = self.stdio_streams.get_mut(&a0) {
                    st.eof = false;
                }
                Ok(0)
            }
            TrapId::Ftell => {
                let Some(s) = self.stdio_streams.get(&a0).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let rc = self.sys_lseek(s.fd as u64, 0, SEEK_CUR);
                Ok(self.wrap_errno(rc))
            }
            TrapId::Fputc => {
                let Some(s) = self.stdio_streams.get(&a1).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let ch = (a0 & 0xff) as u8;
                self.arena.memory_mut().write(DL_PHDR_NAME_ADDR, &[ch])?;
                let wr = self.sys_write(s.fd as u64, DL_PHDR_NAME_ADDR, 1);
                if wr != 1 {
                    Ok((-1i64) as u64)
                } else {
                    Ok(u64::from(ch))
                }
            }
            TrapId::Fputs => {
                let Some(s) = self.stdio_streams.get(&a1).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let len = guest_strlen(self.arena.memory(), a0)?;
                let wr = self.sys_write(s.fd as u64, a0, len);
                if wr < 0 {
                    Ok((-1i64) as u64)
                } else {
                    Ok(wr as u64)
                }
            }
            TrapId::Fgetc => {
                let Some(s) = self.stdio_streams.get(&a0).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let rd = self.sys_read(s.fd as u64, DL_PHDR_NAME_ADDR, 1);
                if rd != 1 {
                    if let Some(st) = self.stdio_streams.get_mut(&a0) {
                        st.eof = true;
                    }
                    return Ok((-1i64) as u64);
                }
                let mut b = [0u8; 1];
                self.arena.memory().read(DL_PHDR_NAME_ADDR, &mut b)?;
                Ok(u64::from(b[0]))
            }
            TrapId::Fgets => {
                let n = a1 as i32;
                let Some(s) = self.stdio_streams.get(&a2).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok(0);
                };
                if n <= 0 || a0 == 0 {
                    return Ok(0);
                }
                let mut buf = Vec::new();
                for _ in 0..(n - 1).min(MAX_WRITE_BYTES as i32) {
                    let rd = self.sys_read(s.fd as u64, DL_PHDR_NAME_ADDR, 1);
                    if rd != 1 {
                        if let Some(st) = self.stdio_streams.get_mut(&a2) {
                            st.eof = true;
                        }
                        break;
                    }
                    let mut b = [0u8; 1];
                    self.arena.memory().read(DL_PHDR_NAME_ADDR, &mut b)?;
                    buf.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
                if buf.is_empty() {
                    return Ok(0);
                }
                buf.push(0);
                self.arena.memory_mut().write(a0, &buf)?;
                Ok(a0)
            }
            TrapId::Puts => {
                let len = guest_strlen(self.arena.memory(), a0)?;
                let wr = self.sys_write(1, a0, len);
                if wr < 0 {
                    return Ok((-1i64) as u64);
                }
                self.stdout_buf.push(b'\n');
                Ok((wr + 1) as u64)
            }
            TrapId::Poll => {
                let nfds = a1.min(MAX_OPEN_FDS as u64);
                let mut ready_count = 0i64;
                for i in 0..nfds {
                    let entry_addr = a0 + i * 8;
                    let fd = self.arena.memory().read_u32(entry_addr)? as i32;
                    let events = self.arena.memory().read_u32(entry_addr + 4)? as u16;
                    let mut revents = 0u16;
                    if let Some(avail) = self.fd_readiness(fd) {
                        if avail & EPOLLIN != 0 && events & 1 != 0 {
                            revents |= 1;
                        }
                        if avail & EPOLLOUT != 0 && events & 4 != 0 {
                            revents |= 4;
                        }
                        if avail & EPOLLERR != 0 {
                            revents |= 8;
                        }
                        if avail & EPOLLHUP != 0 {
                            revents |= 16;
                        }
                    } else if fd >= 0 {
                        revents |= 32; // POLLNVAL
                    }
                    self.arena
                        .memory_mut()
                        .write(entry_addr + 6, &revents.to_le_bytes())?;
                    if revents != 0 {
                        ready_count += 1;
                    }
                }
                Ok(ready_count as u64)
            }
            TrapId::LibmNan => Ok(f64::NAN.to_bits()),
            TrapId::LibmFrexp => {
                let v = f64::from_bits(a0);
                let (m, exp) = if v == 0.0 || !v.is_finite() {
                    (v, 0i32)
                } else {
                    let e = v.abs().log2().floor() as i32 + 1;
                    (v / 2.0f64.powi(e), e)
                };
                if a1 != 0 {
                    self.arena.memory_mut().write_u32(a1, exp as u32)?;
                }
                Ok(m.to_bits())
            }
            TrapId::LibmFrexpf => {
                let v = f32::from_bits(a0 as u32);
                let (m, exp) = if v == 0.0 || !v.is_finite() {
                    (v, 0i32)
                } else {
                    let e = v.abs().log2().floor() as i32 + 1;
                    (v / 2.0f32.powi(e), e)
                };
                if a1 != 0 {
                    self.arena.memory_mut().write_u32(a1, exp as u32)?;
                }
                Ok(u64::from(m.to_bits()))
            }
            TrapId::LibmModf => {
                let v = f64::from_bits(a0);
                let ip = v.trunc();
                if a1 != 0 {
                    self.arena.memory_mut().write_u64(a1, ip.to_bits())?;
                }
                Ok((v - ip).to_bits())
            }
            TrapId::LibmModff => {
                let v = f32::from_bits(a0 as u32);
                let ip = v.trunc();
                if a1 != 0 {
                    self.arena.memory_mut().write_u32(a1, ip.to_bits())?;
                }
                Ok(u64::from((v - ip).to_bits()))
            }
            TrapId::LibmScalbn => Ok((f64::from_bits(a0) * 2.0f64.powi(a1 as i32)).to_bits()),
            TrapId::LibmIlogb => {
                let v = f64::from_bits(a0);
                if v == 0.0 {
                    Ok(i64::from(i32::MIN) as u64)
                } else if !v.is_finite() {
                    Ok(u64::from(i32::MAX as u32))
                } else {
                    Ok(i64::from(v.abs().log2().floor() as i32) as u64)
                }
            }
            TrapId::LibmSincos => {
                let v = f64::from_bits(a0);
                if a1 != 0 {
                    self.arena.memory_mut().write_u64(a1, v.sin().to_bits())?;
                }
                if a2 != 0 {
                    self.arena.memory_mut().write_u64(a2, v.cos().to_bits())?;
                }
                Ok(0)
            }
            TrapId::LibmSincosf => {
                let v = f32::from_bits(a0 as u32);
                if a1 != 0 {
                    self.arena.memory_mut().write_u32(a1, v.sin().to_bits())?;
                }
                if a2 != 0 {
                    self.arena.memory_mut().write_u32(a2, v.cos().to_bits())?;
                }
                Ok(0)
            }
            TrapId::LibmRoundl => Ok(f64::from_bits(a0).round().to_bits()),
            TrapId::LibmLlroundl => Ok((f64::from_bits(a0).round() as i64) as u64),
            TrapId::LibmNextafter => {
                let x = f64::from_bits(a0);
                let y = f64::from_bits(a1);
                let r = if x.is_nan() || y.is_nan() {
                    f64::NAN
                } else if x == y {
                    y
                } else if x < y {
                    x.next_up()
                } else {
                    x.next_down()
                };
                Ok(r.to_bits())
            }
            TrapId::LibmNextafterf => {
                let x = f32::from_bits(a0 as u32);
                let y = f32::from_bits(a1 as u32);
                let r = if x.is_nan() || y.is_nan() {
                    f32::NAN
                } else if x == y {
                    y
                } else if x < y {
                    x.next_up()
                } else {
                    x.next_down()
                };
                Ok(u64::from(r.to_bits()))
            }
            TrapId::LibmRemquof => {
                let x = f32::from_bits(a0 as u32);
                let y = f32::from_bits(a1 as u32);
                let q = (x / y).round_ties_even();
                let r = x - q * y;
                if a2 != 0 {
                    self.arena.memory_mut().write_u32(a2, (q as i32) as u32)?;
                }
                Ok(u64::from(r.to_bits()))
            }
            TrapId::Btowc => {
                let c = a0 as i32;
                Ok(if (0..=127).contains(&c) {
                    c as u64
                } else {
                    u64::from(u32::MAX)
                })
            }
            TrapId::Wctob => {
                let c = a0 as u32;
                Ok(if c <= 127 {
                    u64::from(c)
                } else {
                    (-1i64) as u64
                })
            }
            TrapId::IswalphaL => Ok(u64::from(
                u8::try_from(a0 as u32).is_ok_and(|b| b.is_ascii_alphabetic()),
            )),
            TrapId::IswblankL => Ok(u64::from(matches!(a0 as u32, 0x20 | 0x09))),
            TrapId::IswcntrlL => Ok(u64::from((a0 as u32) < 0x20 || (a0 as u32) == 0x7f)),
            TrapId::IswdigitL => Ok(u64::from(
                ((b'0' as u32)..=(b'9' as u32)).contains(&(a0 as u32)),
            )),
            TrapId::IswlowerL => Ok(u64::from(
                ((b'a' as u32)..=(b'z' as u32)).contains(&(a0 as u32)),
            )),
            TrapId::IswprintL => Ok(u64::from((0x20..=0x7e).contains(&(a0 as u32)))),
            TrapId::IswpunctL => Ok(u64::from(
                u8::try_from(a0 as u32).is_ok_and(|b| b.is_ascii_punctuation()),
            )),
            TrapId::IswspaceL => Ok(u64::from(matches!(
                a0 as u32,
                0x20 | 0x09 | 0x0a | 0x0b | 0x0c | 0x0d
            ))),
            TrapId::IswupperL => Ok(u64::from(
                ((b'A' as u32)..=(b'Z' as u32)).contains(&(a0 as u32)),
            )),
            TrapId::IswxdigitL => Ok(u64::from(
                u8::try_from(a0 as u32).is_ok_and(|b| b.is_ascii_hexdigit()),
            )),
            TrapId::TowlowerL => Ok(u64::from(
                u8::try_from(a0 as u32)
                    .map(|b| u32::from(b.to_ascii_lowercase()))
                    .unwrap_or(a0 as u32),
            )),
            TrapId::TowupperL => Ok(u64::from(
                u8::try_from(a0 as u32)
                    .map(|b| u32::from(b.to_ascii_uppercase()))
                    .unwrap_or(a0 as u32),
            )),
            TrapId::Bsearch => {
                let key = a0;
                let base = a1;
                let nmemb = a2 as usize;
                let size = cpu.read(x(3), Width::X64);
                let compar = cpu.read(x(4), Width::X64);
                if nmemb == 0 {
                    return Ok(0);
                }
                if compar == 0 || !compar.is_multiple_of(4) || size == 0 {
                    return Err(BridgeError::InvalidArgument("invalid bsearch arguments"));
                }
                let nested_sp = cpu.read(sp(), Width::X64) & !0xf;
                let mut lo = 0usize;
                let mut hi = nmemb;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let elem = base + (mid as u64) * size;
                    let outcome = self.call_with_sp(compar, &[key, elem], nested_sp, *remaining)?;
                    *total_instructions = total_instructions.saturating_add(outcome.instructions);
                    *remaining = remaining.saturating_sub(outcome.instructions);
                    *trap_calls = trap_calls.saturating_add(outcome.trap_calls);
                    let cmp = outcome.x0 as i32;
                    if cmp == 0 {
                        return Ok(elem);
                    } else if cmp < 0 {
                        hi = mid;
                    } else {
                        lo = mid + 1;
                    }
                }
                Ok(0)
            }
            TrapId::AHardwareBufferAcquire => {
                if let Some(rc) = self.ahb_refs.get_mut(&a0) {
                    *rc = rc.saturating_add(1);
                }
                Ok(0)
            }
            TrapId::AHardwareBufferRelease => {
                let remove = if let Some(rc) = self.ahb_refs.get_mut(&a0) {
                    *rc = rc.saturating_sub(1);
                    *rc == 0
                } else {
                    false
                };
                if remove {
                    self.ahb_refs.remove(&a0);
                }
                Ok(0)
            }
            // === libEGL.so (17) ===
            TrapId::EglGetDisplay => {
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::GetDisplay {
                    display_id: a0 as u32,
                }) {
                    Ok(EglCommandResult::Handle(h)) => {
                        self.egl_last_err = 0x3000;
                        Ok(u64::from(h))
                    }
                    _ => {
                        self.egl_last_err = 0x3008; // EGL_BAD_DISPLAY
                        Ok(0)
                    }
                }
            }
            TrapId::EglInitialize => {
                let gles = self.ensure_gles();
                let use_angle = gles.angle_info().is_some();
                match gles.dispatch_egl_command(&EglCommand::Initialize {
                    display: a0 as u32,
                    use_angle,
                }) {
                    Ok(EglCommandResult::Version { major, minor }) => {
                        if a1 != 0 {
                            self.arena.memory_mut().write_u32(a1, major as u32)?;
                        }
                        if a2 != 0 {
                            self.arena.memory_mut().write_u32(a2, minor as u32)?;
                        }
                        self.egl_last_err = 0x3000;
                        Ok(1)
                    }
                    _ => {
                        self.egl_last_err = 0x3001;
                        Ok(0)
                    }
                }
            }
            TrapId::EglChooseConfig => {
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::ChooseConfig {
                    display: a0 as u32,
                    red: 8,
                    green: 8,
                    blue: 8,
                    alpha: 8,
                    depth: 24,
                    stencil: 8,
                }) {
                    Ok(EglCommandResult::Handle(cfg)) => {
                        let cfg_size = cpu.read(x(3), Width::X64) as i32;
                        let num_ptr = cpu.read(x(4), Width::X64);
                        if a2 != 0 && cfg_size >= 1 {
                            self.arena.memory_mut().write_u64(a2, u64::from(cfg))?;
                        }
                        if num_ptr != 0 {
                            self.arena.memory_mut().write_u32(num_ptr, 1)?;
                        }
                        self.egl_last_err = 0x3000;
                        Ok(1)
                    }
                    _ => {
                        self.egl_last_err = 0x3005;
                        Ok(0)
                    }
                }
            }
            TrapId::EglCreateContext => {
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::CreateContext {
                    display: a0 as u32,
                    config: a1 as u32,
                    client_version: 3,
                }) {
                    Ok(EglCommandResult::Handle(ctx)) => {
                        self.egl_last_err = 0x3000;
                        Ok(u64::from(ctx))
                    }
                    _ => {
                        self.egl_last_err = 0x3006;
                        Ok(0)
                    }
                }
            }
            TrapId::EglCreateWindowSurface => {
                let (w, h) = self
                    .native_windows
                    .get(&a2)
                    .map(|win| (win.width.max(1) as u32, win.height.max(1) as u32))
                    .unwrap_or((1280, 720));
                let gles = self.ensure_gles();
                let cmd = if gles.angle_info().is_some() {
                    EglCommand::CreateHiddenWindowSurface {
                        display: a0 as u32,
                        config: a1 as u32,
                        width: w,
                        height: h,
                    }
                } else {
                    EglCommand::CreatePbufferSurface {
                        display: a0 as u32,
                        config: a1 as u32,
                        width: w,
                        height: h,
                    }
                };
                match gles.dispatch_egl_command(&cmd) {
                    Ok(EglCommandResult::Handle(surf)) => {
                        self.egl_last_err = 0x3000;
                        Ok(u64::from(surf))
                    }
                    _ => {
                        self.egl_last_err = 0x300D;
                        Ok(0)
                    }
                }
            }
            TrapId::EglCreatePbufferSurface => {
                let mut w = 256u32;
                let mut h = 256u32;
                if a2 != 0 {
                    for i in 0..32u64 {
                        let k = self.arena.memory().read_u32(a2 + i * 8)?;
                        if k == 0x3038 {
                            break; // EGL_NONE
                        }
                        let v = self.arena.memory().read_u32(a2 + i * 8 + 4)?;
                        if k == EGL_WIDTH {
                            w = v;
                        } else if k == EGL_HEIGHT {
                            h = v;
                        }
                    }
                }
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::CreatePbufferSurface {
                    display: a0 as u32,
                    config: a1 as u32,
                    width: w,
                    height: h,
                }) {
                    Ok(EglCommandResult::Handle(surf)) => {
                        self.egl_last_err = 0x3000;
                        Ok(u64::from(surf))
                    }
                    _ => {
                        self.egl_last_err = 0x300D;
                        Ok(0)
                    }
                }
            }
            TrapId::EglMakeCurrent => {
                let ctx_arg = cpu.read(x(3), Width::X64);
                let gles = self.ensure_gles();
                let res = gles.dispatch_egl_command(&EglCommand::MakeCurrent {
                    display: a0 as u32,
                    draw_surface: (a1 != 0).then_some(a1 as u32),
                    read_surface: (a2 != 0).then_some(a2 as u32),
                    context: (ctx_arg != 0).then_some(ctx_arg as u32),
                });
                if res.is_ok() {
                    self.egl_last_err = 0x3000;
                    Ok(1)
                } else {
                    self.egl_last_err = 0x3002;
                    Ok(0)
                }
            }
            TrapId::EglSwapInterval => {
                let gles = self.ensure_gles();
                let res = gles.dispatch_egl_command(&EglCommand::SwapInterval {
                    display: a0 as u32,
                    interval: a1 as i32,
                });
                Ok(u64::from(res.is_ok()))
            }
            TrapId::EglSwapBuffers => {
                let gles = self.ensure_gles();
                let res = gles.dispatch_egl_command(&EglCommand::SwapBuffers {
                    display: a0 as u32,
                    surface: a1 as u32,
                });
                Ok(u64::from(res.is_ok()))
            }
            TrapId::EglQuerySurface => {
                let out_ptr = cpu.read(x(3), Width::X64);
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::QuerySurface {
                    display: a0 as u32,
                    surface: a1 as u32,
                    attribute: a2 as u32,
                }) {
                    Ok(EglCommandResult::Int(v)) => {
                        if out_ptr != 0 {
                            self.arena.memory_mut().write_u32(out_ptr, v as u32)?;
                        }
                        self.egl_last_err = 0x3000;
                        Ok(1)
                    }
                    _ => {
                        let _ = (EGL_WIDTH, EGL_HEIGHT);
                        self.egl_last_err = 0x3004;
                        Ok(0)
                    }
                }
            }
            TrapId::EglDestroySurface => {
                let gles = self.ensure_gles();
                Ok(u64::from(
                    gles.dispatch_egl_command(&EglCommand::DestroySurface {
                        display: a0 as u32,
                        surface: a1 as u32,
                    })
                    .is_ok(),
                ))
            }
            TrapId::EglDestroyContext => {
                let gles = self.ensure_gles();
                Ok(u64::from(
                    gles.dispatch_egl_command(&EglCommand::DestroyContext {
                        display: a0 as u32,
                        context: a1 as u32,
                    })
                    .is_ok(),
                ))
            }
            TrapId::EglTerminate => {
                let gles = self.ensure_gles();
                Ok(u64::from(
                    gles.dispatch_egl_command(&EglCommand::Terminate { display: a0 as u32 })
                        .is_ok(),
                ))
            }
            TrapId::EglGetError => Ok(u64::from(self.egl_last_err)),
            TrapId::EglGetConfigAttrib => {
                let out_ptr = cpu.read(x(3), Width::X64);
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::GetConfigAttrib {
                    display: a0 as u32,
                    config: a1 as u32,
                    attribute: a2 as u32,
                }) {
                    Ok(EglCommandResult::Int(v)) => {
                        if out_ptr != 0 {
                            self.arena.memory_mut().write_u32(out_ptr, v as u32)?;
                        }
                        self.egl_last_err = 0x3000;
                        Ok(1)
                    }
                    _ => {
                        self.egl_last_err = 0x3004;
                        Ok(0)
                    }
                }
            }
            TrapId::EglGetCurrentContext => {
                let gles = self.ensure_gles();
                match gles.dispatch_egl_command(&EglCommand::GetCurrentContext) {
                    Ok(EglCommandResult::OptionalHandle(Some(h))) => Ok(u64::from(h)),
                    _ => Ok(0),
                }
            }
            TrapId::EglGetProcAddress => {
                let Ok(name) = read_guest_cstr(self.arena.memory(), a0) else {
                    return Ok(0);
                };
                if name.starts_with("egl") || name.starts_with("gl") {
                    Ok(Self::bionic_imports().get(&name).copied().unwrap_or(0))
                } else {
                    Ok(0)
                }
            }
            // === libGLESv2.so (74) ===
            TrapId::GlActiveTexture => {
                let _ = self.exec_gl(GlesCommand::ActiveTexture(a0 as u32));
                Ok(0)
            }
            TrapId::GlAttachShader => {
                let entry = self.gl_prog_attach.entry(a0 as u32).or_default();
                if let Some((kind, _)) = self.gl_shader_src.get(&(a1 as u32)) {
                    match kind {
                        ShaderKind::Vertex => entry.0 = Some(a1 as u32),
                        ShaderKind::Fragment => entry.1 = Some(a1 as u32),
                    }
                }
                Ok(0)
            }
            TrapId::GlBindAttribLocation => {
                if let Ok(name) = read_guest_cstr(self.arena.memory(), a2)
                    && let Some(&real_p) = self.gl_prog_map.get(&(a0 as u32))
                {
                    let _ = self.exec_gl(GlesCommand::BindAttribLocation {
                        program: real_p,
                        index: a1 as u32,
                        name,
                    });
                }
                Ok(0)
            }
            TrapId::GlBindBuffer => {
                let target = BufferTarget::from_gl(a0 as u32).unwrap_or(BufferTarget::ArrayBuffer);
                let guest_id = (a1 != 0).then_some(a1 as u32);
                match target {
                    BufferTarget::ArrayBuffer => self.gl_active_vbo = guest_id,
                    BufferTarget::ElementArrayBuffer => self.gl_active_ebo = guest_id,
                    _ => {}
                }
                let real_id = guest_id.and_then(|gid| self.gl_buf_map.get(&gid).copied());
                let _ = self.exec_gl(GlesCommand::BindBuffer {
                    target,
                    buffer: real_id,
                });
                Ok(0)
            }
            TrapId::GlBindFramebuffer => {
                let target = gl_to_fb_target(a0 as u32);
                let fb = (a1 != 0).then_some(a1 as u32);
                let _ = self.exec_gl(GlesCommand::BindFramebufferTarget {
                    target,
                    framebuffer: fb,
                });
                Ok(0)
            }
            TrapId::GlBindRenderbuffer => {
                let rb = (a1 != 0).then_some(a1 as u32);
                let _ = self.exec_gl(GlesCommand::BindRenderbuffer(rb));
                Ok(0)
            }
            TrapId::GlBindTexture => {
                let guest_id = (a1 != 0).then_some(a1 as u32);
                self.gl_active_tex = guest_id;
                let real_id = guest_id.and_then(|gid| self.gl_tex_map.get(&gid).copied());
                let _ = self.exec_gl(GlesCommand::BindTexture(real_id));
                Ok(0)
            }
            TrapId::GlBlendFunc => {
                let _ = self.exec_gl(GlesCommand::SetBlendFunc {
                    src: gl_to_blend_factor(a0 as u32),
                    dst: gl_to_blend_factor(a1 as u32),
                });
                Ok(0)
            }
            TrapId::GlBlendFuncSeparate => {
                let dst_alpha = cpu.read(x(3), Width::X64) as u32;
                let _ = self.exec_gl(GlesCommand::SetBlendFuncSeparate {
                    src_rgb: gl_to_blend_factor(a0 as u32),
                    dst_rgb: gl_to_blend_factor(a1 as u32),
                    src_alpha: gl_to_blend_factor(a2 as u32),
                    dst_alpha: gl_to_blend_factor(dst_alpha),
                });
                Ok(0)
            }
            TrapId::GlBufferData => {
                let target = BufferTarget::from_gl(a0 as u32).unwrap_or(BufferTarget::ArrayBuffer);
                let byte_len = a1 as usize;
                let res = if target == BufferTarget::ElementArrayBuffer {
                    self.exec_gl(GlesCommand::UploadIndexBuffer {
                        addr: a2,
                        byte_len,
                        index_type: IndexType::UnsignedShort,
                    })
                } else {
                    self.exec_gl(GlesCommand::UploadBuffer {
                        target,
                        addr: a2,
                        byte_len,
                        stride_bytes: 16,
                    })
                };
                if let Some(GlesCommandResult::Handle(real_id)) = res {
                    let active = if target == BufferTarget::ElementArrayBuffer {
                        self.gl_active_ebo
                    } else {
                        self.gl_active_vbo
                    };
                    if let Some(gid) = active {
                        self.gl_buf_map.insert(gid, real_id);
                    }
                }
                Ok(0)
            }
            TrapId::GlBufferSubData => {
                let target = BufferTarget::from_gl(a0 as u32).unwrap_or(BufferTarget::ArrayBuffer);
                let data_addr = cpu.read(x(3), Width::X64);
                let _ = self.exec_gl(GlesCommand::BufferSubData {
                    target,
                    offset: a1 as usize,
                    addr: data_addr,
                    byte_len: a2 as usize,
                });
                Ok(0)
            }
            TrapId::GlCheckFramebufferStatus => {
                match self.exec_gl(GlesCommand::CheckFramebufferStatus) {
                    Some(GlesCommandResult::FramebufferStatus(st)) => Ok(u64::from(st as u32)),
                    _ => Ok(0x8CD7), // GL_FRAMEBUFFER_INCOMPLETE_MISSING_ATTACHMENT
                }
            }
            TrapId::GlClear => {
                let mask = a0 as u32;
                let _ = self.exec_gl(GlesCommand::Clear {
                    color: mask & 0x4000 != 0,
                    depth: mask & 0x0100 != 0,
                    stencil: mask & 0x0400 != 0,
                });
                Ok(0)
            }
            TrapId::GlClearColor => {
                let bits = match vecs {
                    Some(vecs) => std::array::from_fn(|i| vecs.lo[i] as u32),
                    None => [
                        a0 as u32,
                        a1 as u32,
                        a2 as u32,
                        cpu.read(x(3), Width::X64) as u32,
                    ],
                };
                let [r, g, b, a] = bits.map(f32::from_bits);
                let _ = self.exec_gl(GlesCommand::ClearColor { r, g, b, a });
                Ok(0)
            }
            TrapId::GlClearDepthf => {
                let _ = self.exec_gl(GlesCommand::ClearDepth(f32::from_bits(a0 as u32)));
                Ok(0)
            }
            TrapId::GlClearStencil => {
                let _ = self.exec_gl(GlesCommand::ClearStencil(a0 as i32));
                Ok(0)
            }
            TrapId::GlColorMask => {
                let _ = self.exec_gl(GlesCommand::SetColorMask {
                    r: a0 & 0xff != 0,
                    g: a1 & 0xff != 0,
                    b: a2 & 0xff != 0,
                    a: cpu.read(x(3), Width::X64) & 0xff != 0,
                });
                Ok(0)
            }
            TrapId::GlCreateShader => {
                let kind = if a0 as u32 == 0x8B31 {
                    ShaderKind::Vertex
                } else {
                    ShaderKind::Fragment
                };
                let gid = self.gl_next_id;
                self.gl_next_id = self.gl_next_id.saturating_add(1);
                self.gl_shader_src.insert(gid, (kind, Vec::new()));
                Ok(u64::from(gid))
            }
            TrapId::GlShaderSource => {
                let gid = a0 as u32;
                let count = a1 as usize;
                let str_ptrs = a2;
                let lens_ptr = cpu.read(x(3), Width::X64);
                let mut combined = Vec::new();
                for i in 0..count.min(16) {
                    let sptr = self.arena.memory().read_u64(str_ptrs + i as u64 * 8)?;
                    if sptr == 0 {
                        continue;
                    }
                    let slen = if lens_ptr != 0 {
                        self.arena.memory().read_u32(lens_ptr + i as u64 * 4)? as i32
                    } else {
                        -1
                    };
                    if slen < 0 {
                        combined
                            .extend_from_slice(&read_guest_cstr_bytes(self.arena.memory(), sptr)?);
                    } else {
                        let n = (slen as usize).min(MAX_WRITE_BYTES);
                        let mut chunk = vec![0u8; n];
                        self.arena.memory().read(sptr, &mut chunk)?;
                        combined.extend_from_slice(&chunk);
                    }
                }
                if let Some(entry) = self.gl_shader_src.get_mut(&gid) {
                    entry.1 = combined;
                }
                Ok(0)
            }
            TrapId::GlCompileShader => {
                let gid = a0 as u32;
                let Some((kind, src)) = self.gl_shader_src.get(&gid).cloned() else {
                    self.gl_last_err = 0x0501;
                    return Ok(0);
                };
                if src.is_empty() {
                    return Ok(0);
                }
                let ptr = self.arena_malloc(src.len() as u64)?;
                if ptr == 0 {
                    return Ok(0);
                }
                let write_ok = self.arena.write(ptr, &src).is_ok();
                if write_ok
                    && let Some(GlesCommandResult::Handle(real_s)) =
                        self.exec_gl(GlesCommand::CompileShader {
                            kind,
                            source_addr: ptr,
                            source_len: src.len(),
                        })
                {
                    self.gl_shader_map.insert(gid, real_s);
                }
                let _ = self.arena_free(ptr);
                Ok(0)
            }
            TrapId::GlCreateProgram => {
                let gid = self.gl_next_id;
                self.gl_next_id = self.gl_next_id.saturating_add(1);
                self.gl_prog_attach.insert(gid, (None, None));
                Ok(u64::from(gid))
            }
            TrapId::GlLinkProgram => {
                let gid = a0 as u32;
                if let Some(&(Some(vs_g), Some(fs_g))) = self.gl_prog_attach.get(&gid)
                    && let (Some(&vs), Some(&fs)) =
                        (self.gl_shader_map.get(&vs_g), self.gl_shader_map.get(&fs_g))
                    && let Some(GlesCommandResult::Handle(real_p)) =
                        self.exec_gl(GlesCommand::CreateProgram { vs, fs })
                {
                    self.gl_prog_map.insert(gid, real_p);
                }
                Ok(0)
            }
            TrapId::GlUseProgram => {
                let gid = a0 as u32;
                self.gl_active_prog = (gid != 0).then_some(gid);
                let real_p = if gid == 0 {
                    0
                } else {
                    self.gl_prog_map.get(&gid).copied().unwrap_or(0)
                };
                let _ = self.exec_gl(GlesCommand::UseProgram(real_p));
                Ok(0)
            }
            TrapId::GlDeleteShader => {
                let gid = a0 as u32;
                self.gl_shader_src.remove(&gid);
                if let Some(real_s) = self.gl_shader_map.remove(&gid) {
                    let _ = self.exec_gl(GlesCommand::DeleteShader(real_s));
                }
                Ok(0)
            }
            TrapId::GlDeleteProgram => {
                let gid = a0 as u32;
                self.gl_prog_attach.remove(&gid);
                if let Some(real_p) = self.gl_prog_map.remove(&gid) {
                    let _ = self.exec_gl(GlesCommand::DeleteProgram(real_p));
                }
                Ok(0)
            }
            TrapId::GlCompressedTexImage2D => {
                let byte_len = cpu.read(x(6), Width::X64) as usize;
                let data_addr = cpu.read(x(7), Width::X64);
                let _ = self.exec_gl(GlesCommand::CompressedTexImage2d {
                    level: a1 as i32,
                    internal_format: a2 as u32,
                    width: cpu.read(x(3), Width::X64) as u32,
                    height: cpu.read(x(4), Width::X64) as u32,
                    data_addr,
                    byte_len,
                });
                Ok(0)
            }
            TrapId::GlCompressedTexSubImage2D => {
                if let Some(gid) = self.gl_active_tex
                    && let Some(&real_t) = self.gl_tex_map.get(&gid)
                {
                    let _ = self.exec_gl(GlesCommand::CompressedTexSubImage2d {
                        texture: real_t,
                        level: a1 as i32,
                        xoffset: a2 as u32,
                        yoffset: cpu.read(x(3), Width::X64) as u32,
                        width: cpu.read(x(4), Width::X64) as u32,
                        height: cpu.read(x(5), Width::X64) as u32,
                        format: cpu.read(x(6), Width::X64) as u32,
                        data_addr: 0,
                        byte_len: cpu.read(x(7), Width::X64) as usize,
                    });
                }
                Ok(0)
            }
            TrapId::GlCopyTexSubImage2D => {
                if let Some(gid) = self.gl_active_tex
                    && let Some(&real_t) = self.gl_tex_map.get(&gid)
                {
                    let _ = self.exec_gl(GlesCommand::CopyTexSubImage2d {
                        texture: real_t,
                        level: a1 as i32,
                        xoffset: a2 as u32,
                        yoffset: cpu.read(x(3), Width::X64) as u32,
                        x: cpu.read(x(4), Width::X64) as u32,
                        y: cpu.read(x(5), Width::X64) as u32,
                        width: cpu.read(x(6), Width::X64) as u32,
                        height: cpu.read(x(7), Width::X64) as u32,
                    });
                }
                Ok(0)
            }
            TrapId::GlCullFace => {
                let _ = self.exec_gl(GlesCommand::CullFace(gl_to_cull_mode(a0 as u32)));
                Ok(0)
            }
            TrapId::GlGenBuffers | TrapId::GlGenTextures => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let id = self.gl_next_id;
                    self.gl_next_id = self.gl_next_id.saturating_add(1);
                    self.arena.memory_mut().write_u32(a1 + i * 4, id)?;
                }
                Ok(0)
            }
            TrapId::GlGenFramebuffers => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let id = match self.exec_gl(GlesCommand::CreateFramebuffer) {
                        Some(GlesCommandResult::Handle(h)) => h,
                        _ => 0,
                    };
                    self.arena.memory_mut().write_u32(a1 + i * 4, id)?;
                }
                Ok(0)
            }
            TrapId::GlGenRenderbuffers => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let id = match self.exec_gl(GlesCommand::CreateRenderbuffer) {
                        Some(GlesCommandResult::Handle(h)) => h,
                        _ => 0,
                    };
                    self.arena.memory_mut().write_u32(a1 + i * 4, id)?;
                }
                Ok(0)
            }
            TrapId::GlDeleteBuffers => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let gid = self.arena.memory().read_u32(a1 + i * 4)?;
                    if let Some(real_b) = self.gl_buf_map.remove(&gid) {
                        let _ = self.exec_gl(GlesCommand::DeleteBuffer(real_b));
                    }
                }
                Ok(0)
            }
            TrapId::GlDeleteTextures => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let gid = self.arena.memory().read_u32(a1 + i * 4)?;
                    self.gl_tex_params.remove(&gid);
                    self.gl_software_rgba8_base_textures.remove(&gid);
                    if let Some(real_t) = self.gl_tex_map.remove(&gid) {
                        let _ = self.exec_gl(GlesCommand::DeleteTexture(real_t));
                    }
                }
                Ok(0)
            }
            TrapId::GlDeleteFramebuffers => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let id = self.arena.memory().read_u32(a1 + i * 4)?;
                    let _ = self.exec_gl(GlesCommand::DeleteFramebuffer(id));
                }
                Ok(0)
            }
            TrapId::GlDeleteRenderbuffers => {
                let n = (a0 as i32).clamp(0, 64) as u64;
                for i in 0..n {
                    let id = self.arena.memory().read_u32(a1 + i * 4)?;
                    let _ = self.exec_gl(GlesCommand::DeleteRenderbuffer(id));
                }
                Ok(0)
            }
            TrapId::GlDepthFunc => {
                let _ = self.exec_gl(GlesCommand::SetDepthFunc(gl_to_depth_func(a0 as u32)));
                Ok(0)
            }
            TrapId::GlDepthMask => {
                let _ = self.exec_gl(GlesCommand::SetDepthMask(a0 & 0xff != 0));
                Ok(0)
            }
            TrapId::GlEnable | TrapId::GlDisable => {
                let on = trap == TrapId::GlEnable;
                match a0 as u32 {
                    0x0BE2 => {
                        let _ = self.exec_gl(GlesCommand::SetBlendEnabled(on));
                    }
                    0x0B44 => {
                        let _ = self.exec_gl(GlesCommand::SetCullFaceEnabled(on));
                    }
                    0x0B71 => {
                        let _ = self.exec_gl(GlesCommand::SetDepthTest(on));
                    }
                    0x0C11 => {
                        let _ = self.exec_gl(GlesCommand::SetScissorTest(on));
                    }
                    0x0B90 => {
                        let _ = self.exec_gl(GlesCommand::SetStencilTest(on));
                    }
                    0x8037 => {
                        let _ = self.exec_gl(GlesCommand::SetPolygonOffsetFill(on));
                    }
                    _ => {}
                }
                Ok(0)
            }
            TrapId::GlEnableVertexAttribArray | TrapId::GlDisableVertexAttribArray => {
                let _ = self.exec_gl(GlesCommand::EnableVertexAttribArray {
                    location: a0 as u32,
                    enabled: trap == TrapId::GlEnableVertexAttribArray,
                });
                Ok(0)
            }
            TrapId::GlDrawArrays => {
                if let Ok(mode) = DrawMode::from_gl(a0 as u32) {
                    let _ = self.exec_gl(GlesCommand::DrawArrays {
                        mode,
                        first: a1 as u32,
                        count: a2 as u32,
                    });
                }
                Ok(0)
            }
            TrapId::GlDrawElements => {
                if let Ok(mode) = DrawMode::from_gl(a0 as u32) {
                    let _ = self.exec_gl(GlesCommand::DrawElements {
                        mode,
                        count: a1 as u32,
                        index_type: gl_to_index_type(a2 as u32),
                        byte_offset: cpu.read(x(3), Width::X64) as usize,
                    });
                }
                Ok(0)
            }
            TrapId::GlFramebufferRenderbuffer => {
                let rb = cpu.read(x(3), Width::X64) as u32;
                let _ = self.exec_gl(GlesCommand::FramebufferRenderbuffer {
                    attachment: gl_to_fb_attachment(a1 as u32),
                    renderbuffer: (rb != 0).then_some(rb),
                });
                Ok(0)
            }
            TrapId::GlFramebufferTexture2D => {
                let tex_g = cpu.read(x(3), Width::X64) as u32;
                let real_t = if tex_g == 0 {
                    None
                } else {
                    self.gl_tex_map.get(&tex_g).copied()
                };
                let _ = self.exec_gl(GlesCommand::FramebufferTexture2dAttachment {
                    attachment: gl_to_fb_attachment(a1 as u32),
                    texture: real_t,
                });
                Ok(0)
            }
            TrapId::GlGenerateMipmap => {
                if let Some(gid) = self.gl_active_tex
                    && let Some(&real_t) = self.gl_tex_map.get(&gid)
                {
                    let _ = self.exec_gl(GlesCommand::GenerateMipmap(real_t));
                }
                Ok(0)
            }
            TrapId::GlGetActiveUniform => {
                let buf_size = a2 as usize;
                let len_ptr = cpu.read(x(3), Width::X64);
                let size_ptr = cpu.read(x(4), Width::X64);
                let type_ptr = cpu.read(x(5), Width::X64);
                let name_ptr = cpu.read(x(6), Width::X64);
                if let Some(&real_p) = self.gl_prog_map.get(&(a0 as u32))
                    && let Some(GlesCommandResult::ActiveUniform(info)) =
                        self.exec_gl(GlesCommand::GetActiveUniform {
                            program: real_p,
                            index: a1 as u32,
                        })
                {
                    if size_ptr != 0 {
                        self.arena
                            .memory_mut()
                            .write_u32(size_ptr, info.size as u32)?;
                    }
                    if type_ptr != 0 {
                        self.arena.memory_mut().write_u32(type_ptr, info.gl_type)?;
                    }
                    if name_ptr != 0 && buf_size > 0 {
                        let copy_n = info.name.len().min(buf_size - 1);
                        let mut out = info.name.as_bytes()[..copy_n].to_vec();
                        out.push(0);
                        self.arena.memory_mut().write(name_ptr, &out)?;
                        if len_ptr != 0 {
                            self.arena.memory_mut().write_u32(len_ptr, copy_n as u32)?;
                        }
                    }
                }
                Ok(0)
            }
            TrapId::GlGetError => {
                let err = self.gl_last_err;
                self.gl_last_err = 0;
                Ok(u64::from(err))
            }
            TrapId::GlGetIntegerv => {
                if a1 != 0 {
                    let v = gl_to_cap(a0 as u32)
                        .and_then(|cap| match self.exec_gl(GlesCommand::GetIntegerV(cap)) {
                            Some(GlesCommandResult::I32(n)) => Some(n),
                            _ => None,
                        })
                        .unwrap_or(0);
                    self.arena.memory_mut().write_u32(a1, v as u32)?;
                }
                Ok(0)
            }
            TrapId::GlGetProgramiv | TrapId::GlGetShaderiv => {
                if a2 != 0 {
                    let val: u32 = match a1 as u32 {
                        0x8B81 | 0x8B82 => 1, // COMPILE_STATUS / LINK_STATUS
                        0x8B84 => 0,          // INFO_LOG_LENGTH
                        _ => 0,
                    };
                    self.arena.memory_mut().write_u32(a2, val)?;
                }
                Ok(0)
            }
            TrapId::GlGetProgramInfoLog | TrapId::GlGetShaderInfoLog => {
                let buf_size = a1 as usize;
                let len_ptr = a2;
                let log_ptr = cpu.read(x(3), Width::X64);
                if len_ptr != 0 {
                    self.arena.memory_mut().write_u32(len_ptr, 0)?;
                }
                if log_ptr != 0 && buf_size > 0 {
                    self.arena.memory_mut().write(log_ptr, &[0u8])?;
                }
                Ok(0)
            }
            TrapId::GlGetString => {
                let name = gl_to_string_name(a0 as u32);
                let text = match self.exec_gl(GlesCommand::GetString(name)) {
                    Some(GlesCommandResult::Text(s)) => s,
                    _ => String::new(),
                };
                self.intern_gl_string(&text)
            }
            TrapId::GlGetUniformLocation => {
                let Ok(name) = read_guest_cstr(self.arena.memory(), a1) else {
                    return Ok((-1i64) as u64);
                };
                let gid = a0 as u32;
                if let Some(&real_p) = self.gl_prog_map.get(&gid) {
                    if let Some(GlesCommandResult::I32(loc)) =
                        self.exec_gl(GlesCommand::GetUniformLocation {
                            program: real_p,
                            name: name.clone(),
                        })
                    {
                        if loc >= 0 {
                            self.gl_uniform_locs.insert((gid, name.clone()), loc);
                            self.gl_uniform_names.insert((gid, loc), name);
                        }
                        return Ok(i64::from(loc) as u64);
                    }
                    return Ok((-1i64) as u64);
                }
                Ok((-1i64) as u64)
            }
            TrapId::GlPixelStorei => {
                let _ = self.exec_gl(GlesCommand::PixelStoreI {
                    pname: a0 as u32,
                    param: a1 as i32,
                });
                Ok(0)
            }
            TrapId::GlPolygonOffset => {
                let _ = self.exec_gl(GlesCommand::PolygonOffset {
                    factor: f32::from_bits(a0 as u32),
                    units: f32::from_bits(a1 as u32),
                });
                Ok(0)
            }
            TrapId::GlReadPixels => {
                let dst_addr = cpu.read(x(6), Width::X64);
                let _ = self.exec_gl(GlesCommand::ReadPixelsRgba8 {
                    dst_addr,
                    width: a2 as u32,
                    height: cpu.read(x(3), Width::X64) as u32,
                });
                Ok(0)
            }
            TrapId::GlReleaseShaderCompiler => {
                let _ = self.exec_gl(GlesCommand::ReleaseShaderCompiler);
                Ok(0)
            }
            TrapId::GlRenderbufferStorage => {
                let _ = self.exec_gl(GlesCommand::RenderbufferStorage {
                    format: gl_to_rb_format(a1 as u32),
                    width: a2 as u32,
                    height: cpu.read(x(3), Width::X64) as u32,
                });
                Ok(0)
            }
            TrapId::GlScissor => {
                let _ = self.exec_gl(GlesCommand::Scissor {
                    x: a0 as u32,
                    y: a1 as u32,
                    width: a2 as u32,
                    height: cpu.read(x(3), Width::X64) as u32,
                });
                Ok(0)
            }
            TrapId::GlStencilFunc => {
                let _ = self.exec_gl(GlesCommand::StencilFunc {
                    func: gl_to_stencil_func(a0 as u32),
                    reference: a1 as i32,
                    mask: a2 as u32,
                });
                Ok(0)
            }
            TrapId::GlStencilMask => {
                let _ = self.exec_gl(GlesCommand::StencilMask(a0 as u32));
                Ok(0)
            }
            TrapId::GlStencilOp => {
                let _ = self.exec_gl(GlesCommand::StencilOp {
                    sfail: gl_to_stencil_op(a0 as u32),
                    dpfail: gl_to_stencil_op(a1 as u32),
                    dppass: gl_to_stencil_op(a2 as u32),
                });
                Ok(0)
            }
            TrapId::GlTexImage2D => {
                let width = cpu.read(x(3), Width::X64) as u32;
                let height = cpu.read(x(4), Width::X64) as u32;
                let format = cpu.read(x(6), Width::X64) as u32;
                let border = cpu.read(x(5), Width::X64) as u32;
                let kind = cpu.read(x(7), Width::X64) as u32;
                let target = a0 as u32;
                let level = a1 as u32;
                let internal = a2 as u32;
                let addr = self
                    .arena
                    .memory()
                    .read_u64(cpu.read(sp(), Width::X64))
                    .unwrap_or(0);
                let software = self
                    .gles
                    .as_ref()
                    .is_none_or(|gl| gl.backend_kind() == RenderBackendKind::Software);
                let level_zero_2d_bytes =
                    target == 0x0DE1 && level == 0 && border == 0 && kind == 0x1401;
                let rgba8 = format == 0x1908 && matches!(internal, 0x1908 | 0x8058);
                if software
                    && let Some(gid) = self.gl_active_tex
                    && self.gl_software_rgba8_base_textures.contains(&gid)
                    && let Some(&texture) = self.gl_tex_map.get(&gid)
                {
                    if target != 0x0DE1 || kind != 0x1401 {
                        self.gl_last_err = GL_INVALID_ENUM;
                        return Ok(0);
                    }
                    if level != 0 || border != 0 {
                        self.gl_last_err = crate::guest_gles_bridge::GL_INVALID_VALUE;
                        return Ok(0);
                    }
                    if rgba8 {
                        let _ = self.exec_gl(GlesCommand::ReplaceTextureBaseRgba8 {
                            texture,
                            addr,
                            width,
                            height,
                        });
                        return Ok(0);
                    }
                    // Leave existing packed R/RG/RGB upload routes unchanged.
                    if !matches!(format, 0x1903 | 0x8227 | 0x1907) {
                        self.gl_last_err = GL_INVALID_ENUM;
                        return Ok(0);
                    }
                }
                let cmd = match format {
                    0x1907 => GlesCommand::UploadTextureRgb8 {
                        addr,
                        width,
                        height,
                    },
                    0x1903 => GlesCommand::UploadTextureR8 {
                        addr,
                        width,
                        height,
                    },
                    0x8227 => GlesCommand::UploadTextureRg8 {
                        addr,
                        width,
                        height,
                    },
                    _ => GlesCommand::UploadTextureRgba8 {
                        addr,
                        width,
                        height,
                    },
                };
                if let Some(GlesCommandResult::Handle(real_t)) = self.exec_gl(cmd)
                    && let Some(gid) = self.gl_active_tex
                {
                    self.gl_tex_map.insert(gid, real_t);
                    if software && rgba8 && level_zero_2d_bytes {
                        self.gl_software_rgba8_base_textures.insert(gid);
                    } else {
                        self.gl_software_rgba8_base_textures.remove(&gid);
                    }
                }
                Ok(0)
            }
            TrapId::GlTexSubImage2D => {
                if let Some(gid) = self.gl_active_tex
                    && let Some(&real_t) = self.gl_tex_map.get(&gid)
                {
                    let addr = self
                        .arena
                        .memory()
                        .read_u64(cpu.read(sp(), Width::X64))
                        .unwrap_or(0);
                    let _ = self.exec_gl(GlesCommand::TexSubImage2dRgba8 {
                        texture: real_t,
                        x: a2 as u32,
                        y: cpu.read(x(3), Width::X64) as u32,
                        width: cpu.read(x(4), Width::X64) as u32,
                        height: cpu.read(x(5), Width::X64) as u32,
                        addr,
                    });
                }
                Ok(0)
            }
            TrapId::GlTexParameterf => {
                let aapcs64 = self.gles_float_abi == GlesFloatAbi::ClearColorAndTexParameterF;
                let bits = if aapcs64 {
                    // This explicit path only models GL_TEXTURE_2D.
                    if a0 as u32 != 0x0DE1 {
                        self.gl_last_err = GL_INVALID_ENUM;
                        return Ok(0);
                    }
                    let vecs = vecs.ok_or(BridgeError::InvalidArgument("missing guest FP bank"))?;
                    vecs.lo[0] as u32
                } else {
                    a2 as u32
                };
                if let Some(gid) = self.gl_active_tex
                    && let Some(&real_t) = self.gl_tex_map.get(&gid)
                {
                    let _ = self.exec_gl(GlesCommand::TexParameterF {
                        texture: real_t,
                        pname: a1 as u32,
                        value: f32::from_bits(bits),
                    });
                } else if aapcs64 {
                    // The narrow modeled path requires a live uploaded texture.
                    self.gl_last_err = crate::guest_gles_bridge::GL_INVALID_OPERATION;
                }
                Ok(0)
            }
            TrapId::GlTexParameterfv => {
                if let Some(gid) = self.gl_active_tex
                    && let Some(&real_t) = self.gl_tex_map.get(&gid)
                    && a2 != 0
                {
                    let v = f32::from_bits(self.arena.memory().read_u32(a2)?);
                    let _ = self.exec_gl(GlesCommand::TexParameterFv {
                        texture: real_t,
                        pname: a1 as u32,
                        values: vec![v],
                    });
                }
                Ok(0)
            }
            TrapId::GlTexParameteri => {
                if let Some(gid) = self.gl_active_tex {
                    let params = self.gl_tex_params.entry(gid).or_default();
                    match a1 as u32 {
                        0x2801 => params.min_filter = gl_to_tex_filter(a2 as u32),
                        0x2800 => params.mag_filter = gl_to_tex_filter(a2 as u32),
                        0x2802 => params.wrap_s = gl_to_tex_wrap(a2 as u32),
                        0x2803 => params.wrap_t = gl_to_tex_wrap(a2 as u32),
                        _ => {}
                    }
                    let snap = *params;
                    if let Some(&real_t) = self.gl_tex_map.get(&gid) {
                        let _ = self.exec_gl(GlesCommand::SetTextureParams {
                            texture: real_t,
                            params: snap,
                        });
                    }
                }
                Ok(0)
            }
            TrapId::GlUniform1f => {
                if !self.uniform_1f_aapcs64 {
                    return Err(BridgeError::InvalidArgument("glUniform1f opt-in required"));
                }
                let regs = vecs.ok_or(BridgeError::InvalidArgument("missing guest FP bank"))?;
                let value = f32::from_bits(regs.lo[0] as u32);
                let location = a0 as i32;
                let program = self
                    .gl_active_prog
                    .and_then(|guest| self.gl_prog_map.get(&guest).copied());
                let applied = match (program, self.gles.as_mut()) {
                    (Some(program), Some(gles)) => gles
                        .set_owned_scalar_uniform_1f(program, location, value)
                        .is_ok(),
                    _ => false,
                };
                if !applied && self.gl_last_err == 0 {
                    self.gl_last_err = crate::guest_gles_bridge::GL_INVALID_OPERATION;
                }
                Ok(0)
            }
            TrapId::GlUniform1i => {
                let loc = a0 as i32;
                let value = a1 as i32;
                if let Some(prog) = self.gl_active_prog
                    && let Some(name) = self.gl_uniform_names.get(&(prog, loc)).cloned()
                {
                    let _ = self.exec_gl(GlesCommand::SetUniform1i { name, value });
                }
                Ok(0)
            }
            TrapId::GlVertexAttribPointer => {
                let _ = self.exec_gl(GlesCommand::VertexAttribPointer {
                    location: a0 as u32,
                    size: a1 as u8,
                    stride: cpu.read(x(4), Width::X64) as usize,
                    offset: cpu.read(x(5), Width::X64) as usize,
                });
                Ok(0)
            }
            TrapId::GlViewport => {
                let _ = self.exec_gl(GlesCommand::Viewport {
                    x: a0 as u32,
                    y: a1 as u32,
                    width: a2 as u32,
                    height: cpu.read(x(3), Width::X64) as u32,
                });
                Ok(0)
            }
            TrapId::FreadChk => {
                let buflen = a1;
                let size = a2;
                let nmemb = cpu.read(x(3), Width::X64);
                let stream_h = cpu.read(x(4), Width::X64);
                let total = size
                    .checked_mul(nmemb)
                    .ok_or_else(|| BridgeError::Aborted {
                        msg: "__fread_chk size overflow".to_owned(),
                    })?;
                if total > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__fread_chk overflow: total={total} > buflen={buflen}"),
                    });
                }
                let Some(s) = self.stdio_streams.get(&stream_h).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok(0);
                };
                if total == 0 {
                    return Ok(0);
                }
                let rd = self.sys_read(s.fd as u64, a0, total.min(MAX_WRITE_BYTES as u64));
                if rd < 0 {
                    let _ = self.set_errno((-rd) as i32);
                    return Ok(0);
                }
                Ok((rd as u64) / size)
            }
            TrapId::FwriteChk => {
                let buflen = a1;
                let size = a2;
                let nmemb = cpu.read(x(3), Width::X64);
                let stream_h = cpu.read(x(4), Width::X64);
                let total = size
                    .checked_mul(nmemb)
                    .ok_or_else(|| BridgeError::Aborted {
                        msg: "__fwrite_chk size overflow".to_owned(),
                    })?;
                if total > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__fwrite_chk overflow: total={total} > buflen={buflen}"),
                    });
                }
                let Some(s) = self.stdio_streams.get(&stream_h).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok(0);
                };
                if total == 0 {
                    return Ok(0);
                }
                let wr = self.sys_write(s.fd as u64, a0, total.min(MAX_WRITE_BYTES as u64));
                if wr < 0 {
                    let _ = self.set_errno((-wr) as i32);
                    return Ok(0);
                }
                Ok((wr as u64) / size)
            }
            TrapId::VsnprintfChk => {
                let size = a1 as usize;
                let slen = cpu.read(x(3), Width::X64);
                if a1 > slen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__vsnprintf_chk overflow: size={a1} > slen={slen}"),
                    });
                }
                let fmt_ptr = cpu.read(x(4), Width::X64);
                let va_ptr = cpu.read(x(5), Width::X64);
                let fmt = read_guest_cstr(self.arena.memory(), fmt_ptr).unwrap_or_default();
                let text =
                    if let Some(args) = read_aarch64_va_list_args(self.arena.memory(), va_ptr) {
                        format_android_log(self.arena.memory(), &fmt, &args)
                    } else {
                        fmt
                    };
                if a0 != 0 && size > 0 {
                    let copy_n = text.len().min(size - 1);
                    let mut out = text.as_bytes()[..copy_n].to_vec();
                    out.push(0);
                    self.arena.memory_mut().write(a0, &out)?;
                }
                Ok(text.len() as u64)
            }
            TrapId::VsnprintfPlain => {
                let size = a1 as usize;
                let va_ptr = cpu.read(x(3), Width::X64);
                let fmt = read_guest_cstr(self.arena.memory(), a2).unwrap_or_default();
                let text =
                    if let Some(args) = read_aarch64_va_list_args(self.arena.memory(), va_ptr) {
                        format_android_log(self.arena.memory(), &fmt, &args)
                    } else {
                        fmt
                    };
                if a0 != 0 && size > 0 {
                    let copy_n = text.len().min(size - 1);
                    let mut out = text.as_bytes()[..copy_n].to_vec();
                    out.push(0);
                    self.arena.memory_mut().write(a0, &out)?;
                }
                Ok(text.len() as u64)
            }
            TrapId::VsprintfChk => {
                let slen = a2;
                let fmt_ptr = cpu.read(x(3), Width::X64);
                let va_ptr = cpu.read(x(4), Width::X64);
                let fmt = read_guest_cstr(self.arena.memory(), fmt_ptr).unwrap_or_default();
                let text =
                    if let Some(args) = read_aarch64_va_list_args(self.arena.memory(), va_ptr) {
                        format_android_log(self.arena.memory(), &fmt, &args)
                    } else {
                        fmt
                    };
                if (text.len() as u64) >= slen {
                    return Err(BridgeError::Aborted {
                        msg: "__vsprintf_chk overflow".to_owned(),
                    });
                }
                if a0 != 0 {
                    let mut out = text.as_bytes().to_vec();
                    out.push(0);
                    self.arena.memory_mut().write(a0, &out)?;
                }
                Ok(text.len() as u64)
            }
            TrapId::ReadlinkChk => {
                let bufsiz = a2;
                let buflen = cpu.read(x(3), Width::X64);
                if bufsiz > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__readlink_chk overflow: bufsiz={bufsiz} > buflen={buflen}"),
                    });
                }
                let _ = self.set_errno(ENOSYS);
                Ok((-1i64) as u64)
            }
            TrapId::SendtoChk => {
                let len = a2;
                let buflen = cpu.read(x(3), Width::X64);
                if len > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__sendto_chk overflow: len={len} > buflen={buflen}"),
                    });
                }
                let _ = self.set_errno(ENOSYS);
                Ok((-1i64) as u64)
            }
            TrapId::ReturnZero => Ok(0),
            TrapId::ReturnOne => Ok(1),
            TrapId::ReturnNeg1 => Ok((-1i64) as u64),
            TrapId::ReturnMediaUnsupported => Ok(AMEDIA_ERROR_UNSUPPORTED as u64),
            TrapId::ReturnAAudioUnavailable => Ok(AAUDIO_ERROR_UNAVAILABLE as u64),
            TrapId::ReturnEnosysPos => Ok(u64::from(ENOSYS as u32)),
            TrapId::ReturnNegEnosys => Ok((-i64::from(ENOSYS)) as u64),
            TrapId::ReturnEnosysNeg1 => {
                let _ = self.set_errno(ENOSYS);
                Ok((-1i64) as u64)
            }
            TrapId::AndroidGetDeviceApiLevel => Ok(34),
            TrapId::OpensslMemoryGetSize => Ok(self.arena.block_size(a0).unwrap_or(0) as u64),
            TrapId::Strlcpy => {
                let src = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                if a2 > 0 && a0 != 0 {
                    let copy_n = src.len().min((a2 as usize) - 1);
                    let mut out = Vec::with_capacity(copy_n + 1);
                    out.extend_from_slice(&src[..copy_n]);
                    out.push(0);
                    self.arena.memory_mut().write(a0, &out)?;
                }
                Ok(src.len() as u64)
            }
            TrapId::MemchrChk => {
                let n = a2;
                let buflen = cpu.read(x(3), Width::X64);
                if n > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__memchr_chk overflow: n={n} > buflen={buflen}"),
                    });
                }
                if n == 0 {
                    return Ok(0);
                }
                let target = (a1 & 0xff) as u8;
                let cap = (n as usize).min(MAX_MEMCPY_BYTES);
                let mut buf = vec![0u8; cap];
                self.arena.memory().read(a0, &mut buf)?;
                Ok(buf
                    .iter()
                    .position(|&b| b == target)
                    .map_or(0, |pos| a0 + pos as u64))
            }
            TrapId::PwriteChk => {
                let count = a2;
                let offset = cpu.read(x(3), Width::X64);
                let buflen = cpu.read(x(4), Width::X64);
                if count > buflen {
                    return Err(BridgeError::Aborted {
                        msg: format!("__pwrite64_chk overflow: count={count} > buflen={buflen}"),
                    });
                }
                let saved = match self.open_fds.get(&(a0 as i32)) {
                    Some(&FdKind::Vfs { open_id }) => {
                        self.vfs_opens.get(&open_id).map(|o| (open_id, o.offset))
                    }
                    _ => None,
                };
                if let Some((oid, _)) = saved
                    && let Some(o) = self.vfs_opens.get_mut(&oid)
                {
                    o.offset = offset as usize;
                }
                let wr = self.sys_write(a0, a1, count);
                if let Some((oid, old_off)) = saved
                    && let Some(o) = self.vfs_opens.get_mut(&oid)
                {
                    o.offset = old_off;
                }
                if wr < 0 {
                    let _ = self.set_errno((-wr) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(wr as u64)
                }
            }
            TrapId::Openat => {
                let mode = cpu.read(x(3), Width::X64);
                let rc = self.sys_openat(a0, a1, a2, mode);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(rc as u64)
                }
            }
            TrapId::Creat => {
                let rc =
                    self.sys_openat(AT_FDCWD as i64 as u64, a0, O_CREAT | O_WRONLY | O_TRUNC, a1);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(rc as u64)
                }
            }
            TrapId::MemfdCreate => {
                let rc = self.syscall_dispatch(SYS_MEMFD_CREATE, [a0, a1, 0, 0, 0, 0]);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(rc as u64)
                }
            }
            TrapId::Getrandom => {
                let rc = self.sys_getrandom(a0, a1, a2);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(rc as u64)
                }
            }
            TrapId::Getrusage => {
                let rc = self.syscall_dispatch(SYS_GETRUSAGE, [a0, a1, 0, 0, 0, 0]);
                if rc < 0 {
                    let _ = self.set_errno((-rc) as i32);
                    Ok((-1i64) as u64)
                } else {
                    Ok(0)
                }
            }
            TrapId::Getrlimit => {
                if a1 == 0 {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                }
                let (cur, max) = match a0 {
                    3 => (STACK_SIZE as u64, STACK_SIZE as u64), // RLIMIT_STACK
                    7 => (1024u64, 4096u64),                     // RLIMIT_NOFILE
                    _ => (0x4000_0000u64, 0x4000_0000u64),
                };
                self.arena.memory_mut().write_u64(a1, cur)?;
                self.arena.memory_mut().write_u64(a1 + 8, max)?;
                Ok(0)
            }
            TrapId::SchedGetaffinity => {
                if a1 == 0 || a2 == 0 {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let n = (a1 as usize).min(128);
                let mut mask = vec![0u8; n];
                mask[0] = 0x0f; // 4 virtual CPUs
                self.arena.memory_mut().write(a2, &mask)?;
                Ok(0)
            }
            TrapId::SchedCpucount => {
                if a0 == 0 || a1 == 0 {
                    return Ok(0);
                }
                let n = (a0 as usize).min(128);
                let mut mask = vec![0u8; n];
                self.arena.memory().read(a1, &mut mask)?;
                let bits: u32 = mask.iter().map(|b| b.count_ones()).sum();
                Ok(u64::from(bits))
            }
            TrapId::PthreadAttrGetstacksize => {
                if a0 == 0 || a1 == 0 {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.arena.memory_mut().write_u64(a1, STACK_SIZE as u64)?;
                Ok(0)
            }
            TrapId::Sigaddset => {
                let sig = a1 as i32;
                if a0 == 0 || !(1..=64).contains(&sig) {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let cur = self.arena.memory().read_u64(a0)?;
                self.arena
                    .memory_mut()
                    .write_u64(a0, cur | (1u64 << (sig - 1)))?;
                Ok(0)
            }
            TrapId::Sigismember => {
                let sig = a1 as i32;
                if a0 == 0 || !(1..=64).contains(&sig) {
                    let _ = self.set_errno(EINVAL);
                    return Ok((-1i64) as u64);
                }
                let cur = self.arena.memory().read_u64(a0)?;
                Ok(u64::from((cur >> (sig - 1)) & 1 != 0))
            }
            TrapId::Div => {
                let num = a0 as i32;
                let den = a1 as i32;
                if den == 0 {
                    return Err(BridgeError::InvalidArgument("div by zero"));
                }
                let q = num.wrapping_div(den) as u32 as u64;
                let r = num.wrapping_rem(den) as u32 as u64;
                Ok(q | (r << 32))
            }
            TrapId::Arc4random => {
                self.rand_state = self
                    .rand_state
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223);
                Ok(u64::from(self.rand_state ^ 0x9e37_79b9))
            }
            TrapId::Setlocale => Ok(LOCALE_C_STR_ADDR),
            TrapId::Getprogname => Ok(PROGNAME_STR_ADDR),
            TrapId::Strsignal => Ok(STRSIGNAL_STR_ADDR),
            TrapId::Putchar => {
                let ch = (a0 & 0xff) as u8;
                if self.stdout_buf.len() < MAX_CAPTURE_BYTES {
                    self.stdout_buf.push(ch);
                }
                Ok(u64::from(ch))
            }
            TrapId::Rewind => {
                if let Some(s) = self.stdio_streams.get_mut(&a0) {
                    let fd = s.fd;
                    s.eof = false;
                    s.err = false;
                    let _ = self.sys_lseek(fd as u64, 0, SEEK_SET);
                }
                Ok(0)
            }
            TrapId::Isatty => {
                let _ = self.set_errno(ENOTTY);
                Ok(0)
            }
            TrapId::Fnmatch => {
                let pat = read_guest_cstr(self.arena.memory(), a0).unwrap_or_default();
                let s = read_guest_cstr(self.arena.memory(), a1).unwrap_or_default();
                Ok(u64::from(!simple_fnmatch(pat.as_bytes(), s.as_bytes())))
            }
            TrapId::AStatusNewOk => Ok(ASTATUS_OK_HANDLE),
            TrapId::AStatusFromStatus => Ok(if a0 as i32 == 0 {
                ASTATUS_OK_HANDLE
            } else {
                ASTATUS_ERR_HANDLE
            }),
            TrapId::AStatusIsOk => Ok(u64::from(a0 == ASTATUS_OK_HANDLE)),
            TrapId::LibmNanf => Ok(u64::from(f32::NAN.to_bits())),
            TrapId::LibmExpm1f => {
                let x = f32::from_bits(a0 as u32) as f64;
                Ok(u64::from((x.exp_m1() as f32).to_bits()))
            }
            TrapId::LibmLog1p => Ok(f64::from_bits(a0).ln_1p().to_bits()),
            TrapId::LibmLog1pf => {
                let x = f32::from_bits(a0 as u32) as f64;
                Ok(u64::from((x.ln_1p() as f32).to_bits()))
            }
            TrapId::LibmAcosh => Ok(f64::from_bits(a0).acosh().to_bits()),
            TrapId::LibmAcoshf => Ok(u64::from(f32::from_bits(a0 as u32).acosh().to_bits())),
            TrapId::LibmAsinh => Ok(f64::from_bits(a0).asinh().to_bits()),
            TrapId::LibmAsinhf => Ok(u64::from(f32::from_bits(a0 as u32).asinh().to_bits())),
            TrapId::LibmAtanh => Ok(f64::from_bits(a0).atanh().to_bits()),
            TrapId::LibmAtanhf => Ok(u64::from(f32::from_bits(a0 as u32).atanh().to_bits())),
            TrapId::LibmErf => Ok(compute_erf_f64(f64::from_bits(a0)).to_bits()),
            TrapId::LibmHypot => Ok(f64::from_bits(a0).hypot(f64::from_bits(a1)).to_bits()),
            TrapId::LibmRemainder => {
                let x = f64::from_bits(a0);
                let y = f64::from_bits(a1);
                let r = if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
                    f64::NAN
                } else {
                    x - (x / y).round_ties_even() * y
                };
                Ok(r.to_bits())
            }
            TrapId::LibmIlogbf => {
                let v = f32::from_bits(a0 as u32);
                if v == 0.0 {
                    Ok(i64::from(i32::MIN) as u64)
                } else if !v.is_finite() {
                    Ok(u64::from(i32::MAX as u32))
                } else {
                    Ok(i64::from(v.abs().log2().floor() as i32) as u64)
                }
            }
            TrapId::LibmPowl => Ok(f64::from_bits(a0).powf(f64::from_bits(a1)).to_bits()),
            TrapId::GaiStrerror => self.intern_gl_string("Name resolution disabled in sandbox"),
            TrapId::GetaddrinfoFail => Ok((-4i64) as u64), // EAI_FAIL
            TrapId::Gethostname => {
                if a0 == 0 || a1 == 0 {
                    let _ = self.set_errno(EFAULT);
                    return Ok((-1i64) as u64);
                }
                let host = b"a64-sandbox\0";
                let n = (a1 as usize).min(host.len());
                self.arena.memory_mut().write(a0, &host[..n])?;
                Ok(0)
            }
            TrapId::LocaleToken => Ok(1),
            TrapId::Localeconv => Ok(STATIC_LCONV_ADDR),
            TrapId::Setvbuf => Ok(0),
            TrapId::Closedir => Ok(0),
            TrapId::PrintfStub => {
                if a0 == 0 {
                    return Ok(0);
                }
                let fmt = read_guest_cstr(self.arena.memory(), a0).unwrap_or_default();
                let varargs = [
                    a1,
                    a2,
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                ];
                let msg = format_android_log(self.arena.memory(), &fmt, &varargs);
                let len = msg.len() as u64;
                if self.stdout_buf.len() + msg.len() <= MAX_CAPTURE_BYTES {
                    self.stdout_buf.extend_from_slice(msg.as_bytes());
                }
                Ok(len)
            }
            TrapId::FprintfStub => {
                let stream_h = a0;
                if a1 == 0 {
                    return Ok(0);
                }
                let fmt = read_guest_cstr(self.arena.memory(), a1).unwrap_or_default();
                let varargs = [a2, cpu.read(x(3), Width::X64), cpu.read(x(4), Width::X64)];
                let msg = format_android_log(self.arena.memory(), &fmt, &varargs);
                let len = msg.len() as u64;
                let fd = self.stdio_streams.get(&stream_h).map(|s| s.fd).unwrap_or(2);
                if fd == 1 {
                    if self.stdout_buf.len() + msg.len() <= MAX_CAPTURE_BYTES {
                        self.stdout_buf.extend_from_slice(msg.as_bytes());
                    }
                } else if fd == 2 && self.stderr_buf.len() + msg.len() <= MAX_CAPTURE_BYTES {
                    self.stderr_buf.extend_from_slice(msg.as_bytes());
                }
                Ok(len)
            }
            TrapId::VfprintfStub => {
                let stream_h = a0;
                if a1 == 0 {
                    return Ok(0);
                }
                let fmt = read_guest_cstr(self.arena.memory(), a1).unwrap_or_default();
                let msg = if let Some(args) = read_aarch64_va_list_args(self.arena.memory(), a2) {
                    format_android_log(self.arena.memory(), &fmt, &args)
                } else {
                    fmt
                };
                let len = msg.len() as u64;
                let fd = self.stdio_streams.get(&stream_h).map(|s| s.fd).unwrap_or(2);
                if fd == 1 {
                    if self.stdout_buf.len() + msg.len() <= MAX_CAPTURE_BYTES {
                        self.stdout_buf.extend_from_slice(msg.as_bytes());
                    }
                } else if fd == 2 && self.stderr_buf.len() + msg.len() <= MAX_CAPTURE_BYTES {
                    self.stderr_buf.extend_from_slice(msg.as_bytes());
                }
                Ok(len)
            }
            TrapId::StrcollL => guest_strcmp(self.arena.memory(), a0, a1),
            TrapId::StrxfrmL => {
                let src = read_guest_cstr_bytes(self.arena.memory(), a1)?;
                if a0 != 0 && a2 > 0 {
                    let copy_n = src.len().min((a2 - 1) as usize);
                    let mut out = src[..copy_n].to_vec();
                    out.push(0);
                    self.arena.memory_mut().write(a0, &out)?;
                }
                Ok(src.len() as u64)
            }
            TrapId::WcscollL => {
                for i in 0..MAX_STRLEN_BYTES as u64 {
                    let c1 = self.arena.memory().read_u32(a0 + i * 4)?;
                    let c2 = self.arena.memory().read_u32(a1 + i * 4)?;
                    if c1 != c2 {
                        return Ok(if c1 < c2 { (-1i64) as u64 } else { 1 });
                    }
                    if c1 == 0 {
                        return Ok(0);
                    }
                }
                Err(BridgeError::StringLimit)
            }
            TrapId::WcsxfrmL => {
                let mut len = 0u64;
                for i in 0..MAX_STRLEN_BYTES as u64 {
                    let ch = self.arena.memory().read_u32(a1 + i * 4)?;
                    if ch == 0 {
                        break;
                    }
                    if a0 != 0 && i + 1 < a2 {
                        self.arena.memory_mut().write_u32(a0 + i * 4, ch)?;
                    }
                    len += 1;
                }
                if a0 != 0 && a2 > 0 {
                    let nul_i = len.min(a2 - 1);
                    self.arena.memory_mut().write_u32(a0 + nul_i * 4, 0)?;
                }
                Ok(len)
            }
            TrapId::SchedGetscheduler => Ok(0), // SCHED_OTHER
            TrapId::LibmErff => {
                let x = f32::from_bits(a0 as u32) as f64;
                Ok(u64::from((compute_erf_f64(x) as f32).to_bits()))
            }
            TrapId::LibmErfcf => {
                let x = f32::from_bits(a0 as u32) as f64;
                Ok(u64::from(((1.0 - compute_erf_f64(x)) as f32).to_bits()))
            }
            TrapId::Fputwc => {
                let Some(s) = self.stdio_streams.get(&a1).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let Some(ch) = char::from_u32(a0 as u32) else {
                    let _ = self.set_errno(EILSEQ);
                    return Ok((-1i64) as u64);
                };
                let mut enc = [0u8; 4];
                let bytes = ch.encode_utf8(&mut enc).as_bytes();
                self.arena.memory_mut().write(DL_PHDR_NAME_ADDR, bytes)?;
                let wr = self.sys_write(s.fd as u64, DL_PHDR_NAME_ADDR, bytes.len() as u64);
                if wr != bytes.len() as i64 {
                    Ok((-1i64) as u64)
                } else {
                    Ok(u64::from(a0 as u32))
                }
            }
            TrapId::Getwc => {
                let Some(s) = self.stdio_streams.get(&a0).copied() else {
                    let _ = self.set_errno(EBADF);
                    return Ok((-1i64) as u64);
                };
                let mut buf = [0u8; 4];
                let mut n = 0usize;
                while n < 4 {
                    let rd = self.sys_read(s.fd as u64, DL_PHDR_NAME_ADDR, 1);
                    if rd != 1 {
                        if let Some(st) = self.stdio_streams.get_mut(&a0) {
                            st.eof = true;
                        }
                        return Ok((-1i64) as u64);
                    }
                    let mut b = [0u8; 1];
                    self.arena.memory().read(DL_PHDR_NAME_ADDR, &mut b)?;
                    buf[n] = b[0];
                    n += 1;
                    match decode_utf8_one(&buf[..n]) {
                        Ok(Some((ch, _))) => return Ok(u64::from(ch as u32)),
                        Ok(None) => continue,
                        Err(()) => {
                            let _ = self.set_errno(EILSEQ);
                            return Ok((-1i64) as u64);
                        }
                    }
                }
                let _ = self.set_errno(EILSEQ);
                Ok((-1i64) as u64)
            }
            TrapId::GetoptLong => {
                let argc = a0 as i32;
                let argv = a1;
                let optstring = read_guest_cstr(self.arena.memory(), a2).unwrap_or_default();
                let mut optind = self.arena.memory().read_u32(OPTIND_ADDR)? as i32;
                if optind < 1 {
                    optind = 1;
                }
                if optind >= argc {
                    return Ok((-1i64) as u64);
                }
                let arg_ptr = self.arena.memory().read_u64(argv + (optind as u64) * 8)?;
                if arg_ptr == 0 {
                    return Ok((-1i64) as u64);
                }
                let arg = read_guest_cstr(self.arena.memory(), arg_ptr).unwrap_or_default();
                if arg == "--" {
                    self.arena
                        .memory_mut()
                        .write_u32(OPTIND_ADDR, (optind + 1) as u32)?;
                    return Ok((-1i64) as u64);
                }
                if let Some(long_name) = arg.strip_prefix("--") {
                    let (name, eq_val) = match long_name.split_once('=') {
                        Some((n, v)) => (n, Some(v)),
                        None => (long_name, None),
                    };
                    let longopts = cpu.read(x(3), Width::X64);
                    let longindex = cpu.read(x(4), Width::X64);
                    if longopts != 0 {
                        for idx in 0..64u64 {
                            let base = longopts + idx * 32;
                            let nptr = self.arena.memory().read_u64(base)?;
                            if nptr == 0 {
                                break;
                            }
                            let cand =
                                read_guest_cstr(self.arena.memory(), nptr).unwrap_or_default();
                            if cand == name {
                                let has_arg = self.arena.memory().read_u32(base + 8)?;
                                let flag_ptr = self.arena.memory().read_u64(base + 16)?;
                                let val = self.arena.memory().read_u32(base + 24)?;
                                let mut next_ind = optind + 1;
                                if has_arg == 1 {
                                    if eq_val.is_some() {
                                        let vptr = arg_ptr + (2 + name.len() + 1) as u64;
                                        self.arena.memory_mut().write_u64(OPTARG_ADDR, vptr)?;
                                    } else if next_ind < argc {
                                        let vptr = self
                                            .arena
                                            .memory()
                                            .read_u64(argv + (next_ind as u64) * 8)?;
                                        self.arena.memory_mut().write_u64(OPTARG_ADDR, vptr)?;
                                        next_ind += 1;
                                    }
                                }
                                self.arena
                                    .memory_mut()
                                    .write_u32(OPTIND_ADDR, next_ind as u32)?;
                                if longindex != 0 {
                                    self.arena.memory_mut().write_u32(longindex, idx as u32)?;
                                }
                                if flag_ptr != 0 {
                                    self.arena.memory_mut().write_u32(flag_ptr, val)?;
                                    return Ok(0);
                                }
                                return Ok(u64::from(val));
                            }
                        }
                    }
                    self.arena
                        .memory_mut()
                        .write_u32(OPTIND_ADDR, (optind + 1) as u32)?;
                    return Ok(u64::from(b'?'));
                }
                if let Some(short) = arg.strip_prefix('-')
                    && let Some(ch) = short.chars().next()
                {
                    let mut next_ind = optind + 1;
                    if let Some(pos) = optstring.find(ch) {
                        let takes_arg = optstring.as_bytes().get(pos + 1) == Some(&b':');
                        if takes_arg && next_ind < argc {
                            let vptr =
                                self.arena.memory().read_u64(argv + (next_ind as u64) * 8)?;
                            self.arena.memory_mut().write_u64(OPTARG_ADDR, vptr)?;
                            next_ind += 1;
                        }
                        self.arena
                            .memory_mut()
                            .write_u32(OPTIND_ADDR, next_ind as u32)?;
                        return Ok(u64::from(ch as u32));
                    }
                    self.arena
                        .memory_mut()
                        .write_u32(OPTIND_ADDR, next_ind as u32)?;
                    return Ok(u64::from(b'?'));
                }
                Ok((-1i64) as u64)
            }
            TrapId::Setjmp => {
                if a0 == 0 {
                    return Err(BridgeError::InvalidArgument("null setjmp buffer"));
                }
                let mut regs = [0u64; 12];
                for (i, slot) in regs.iter_mut().enumerate() {
                    *slot = cpu.read(x((19 + i) as u8), Width::X64);
                }
                let state = JmpBufState {
                    sp: cpu.read(sp(), Width::X64),
                    regs,
                };
                self.jmp_bufs.insert(a0, state);
                Ok(0)
            }
            TrapId::Longjmp => {
                let Some(&state) = self.jmp_bufs.get(&a0) else {
                    return Err(BridgeError::Aborted {
                        msg: "longjmp with invalid/uninitialized jmp_buf".to_owned(),
                    });
                };
                cpu.write(sp(), Width::X64, state.sp);
                for (i, &val) in state.regs.iter().enumerate() {
                    cpu.write(x((19 + i) as u8), Width::X64, val);
                }
                let ret = if a1 as i32 == 0 {
                    1u64
                } else {
                    i64::from(a1 as i32) as u64
                };
                Ok(ret)
            }
            TrapId::Mbrlen => {
                if a0 == 0 || a1 == 0 {
                    return Ok(0);
                }
                let n = (a1 as usize).min(4);
                let mut buf = vec![0u8; n];
                self.arena.memory().read(a0, &mut buf)?;
                match decode_utf8_one(&buf) {
                    Ok(Some(('\0', _))) => Ok(0),
                    Ok(Some((_, used))) => Ok(used as u64),
                    Ok(None) => Ok((-2i64) as u64),
                    Err(()) => {
                        let _ = self.set_errno(EILSEQ);
                        Ok((-1i64) as u64)
                    }
                }
            }
            TrapId::Mbrtowc | TrapId::Mbtowc => {
                if a1 == 0 {
                    return Ok(0);
                }
                if a2 == 0 {
                    return Ok((-2i64) as u64);
                }
                let n = (a2 as usize).min(4);
                let mut buf = vec![0u8; n];
                self.arena.memory().read(a1, &mut buf)?;
                match decode_utf8_one(&buf) {
                    Ok(Some((ch, used))) => {
                        if a0 != 0 {
                            self.arena.memory_mut().write_u32(a0, ch as u32)?;
                        }
                        Ok(if ch == '\0' { 0 } else { used as u64 })
                    }
                    Ok(None) => Ok((-2i64) as u64),
                    Err(()) => {
                        let _ = self.set_errno(EILSEQ);
                        Ok((-1i64) as u64)
                    }
                }
            }
            TrapId::Mbsnrtowcs => {
                let dst = a0;
                let src_pp = a1;
                let nms = a2 as usize;
                let len = cpu.read(x(3), Width::X64) as usize;
                if src_pp == 0 {
                    return Ok(0);
                }
                let src_p = self.arena.memory().read_u64(src_pp)?;
                if src_p == 0 {
                    return Ok(0);
                }
                let avail = nms.min(MAX_STRLEN_BYTES);
                let mut raw = vec![0u8; avail];
                self.arena.memory().read(src_p, &mut raw)?;
                let mut si = 0usize;
                let mut wi = 0usize;
                while si < raw.len() && (dst == 0 || wi < len) {
                    if raw[si] == 0 {
                        if dst != 0 {
                            self.arena.memory_mut().write_u32(dst + wi as u64 * 4, 0)?;
                            self.arena.memory_mut().write_u64(src_pp, 0)?;
                        }
                        return Ok(wi as u64);
                    }
                    match decode_utf8_one(&raw[si..]) {
                        Ok(Some((ch, used))) => {
                            if dst != 0 {
                                self.arena
                                    .memory_mut()
                                    .write_u32(dst + wi as u64 * 4, ch as u32)?;
                            }
                            si += used;
                            wi += 1;
                        }
                        Ok(None) => break,
                        Err(()) => {
                            let _ = self.set_errno(EILSEQ);
                            return Ok((-1i64) as u64);
                        }
                    }
                }
                if dst != 0 {
                    self.arena
                        .memory_mut()
                        .write_u64(src_pp, src_p + si as u64)?;
                }
                Ok(wi as u64)
            }
            TrapId::Mbsrtowcs => {
                let dst = a0;
                let src_pp = a1;
                let len = a2 as usize;
                if src_pp == 0 {
                    return Ok(0);
                }
                let src_p = self.arena.memory().read_u64(src_pp)?;
                if src_p == 0 {
                    return Ok(0);
                }
                let raw = read_guest_cstr_bytes(self.arena.memory(), src_p)?;
                let mut si = 0usize;
                let mut wi = 0usize;
                while si < raw.len() && (dst == 0 || wi < len) {
                    match decode_utf8_one(&raw[si..]) {
                        Ok(Some((ch, used))) => {
                            if dst != 0 {
                                self.arena
                                    .memory_mut()
                                    .write_u32(dst + wi as u64 * 4, ch as u32)?;
                            }
                            si += used;
                            wi += 1;
                        }
                        _ => {
                            let _ = self.set_errno(EILSEQ);
                            return Ok((-1i64) as u64);
                        }
                    }
                }
                if dst != 0 && wi < len {
                    self.arena.memory_mut().write_u32(dst + wi as u64 * 4, 0)?;
                    self.arena.memory_mut().write_u64(src_pp, 0)?;
                } else if dst != 0 {
                    self.arena
                        .memory_mut()
                        .write_u64(src_pp, src_p + si as u64)?;
                }
                Ok(wi as u64)
            }
            TrapId::Wcrtomb => {
                if a0 == 0 {
                    return Ok(1);
                }
                let Some(ch) = char::from_u32(a1 as u32) else {
                    let _ = self.set_errno(EILSEQ);
                    return Ok((-1i64) as u64);
                };
                let mut enc = [0u8; 4];
                let bytes = ch.encode_utf8(&mut enc).as_bytes();
                self.arena.memory_mut().write(a0, bytes)?;
                Ok(bytes.len() as u64)
            }
            TrapId::Wcsnrtombs => {
                let dst = a0;
                let src_pp = a1;
                let nwc = a2 as usize;
                let len = cpu.read(x(3), Width::X64) as usize;
                if src_pp == 0 {
                    return Ok(0);
                }
                let src_p = self.arena.memory().read_u64(src_pp)?;
                if src_p == 0 {
                    return Ok(0);
                }
                let max_wc = nwc.min(MAX_STRLEN_BYTES);
                let mut bi = 0usize;
                let mut wi = 0usize;
                while wi < max_wc {
                    let code = self.arena.memory().read_u32(src_p + wi as u64 * 4)?;
                    if code == 0 {
                        if dst != 0 {
                            self.arena.memory_mut().write(dst + bi as u64, &[0u8])?;
                            self.arena.memory_mut().write_u64(src_pp, 0)?;
                        }
                        return Ok(bi as u64);
                    }
                    let Some(ch) = char::from_u32(code) else {
                        let _ = self.set_errno(EILSEQ);
                        return Ok((-1i64) as u64);
                    };
                    let mut enc = [0u8; 4];
                    let bytes = ch.encode_utf8(&mut enc).as_bytes();
                    if dst != 0 && bi + bytes.len() > len {
                        self.arena
                            .memory_mut()
                            .write_u64(src_pp, src_p + wi as u64 * 4)?;
                        return Ok(bi as u64);
                    }
                    if dst != 0 {
                        self.arena.memory_mut().write(dst + bi as u64, bytes)?;
                    }
                    bi += bytes.len();
                    wi += 1;
                }
                if dst != 0 {
                    self.arena
                        .memory_mut()
                        .write_u64(src_pp, src_p + wi as u64 * 4)?;
                }
                Ok(bi as u64)
            }
            TrapId::Strftime => {
                if a0 == 0 || a1 == 0 || a2 == 0 {
                    return Ok(0);
                }
                let tm_ptr = cpu.read(x(3), Width::X64);
                if tm_ptr == 0 {
                    return Ok(0);
                }
                let fmt = read_guest_cstr(self.arena.memory(), a2).unwrap_or_default();
                let mut tm = [0u8; 56];
                self.arena.memory().read(tm_ptr, &mut tm)?;
                let formatted = format_strftime(&fmt, &tm);
                if formatted.len() >= a1 as usize {
                    return Ok(0);
                }
                let mut out = formatted.into_bytes();
                out.push(0);
                let n = out.len() - 1;
                self.arena.memory_mut().write(a0, &out)?;
                Ok(n as u64)
            }
            TrapId::Errno => Ok(ERRNO_ADDR),
            TrapId::PthreadMutexInit => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let mut recursive = false;
                if a1 != 0 {
                    if !a1.is_multiple_of(4) {
                        return Ok(u64::from(ENOTSUP as u32));
                    }
                    let Ok(attr_val) = self.arena.memory().read_u32(a1) else {
                        return Ok(u64::from(ENOTSUP as u32));
                    };
                    if attr_val > 2 {
                        return Ok(u64::from(ENOTSUP as u32));
                    }
                    recursive = (attr_val & 3) == 1;
                }
                if !self.mutexes.contains_key(&a0) && self.mutexes.len() >= MAX_MUTEXES {
                    return Ok(u64::from(ENOMEM as u32));
                }
                self.arena
                    .memory_mut()
                    .write_u32(a0, MUTEX_MAGIC_UNLOCKED)?;
                self.mutexes.insert(
                    a0,
                    MutexState {
                        locked: false,
                        owner_tid: 0,
                        recursive,
                        count: 0,
                    },
                );
                Ok(0)
            }
            TrapId::PthreadMutexLock => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_mutex(a0);
                let Some(state) = self.mutexes.get_mut(&a0) else {
                    // Fail closed on uninitialized or destroyed mutexes.
                    return Ok(u64::from(EINVAL as u32));
                };
                if state.locked {
                    if state.recursive && state.owner_tid == self.tid {
                        state.count = state.count.saturating_add(1);
                        return Ok(0);
                    }
                    // Single-threaded bridge cannot block; report EDEADLK instead of hanging.
                    return Ok(u64::from(EDEADLK as u32));
                }
                state.locked = true;
                state.owner_tid = self.tid;
                state.count = 1;
                self.arena.memory_mut().write_u32(a0, MUTEX_MAGIC_LOCKED)?;
                Ok(0)
            }
            TrapId::PthreadMutexUnlock => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let Some(state) = self.mutexes.get_mut(&a0) else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if !state.locked || state.owner_tid != self.tid {
                    return Ok(u64::from(EPERM as u32));
                }
                if state.count > 1 {
                    state.count -= 1;
                    return Ok(0);
                }
                state.locked = false;
                state.owner_tid = 0;
                state.count = 0;
                self.arena
                    .memory_mut()
                    .write_u32(a0, MUTEX_MAGIC_UNLOCKED)?;
                Ok(0)
            }
            TrapId::PthreadMutexDestroy => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_mutex(a0);
                let Some(state) = self.mutexes.get(&a0).copied() else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if state.locked {
                    return Ok(u64::from(EBUSY as u32));
                }
                self.mutexes.remove(&a0);
                self.arena
                    .memory_mut()
                    .write_u32(a0, MUTEX_MAGIC_DESTROYED)?;
                Ok(0)
            }
            TrapId::PthreadCondInit => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                if a1 != 0 {
                    if !a1.is_multiple_of(4) {
                        return Ok(u64::from(ENOTSUP as u32));
                    }
                    let Ok(attr_val) = self.arena.memory().read_u32(a1) else {
                        return Ok(u64::from(ENOTSUP as u32));
                    };
                    if attr_val > 7 {
                        return Ok(u64::from(ENOTSUP as u32));
                    }
                }
                if !self.conds.contains_key(&a0) && self.conds.len() >= MAX_CONDS {
                    return Ok(u64::from(ENOMEM as u32));
                }
                self.arena.memory_mut().write_u32(a0, COND_MAGIC_INIT)?;
                self.conds.insert(a0, true);
                Ok(0)
            }
            TrapId::PthreadCondWait => {
                if a0 == 0 || !a0.is_multiple_of(4) || a1 == 0 || !a1.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_cond(a0);
                if !self.conds.contains_key(&a0) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let Some(mstate) = self.mutexes.get(&a1).copied() else {
                    return Ok(u64::from(EINVAL as u32));
                };
                if !mstate.locked || mstate.owner_tid != self.tid {
                    return Ok(u64::from(EPERM as u32));
                }
                // Single-threaded bridge cannot block waiting for a peer thread signal.
                Ok(u64::from(EDEADLK as u32))
            }
            TrapId::PthreadCondSignal | TrapId::PthreadCondBroadcast => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_cond(a0);
                if !self.conds.contains_key(&a0) {
                    return Ok(u64::from(EINVAL as u32));
                }
                Ok(0)
            }
            TrapId::PthreadCondDestroy => {
                if a0 == 0 || !a0.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.ensure_static_cond(a0);
                if !self.conds.contains_key(&a0) {
                    return Ok(u64::from(EINVAL as u32));
                }
                self.conds.remove(&a0);
                self.arena
                    .memory_mut()
                    .write_u32(a0, COND_MAGIC_DESTROYED)?;
                Ok(0)
            }
            TrapId::PthreadOnce => {
                if a0 == 0 || !a0.is_multiple_of(4) || a1 == 0 || !a1.is_multiple_of(4) {
                    return Ok(u64::from(EINVAL as u32));
                }
                let state = self.arena.memory().read_u32(a0)?;
                match state {
                    PTHREAD_ONCE_DONE => Ok(0),
                    PTHREAD_ONCE_IN_PROGRESS => Ok(u64::from(EDEADLK as u32)),
                    PTHREAD_ONCE_INIT => {
                        self.arena
                            .memory_mut()
                            .write_u32(a0, PTHREAD_ONCE_IN_PROGRESS)?;
                        let nested_sp = cpu.read(sp(), Width::X64) & !0xf;
                        let nested_res = self.call_with_sp(a1, &[], nested_sp, *remaining);
                        match nested_res {
                            Ok(outcome) => {
                                *total_instructions =
                                    total_instructions.saturating_add(outcome.instructions);
                                *remaining = remaining.saturating_sub(outcome.instructions);
                                *trap_calls = trap_calls.saturating_add(outcome.trap_calls);
                                if self.exit_status.is_none() {
                                    self.arena.memory_mut().write_u32(a0, PTHREAD_ONCE_DONE)?;
                                }
                                Ok(0)
                            }
                            Err(e) => {
                                // Reset to INIT so caller sees failure cleanly.
                                let _ = self.arena.memory_mut().write_u32(a0, PTHREAD_ONCE_INIT);
                                Err(e)
                            }
                        }
                    }
                    _ => Ok(u64::from(EINVAL as u32)),
                }
            }
            TrapId::PthreadKeyCreate => {
                if a0 == 0 || !a0.is_multiple_of(4) || (a1 != 0 && !a1.is_multiple_of(4)) {
                    return Ok(u64::from(EINVAL as u32));
                }
                if self.tsd_keys.len() >= MAX_TSD_KEYS {
                    return Ok(u64::from(EAGAIN as u32));
                }
                let key = self.next_tls_key;
                let Some(next) = self.next_tls_key.checked_add(1) else {
                    return Ok(u64::from(EAGAIN as u32));
                };
                self.arena.memory_mut().write_u32(a0, key)?;
                self.next_tls_key = next;
                self.tsd_keys.insert(key);
                if a1 != 0 {
                    self.tsd_destructors.insert(key, a1);
                }
                Ok(0)
            }
            TrapId::PthreadGetSpecific => {
                let key = a0 as u32;
                if !self.tsd_keys.contains(&key) {
                    return Ok(0);
                }
                Ok(self.tsd_values.get(&key).copied().unwrap_or(0))
            }
            TrapId::PthreadSetSpecific => {
                let key = a0 as u32;
                if !self.tsd_keys.contains(&key) {
                    return Ok(u64::from(EINVAL as u32));
                }
                if a1 == 0 {
                    self.tsd_values.remove(&key);
                } else {
                    self.tsd_values.insert(key, a1);
                }
                Ok(0)
            }
            TrapId::DlOpen => {
                let name = match read_guest_cstr(self.arena.memory(), a0) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = self.write_dlerror_slot("dlopen: invalid library name pointer");
                        return Ok(0);
                    }
                };
                match self.dl_table.dlopen(&name, a1 as u32) {
                    Ok(handle) => Ok(handle),
                    Err(e) => {
                        let _ = self.write_dlerror_slot(&e.to_string());
                        Ok(0)
                    }
                }
            }
            TrapId::DlSym => {
                let sym = match read_guest_cstr(self.arena.memory(), a1) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = self.write_dlerror_slot("dlsym: invalid symbol name pointer");
                        return Ok(0);
                    }
                };
                match self.dl_table.dlsym(a0, &sym) {
                    Ok(addr) => Ok(addr),
                    Err(e) => {
                        let _ = self.write_dlerror_slot(&e.to_string());
                        Ok(0)
                    }
                }
            }
            TrapId::DlClose => match self.dl_table.dlclose(a0) {
                Ok(()) => Ok(0),
                Err(e) => {
                    let _ = self.write_dlerror_slot(&e.to_string());
                    Ok((-1i64) as u64)
                }
            },
            TrapId::DlError => match self.dl_table.dlerror() {
                Some(msg) => self.write_dlerror_slot(&msg),
                None => Ok(0),
            },
            TrapId::Syscall => {
                let args = [
                    a1,
                    a2,
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                    cpu.read(x(6), Width::X64),
                ];
                Ok(self.syscall_dispatch(a0, args) as u64)
            }
            TrapId::SvcShim => {
                let nr = cpu.read(x(8), Width::X64);
                let args = [
                    a0,
                    a1,
                    a2,
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                ];
                Ok(self.syscall_dispatch(nr, args) as u64)
            }
            TrapId::JniGetVersion => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(u64::from(JNI_VERSION_1_6))
            }
            TrapId::JniFindClass => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let name = read_guest_cstr(self.arena.memory(), a1)?;
                match self.jclass_by_name.get(&name).copied() {
                    Some(h) => Ok(h),
                    None if self.auto_resolve_jni_metadata
                        && !name.is_empty()
                        && !name.contains(' ') =>
                    {
                        Ok(self.register_class(&name))
                    }
                    None => {
                        self.pending_exception =
                            Some(("java/lang/NoClassDefFoundError".to_owned(), name));
                        Ok(0)
                    }
                }
            }
            TrapId::JniThrow => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    return Ok(i64::from(JNI_ERR) as u64);
                }
                if self.pending_exception.is_none() {
                    self.pending_exception =
                        Some(("java/lang/Throwable".to_owned(), "JNI Throw".to_owned()));
                }
                Ok(0)
            }
            TrapId::JniThrowNew => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let class_name = self
                    .jclasses
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJClass(a1))?
                    .clone();
                let msg = read_guest_cstr(self.arena.memory(), a2)?;
                self.pending_exception = Some((class_name, msg));
                Ok(0)
            }
            TrapId::JniExceptionOccurred => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(if self.pending_exception.is_some() {
                    JTHROWABLE_HANDLE_BASE
                } else {
                    0
                })
            }
            TrapId::JniExceptionDescribe => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if let Some((cls, msg)) = &self.pending_exception
                    && self.logcat_entries.len() < MAX_LOG_ENTRIES
                {
                    self.logcat_entries
                        .push((6, "JNI".to_owned(), format!("{cls}: {msg}")));
                }
                Ok(0)
            }
            TrapId::JniExceptionClear => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                self.pending_exception = None;
                Ok(0)
            }
            TrapId::JniExceptionCheck => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(u64::from(self.pending_exception.is_some()))
            }
            TrapId::JniPushLocalFrame | TrapId::JniEnsureLocalCapacity => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let cap = a1 as i32;
                if cap < 0 {
                    return Ok(i64::from(JNI_ERR) as u64);
                }
                Ok(0)
            }
            TrapId::JniPopLocalFrame | TrapId::JniNewLocalRef => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(a1)
            }
            TrapId::JniNewGlobalRef => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    return Ok(0);
                }
                if self.global_refs.len() >= 4096 && !self.global_refs.contains_key(&a1) {
                    return Ok(0);
                }
                *self.global_refs.entry(a1).or_insert(0) += 1;
                Ok(a1)
            }
            TrapId::JniDeleteGlobalRef => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 != 0
                    && let Some(cnt) = self.global_refs.get_mut(&a1)
                {
                    if *cnt <= 1 {
                        self.global_refs.remove(&a1);
                    } else {
                        *cnt -= 1;
                    }
                }
                Ok(0)
            }
            TrapId::JniDeleteLocalRef => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(0)
            }
            TrapId::JniIsSameObject => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(u64::from(a1 == a2))
            }
            TrapId::JniGetObjectRefType => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let ty = if a1 == 0 {
                    0u64 // JNIInvalidRefType
                } else if self.global_refs.contains_key(&a1) {
                    2u64 // JNIGlobalRefType
                } else {
                    1u64 // JNILocalRefType
                };
                Ok(ty)
            }
            TrapId::JniGetSuperclass => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 || (!self.jclasses.contains_key(&a1) && !self.auto_resolve_jni_metadata)
                {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                Ok(0)
            }
            TrapId::JniIsAssignableFrom => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 || a2 == 0 {
                    return Err(BridgeError::InvalidJClass(if a1 == 0 { a1 } else { a2 }));
                }
                Ok(1)
            }
            TrapId::JniAllocObject
            | TrapId::JniNewObject
            | TrapId::JniNewObjectV
            | TrapId::JniNewObjectA => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if !self.jclasses.contains_key(&a1) {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                if self.jobjects.len() >= MAX_JOBJECTS {
                    return Err(BridgeError::InvalidArgument("JNI jobject table full"));
                }
                let h = self.next_jobject;
                self.next_jobject = self.next_jobject.saturating_add(1);
                self.jobjects.insert(h, a1);
                Ok(h)
            }
            TrapId::JniIsInstanceOf => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a2 == 0 || (!self.jclasses.contains_key(&a2) && !self.auto_resolve_jni_metadata)
                {
                    return Err(BridgeError::InvalidJClass(a2));
                }
                Ok(u64::from(a1 != 0))
            }
            TrapId::JniGetArrayLength => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 && self.auto_resolve_jni_metadata {
                    return Ok(0);
                }
                let len = match self.jarrays.get(&a1) {
                    Some(JArrayData::Objects(v)) => v.len(),
                    Some(JArrayData::Prim { len, .. }) => *len,
                    None => return Err(BridgeError::InvalidArgument("invalid jarray handle")),
                };
                Ok(len as u64)
            }
            TrapId::JniNewObjectArray => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let len_i32 = a1 as i32;
                if len_i32 < 0 || len_i32 as usize > MAX_JARRAY_ELEMS {
                    return Err(BridgeError::InvalidArgument(
                        "NewObjectArray length out of bounds",
                    ));
                }
                if self.jarrays.len() >= MAX_JARRAYS {
                    return Err(BridgeError::InvalidArgument("JNI jarray table full"));
                }
                let init_val = cpu.read(x(3), Width::X64);
                let h = self.next_jarray;
                self.next_jarray = self.next_jarray.saturating_add(1);
                self.jarrays
                    .insert(h, JArrayData::Objects(vec![init_val; len_i32 as usize]));
                Ok(h)
            }
            TrapId::JniGetObjectArrayElement => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 && self.auto_resolve_jni_metadata {
                    return Ok(self.auto_resolve_return_handle("Ljava/lang/Object;") as u64);
                }
                let Some(JArrayData::Objects(v)) = self.jarrays.get(&a1) else {
                    return Err(BridgeError::InvalidArgument("invalid jobjectArray handle"));
                };
                let idx = a2 as i32;
                if idx < 0 || idx as usize >= v.len() {
                    if idx >= 0 && self.auto_resolve_jni_metadata {
                        return Ok(self.auto_resolve_return_handle("Ljava/lang/Object;") as u64);
                    }
                    self.pending_exception = Some((
                        "java/lang/ArrayIndexOutOfBoundsException".to_owned(),
                        format!("index={idx}"),
                    ));
                    return Ok(0);
                }
                Ok(v[idx as usize])
            }
            TrapId::JniSetObjectArrayElement => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let val = cpu.read(x(3), Width::X64);
                let Some(JArrayData::Objects(v)) = self.jarrays.get_mut(&a1) else {
                    return Err(BridgeError::InvalidArgument("invalid jobjectArray handle"));
                };
                let idx = a2 as i32;
                if idx < 0 || idx as usize >= v.len() {
                    self.pending_exception = Some((
                        "java/lang/ArrayIndexOutOfBoundsException".to_owned(),
                        format!("index={idx}"),
                    ));
                    return Ok(0);
                }
                v[idx as usize] = val;
                Ok(0)
            }
            TrapId::JniNewPrimArray1
            | TrapId::JniNewPrimArray2
            | TrapId::JniNewPrimArray4
            | TrapId::JniNewPrimArray8 => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let elem_size = match trap {
                    TrapId::JniNewPrimArray1 => 1usize,
                    TrapId::JniNewPrimArray2 => 2usize,
                    TrapId::JniNewPrimArray4 => 4usize,
                    _ => 8usize,
                };
                let len_i32 = a1 as i32;
                if len_i32 < 0 || len_i32 as usize > MAX_JARRAY_ELEMS {
                    return Err(BridgeError::InvalidArgument(
                        "NewPrimArray length out of bounds",
                    ));
                }
                let len = len_i32 as usize;
                let byte_len = len
                    .checked_mul(elem_size)
                    .filter(|&n| n <= MAX_JARRAY_BYTES)
                    .ok_or(BridgeError::InvalidArgument(
                        "NewPrimArray byte size exceeds cap",
                    ))?;
                if self.jarrays.len() >= MAX_JARRAYS {
                    return Err(BridgeError::InvalidArgument("JNI jarray table full"));
                }
                let h = self.next_jarray;
                self.next_jarray = self.next_jarray.saturating_add(1);
                self.jarrays.insert(
                    h,
                    JArrayData::Prim {
                        len,
                        elem_size,
                        bytes: vec![0u8; byte_len],
                    },
                );
                Ok(h)
            }
            TrapId::JniGetPrimArrayElements => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let Some(JArrayData::Prim { bytes, .. }) = self.jarrays.get(&a1) else {
                    return Err(BridgeError::InvalidArgument(
                        "invalid primitive jarray handle",
                    ));
                };
                let raw = if bytes.is_empty() {
                    vec![0u8; 1]
                } else {
                    bytes.clone()
                };
                if raw.len() > MAX_ALLOC_BYTES as usize {
                    return Err(BridgeError::InvalidArgument(
                        "array elements exceed arena cap",
                    ));
                }
                let buf = self.arena_malloc(raw.len() as u64)?;
                if buf == 0 {
                    return Ok(0);
                }
                if let Err(e) = self.arena.write(buf, &raw) {
                    let _ = self.arena_free(buf);
                    return Err(e.into());
                }
                if a2 != 0
                    && let Err(e) = self.arena.write(a2, &[1u8])
                {
                    let _ = self.arena_free(buf);
                    return Err(e.into());
                }
                self.array_pins.push((a1, buf));
                Ok(buf)
            }
            TrapId::JniReleasePrimArrayElements => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let mode = cpu.read(x(3), Width::X64) as i32;
                let byte_len = match self.jarrays.get(&a1) {
                    Some(JArrayData::Prim { bytes, .. }) => bytes.len(),
                    _ => {
                        return Err(BridgeError::InvalidArgument(
                            "invalid primitive jarray handle",
                        ));
                    }
                };
                if a2 == 0 {
                    return Ok(0);
                }
                let pos = self
                    .array_pins
                    .iter()
                    .position(|&(h, p)| h == a1 && p == a2)
                    .ok_or(BridgeError::InvalidArgument(
                        "unpinned Release*ArrayElements pointer",
                    ))?;
                if mode == 0 || mode == 1 {
                    let mut tmp = vec![0u8; byte_len];
                    if byte_len > 0 {
                        self.arena.memory().read(a2, &mut tmp)?;
                    }
                    if let Some(JArrayData::Prim { bytes, .. }) = self.jarrays.get_mut(&a1) {
                        *bytes = tmp;
                    }
                }
                if mode != 1 {
                    self.array_pins.swap_remove(pos);
                    self.arena_free(a2)?;
                }
                Ok(0)
            }
            TrapId::JniGetPrimArrayRegion => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let start = a2 as i32;
                let len = cpu.read(x(3), Width::X64) as i32;
                let buf = cpu.read(x(4), Width::X64);
                let Some(JArrayData::Prim {
                    len: arr_len,
                    elem_size,
                    bytes,
                }) = self.jarrays.get(&a1)
                else {
                    return Err(BridgeError::InvalidArgument(
                        "invalid primitive jarray handle",
                    ));
                };
                if start < 0
                    || len < 0
                    || (start as usize)
                        .checked_add(len as usize)
                        .is_none_or(|end| end > *arr_len)
                {
                    self.pending_exception = Some((
                        "java/lang/ArrayIndexOutOfBoundsException".to_owned(),
                        format!("start={start} len={len}"),
                    ));
                    return Ok(0);
                }
                if len > 0 {
                    if buf == 0 {
                        return Err(BridgeError::InvalidArgument("null Get*ArrayRegion buffer"));
                    }
                    let off = (start as usize) * (*elem_size);
                    let n = (len as usize) * (*elem_size);
                    self.arena.memory_mut().write(buf, &bytes[off..off + n])?;
                }
                Ok(0)
            }
            TrapId::JniSetPrimArrayRegion => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let start = a2 as i32;
                let len = cpu.read(x(3), Width::X64) as i32;
                let buf = cpu.read(x(4), Width::X64);
                let (arr_len, elem_size) = match self.jarrays.get(&a1) {
                    Some(JArrayData::Prim { len, elem_size, .. }) => (*len, *elem_size),
                    _ => {
                        return Err(BridgeError::InvalidArgument(
                            "invalid primitive jarray handle",
                        ));
                    }
                };
                if start < 0
                    || len < 0
                    || (start as usize)
                        .checked_add(len as usize)
                        .is_none_or(|end| end > arr_len)
                {
                    self.pending_exception = Some((
                        "java/lang/ArrayIndexOutOfBoundsException".to_owned(),
                        format!("start={start} len={len}"),
                    ));
                    return Ok(0);
                }
                if len > 0 {
                    if buf == 0 {
                        return Err(BridgeError::InvalidArgument("null Set*ArrayRegion buffer"));
                    }
                    let off = (start as usize) * elem_size;
                    let n = (len as usize) * elem_size;
                    let mut tmp = vec![0u8; n];
                    self.arena.memory().read(buf, &mut tmp)?;
                    if let Some(JArrayData::Prim { bytes, .. }) = self.jarrays.get_mut(&a1) {
                        bytes[off..off + n].copy_from_slice(&tmp);
                    }
                }
                Ok(0)
            }
            TrapId::JniMonitorOp => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    return Ok(i64::from(JNI_ERR) as u64);
                }
                Ok(0)
            }
            TrapId::JniNewDirectByteBuffer => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 || (a2 as i64) < 0 {
                    return Ok(0);
                }
                let h = self.next_jdirect_buf;
                self.next_jdirect_buf = self.next_jdirect_buf.saturating_add(1);
                self.jdirect_bufs.insert(h, (a1, a2));
                Ok(h)
            }
            TrapId::JniGetDirectBufferAddress => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(self.jdirect_bufs.get(&a1).map_or(0, |&(addr, _)| addr))
            }
            TrapId::JniGetDirectBufferCapacity => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                Ok(self
                    .jdirect_bufs
                    .get(&a1)
                    .map_or((-1i64) as u64, |&(_, cap)| cap))
            }
            TrapId::JniGetObjectClass => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    if self.auto_resolve_jni_metadata {
                        return Ok(self.register_class("java/lang/Object"));
                    }
                    return Err(BridgeError::InvalidArgument(
                        "GetObjectClass called with null jobject",
                    ));
                }
                if let Some(&cls_h) = self.jobjects.get(&a1) {
                    return Ok(cls_h);
                }
                let cls_name = if self.jclasses.contains_key(&a1) {
                    "java/lang/Class"
                } else if self.jstrings.contains_key(&a1) {
                    "java/lang/String"
                } else if a1 == JTHROWABLE_HANDLE_BASE {
                    "java/lang/Throwable"
                } else {
                    "java/lang/Object"
                };
                Ok(self.register_class(cls_name))
            }
            TrapId::JniGetMethodId | TrapId::JniGetStaticMethodId => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if !self.jclasses.contains_key(&a1) {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                let is_static = trap == TrapId::JniGetStaticMethodId;
                let name = read_guest_cstr(self.arena.memory(), a2)?;
                let sig = read_guest_cstr(self.arena.memory(), cpu.read(x(3), Width::X64))?;
                let key = (a1, name.clone(), sig.clone(), is_static);
                match self.jmethod_lookup.get(&key).copied() {
                    Some(mid) => Ok(mid),
                    None if self.auto_resolve_jni_metadata
                        && !name.is_empty()
                        && sig.starts_with('(') =>
                    {
                        let cls_name = self.jclasses[&a1].clone();
                        let ret_desc = sig.rsplit(')').next().unwrap_or("");
                        let default_ret = self.auto_resolve_return_handle(ret_desc);
                        Ok(self.register_int_method(
                            &cls_name,
                            &name,
                            &sig,
                            is_static,
                            Box::new(move |_, _| Ok(default_ret)),
                        ))
                    }
                    None => {
                        self.pending_exception = Some((
                            "java/lang/NoSuchMethodError".to_owned(),
                            format!("{name}{sig}"),
                        ));
                        Ok(0)
                    }
                }
            }
            TrapId::JniCallVoidMethod | TrapId::JniCallStaticVoidMethod => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if self.pending_exception.is_some() {
                    return Err(BridgeError::InvalidArgument(
                        "JNI call issued with pending exception",
                    ));
                }
                let is_static = trap == TrapId::JniCallStaticVoidMethod;
                let entry = self
                    .jmethods
                    .get(&a2)
                    .ok_or(BridgeError::InvalidMethodId(a2))?;
                if entry.is_static != is_static {
                    return Err(BridgeError::InvalidMethodId(a2));
                }
                if is_static && entry.class_handle != a1 {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                let args = [
                    cpu.read(x(3), Width::X64),
                    cpu.read(x(4), Width::X64),
                    cpu.read(x(5), Width::X64),
                    cpu.read(x(6), Width::X64),
                    cpu.read(x(7), Width::X64),
                ];
                if let Some(ref cb) = entry.callback
                    && let Err((exc_cls, exc_msg)) = cb(a1, &args)
                {
                    self.pending_exception = Some((exc_cls, exc_msg));
                }
                Ok(0)
            }
            TrapId::JniGetFieldId | TrapId::JniGetStaticFieldId => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if !self.jclasses.contains_key(&a1) {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                let is_static = trap == TrapId::JniGetStaticFieldId;
                let name = read_guest_cstr(self.arena.memory(), a2)?;
                let sig = read_guest_cstr(self.arena.memory(), cpu.read(x(3), Width::X64))?;
                let key = (a1, name.clone(), sig.clone(), is_static);
                if let Some(&fid) = self.jfield_lookup.get(&key) {
                    return Ok(fid);
                }
                if self.auto_resolve_jni_metadata && !name.is_empty() && !sig.is_empty() {
                    let fid = self.next_jfield;
                    self.next_jfield = self.next_jfield.saturating_add(1);
                    self.jfields.insert(
                        fid,
                        JniFieldEntry {
                            class_handle: a1,
                            name,
                            sig,
                            is_static,
                        },
                    );
                    self.jfield_lookup.insert(key, fid);
                    return Ok(fid);
                }
                self.pending_exception = Some((
                    "java/lang/NoSuchFieldError".to_owned(),
                    format!("{name}:{sig}"),
                ));
                Ok(0)
            }
            TrapId::JniGetField
            | TrapId::JniGetStaticField
            | TrapId::JniGetFloatField
            | TrapId::JniGetDoubleField
            | TrapId::JniGetStaticFloatField
            | TrapId::JniGetStaticDoubleField => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = matches!(
                    trap,
                    TrapId::JniGetStaticField
                        | TrapId::JniGetStaticFloatField
                        | TrapId::JniGetStaticDoubleField
                );
                let entry = self
                    .jfields
                    .get(&a2)
                    .ok_or(BridgeError::InvalidFieldId(a2))?;
                if entry.is_static != is_static {
                    return Err(BridgeError::InvalidFieldId(a2));
                }
                if is_static && entry.class_handle != a1 {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                let val = self.jfield_values.get(&(a1, a2)).copied().unwrap_or(0);
                if matches!(
                    trap,
                    TrapId::JniGetFloatField | TrapId::JniGetStaticFloatField
                ) && let Some(v) = vecs.as_deref_mut()
                {
                    v.lo[0] = val & 0xffff_ffff;
                    v.hi[0] = 0;
                } else if matches!(
                    trap,
                    TrapId::JniGetDoubleField | TrapId::JniGetStaticDoubleField
                ) && let Some(v) = vecs.as_deref_mut()
                {
                    v.lo[0] = val;
                    v.hi[0] = 0;
                }
                Ok(val)
            }
            TrapId::JniSetField
            | TrapId::JniSetStaticField
            | TrapId::JniSetFloatField
            | TrapId::JniSetDoubleField
            | TrapId::JniSetStaticFloatField
            | TrapId::JniSetStaticDoubleField => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let is_static = matches!(
                    trap,
                    TrapId::JniSetStaticField
                        | TrapId::JniSetStaticFloatField
                        | TrapId::JniSetStaticDoubleField
                );
                let entry = self
                    .jfields
                    .get(&a2)
                    .ok_or(BridgeError::InvalidFieldId(a2))?;
                if entry.is_static != is_static {
                    return Err(BridgeError::InvalidFieldId(a2));
                }
                if is_static && entry.class_handle != a1 {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                if a1 != 0 {
                    let val = if matches!(
                        trap,
                        TrapId::JniSetFloatField | TrapId::JniSetStaticFloatField
                    ) {
                        let fp_v = vecs.as_deref().map_or(0, |v| v.lo[0] & 0xffff_ffff);
                        if fp_v != 0 {
                            fp_v
                        } else {
                            cpu.read(x(3), Width::X64) & 0xffff_ffff
                        }
                    } else if matches!(
                        trap,
                        TrapId::JniSetDoubleField | TrapId::JniSetStaticDoubleField
                    ) {
                        let fp_v = vecs.as_deref().map_or(0, |v| v.lo[0]);
                        if fp_v != 0 {
                            fp_v
                        } else {
                            cpu.read(x(3), Width::X64)
                        }
                    } else {
                        cpu.read(x(3), Width::X64)
                    };
                    self.jfield_values.insert((a1, a2), val);
                }
                Ok(0)
            }
            TrapId::JniCallIntMethod
            | TrapId::JniCallStaticIntMethod
            | TrapId::JniCallMethodV
            | TrapId::JniCallMethodA
            | TrapId::JniCallNonvirtualMethod
            | TrapId::JniCallNonvirtualMethodV
            | TrapId::JniCallNonvirtualMethodA
            | TrapId::JniCallStaticMethodV
            | TrapId::JniCallStaticMethodA => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if self.pending_exception.is_some() {
                    return Err(BridgeError::InvalidArgument(
                        "JNI call issued with pending exception",
                    ));
                }
                let is_static = matches!(
                    trap,
                    TrapId::JniCallStaticIntMethod
                        | TrapId::JniCallStaticMethodV
                        | TrapId::JniCallStaticMethodA
                );
                let nonvirt = matches!(
                    trap,
                    TrapId::JniCallNonvirtualMethod
                        | TrapId::JniCallNonvirtualMethodV
                        | TrapId::JniCallNonvirtualMethodA
                );
                let form = match trap {
                    TrapId::JniCallMethodV
                    | TrapId::JniCallNonvirtualMethodV
                    | TrapId::JniCallStaticMethodV => JniCallForm::VaList,
                    TrapId::JniCallMethodA
                    | TrapId::JniCallNonvirtualMethodA
                    | TrapId::JniCallStaticMethodA => JniCallForm::JValueArray,
                    _ => JniCallForm::Varargs,
                };
                let mid = if nonvirt {
                    if !self.jclasses.contains_key(&a2) {
                        return Err(BridgeError::InvalidJClass(a2));
                    }
                    cpu.read(x(3), Width::X64)
                } else {
                    a2
                };
                let first_reg = if nonvirt { 4u8 } else { 3u8 };
                let (entry_static, entry_cls, entry_sig) = {
                    let entry = self
                        .jmethods
                        .get(&mid)
                        .ok_or(BridgeError::InvalidMethodId(mid))?;
                    (entry.is_static, entry.class_handle, entry.sig.clone())
                };
                if entry_static != is_static {
                    return Err(BridgeError::InvalidMethodId(mid));
                }
                if is_static && entry_cls != a1 {
                    return Err(BridgeError::InvalidJClass(a1));
                }
                let empty_vecs = VecRegs::default();
                let vref = vecs.as_deref().unwrap_or(&empty_vecs);
                let unpacked = Self::unpack_jni_call_args(
                    self.arena.memory(),
                    cpu,
                    vref,
                    &entry_sig,
                    form,
                    first_reg,
                )?;
                let ret_desc = entry_sig.rsplit(')').next().unwrap_or("I");
                let call_args = if form == JniCallForm::Varargs && !nonvirt && unpacked.len() <= 5 {
                    let mut raw5 = [
                        cpu.read(x(3), Width::X64),
                        cpu.read(x(4), Width::X64),
                        cpu.read(x(5), Width::X64),
                        cpu.read(x(6), Width::X64),
                        cpu.read(x(7), Width::X64),
                    ];
                    for (i, &u) in unpacked.iter().enumerate() {
                        raw5[i] = u;
                    }
                    raw5.to_vec()
                } else {
                    unpacked
                };
                let cb_res = self
                    .jmethods
                    .get(&mid)
                    .and_then(|e| e.callback.as_ref())
                    .map(|cb| cb(a1, &call_args))
                    .unwrap_or(Ok(0));
                match cb_res {
                    Ok(v) => {
                        let bits = i64::from(v) as u64;
                        if ret_desc == "F"
                            && let Some(vr) = vecs.as_deref_mut()
                        {
                            vr.lo[0] = bits & 0xffff_ffff;
                            vr.hi[0] = 0;
                        } else if ret_desc == "D"
                            && let Some(vr) = vecs.as_deref_mut()
                        {
                            vr.lo[0] = bits;
                            vr.hi[0] = 0;
                        }
                        Ok(if ret_desc == "V" { 0 } else { bits })
                    }
                    Err((exc_cls, exc_msg)) => {
                        self.pending_exception = Some((exc_cls, exc_msg));
                        Ok(0)
                    }
                }
            }
            TrapId::JniRegisterNatives => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let class_name = self
                    .jclasses
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJClass(a1))?
                    .clone();
                let n_methods_i32 = cpu.read(x(3), Width::X64) as i32;
                if n_methods_i32 < 0 || n_methods_i32 as usize > MAX_REGISTER_NATIVES {
                    return Err(BridgeError::InvalidArgument(
                        "RegisterNatives count out of bounds",
                    ));
                }
                let n_methods = n_methods_i32 as usize;
                if n_methods == 0 {
                    return Ok(0);
                }
                if a2 == 0 || !a2.is_multiple_of(8) {
                    return Err(BridgeError::InvalidArgument(
                        "RegisterNatives table pointer null or unaligned",
                    ));
                }
                // Validate entire batch before mutating registry (atomic commit).
                let mut batch = Vec::with_capacity(n_methods);
                for i in 0..n_methods {
                    let base = a2
                        .checked_add((i as u64) * 24)
                        .ok_or(BridgeError::Memory(MemError::AddressOverflow))?;
                    let name_ptr = self.arena.memory().read_u64(base)?;
                    let sig_ptr = self.arena.memory().read_u64(base + 8)?;
                    let fn_ptr = self.arena.memory().read_u64(base + 16)?;
                    if fn_ptr == 0 || !fn_ptr.is_multiple_of(4) {
                        return Err(BridgeError::InvalidArgument(
                            "RegisterNatives fnPtr null or unaligned",
                        ));
                    }
                    let name = read_guest_cstr(self.arena.memory(), name_ptr)?;
                    let sig = read_guest_cstr(self.arena.memory(), sig_ptr)?;
                    if name.is_empty() || sig.is_empty() {
                        return Err(BridgeError::InvalidArgument(
                            "RegisterNatives empty name or signature",
                        ));
                    }
                    batch.push(((class_name.clone(), name, sig), fn_ptr));
                }
                for (key, fn_ptr) in batch {
                    self.registered_natives.insert(key, fn_ptr);
                }
                Ok(0)
            }
            TrapId::JniNewString => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if self.jstrings.len() >= MAX_JSTRINGS {
                    return Err(BridgeError::StringLimit);
                }
                let len_i32 = a2 as i32;
                if len_i32 < 0 || len_i32 as usize > MAX_STRLEN_BYTES {
                    return Err(BridgeError::StringLimit);
                }
                let len = len_i32 as usize;
                let s = if len == 0 {
                    String::new()
                } else {
                    if a1 == 0 {
                        return Err(BridgeError::InvalidArgument("null NewString chars pointer"));
                    }
                    let mut raw = vec![0u8; len * 2];
                    self.arena.memory().read(a1, &mut raw)?;
                    let mut units = Vec::with_capacity(len);
                    for pair in raw.chunks_exact(2) {
                        units.push(u16::from_le_bytes([pair[0], pair[1]]));
                    }
                    String::from_utf16_lossy(&units)
                };
                let handle = self.next_jstring;
                self.next_jstring = self
                    .next_jstring
                    .checked_add(1)
                    .ok_or(BridgeError::StringLimit)?;
                self.jstrings.insert(handle, s);
                Ok(handle)
            }
            TrapId::JniGetStringLength => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let s = self
                    .jstrings
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJString(a1))?;
                Ok(s.encode_utf16().count() as u64)
            }
            TrapId::JniGetStringChars => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let s = self
                    .jstrings
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJString(a1))?;
                let mut raw = Vec::with_capacity((s.len() + 1) * 2);
                for u in s.encode_utf16() {
                    raw.extend_from_slice(&u.to_le_bytes());
                }
                raw.extend_from_slice(&0u16.to_le_bytes());
                if raw.len() > MAX_MEMCPY_BYTES {
                    return Err(BridgeError::StringLimit);
                }
                let buf = self.arena_malloc(raw.len() as u64)?;
                if buf == 0 {
                    return Ok(0);
                }
                if let Err(e) = self.arena.write(buf, &raw) {
                    let _ = self.arena_free(buf);
                    return Err(e.into());
                }
                if a2 != 0
                    && let Err(e) = self.arena.write(a2, &[1u8])
                {
                    let _ = self.arena_free(buf);
                    return Err(e.into());
                }
                self.utf16_pins.push((a1, buf));
                Ok(buf)
            }
            TrapId::JniReleaseStringChars => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if !self.jstrings.contains_key(&a1) {
                    return Err(BridgeError::InvalidJString(a1));
                }
                if a2 == 0 {
                    return Ok(0);
                }
                let pos = self
                    .utf16_pins
                    .iter()
                    .position(|&(h, p)| h == a1 && p == a2)
                    .ok_or(BridgeError::InvalidReleaseChars { jstr: a1, ptr: a2 })?;
                self.utf16_pins.swap_remove(pos);
                self.arena_free(a2)?;
                Ok(0)
            }
            TrapId::JniGetStringRegion => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let s = self
                    .jstrings
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJString(a1))?;
                let units: Vec<u16> = s.encode_utf16().collect();
                let start = a2 as i32;
                let len = cpu.read(x(3), Width::X64) as i32;
                let buf = cpu.read(x(4), Width::X64);
                if start < 0
                    || len < 0
                    || (start as usize)
                        .checked_add(len as usize)
                        .is_none_or(|end| end > units.len())
                {
                    self.pending_exception = Some((
                        "java/lang/StringIndexOutOfBoundsException".to_owned(),
                        format!("start={start} len={len}"),
                    ));
                    return Ok(0);
                }
                if len > 0 {
                    if buf == 0 {
                        return Err(BridgeError::InvalidArgument(
                            "null GetStringRegion out buffer",
                        ));
                    }
                    let slice = &units[start as usize..(start + len) as usize];
                    let mut raw = Vec::with_capacity(slice.len() * 2);
                    for &u in slice {
                        raw.extend_from_slice(&u.to_le_bytes());
                    }
                    self.arena.memory_mut().write(buf, &raw)?;
                }
                Ok(0)
            }
            TrapId::JniGetStringUtfRegion => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let s = self
                    .jstrings
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJString(a1))?;
                let units: Vec<u16> = s.encode_utf16().collect();
                let start = a2 as i32;
                let len = cpu.read(x(3), Width::X64) as i32;
                let buf = cpu.read(x(4), Width::X64);
                if start < 0
                    || len < 0
                    || (start as usize)
                        .checked_add(len as usize)
                        .is_none_or(|end| end > units.len())
                {
                    self.pending_exception = Some((
                        "java/lang/StringIndexOutOfBoundsException".to_owned(),
                        format!("start={start} len={len}"),
                    ));
                    return Ok(0);
                }
                if len > 0 {
                    if buf == 0 {
                        return Err(BridgeError::InvalidArgument(
                            "null GetStringUTFRegion out buffer",
                        ));
                    }
                    let sub =
                        String::from_utf16_lossy(&units[start as usize..(start + len) as usize]);
                    self.arena.memory_mut().write(buf, sub.as_bytes())?;
                }
                Ok(0)
            }
            TrapId::JniNewStringUtf => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if self.jstrings.len() >= MAX_JSTRINGS {
                    return Err(BridgeError::StringLimit);
                }
                let s = read_guest_cstr(self.arena.memory(), a1)?;
                let handle = self.next_jstring;
                self.next_jstring = self
                    .next_jstring
                    .checked_add(1)
                    .ok_or(BridgeError::StringLimit)?;
                self.jstrings.insert(handle, s);
                Ok(handle)
            }
            TrapId::JniGetStringUtfChars => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let s = self
                    .jstrings
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJString(a1))?
                    .clone();
                let mut raw = s.into_bytes();
                raw.push(0);
                if raw.len() > MAX_MEMCPY_BYTES {
                    return Err(BridgeError::StringLimit);
                }
                let buf = self.arena_malloc(raw.len() as u64)?;
                if buf == 0 {
                    return Ok(0);
                }
                if let Err(e) = self.arena.write(buf, &raw) {
                    let _ = self.arena_free(buf);
                    return Err(e.into());
                }
                if a2 != 0
                    && let Err(e) = self.arena.write(a2, &[1u8])
                {
                    let _ = self.arena_free(buf);
                    return Err(e.into());
                }
                self.utf_pins.push((a1, buf));
                Ok(buf)
            }
            TrapId::JniUnregisterNatives => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let class_name = self
                    .jclasses
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJClass(a1))?
                    .clone();
                self.registered_natives
                    .retain(|(cls, _, _), _| cls != &class_name);
                Ok(0)
            }
            TrapId::JniGetJavaVm => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if a1 == 0 {
                    return Ok(i64::from(JNI_ERR) as u64);
                }
                if !a1.is_multiple_of(8) {
                    return Err(BridgeError::InvalidArgument(
                        "GetJavaVM out-pointer unaligned",
                    ));
                }
                self.arena.memory_mut().write_u64(a1, JAVA_VM_ADDR)?;
                Ok(0)
            }
            TrapId::JniGetStringUtfLength => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                let s = self
                    .jstrings
                    .get(&a1)
                    .ok_or(BridgeError::InvalidJString(a1))?;
                Ok(s.len() as u64)
            }
            TrapId::JniReleaseStringUtfChars => {
                if a0 != JNI_ENV_ADDR {
                    return Err(BridgeError::InvalidJniEnv(a0));
                }
                if !self.jstrings.contains_key(&a1) {
                    return Err(BridgeError::InvalidJString(a1));
                }
                if a2 == 0 {
                    return Ok(0);
                }
                let pos = self
                    .utf_pins
                    .iter()
                    .position(|&(h, p)| h == a1 && p == a2)
                    .ok_or(BridgeError::InvalidReleaseChars { jstr: a1, ptr: a2 })?;
                self.utf_pins.swap_remove(pos);
                self.arena_free(a2)?;
                Ok(0)
            }
            TrapId::JniUnimplemented => Err(BridgeError::UnimplementedJniSlot),
            TrapId::JavaVmUnimplemented => Err(BridgeError::UnimplementedJavaVmSlot),
            TrapId::JavaVmDestroyJavaVm => {
                if a0 != JAVA_VM_ADDR {
                    return Err(BridgeError::InvalidJavaVm(a0));
                }
                Ok(0)
            }
            TrapId::JavaVmDetachCurrentThread => {
                if a0 != JAVA_VM_ADDR {
                    return Err(BridgeError::InvalidJavaVm(a0));
                }
                self.jvm_thread_attached = false;
                Ok(0)
            }
            TrapId::JavaVmAttachCurrentThread | TrapId::JavaVmAttachCurrentThreadAsDaemon => {
                if a0 != JAVA_VM_ADDR {
                    return Err(BridgeError::InvalidJavaVm(a0));
                }
                if a1 == 0 {
                    return Ok(i64::from(JNI_ERR) as u64);
                }
                if !a1.is_multiple_of(8) {
                    return Err(BridgeError::InvalidArgument(
                        "AttachCurrentThread penv pointer unaligned",
                    ));
                }
                if a2 != 0 {
                    if !a2.is_multiple_of(8) {
                        return Err(BridgeError::InvalidArgument(
                            "AttachCurrentThread JavaVMAttachArgs unaligned",
                        ));
                    }
                    let ver = self.arena.memory().read_u32(a2)?;
                    if !matches!(
                        ver,
                        JNI_VERSION_1_1 | JNI_VERSION_1_2 | JNI_VERSION_1_4 | JNI_VERSION_1_6
                    ) {
                        self.arena.memory_mut().write_u64(a1, 0)?;
                        return Ok(i64::from(JNI_EVERSION) as u64);
                    }
                    let name_ptr = self.arena.memory().read_u64(a2 + 8)?;
                    if name_ptr != 0
                        && let Ok(tname) = read_guest_cstr(self.arena.memory(), name_ptr)
                        && !tname.is_empty()
                    {
                        self.thread_name = tname.chars().take(64).collect();
                    }
                }
                self.jvm_thread_attached = true;
                self.arena.memory_mut().write_u64(a1, JNI_ENV_ADDR)?;
                Ok(0)
            }
            TrapId::JavaVmGetEnv => {
                if a0 != JAVA_VM_ADDR {
                    return Err(BridgeError::InvalidJavaVm(a0));
                }
                if a1 == 0 {
                    return Ok(i64::from(JNI_ERR) as u64);
                }
                if !a1.is_multiple_of(8) {
                    return Err(BridgeError::InvalidArgument(
                        "GetEnv penv pointer unaligned",
                    ));
                }
                let version = a2 as u32;
                if !matches!(
                    version,
                    JNI_VERSION_1_1 | JNI_VERSION_1_2 | JNI_VERSION_1_4 | JNI_VERSION_1_6
                ) {
                    self.arena.memory_mut().write_u64(a1, 0)?;
                    return Ok(i64::from(JNI_EVERSION) as u64);
                }
                if !self.jvm_thread_attached {
                    self.arena.memory_mut().write_u64(a1, 0)?;
                    return Ok(i64::from(JNI_EDETACHED) as u64);
                }
                self.arena.memory_mut().write_u64(a1, JNI_ENV_ADDR)?;
                Ok(0)
            }
        }
    }
}

fn gl_to_blend_factor(v: u32) -> BlendFactor {
    match v {
        0 => BlendFactor::Zero,
        1 => BlendFactor::One,
        0x0302 => BlendFactor::SrcAlpha,
        0x0303 => BlendFactor::OneMinusSrcAlpha,
        0x0304 => BlendFactor::DstAlpha,
        0x0305 => BlendFactor::OneMinusDstAlpha,
        _ => BlendFactor::One,
    }
}

fn gl_to_cull_mode(v: u32) -> CullMode {
    match v {
        0x0404 => CullMode::Front,
        0x0408 => CullMode::FrontAndBack,
        _ => CullMode::Back,
    }
}

fn gl_to_depth_func(v: u32) -> DepthFunc {
    match v {
        0x0200 => DepthFunc::Never,
        0x0201 => DepthFunc::Less,
        0x0202 => DepthFunc::Equal,
        0x0203 => DepthFunc::LessOrEqual,
        0x0204 => DepthFunc::Greater,
        _ => DepthFunc::Always,
    }
}

fn gl_to_stencil_func(v: u32) -> StencilFunc {
    match v {
        0x0200 => StencilFunc::Never,
        0x0201 => StencilFunc::Less,
        0x0202 => StencilFunc::Equal,
        0x0203 => StencilFunc::LessOrEqual,
        0x0204 => StencilFunc::Greater,
        0x0205 => StencilFunc::NotEqual,
        0x0206 => StencilFunc::GreaterOrEqual,
        _ => StencilFunc::Always,
    }
}

fn gl_to_stencil_op(v: u32) -> StencilOp {
    match v {
        0 => StencilOp::Zero,
        0x1E01 => StencilOp::Replace,
        0x1E02 => StencilOp::Incr,
        0x1E03 => StencilOp::Decr,
        0x150A => StencilOp::Invert,
        0x8507 => StencilOp::IncrWrap,
        0x8508 => StencilOp::DecrWrap,
        _ => StencilOp::Keep,
    }
}

fn gl_to_fb_target(v: u32) -> FramebufferTarget {
    match v {
        0x8CA8 => FramebufferTarget::Read,
        0x8CA9 => FramebufferTarget::Draw,
        _ => FramebufferTarget::Both,
    }
}

fn gl_to_fb_attachment(v: u32) -> FramebufferAttachment {
    match v {
        0x8D00 => FramebufferAttachment::Depth,
        0x821A => FramebufferAttachment::DepthStencil,
        _ => FramebufferAttachment::Color0,
    }
}

fn gl_to_rb_format(v: u32) -> RenderbufferFormat {
    match v {
        0x81A5 => RenderbufferFormat::DepthComponent16,
        0x81A6 => RenderbufferFormat::DepthComponent24,
        0x88F0 => RenderbufferFormat::Depth24Stencil8,
        _ => RenderbufferFormat::Rgba8,
    }
}

fn gl_to_index_type(v: u32) -> IndexType {
    match v {
        0x1401 => IndexType::UnsignedByte,
        0x1405 => IndexType::UnsignedInt,
        _ => IndexType::UnsignedShort,
    }
}

fn gl_to_tex_filter(v: u32) -> TextureFilter {
    match v {
        0x2601 => TextureFilter::Linear,
        _ => TextureFilter::Nearest,
    }
}

fn gl_to_tex_wrap(v: u32) -> TextureWrap {
    match v {
        0x2901 => TextureWrap::Repeat,
        _ => TextureWrap::ClampToEdge,
    }
}

fn gl_to_cap(v: u32) -> Option<GlesCap> {
    match v {
        0x0D33 => Some(GlesCap::MaxTextureSize),
        0x821D => Some(GlesCap::NumExtensions),
        0x8869 => Some(GlesCap::MaxVertexAttribs),
        0x8A2F => Some(GlesCap::MaxUniformBufferBindings),
        0x8A34 => Some(GlesCap::UniformBufferOffsetAlignment),
        _ => None,
    }
}

fn gl_to_string_name(v: u32) -> GlesStringName {
    match v {
        0x1F00 => GlesStringName::Vendor,
        0x1F01 => GlesStringName::Renderer,
        0x8B8C => GlesStringName::ShadingLanguageVersion,
        _ => GlesStringName::Version,
    }
}

fn simple_fnmatch(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn enc_bl(from_off: usize, to_off: usize) -> u32 {
        let delta = (to_off as isize - from_off as isize) >> 2;
        0x9400_0000 | ((delta as u32) & 0x03ff_ffff)
    }

    #[test]
    fn cooperative_child_tls_backend_and_cleanup() {
        let (helper, app) = build_two_dso_bionic_jni_pair();
        let mut bridge =
            BionicJniBridge::link(&[("libhelper.so", &helper), ("libapp.so", &app)]).unwrap();
        let imports = BionicJniBridge::bionic_imports();
        let entry = bridge.lookup_symbol("helper_sum_and_tls").unwrap();
        let pthread_out = 0x5002_0000;
        bridge
            .memory_mut()
            .map(pthread_out, 16, Perms::READ_WRITE, &[])
            .unwrap();
        let parent_tp = bridge.thread_pointer().unwrap();
        let parent_tid = bridge.tid();
        bridge.memory_mut().write_u32(parent_tp + 32, 41).unwrap();
        bridge.memory_mut().write_u32(parent_tp + 36, 102).unwrap();
        let mapped = (
            bridge.memory().mapped_bytes(),
            bridge.memory().region_count(),
        );
        let before = bridge.dbt_test_steps;
        let created = bridge
            .call(imports["pthread_create"], &[pthread_out, 0, entry, 6], 128)
            .unwrap();
        let after = bridge.dbt_test_steps;
        let trace = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
        assert_eq!(
            (created.x0, created.instructions, created.trap_calls),
            (0, 7, 1)
        );
        assert_eq!(trace.0, 7); // pthread_create BRK plus the six real AArch64 child instructions.
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert!(trace.1 >= 2 && trace.2 == 0, "{trace:?}");
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        assert_eq!((trace.1, trace.2), (0, 7));

        // The child has already exited; no stack or TLS mapping is held for join.
        assert_eq!(
            (
                bridge.memory().mapped_bytes(),
                bridge.memory().region_count()
            ),
            mapped
        );
        assert_eq!(bridge.live_alloc_count(), 0);
        let child_id = bridge.memory().read_u64(pthread_out).unwrap();
        assert_ne!(child_id, parent_tid);
        assert_eq!(
            bridge
                .call(imports["pthread_join"], &[child_id, pthread_out + 8], 10)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(bridge.memory().read_u64(pthread_out + 8), Ok(10));
        assert_eq!(bridge.active_thread_count(), 0);
        assert_eq!(bridge.call(entry, &[6, 0], 32).unwrap().x0, 41);
        assert_eq!(bridge.memory().read_u32(parent_tp + 36), Ok(102));

        // Budget cuts are ordinary errors: restore parent context and reclaim
        // both resources even if the child did not finish.
        let interrupted = bridge.call(imports["pthread_create"], &[pthread_out, 0, entry, 6], 2);
        assert!(matches!(
            interrupted,
            Err(BridgeError::Machine(MachineError::BudgetExhausted { .. }))
        ));
        let incomplete_id = bridge.memory().read_u64(pthread_out).unwrap();
        assert_ne!(incomplete_id, child_id);
        assert_eq!(
            bridge
                .call(imports["pthread_join"], &[incomplete_id, 0], 10)
                .unwrap()
                .x0,
            ESRCH as u64
        );
        assert_eq!(
            (bridge.thread_pointer(), bridge.tid()),
            (Some(parent_tp), parent_tid)
        );
        assert_eq!(bridge.call(entry, &[6, 0], 32).unwrap().x0, 41);
        assert_eq!(bridge.memory().read_u32(parent_tp + 36), Ok(102));
        assert_eq!(
            (
                bridge.memory().mapped_bytes(),
                bridge.memory().region_count()
            ),
            mapped
        );
        assert_eq!(
            (bridge.live_alloc_count(), bridge.active_thread_count()),
            (0, 0)
        );

        // A subsequent normal child still runs, can be joined, and cleans up.
        assert_eq!(
            bridge
                .call(imports["pthread_create"], &[pthread_out, 0, entry, 6], 128)
                .unwrap()
                .x0,
            0
        );
        let next_id = bridge.memory().read_u64(pthread_out).unwrap();
        assert_ne!(next_id, incomplete_id);
        assert_eq!(
            bridge
                .call(imports["pthread_join"], &[next_id, pthread_out + 8], 10)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(bridge.memory().read_u64(pthread_out + 8), Ok(10));
        assert_eq!(
            (
                bridge.memory().mapped_bytes(),
                bridge.memory().region_count()
            ),
            mapped
        );

        bridge.child_tls_cursor = CHILD_TLS_BASE + CHILD_TLS_SPAN;
        let no_capacity = bridge
            .call(imports["pthread_create"], &[pthread_out, 0, entry, 6], 128)
            .unwrap();
        assert_eq!(no_capacity.x0, EAGAIN as u64);
        assert_eq!(bridge.memory().read_u64(pthread_out), Ok(next_id));
        assert_eq!(
            (bridge.thread_pointer(), bridge.tid()),
            (Some(parent_tp), parent_tid)
        );
        assert_eq!(
            (
                bridge.memory().mapped_bytes(),
                bridge.memory().region_count()
            ),
            mapped
        );
        assert_eq!(
            (bridge.live_alloc_count(), bridge.active_thread_count()),
            (0, 0)
        );
        println!(
            "\nTLS_WAVE22_BACKEND retired={} native_entries={} interpreter_steps={} child_initial=10 parent_after=41 budget_cleanup=true join_reclaimed=true exhaustion_eagain=true",
            trace.0, trace.1, trace.2
        );
    }

    fn enc_adrp(pc_va: u64, target_va: u64, rd: u32) -> u32 {
        let pages = ((target_va as i64 & !0xfff) - (pc_va as i64 & !0xfff)) >> 12;
        let immlo = (pages as u32) & 3;
        let immhi = ((pages as u32) >> 2) & 0x7_ffff;
        0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
    }

    fn enc_add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x9100_0000 | ((imm12 & 0xfff) << 10) | (rn << 5) | rd
    }

    /// Build a 2-DSO pair:
    /// - `libhelper.so`: exports `helper_sum_and_tls` (uses `STP`/`LDP`, `MRS TPIDR_EL0`, `MUL`).
    /// - `libapp.so`: imports `helper_sum_and_tls`, `malloc`, `memcpy`, `free`; calls `JNIEnv`
    ///   (`GetVersion`, `NewStringUTF`, `GetStringUTFChars`, `ReleaseStringUTFChars`), reads
    ///   the copied string byte, frees allocations, and returns combined result in X0!
    fn build_two_dso_bionic_jni_pair() -> (Vec<u8>, Vec<u8>) {
        // --- 1. libhelper.so ---
        let mut helper = vec![0u8; 0x3000];
        helper[..4].copy_from_slice(b"\x7fELF");
        helper[4] = 2;
        helper[5] = 1;
        helper[6] = 1;
        put16(&mut helper, 16, 3); // ET_DYN
        put16(&mut helper, 18, 183); // EM_AARCH64
        put32(&mut helper, 20, 1);
        put64(&mut helper, 32, 64);
        put16(&mut helper, 52, 64);
        put16(&mut helper, 54, 56);
        put16(&mut helper, 56, 5); // LOAD R, LOAD RX, LOAD RW, DYNAMIC, PT_TLS

        write_phdr(&mut helper, 0, 1, 4, 0x0000, 0x0000, 0x0800, 0x0800, 0x1000);
        write_phdr(&mut helper, 1, 1, 5, 0x1000, 0x1000, 0x0100, 0x0100, 0x1000);
        write_phdr(&mut helper, 2, 1, 6, 0x2000, 0x2000, 0x0400, 0x0400, 0x1000);
        put32(&mut helper, 0x0600, 10); // TLS template value = 10
        write_phdr(&mut helper, 4, 7, 4, 0x0600, 0x0600, 4, 8, 32);

        let h_str = b"\0libhelper.so\0helper_sum_and_tls\0";
        helper[0x0300..0x0300 + h_str.len()].copy_from_slice(h_str);
        write_sym(&mut helper, 0x0200 + 24, 14, 1, 2, 2, 0x1000, 32);
        // SysV hash: nbucket=1, nchain=2
        put32(&mut helper, 0x0400, 1);
        put32(&mut helper, 0x0404, 2);
        put32(&mut helper, 0x0408, 1);

        // helper_sum_and_tls(u64 a, u64 b) -> a * b + tls_u32
        let h_code: [u32; 6] = [
            0x9b01_7c00, // MUL X0, X0, X1
            0xd53b_d048, // MRS X8, TPIDR_EL0
            0x9100_8108, // ADD X8, X8, #32 (tp_offset for align=32)
            0xb940_0109, // LDR W9, [X8]
            0x8b09_0000, // ADD X0, X0, X9
            RET_X30,
        ];
        for (i, w) in h_code.iter().enumerate() {
            put32(&mut helper, 0x1000 + i * 4, *w);
        }
        let h_dyn = [
            (14u64, 1u64),
            (5, 0x0300),
            (10, h_str.len() as u64),
            (6, 0x0200),
            (11, 24),
            (4, 0x0400),
            (0, 0),
        ];
        write_phdr(
            &mut helper,
            3,
            2,
            6,
            0x2000,
            0x2000,
            (h_dyn.len() * 16) as u64,
            (h_dyn.len() * 16) as u64,
            8,
        );
        for (i, (t, v)) in h_dyn.iter().enumerate() {
            put64(&mut helper, 0x2000 + i * 16, *t);
            put64(&mut helper, 0x2000 + i * 16 + 8, *v);
        }

        // --- 2. libapp.so ---
        let mut app = vec![0u8; 0x3000];
        app[..4].copy_from_slice(b"\x7fELF");
        app[4] = 2;
        app[5] = 1;
        app[6] = 1;
        put16(&mut app, 16, 3);
        put16(&mut app, 18, 183);
        put32(&mut app, 20, 1);
        put64(&mut app, 32, 64);
        put16(&mut app, 52, 64);
        put16(&mut app, 54, 56);
        put16(&mut app, 56, 4);

        write_phdr(&mut app, 0, 1, 4, 0x0000, 0x0000, 0x0800, 0x0800, 0x1000);
        write_phdr(&mut app, 1, 1, 5, 0x1000, 0x1000, 0x0400, 0x0400, 0x1000);
        write_phdr(&mut app, 2, 1, 6, 0x2000, 0x2000, 0x0800, 0x0800, 0x1000);

        // String at VA 0x0700: "Hi!\0"
        app[0x0700..0x0704].copy_from_slice(b"Hi!\0");

        let a_str =
            b"\0libapp.so\0libhelper.so\0run_jni_demo\0helper_sum_and_tls\0malloc\0memcpy\0free\0";
        app[0x0300..0x0300 + a_str.len()].copy_from_slice(a_str);
        // Symbols:
        // 0: NULL
        // 1: run_jni_demo (va=0x1000)
        // 2: helper_sum_and_tls (UND)
        // 3: malloc (UND)
        // 4: memcpy (UND)
        // 5: free (UND)
        write_sym(&mut app, 0x0200 + 24, 24, 1, 2, 2, 0x1000, 128);
        write_sym(&mut app, 0x0200 + 48, 37, 1, 2, 0, 0, 0);
        write_sym(&mut app, 0x0200 + 72, 56, 1, 2, 0, 0, 0);
        write_sym(&mut app, 0x0200 + 96, 63, 1, 2, 0, 0, 0);
        write_sym(&mut app, 0x0200 + 120, 70, 1, 2, 0, 0, 0);

        // SysV hash: nbucket=1, nchain=6
        put32(&mut app, 0x0400, 1);
        put32(&mut app, 0x0404, 6);
        put32(&mut app, 0x0408, 1);

        // PLT stubs at VA 0x1200, 0x1210, 0x1220, 0x1230 reading GOT at 0x2200, 0x2208, 0x2210, 0x2218
        for idx in 0..4 {
            let stub_va = 0x1200u64 + idx as u64 * 16;
            let got_va = 0x2200u64 + idx as u64 * 8;
            let stub_off = stub_va as usize;
            put32(&mut app, stub_off, enc_adrp(stub_va, got_va, 16));
            put32(
                &mut app,
                stub_off + 4,
                0xf940_0211 | (((((got_va & 0xfff) >> 3) as u32) & 0xfff) << 10),
            ); // LDR X17, [X16, #got_lo]
            put32(&mut app, stub_off + 8, 0xd61f_0220); // BR X17
            write_rela(
                &mut app,
                0x0500 + idx * 24,
                got_va,
                (idx + 2) as u32,
                1026, // R_AARCH64_JUMP_SLOT
                0,
            );
        }

        // Code at VA 0x1000:
        // fn run_jni_demo(JNIEnv *env) -> u64
        // Saves X19..X24 and X29/X30 via STP, calls:
        //   1) helper_sum_and_tls(6, 7) -> 6*7 + 10 = 52 -> X19
        //   2) malloc(16) -> X20
        //   3) memcpy(X20, "Hi!", 4)
        //   4) (*env)->NewStringUTF(env, X20) -> jstr -> X21
        //   5) (*env)->GetStringUTFChars(env, X21, 0) -> utf -> X22
        //   6) LDRB W23, [X22] -> 'H' (72)
        //   7) (*env)->ReleaseStringUTFChars(env, X21, X22)
        //   8) free(X20)
        //   9) (*env)->GetVersion(env) -> 0x10006 -> X24
        //  10) returns X19 + X23 + (X24 & 0xff) = 52 + 72 + 6 = 130
        let mut c = Vec::new();
        // 0: STP X29, X30, [SP, #-64]!
        c.push(enc_stp_x(0b011, false, -8, 30, 31, 29));
        // 1: STP X19, X20, [SP, #16]
        c.push(enc_stp_x(0b010, false, 2, 20, 31, 19));
        // 2: STP X21, X22, [SP, #32]
        c.push(enc_stp_x(0b010, false, 4, 22, 31, 21));
        // 3: STP X23, X24, [SP, #48]
        c.push(enc_stp_x(0b010, false, 6, 24, 31, 23));
        // 4: ADD X24, X0, #0 (save env in X24 temporarily? Wait: save env in X19 then move!)
        // Wait: let's keep env in X24 first, then overwrite X24 at the end!
        c.push(enc_add_imm(24, 0, 0)); // X24 = env
        // 5: MOVZ X0, #6
        c.push(0xd280_00c0);
        // 6: MOVZ X1, #7
        c.push(0xd280_00e1);
        // 7: BL helper_sum_and_tls (0x1200)
        c.push(enc_bl(0x1000 + 7 * 4, 0x1200));
        // 8: ADD X19, X0, #0 (X19 = 52)
        c.push(enc_add_imm(19, 0, 0));
        // 9: MOVZ X0, #16
        c.push(0xd280_0200);
        // 10: BL malloc (0x1210)
        c.push(enc_bl(0x1000 + 10 * 4, 0x1210));
        // 11: ADD X20, X0, #0 (X20 = buf)
        c.push(enc_add_imm(20, 0, 0));
        // 12: ADRP X1, 0x0000 (pc = 0x1000 + 12*4 = 0x1030)
        c.push(enc_adrp(0x1000 + 12 * 4, 0x0700, 1));
        // 13: ADD X1, X1, #0x700
        c.push(enc_add_imm(1, 1, 0x700));
        // 14: MOVZ X2, #4
        c.push(0xd280_0082);
        // 15: ADD X0, X20, #0
        c.push(enc_add_imm(0, 20, 0));
        // 16: BL memcpy (0x1220)
        c.push(enc_bl(0x1000 + 16 * 4, 0x1220));
        // 17: ADD X0, X24, #0 (env)
        c.push(enc_add_imm(0, 24, 0));
        // 18: ADD X1, X20, #0 (cstr)
        c.push(enc_add_imm(1, 20, 0));
        // 19: LDR X9, [X24] (*env)
        c.push(0xf940_0309);
        // 20: LDR X9, [X9, #1336] (NewStringUTF slot 167 * 8 = 1336 = 167 * 8 -> imm12 = 167)
        c.push(0xf940_0129 | (167 << 10));
        // 21: BLR X9
        c.push(0xd63f_0120);
        // 22: ADD X21, X0, #0 (jstr)
        c.push(enc_add_imm(21, 0, 0));
        // 23: ADD X0, X24, #0 (env)
        c.push(enc_add_imm(0, 24, 0));
        // 24: ADD X1, X21, #0 (jstr)
        c.push(enc_add_imm(1, 21, 0));
        // 25: MOVZ X2, #0 (isCopy = NULL)
        c.push(0xd280_0002);
        // 26: LDR X9, [X24]
        c.push(0xf940_0309);
        // 27: LDR X9, [X9, #1352] (GetStringUTFChars slot 169)
        c.push(0xf940_0129 | (169 << 10));
        // 28: BLR X9
        c.push(0xd63f_0120);
        // 29: ADD X22, X0, #0 (utf_chars)
        c.push(enc_add_imm(22, 0, 0));
        // 30: LDRB W23, [X22] -> 72 ('H')
        c.push(0x3940_02d7);
        // 31: ADD X0, X24, #0 (env)
        c.push(enc_add_imm(0, 24, 0));
        // 32: ADD X1, X21, #0 (jstr)
        c.push(enc_add_imm(1, 21, 0));
        // 33: ADD X2, X22, #0 (utf_chars)
        c.push(enc_add_imm(2, 22, 0));
        // 34: LDR X9, [X24]
        c.push(0xf940_0309);
        // 35: LDR X9, [X9, #1360] (ReleaseStringUTFChars slot 170)
        c.push(0xf940_0129 | (170 << 10));
        // 36: BLR X9
        c.push(0xd63f_0120);
        // 37: ADD X0, X20, #0 (buf)
        c.push(enc_add_imm(0, 20, 0));
        // 38: BL free (0x1230)
        c.push(enc_bl(0x1000 + 38 * 4, 0x1230));
        // 39: ADD X0, X24, #0 (env)
        c.push(enc_add_imm(0, 24, 0));
        // 40: LDR X9, [X24]
        c.push(0xf940_0309);
        // 41: LDR X9, [X9, #32] (GetVersion slot 4)
        c.push(0xf940_0129 | (4 << 10));
        // 42: BLR X9
        c.push(0xd63f_0120);
        // 43: AND X0, X0, #0xff -> let's just use AND W0, W0, #0xff (or MOVZ X8, #0xff; AND X0, X0, X8)
        c.push(0xd280_1fe8); // MOVZ X8, #0xff
        c.push(0x8a08_0000); // AND X0, X0, X8
        // 45: ADD X0, X0, X19
        c.push(0x8b13_0000);
        // 46: ADD X0, X0, X23
        c.push(0x8b17_0000);
        // 47: LDP X23, X24, [SP, #48]
        c.push(enc_stp_x(0b010, true, 6, 24, 31, 23));
        // 48: LDP X21, X22, [SP, #32]
        c.push(enc_stp_x(0b010, true, 4, 22, 31, 21));
        // 49: LDP X19, X20, [SP, #16]
        c.push(enc_stp_x(0b010, true, 2, 20, 31, 19));
        // 50: LDP X29, X30, [SP], #64
        c.push(enc_stp_x(0b001, true, 8, 30, 31, 29));
        // 51: RET X30
        c.push(RET_X30);

        for (i, w) in c.iter().enumerate() {
            put32(&mut app, 0x1000 + i * 4, *w);
        }

        let a_dyn = [
            (14u64, 1u64),
            (1, 11), // DT_NEEDED libhelper.so
            (5, 0x0300),
            (10, a_str.len() as u64),
            (6, 0x0200),
            (11, 24),
            (4, 0x0400),
            (23, 0x0500), // DT_JMPREL
            (2, 4 * 24),  // DT_PLTRELSZ
            (20, 7),      // DT_PLTREL = DT_RELA
            (0, 0),
        ];
        write_phdr(
            &mut app,
            3,
            2,
            6,
            0x2000,
            0x2000,
            (a_dyn.len() * 16) as u64,
            (a_dyn.len() * 16) as u64,
            8,
        );
        for (i, (t, v)) in a_dyn.iter().enumerate() {
            put64(&mut app, 0x2000 + i * 16, *t);
            put64(&mut app, 0x2000 + i * 16 + 8, *v);
        }

        (helper, app)
    }

    #[test]
    fn executes_multi_dso_bionic_tls_and_jni_callbacks_cleanly() {
        let (helper, app) = build_two_dso_bionic_jni_pair();
        let mut bridge =
            BionicJniBridge::link(&[("libhelper.so", &helper), ("libapp.so", &app)]).unwrap();
        let entry = bridge.lookup_symbol("run_jni_demo").unwrap();
        let env = bridge.jni_env_ptr();
        let out = bridge.call(entry, &[env], 10_000).unwrap();
        // 52 (6*7 + TLS 10) + 72 ('H') + 6 (JNI_VERSION_1_6 & 0xff) = 130
        assert_eq!(out.x0, 130);
        assert_eq!(out.trap_calls, 7); // helper doesn't trap; malloc+memcpy+NewStringUTF+GetStringUTFChars+ReleaseStringUTFChars+free+GetVersion = 7
        assert_eq!(out.live_alloc_bytes, 0);
        assert_eq!(out.live_alloc_count, 0);
    }

    #[test]
    fn executes_real_owned_alloc_fixture_end_to_end() {
        let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
        let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
        let entry = bridge.lookup_symbol("call_owned_alloc").unwrap();
        let out = bridge.call(entry, &[], 10_000).unwrap();
        assert_eq!(out.x0, 42);
        assert_eq!(out.trap_calls, 2); // malloc + free
        assert_eq!(out.live_alloc_count, 0);
        assert_eq!(out.live_alloc_bytes, 0);
    }

    #[test]
    fn rejects_invalid_free_and_arbitrary_guest_brk() {
        let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
        let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
        let bad_code = 0x5000_0000u64;
        bridge
            .memory_mut()
            .map(bad_code, 4, Perms::EXECUTE, &encode_brk(1).to_le_bytes())
            .unwrap();
        let err = bridge.call(bad_code, &[], 100).unwrap_err();
        assert!(matches!(err, BridgeError::UnexpectedTrap { .. }));
    }

    #[test]
    fn direct_trap_call_and_tail_call_to_return_sentinel_succeed() {
        let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
        let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
        let imports = BionicJniBridge::bionic_imports();

        // Direct call to malloc trap stub (LR == RETURN_SENTINEL).
        let alloc_out = bridge.call(imports["malloc"], &[16], 100).unwrap();
        assert_ne!(alloc_out.x0, 0);
        assert_eq!(alloc_out.trap_calls, 1);
        assert_eq!(alloc_out.live_alloc_bytes, 16);
        assert_eq!(alloc_out.live_alloc_count, 1);

        // Tail-call `BR X16` from guest code into free trap stub (LR == RETURN_SENTINEL).
        let tail_code = 0x5000_0000u64;
        let free_stub = imports["free"];
        let tail_words: [u32; 6] = [
            0xd280_0000 | (((free_stub & 0xffff) as u32) << 5) | 16,
            0xf2a0_0000 | ((((free_stub >> 16) & 0xffff) as u32) << 5) | 16,
            0xf2c0_0000 | ((((free_stub >> 32) & 0xffff) as u32) << 5) | 16,
            0xf2e0_0000 | ((((free_stub >> 48) & 0xffff) as u32) << 5) | 16,
            0xd61f_0200, // BR X16 (tail call with LR == RETURN_SENTINEL)
            RET_X30,
        ];
        let tail_bytes: Vec<u8> = tail_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        bridge
            .memory_mut()
            .map(tail_code, tail_bytes.len(), Perms::EXECUTE, &tail_bytes)
            .unwrap();

        let free_out = bridge.call(tail_code, &[alloc_out.x0], 100).unwrap();
        assert_eq!(free_out.x0, 0);
        assert_eq!(free_out.trap_calls, 1);
        assert_eq!(free_out.live_alloc_bytes, 0);
        assert_eq!(free_out.live_alloc_count, 0);
    }

    #[test]
    fn wave20_chromium_bionic_ndk_and_libm_traps_work() {
        let consumer = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
        let mut bridge = BionicJniBridge::link(&[("libconsumer.so", consumer)]).unwrap();
        let imports = BionicJniBridge::bionic_imports();
        let scratch = 0x5000_0000u64;
        bridge
            .memory_mut()
            .map(scratch, 4096, Perms::READ_WRITE, &[])
            .unwrap();

        // OPENSSL_memory_alloc / get_size / free
        let p = bridge
            .call(imports["OPENSSL_memory_alloc"], &[48], 100)
            .unwrap()
            .x0;
        assert_ne!(p, 0);
        assert_eq!(
            bridge
                .call(imports["OPENSSL_memory_get_size"], &[p], 100)
                .unwrap()
                .x0,
            48
        );
        assert_eq!(
            bridge
                .call(imports["OPENSSL_memory_get_size"], &[0], 100)
                .unwrap()
                .x0,
            0
        );
        bridge
            .call(imports["OPENSSL_memory_free"], &[p], 100)
            .unwrap();
        assert_eq!(bridge.live_alloc_count(), 0);

        // strlcpy truncates with NUL and returns full source length; size 0 writes nothing.
        bridge.memory_mut().write(scratch, b"chromium\0").unwrap();
        bridge.memory_mut().write(scratch + 64, &[0xaa; 8]).unwrap();
        assert_eq!(
            bridge
                .call(imports["strlcpy"], &[scratch + 64, scratch, 0], 100)
                .unwrap()
                .x0,
            8
        );
        let mut dst = [0u8; 6];
        bridge.memory().read(scratch + 64, &mut dst).unwrap();
        assert_eq!(dst, [0xaa; 6]);
        assert_eq!(
            bridge
                .call(imports["strlcpy"], &[scratch + 64, scratch, 5], 100)
                .unwrap()
                .x0,
            8
        );
        bridge.memory().read(scratch + 64, &mut dst[..5]).unwrap();
        assert_eq!(&dst[..5], b"chro\0");

        // __memchr_chk enforces FORTIFY bound and finds byte.
        assert_eq!(
            bridge
                .call(
                    imports["__memchr_chk"],
                    &[scratch, u64::from(b'm'), 8, 8],
                    100
                )
                .unwrap()
                .x0,
            scratch + 4
        );
        assert!(
            bridge
                .call(
                    imports["__memchr_chk"],
                    &[scratch, u64::from(b'm'), 9, 8],
                    100
                )
                .is_err()
        );

        // div packs {quot, rem}; 0 divisor fails closed.
        let div_res = bridge
            .call(imports["div"], &[(-17i32) as u32 as u64, 5], 100)
            .unwrap()
            .x0;
        assert_eq!(div_res as u32 as i32, -3);
        assert_eq!((div_res >> 32) as u32 as i32, -2);
        assert!(bridge.call(imports["div"], &[10, 0], 100).is_err());

        // sigaddset / sigismember + invalid signal bounds
        let sigset = scratch + 128;
        assert_eq!(
            bridge
                .call(imports["sigaddset"], &[sigset, 15], 100)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(
            bridge
                .call(imports["sigismember"], &[sigset, 15], 100)
                .unwrap()
                .x0,
            1
        );
        assert_eq!(
            bridge
                .call(imports["sigismember"], &[sigset, 2], 100)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(
            bridge
                .call(imports["sigaddset"], &[sigset, 99], 100)
                .unwrap()
                .x0 as i64,
            -1
        );

        // fnmatch wildcard matching
        bridge
            .memory_mut()
            .write(scratch + 200, b"lib*.so\0")
            .unwrap();
        bridge
            .memory_mut()
            .write(scratch + 220, b"libchrome.so\0")
            .unwrap();
        assert_eq!(
            bridge
                .call(imports["fnmatch"], &[scratch + 200, scratch + 220, 0], 100)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(
            bridge
                .call(imports["fnmatch"], &[scratch + 200, scratch, 0], 100)
                .unwrap()
                .x0,
            1
        );

        // AStatus + android_get_device_api_level + AAudio fail-closed
        assert_eq!(
            bridge
                .call(imports["android_get_device_api_level"], &[], 100)
                .unwrap()
                .x0,
            34
        );
        let ok_st = bridge.call(imports["AStatus_newOk"], &[], 100).unwrap().x0;
        assert_eq!(
            bridge
                .call(imports["AStatus_isOk"], &[ok_st], 100)
                .unwrap()
                .x0,
            1
        );
        let err_st = bridge
            .call(
                imports["AStatus_fromStatus"],
                &[(-38i32) as u32 as u64],
                100,
            )
            .unwrap()
            .x0;
        assert_eq!(
            bridge
                .call(imports["AStatus_isOk"], &[err_st], 100)
                .unwrap()
                .x0,
            0
        );
        assert_eq!(
            bridge
                .call(imports["AAudio_createStreamBuilder"], &[scratch + 300], 100)
                .unwrap()
                .x0 as i64,
            -899
        );

        // libm functions: nanf, hypot, log1p
        let nan_bits = bridge.call(imports["nanf"], &[0], 100).unwrap().x0 as u32;
        assert!(f32::from_bits(nan_bits).is_nan());
        let hyp = f64::from_bits(
            bridge
                .call(imports["hypot"], &[3.0f64.to_bits(), 4.0f64.to_bits()], 100)
                .unwrap()
                .x0,
        );
        assert!((hyp - 5.0).abs() < 1e-12);
    }
}

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_egl_pbuffer/owned_pbuffer.rs"]
mod owned_pbuffer;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_egl_clear_color/owned_clear_color.rs"]
mod owned_clear_color;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_egl_tex_parameter_f/owned_tex_parameter_f.rs"]
mod owned_tex_parameter_f;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_egl_tex_redefine/owned_tex_redefine.rs"]
mod owned_tex_redefine;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_libm_sinf/owned_sinf.rs"]
mod owned_sinf;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_egl_uniform_1f/owned_uniform_1f.rs"]
mod owned_uniform_1f;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_pthread_tsd/owned_tsd.rs"]
mod owned_tsd;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_pthread_once/owned_once.rs"]
mod owned_once;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_pthread_tls_tsd/owned_combined.rs"]
mod owned_combined;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_owned_vfs/owned_vfs.rs"]
mod owned_vfs;

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_owned_dup/owned_dup.rs"]
mod owned_dup;
