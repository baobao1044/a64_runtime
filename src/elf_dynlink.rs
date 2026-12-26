//! Bounded multi-DSO ELF64 AArch64 (`ET_DYN`, little-endian) dynamic linker and relocator.
//!
//! All addresses are guest integers inside `GuestMemory`; no host pointers or OS dynamic
//! loader are used. Supports `DT_NEEDED`, `DT_SYMTAB` (bounded via `DT_HASH` or `DT_GNU_HASH`),
//! `DT_STRTAB`, `DT_RELA`, `DT_JMPREL`, `DT_INIT_ARRAY`, `PT_TLS` (Variant I), and
//! `PT_GNU_RELRO` sealing. Fails closed on unsupported relocation types or unaligned partial
//! RELRO extents.

use crate::elf::{ElfError, ElfKind, LoadSegment, PF_R, PF_W, PF_X, inspect_elf64_aarch64};
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use crate::guest_dbt::DbtEngine;
use crate::guest_mem::{GuestMemory, MAX_MAPPED_BYTES, MAX_REGIONS, MemError, Perms};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_DSOS: usize = 16;
pub const MAX_RELAS: usize = 1_048_576;
pub const MAX_SYMBOLS: usize = 16_384;
pub const DEFAULT_BASE: u64 = 0x1000_0000;

const PAGE: u64 = 4096;
const DSO_BIAS_ALIGN: u64 = 65_536;
const MAX_DYN_BYTES: u64 = 128 * 1024;
const MAX_STRTAB_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ANDROID_RELA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VERNEED_ENTRIES: u64 = 256;
const MAX_VERNAUX_ENTRIES: u64 = 1024;
const MAX_TLS_BYTES: u64 = 64 * 1024;
const MAX_TLS_ALIGN: u64 = 4096;
const MAX_INIT_ARRAY_BYTES: u64 = 8192 * 8;
const MAX_BLOOM_WORDS: u64 = 65_536;
const MAX_SYM_NAME: usize = 8192;
const TCB_BYTES: u64 = 16;

// Program header types
const PT_NULL: u32 = 0;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_PHDR: u32 = 6;
const PT_TLS: u32 = 7;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;

// Dynamic tags
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_INIT: u64 = 12;
const DT_FINI: u64 = 13;
const DT_SONAME: u64 = 14;
const DT_SYMBOLIC: u64 = 16;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_RELENT: u64 = 19;
const DT_PLTREL: u64 = 20;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_BIND_NOW: u64 = 24;
const DT_INIT_ARRAY: u64 = 25;
const DT_FINI_ARRAY: u64 = 26;
const DT_INIT_ARRAYSZ: u64 = 27;
const DT_FINI_ARRAYSZ: u64 = 28;
const DT_FLAGS: u64 = 30;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;
const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
const DT_ANDROID_RELR: u64 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;
const DT_ANDROID_RELRENT: u64 = 0x6fff_e003;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_VERSYM: u64 = 0x6fff_fff0;
const DT_RELACOUNT: u64 = 0x6fff_fff9;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DT_VERDEF: u64 = 0x6fff_fffc;
const DT_VERDEFNUM: u64 = 0x6fff_fffd;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;
const DT_AARCH64_BTI_PLT: u64 = 0x7000_0001;
const DF_TEXTREL: u64 = 0x4;

// Android packed relocation (APS2) group flags
const APS2_MAGIC: &[u8; 4] = b"APS2";
const RELOCATION_GROUPED_BY_INFO_FLAG: i64 = 1;
const RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG: i64 = 2;
const RELOCATION_GROUPED_BY_ADDEND_FLAG: i64 = 4;
const RELOCATION_GROUP_HAS_ADDEND_FLAG: i64 = 8;
const RELOCATION_GROUP_ALLOWED_FLAGS: i64 = 0x0f;

// ELF symbol version flags
const VER_FLG_WEAK: u16 = 0x2;
const VERSYM_HIDDEN_BIT: u16 = 0x8000;
const VERSYM_INDEX_MASK: u16 = 0x7fff;

// AArch64 relocation types
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;
const R_AARCH64_TLS_TPREL64: u32 = 1030;
const R_AARCH64_TLSDESC: u32 = 1031;
const R_AARCH64_IRELATIVE: u32 = 1032;

const IFUNC_ARG_HWCAP: u64 = 1u64 << 62;
const IFUNC_HWCAP_BASELINE: u64 = 0x03; // HWCAP_FP | HWCAP_ASIMD
const IFUNC_BUDGET: u64 = 4096;
const IFUNC_RETURN_SENTINEL: u64 = 0xffff_ffff_ffff_0000;

// Symbol constants
const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynlinkError {
    EmptyInput,
    TooManyDsos,
    DuplicateSoname(String),
    InvalidBias(u64),
    Elf(ElfError),
    Memory(MemError),
    OverlappingPages,
    UnsupportedTag(u64),
    UnsupportedRelocation { soname: String, r_type: u32 },
    UnresolvedSymbol { soname: String, name: String },
    InvalidRelro(&'static str),
    InvalidTls(&'static str),
    CyclicDependency(String),
    MissingNeeded { soname: String, needed: String },
    Format(&'static str),
    Limit(&'static str),
}

impl fmt::Display for DynlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("no DSOs supplied to dynamic linker"),
            Self::TooManyDsos => write!(f, "DSO count exceeds cap {MAX_DSOS}"),
            Self::DuplicateSoname(s) => write!(f, "duplicate DSO soname {s:?}"),
            Self::InvalidBias(b) => write!(f, "invalid 64 KiB-aligned load bias {b:#x}"),
            Self::Elf(e) => write!(f, "ELF header/load error: {e}"),
            Self::Memory(e) => write!(f, "guest memory error: {e}"),
            Self::OverlappingPages => f.write_str("PT_LOAD segments overlap on a 4 KiB page"),
            Self::UnsupportedTag(tag) => write!(f, "unsupported DT_* dynamic tag {tag:#x}"),
            Self::UnsupportedRelocation { soname, r_type } => {
                write!(f, "unsupported AArch64 relocation {r_type} in {soname}")
            }
            Self::UnresolvedSymbol { soname, name } => {
                write!(f, "unresolved symbol {name:?} referenced by {soname}")
            }
            Self::InvalidRelro(msg) => write!(f, "invalid PT_GNU_RELRO: {msg}"),
            Self::InvalidTls(msg) => write!(f, "invalid PT_TLS: {msg}"),
            Self::CyclicDependency(s) => {
                write!(f, "cyclic DT_NEEDED dependency involving {s:?}")
            }
            Self::MissingNeeded { soname, needed } => {
                write!(f, "DSO {soname:?} requires missing DT_NEEDED {needed:?}")
            }
            Self::Format(msg) => write!(f, "malformed ELF dynamic data: {msg}"),
            Self::Limit(msg) => write!(f, "dynamic linker limit exceeded: {msg}"),
        }
    }
}

impl std::error::Error for DynlinkError {}

impl From<ElfError> for DynlinkError {
    fn from(e: ElfError) -> Self {
        Self::Elf(e)
    }
}

impl From<MemError> for DynlinkError {
    fn from(e: MemError) -> Self {
        Self::Memory(e)
    }
}

type R<T> = Result<T, DynlinkError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolVersionNeed {
    pub library: String,
    pub version: String,
    pub index: u16,
    pub weak: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsoAudit {
    pub soname: String,
    pub elf_soname: Option<String>,
    pub needed: Vec<String>,
    pub symbol_count: usize,
    pub rela_count: usize,
    pub android_rela_count: usize,
    pub verneeds: Vec<SymbolVersionNeed>,
    pub resolved_imports: Vec<String>,
    pub unresolved_imports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedDso {
    pub soname: String,
    pub load_bias: u64,
    pub needed: Vec<String>,
    pub init_array: Vec<u64>,
    pub relro_range: Option<(u64, u64)>,
}

pub const RTLD_LOCAL: u32 = 0x0000;
pub const RTLD_LAZY: u32 = 0x0001;
pub const RTLD_NOW: u32 = 0x0002;
pub const RTLD_GLOBAL: u32 = 0x0100;
pub const RTLD_DEFAULT: u64 = 0;

const RTLD_SUPPORTED_FLAGS: u32 = RTLD_LAZY | RTLD_NOW | RTLD_GLOBAL;
const DL_HANDLE_BASE: u64 = 0x4800_0001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlError {
    MissingLibrary(String),
    MissingSymbol { handle: u64, name: String },
    InvalidHandle(u64),
    InvalidFlags(u32),
    HandleExhausted,
}

impl fmt::Display for DlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLibrary(name) => write!(f, "dlopen: library {name:?} not found"),
            Self::MissingSymbol { handle, name } => {
                write!(f, "dlsym: symbol {name:?} not found for handle {handle:#x}")
            }
            Self::InvalidHandle(h) => write!(f, "invalid or closed dlopen handle {h:#x}"),
            Self::InvalidFlags(fl) => write!(f, "unsupported dlopen flags {fl:#x}"),
            Self::HandleExhausted => f.write_str("dlopen handle counter exhausted"),
        }
    }
}

impl std::error::Error for DlError {}

#[derive(Debug, Clone)]
struct DlEntry {
    soname: String,
    elf_soname: Option<String>,
    exports: BTreeMap<String, u64>,
    ref_count: u32,
    active_handle: Option<u64>,
}

/// Fail-closed handle table for `dlopen`/`dlsym`/`dlclose`/`dlerror` across
/// loaded guest DSOs. Never loads host OS libraries or reads host paths.
#[derive(Debug, Clone)]
pub struct DlTable {
    entries: Vec<DlEntry>,
    global_exports: BTreeMap<String, u64>,
    next_handle: u64,
    last_error: Option<String>,
}

impl DlTable {
    pub fn from_image(image: &LinkedImage) -> Self {
        let entries = image
            .dsos
            .iter()
            .enumerate()
            .map(|(i, d)| DlEntry {
                soname: d.soname.clone(),
                elf_soname: image.elf_sonames.get(i).and_then(Clone::clone),
                exports: image.dso_exports.get(i).cloned().unwrap_or_default(),
                ref_count: 0,
                active_handle: None,
            })
            .collect();
        Self {
            entries,
            global_exports: image.exports.clone(),
            next_handle: DL_HANDLE_BASE,
            last_error: None,
        }
    }

    pub fn from_parts(
        dsos: &[LoadedDso],
        elf_sonames: &[Option<String>],
        dso_exports: &[BTreeMap<String, u64>],
        global_exports: &BTreeMap<String, u64>,
    ) -> Self {
        let entries = dsos
            .iter()
            .enumerate()
            .map(|(i, d)| DlEntry {
                soname: d.soname.clone(),
                elf_soname: elf_sonames.get(i).and_then(Clone::clone),
                exports: dso_exports.get(i).cloned().unwrap_or_default(),
                ref_count: 0,
                active_handle: None,
            })
            .collect();
        Self {
            entries,
            global_exports: global_exports.clone(),
            next_handle: DL_HANDLE_BASE,
            last_error: None,
        }
    }

    fn fail<T>(&mut self, err: DlError) -> Result<T, DlError> {
        self.last_error = Some(err.to_string());
        Err(err)
    }

    pub fn dlopen(&mut self, name: &str, flags: u32) -> Result<u64, DlError> {
        if flags & !RTLD_SUPPORTED_FLAGS != 0 {
            return self.fail(DlError::InvalidFlags(flags));
        }
        if name.is_empty() {
            return self.fail(DlError::MissingLibrary(name.to_owned()));
        }
        let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.soname == name || e.elf_soname.as_deref() == Some(name))
        else {
            return self.fail(DlError::MissingLibrary(name.to_owned()));
        };
        if let Some(handle) = self.entries[idx].active_handle {
            let next_rc = self.entries[idx]
                .ref_count
                .checked_add(1)
                .ok_or(DlError::HandleExhausted)?;
            self.entries[idx].ref_count = next_rc;
            return Ok(handle);
        }
        let handle = self.next_handle;
        let next = self
            .next_handle
            .checked_add(1)
            .ok_or(DlError::HandleExhausted)?;
        self.next_handle = next;
        self.entries[idx].active_handle = Some(handle);
        self.entries[idx].ref_count = 1;
        Ok(handle)
    }

    pub fn dlsym(&mut self, handle: u64, symbol: &str) -> Result<u64, DlError> {
        if symbol.is_empty() {
            return self.fail(DlError::MissingSymbol {
                handle,
                name: symbol.to_owned(),
            });
        }
        if handle == RTLD_DEFAULT {
            return match self.global_exports.get(symbol).copied() {
                Some(addr) => Ok(addr),
                None => self.fail(DlError::MissingSymbol {
                    handle,
                    name: symbol.to_owned(),
                }),
            };
        }
        let Some(entry) = self
            .entries
            .iter()
            .find(|e| e.active_handle == Some(handle) && e.ref_count > 0)
        else {
            return self.fail(DlError::InvalidHandle(handle));
        };
        match entry.exports.get(symbol).copied() {
            Some(addr) => Ok(addr),
            None => self.fail(DlError::MissingSymbol {
                handle,
                name: symbol.to_owned(),
            }),
        }
    }

    pub fn dlclose(&mut self, handle: u64) -> Result<(), DlError> {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.active_handle == Some(handle) && e.ref_count > 0)
        else {
            return self.fail(DlError::InvalidHandle(handle));
        };
        entry.ref_count -= 1;
        if entry.ref_count == 0 {
            entry.active_handle = None;
        }
        Ok(())
    }

    pub fn dlerror(&mut self) -> Option<String> {
        self.last_error.take()
    }

    pub fn ref_count(&self, name: &str) -> Option<u32> {
        self.entries
            .iter()
            .find(|e| e.soname == name || e.elf_soname.as_deref() == Some(name))
            .map(|e| e.ref_count)
    }

    pub fn is_valid_handle(&self, handle: u64) -> bool {
        self.entries
            .iter()
            .any(|e| e.active_handle == Some(handle) && e.ref_count > 0)
    }

    pub fn loaded_names(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.soname.as_str()).collect()
    }
}

/// The validated, file-backed initializer, not a snapshot of live guest TLS.
#[derive(Debug)]
pub(crate) struct LinkedTlsTemplate {
    bytes: Box<[u8]>,
    pub mem_len: usize,
    pub tp_offset: u64,
    pub alignment: u64,
}

impl LinkedTlsTemplate {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug)]
pub struct LinkedImage {
    pub memory: GuestMemory,
    pub dsos: Vec<LoadedDso>,
    pub tp: Option<u64>,
    pub tls_offset: Option<u64>,
    pub(crate) tls_template: Option<LinkedTlsTemplate>,
    pub exports: BTreeMap<String, u64>,
    pub(crate) dso_exports: Vec<BTreeMap<String, u64>>,
    pub(crate) elf_sonames: Vec<Option<String>>,
}

impl LinkedImage {
    pub fn lookup_symbol(&self, name: &str) -> Option<u64> {
        self.exports.get(name).copied()
    }

    pub fn lookup_dso_symbol(&self, soname: &str, name: &str) -> Option<u64> {
        let idx = self.dsos.iter().position(|d| d.soname == soname)?;
        self.dso_exports.get(idx)?.get(name).copied()
    }

    pub fn load_order(&self) -> Vec<&str> {
        self.dsos.iter().map(|d| d.soname.as_str()).collect()
    }

    pub fn elf_soname(&self, idx: usize) -> Option<&str> {
        self.elf_sonames.get(idx).and_then(Option::as_deref)
    }

    pub fn dso_exports(&self, idx: usize) -> Option<&BTreeMap<String, u64>> {
        self.dso_exports.get(idx)
    }

    pub fn init_array_entries(&self) -> Vec<u64> {
        self.dsos
            .iter()
            .flat_map(|d| d.init_array.iter().copied())
            .collect()
    }

    pub fn thread_pointer(&self) -> Option<u64> {
        self.tp
    }

    pub fn into_memory(self) -> GuestMemory {
        self.memory
    }
}

#[inline]
fn u16_at(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes(b[p..p + 2].try_into().unwrap())
}

#[inline]
fn u32_at(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}

#[inline]
fn u64_at(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}

fn add(a: u64, b: u64) -> R<u64> {
    a.checked_add(b)
        .ok_or(DynlinkError::Memory(MemError::AddressOverflow))
}

fn host_usize(v: u64) -> R<usize> {
    usize::try_from(v).map_err(|_| DynlinkError::Limit("value exceeds host usize"))
}

fn align_up(v: u64, align: u64) -> R<u64> {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    add(v, mask).map(|x| x & !mask)
}

fn file_span(bytes: &[u8], off: u64, len: u64) -> R<&[u8]> {
    let end = add(off, len)?;
    bytes
        .get(host_usize(off)?..host_usize(end)?)
        .ok_or(DynlinkError::Format("file span out of bounds"))
}

/// Translate an unbiased virtual address span `[va, va + len)` via `PT_LOAD`
/// (`p_vaddr..p_vaddr+p_filesz` -> `p_offset`) rather than assuming `va == file_offset`.
fn va_to_file_offset(loads: &[LoadSegment], va: u64, len: u64) -> R<u64> {
    if len == 0 {
        for s in loads {
            if let Some(delta) = va.checked_sub(s.virtual_address)
                && s.flags & PF_R != 0
                && delta <= s.file_size
            {
                return add(s.file_offset, delta);
            }
        }
        return Err(DynlinkError::Format("empty VA outside readable PT_LOAD"));
    }
    for s in loads {
        if let Some(delta) = va.checked_sub(s.virtual_address)
            && s.flags & PF_R != 0
            && delta < s.file_size
            && len <= s.file_size - delta
        {
            return add(s.file_offset, delta);
        }
    }
    Err(DynlinkError::Format(
        "virtual address span outside file-backed readable PT_LOAD",
    ))
}

fn va_to_file_slice<'a>(bytes: &'a [u8], loads: &[LoadSegment], va: u64, len: u64) -> R<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    let off = va_to_file_offset(loads, va, len)?;
    file_span(bytes, off, len)
}

/// Maximum readable file-backed tail starting at `va` inside a single `PT_LOAD`.
fn va_file_tail<'a>(bytes: &'a [u8], loads: &[LoadSegment], va: u64) -> R<&'a [u8]> {
    for s in loads {
        if let Some(delta) = va.checked_sub(s.virtual_address)
            && s.flags & PF_R != 0
            && delta < s.file_size
        {
            let avail = s.file_size - delta;
            let off = add(s.file_offset, delta)?;
            return file_span(bytes, off, avail);
        }
    }
    Err(DynlinkError::Format(
        "virtual address outside file-backed readable PT_LOAD",
    ))
}

#[derive(Debug, Clone, Copy)]
struct RelroDesc {
    va: u64,
    memsz: u64,
}

#[derive(Debug, Clone, Copy)]
struct TlsDesc {
    offset: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
    vaddr_mod_align: u64,
}

#[derive(Debug, Clone)]
struct SymbolEntry {
    name: String,
    bind: u8,
    sym_type: u8,
    vis: u8,
    shndx: u16,
    value: u64,
}

#[derive(Debug, Clone, Copy)]
struct RelaEntry {
    offset: u64,
    r_type: u32,
    r_sym: usize,
    addend: i64,
}

struct ParsedDso<'a> {
    soname: String,
    elf_soname: Option<String>,
    bytes: &'a [u8],
    loads: Vec<LoadSegment>,
    bias: u64,
    needed: Vec<String>,
    symbols: Vec<SymbolEntry>,
    relas: Vec<RelaEntry>,
    android_rela_count: usize,
    verneeds: Vec<SymbolVersionNeed>,
    symbol_versions: Vec<u16>,
    relro: Option<RelroDesc>,
    tls: Option<TlsDesc>,
    init_array_va: Option<(u64, u64)>,
}

fn read_cstr(strtab: &[u8], offset: u64) -> R<String> {
    let off = host_usize(offset)?;
    let tail = strtab
        .get(off..)
        .ok_or(DynlinkError::Format("string table offset out of bounds"))?;
    let end = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(DynlinkError::Format("unterminated string table entry"))?;
    if end > MAX_SYM_NAME {
        return Err(DynlinkError::Limit("symbol/soname string too long"));
    }
    let s = std::str::from_utf8(&tail[..end])
        .map_err(|_| DynlinkError::Format("non-UTF-8 string table entry"))?;
    Ok(s.to_owned())
}

fn derive_sym_count(
    bytes: &[u8],
    loads: &[LoadSegment],
    hash_va: Option<u64>,
    gnu_hash_va: Option<u64>,
) -> R<usize> {
    let sysv_count = if let Some(va) = hash_va {
        if !va.is_multiple_of(4) {
            return Err(DynlinkError::Format("unaligned DT_HASH"));
        }
        let hdr = va_to_file_slice(bytes, loads, va, 8)?;
        let nbucket = u64::from(u32_at(hdr, 0));
        let nchain = u64::from(u32_at(hdr, 4));
        if nchain == 0 || nchain > MAX_SYMBOLS as u64 {
            return Err(DynlinkError::Limit("DT_HASH nchain out of range"));
        }
        let table_bytes = nbucket
            .checked_add(nchain)
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_mul(4))
            .ok_or(DynlinkError::Format("DT_HASH size overflow"))?;
        va_to_file_slice(bytes, loads, va, table_bytes)?;
        Some(nchain as usize)
    } else {
        None
    };

    let gnu_count = if let Some(va) = gnu_hash_va {
        if !va.is_multiple_of(4) {
            return Err(DynlinkError::Format("unaligned DT_GNU_HASH"));
        }
        let tail = va_file_tail(bytes, loads, va)?;
        if tail.len() < 16 {
            return Err(DynlinkError::Format("truncated DT_GNU_HASH header"));
        }
        let nbuckets = u32_at(tail, 0) as usize;
        let symoffset = u32_at(tail, 4) as usize;
        let bloom_size = u32_at(tail, 8) as usize;
        if bloom_size == 0 || bloom_size as u64 > MAX_BLOOM_WORDS {
            return Err(DynlinkError::Format("invalid DT_GNU_HASH bloom_size"));
        }
        if symoffset > MAX_SYMBOLS || nbuckets > MAX_SYMBOLS {
            return Err(DynlinkError::Limit("DT_GNU_HASH table exceeds symbol cap"));
        }
        let bloom_bytes = bloom_size
            .checked_mul(8)
            .ok_or(DynlinkError::Format("DT_GNU_HASH bloom overflow"))?;
        let buckets_off = 16usize
            .checked_add(bloom_bytes)
            .ok_or(DynlinkError::Format("DT_GNU_HASH offset overflow"))?;
        let buckets_bytes = nbuckets
            .checked_mul(4)
            .ok_or(DynlinkError::Format("DT_GNU_HASH buckets overflow"))?;
        let chains_off = buckets_off
            .checked_add(buckets_bytes)
            .ok_or(DynlinkError::Format("DT_GNU_HASH chains offset overflow"))?;
        if chains_off > tail.len() {
            return Err(DynlinkError::Format("truncated DT_GNU_HASH buckets"));
        }
        let mut max_sym = 0usize;
        for b in tail[buckets_off..chains_off].as_chunks::<4>().0 {
            let sym = u32::from_le_bytes(*b) as usize;
            if sym > max_sym {
                max_sym = sym;
            }
        }
        let total = if max_sym == 0 {
            symoffset
        } else {
            if max_sym < symoffset || max_sym >= MAX_SYMBOLS {
                return Err(DynlinkError::Format("invalid DT_GNU_HASH bucket symbol"));
            }
            let mut cur = max_sym;
            let mut idx = cur - symoffset;
            loop {
                let off = chains_off
                    .checked_add(idx * 4)
                    .ok_or(DynlinkError::Format("DT_GNU_HASH chain overflow"))?;
                let word = tail
                    .get(off..off + 4)
                    .ok_or(DynlinkError::Format("truncated DT_GNU_HASH chain"))?;
                let val = u32_at(word, 0);
                if cur + 1 > MAX_SYMBOLS {
                    return Err(DynlinkError::Limit("DT_GNU_HASH symbol count exceeds cap"));
                }
                if val & 1 != 0 {
                    break cur + 1;
                }
                cur += 1;
                idx += 1;
            }
        };
        if total == 0 {
            return Err(DynlinkError::Format("empty DT_GNU_HASH symbol table"));
        }
        Some(total)
    } else {
        None
    };

    match (sysv_count, gnu_count) {
        (Some(s), Some(g)) => {
            if g > s {
                return Err(DynlinkError::Format(
                    "DT_GNU_HASH symbol count exceeds DT_HASH nchain",
                ));
            }
            Ok(s)
        }
        (Some(s), None) => Ok(s),
        (None, Some(g)) => Ok(g),
        (None, None) => Err(DynlinkError::Format(
            "DT_SYMTAB requires DT_HASH or DT_GNU_HASH for bounds",
        )),
    }
}

fn read_sleb128(data: &[u8], pos: &mut usize) -> R<i64> {
    let mut result: i64 = 0;
    let mut shift: u32 = 0;
    loop {
        let &byte = data
            .get(*pos)
            .ok_or(DynlinkError::Format("truncated SLEB128 in DT_ANDROID_RELA"))?;
        *pos += 1;
        let payload = i64::from(byte & 0x7f);
        if shift == 63 {
            // 10th byte of a 64-bit SLEB128 must have continuation bit clear and
            // sign-extend cleanly to either 0x00 (non-negative) or 0x7f (negative).
            if byte != 0x00 && byte != 0x7f {
                return Err(DynlinkError::Format("SLEB128 overflows i64"));
            }
            if byte == 0x7f {
                result |= 1i64 << 63;
            }
            return Ok(result);
        }
        result |= payload << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= (-1i64) << shift;
            }
            return Ok(result);
        }
    }
}

/// Decode Android NDK `APS2` SLEB128-packed `DT_ANDROID_RELA` entries into `out`.
fn parse_android_rela_aps2(
    bytes: &[u8],
    loads: &[LoadSegment],
    va: u64,
    sz: u64,
    out: &mut Vec<RelaEntry>,
) -> R<usize> {
    if sz == 0 {
        return Ok(0);
    }
    if sz < 6 {
        return Err(DynlinkError::Format("truncated DT_ANDROID_RELA header"));
    }
    if sz > MAX_ANDROID_RELA_BYTES {
        return Err(DynlinkError::Limit(
            "DT_ANDROID_RELA exceeds MAX_ANDROID_RELA_BYTES",
        ));
    }
    let raw = va_to_file_slice(bytes, loads, va, sz)?;
    if &raw[..4] != APS2_MAGIC {
        return Err(DynlinkError::Format(
            "DT_ANDROID_RELA missing APS2 magic header",
        ));
    }
    let mut pos = 4usize;
    let num_relocs_i64 = read_sleb128(raw, &mut pos)?;
    if num_relocs_i64 < 0 {
        return Err(DynlinkError::Format(
            "negative relocation count in APS2 header",
        ));
    }
    let num_relocs = host_usize(num_relocs_i64 as u64)?;
    if out
        .len()
        .checked_add(num_relocs)
        .is_none_or(|n| n > MAX_RELAS)
    {
        return Err(DynlinkError::Limit(
            "APS2 relocation count exceeds MAX_RELAS",
        ));
    }
    let mut r_offset = read_sleb128(raw, &mut pos)?;
    let mut r_info: i64 = 0;
    let mut r_addend: i64 = 0;
    let mut emitted = 0usize;
    out.reserve(num_relocs);

    while emitted < num_relocs {
        let group_size_i64 = read_sleb128(raw, &mut pos)?;
        if group_size_i64 <= 0 {
            return Err(DynlinkError::Format("APS2 group_size must be positive"));
        }
        let group_size = host_usize(group_size_i64 as u64)?;
        if group_size > num_relocs - emitted {
            return Err(DynlinkError::Format(
                "APS2 group_size exceeds remaining relocation count",
            ));
        }
        let group_flags = read_sleb128(raw, &mut pos)?;
        if group_flags & !RELOCATION_GROUP_ALLOWED_FLAGS != 0 {
            return Err(DynlinkError::Format("unknown APS2 group flags"));
        }
        let grouped_by_info = group_flags & RELOCATION_GROUPED_BY_INFO_FLAG != 0;
        let grouped_by_offset_delta = group_flags & RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG != 0;
        let grouped_by_addend = group_flags & RELOCATION_GROUPED_BY_ADDEND_FLAG != 0;
        let group_has_addend = group_flags & RELOCATION_GROUP_HAS_ADDEND_FLAG != 0;

        let group_r_offset_delta = if grouped_by_offset_delta {
            read_sleb128(raw, &mut pos)?
        } else {
            0
        };
        if grouped_by_info {
            r_info = read_sleb128(raw, &mut pos)?;
        }
        if group_has_addend {
            if grouped_by_addend {
                let delta = read_sleb128(raw, &mut pos)?;
                r_addend = r_addend
                    .checked_add(delta)
                    .ok_or(DynlinkError::Format("APS2 grouped r_addend overflow"))?;
            }
        } else {
            r_addend = 0;
        }

        for _ in 0..group_size {
            let off_delta = if grouped_by_offset_delta {
                group_r_offset_delta
            } else {
                read_sleb128(raw, &mut pos)?
            };
            r_offset = r_offset
                .checked_add(off_delta)
                .ok_or(DynlinkError::Format("APS2 r_offset overflow"))?;
            if r_offset < 0 {
                return Err(DynlinkError::Format("APS2 negative r_offset"));
            }
            if !grouped_by_info {
                r_info = read_sleb128(raw, &mut pos)?;
            }
            if group_has_addend && !grouped_by_addend {
                let delta = read_sleb128(raw, &mut pos)?;
                r_addend = r_addend
                    .checked_add(delta)
                    .ok_or(DynlinkError::Format("APS2 r_addend overflow"))?;
            }
            let info_u64 = r_info as u64;
            out.push(RelaEntry {
                offset: r_offset as u64,
                r_type: (info_u64 & 0xffff_ffff) as u32,
                r_sym: (info_u64 >> 32) as usize,
                addend: r_addend,
            });
            emitted += 1;
        }
    }

    if pos != raw.len() {
        return Err(DynlinkError::Format(
            "trailing unconsumed bytes in DT_ANDROID_RELA",
        ));
    }
    Ok(num_relocs)
}

fn parse_verneed(
    bytes: &[u8],
    loads: &[LoadSegment],
    strtab: &[u8],
    va: u64,
    num: u64,
) -> R<Vec<SymbolVersionNeed>> {
    if num == 0 {
        return Ok(Vec::new());
    }
    if num > MAX_VERNEED_ENTRIES {
        return Err(DynlinkError::Limit("DT_VERNEEDNUM exceeds cap"));
    }
    if !va.is_multiple_of(4) {
        return Err(DynlinkError::Format("unaligned DT_VERNEED"));
    }
    let mut out = Vec::new();
    let mut seen_indices = BTreeSet::new();
    let mut cur_va = va;
    let mut total_aux = 0u64;
    for i in 0..num {
        let entry = va_to_file_slice(bytes, loads, cur_va, 16)?;
        let vn_version = u16_at(entry, 0);
        let vn_cnt = u16_at(entry, 2);
        let vn_file = u64::from(u32_at(entry, 4));
        let vn_aux = u64::from(u32_at(entry, 8));
        let vn_next = u64::from(u32_at(entry, 12));
        if vn_version != 1 {
            return Err(DynlinkError::Format("unsupported Elf64_Verneed version"));
        }
        let library = read_cstr(strtab, vn_file)?;
        if library.is_empty() {
            return Err(DynlinkError::Format("empty DT_VERNEED library name"));
        }
        if vn_cnt > 0 {
            if vn_aux == 0 {
                return Err(DynlinkError::Format("DT_VERNEED missing vna_aux offset"));
            }
            let mut aux_va = add(cur_va, vn_aux)?;
            for j in 0..vn_cnt {
                total_aux += 1;
                if total_aux > MAX_VERNAUX_ENTRIES {
                    return Err(DynlinkError::Limit("DT_VERNEED aux count exceeds cap"));
                }
                if !aux_va.is_multiple_of(4) {
                    return Err(DynlinkError::Format("unaligned Elf64_Vernaux"));
                }
                let aux = va_to_file_slice(bytes, loads, aux_va, 16)?;
                let vna_flags = u16_at(aux, 4);
                let vna_other = u16_at(aux, 6) & VERSYM_INDEX_MASK;
                let vna_name = u64::from(u32_at(aux, 8));
                let vna_next = u64::from(u32_at(aux, 12));
                if vna_other < 2 {
                    return Err(DynlinkError::Format("Elf64_Vernaux index must be >= 2"));
                }
                if !seen_indices.insert(vna_other) {
                    return Err(DynlinkError::Format("duplicate Elf64_Vernaux index"));
                }
                let version = read_cstr(strtab, vna_name)?;
                if version.is_empty() {
                    return Err(DynlinkError::Format("empty Elf64_Vernaux name"));
                }
                out.push(SymbolVersionNeed {
                    library: library.clone(),
                    version,
                    index: vna_other,
                    weak: vna_flags & VER_FLG_WEAK != 0,
                });
                if j + 1 < vn_cnt {
                    if vna_next == 0 {
                        return Err(DynlinkError::Format("truncated Elf64_Vernaux chain"));
                    }
                    aux_va = add(aux_va, vna_next)?;
                } else if vna_next != 0 {
                    return Err(DynlinkError::Format("unexpected trailing Elf64_Vernaux"));
                }
            }
        }
        if i + 1 < num {
            if vn_next == 0 {
                return Err(DynlinkError::Format("truncated Elf64_Verneed chain"));
            }
            cur_va = add(cur_va, vn_next)?;
        } else if vn_next != 0 {
            return Err(DynlinkError::Format("unexpected trailing Elf64_Verneed"));
        }
    }
    Ok(out)
}

fn parse_verdef(
    bytes: &[u8],
    loads: &[LoadSegment],
    strtab: &[u8],
    va: u64,
    num: u64,
) -> R<Vec<u16>> {
    if num == 0 {
        return Ok(Vec::new());
    }
    if num > MAX_VERNEED_ENTRIES {
        return Err(DynlinkError::Limit("DT_VERDEFNUM exceeds cap"));
    }
    if !va.is_multiple_of(4) {
        return Err(DynlinkError::Format("unaligned DT_VERDEF"));
    }
    let mut indices = Vec::new();
    let mut seen = BTreeSet::new();
    let mut cur_va = va;
    let mut total_aux = 0u64;
    for i in 0..num {
        let entry = va_to_file_slice(bytes, loads, cur_va, 20)?;
        let vd_version = u16_at(entry, 0);
        let vd_ndx = u16_at(entry, 4) & VERSYM_INDEX_MASK;
        let vd_cnt = u16_at(entry, 6);
        let vd_aux = u64::from(u32_at(entry, 12));
        let vd_next = u64::from(u32_at(entry, 16));
        if vd_version != 1 {
            return Err(DynlinkError::Format("unsupported Elf64_Verdef version"));
        }
        if vd_ndx == 0 || !seen.insert(vd_ndx) {
            return Err(DynlinkError::Format(
                "invalid or duplicate Elf64_Verdef index",
            ));
        }
        if vd_cnt > 0 {
            if vd_aux == 0 {
                return Err(DynlinkError::Format("DT_VERDEF missing vd_aux offset"));
            }
            let mut aux_va = add(cur_va, vd_aux)?;
            for j in 0..vd_cnt {
                total_aux += 1;
                if total_aux > MAX_VERNAUX_ENTRIES {
                    return Err(DynlinkError::Limit("DT_VERDEF aux count exceeds cap"));
                }
                if !aux_va.is_multiple_of(4) {
                    return Err(DynlinkError::Format("unaligned Elf64_Verdaux"));
                }
                let aux = va_to_file_slice(bytes, loads, aux_va, 8)?;
                let vda_name = u64::from(u32_at(aux, 0));
                let vda_next = u64::from(u32_at(aux, 4));
                let name = read_cstr(strtab, vda_name)?;
                if name.is_empty() {
                    return Err(DynlinkError::Format("empty Elf64_Verdaux name"));
                }
                if j + 1 < vd_cnt {
                    if vda_next == 0 {
                        return Err(DynlinkError::Format("truncated Elf64_Verdaux chain"));
                    }
                    aux_va = add(aux_va, vda_next)?;
                } else if vda_next != 0 {
                    return Err(DynlinkError::Format("unexpected trailing Elf64_Verdaux"));
                }
            }
        }
        indices.push(vd_ndx);
        if i + 1 < num {
            if vd_next == 0 {
                return Err(DynlinkError::Format("truncated Elf64_Verdef chain"));
            }
            cur_va = add(cur_va, vd_next)?;
        } else if vd_next != 0 {
            return Err(DynlinkError::Format("unexpected trailing Elf64_Verdef"));
        }
    }
    Ok(indices)
}

fn parse_versym(
    bytes: &[u8],
    loads: &[LoadSegment],
    va: u64,
    symbols: &[SymbolEntry],
    verneeds: &[SymbolVersionNeed],
) -> R<Vec<u16>> {
    if symbols.is_empty() {
        return Ok(Vec::new());
    }
    if !va.is_multiple_of(2) {
        return Err(DynlinkError::Format("unaligned DT_VERSYM"));
    }
    let table_len = (symbols.len() as u64)
        .checked_mul(2)
        .ok_or(DynlinkError::Format("DT_VERSYM size overflow"))?;
    let raw = va_to_file_slice(bytes, loads, va, table_len)?;
    let valid_needs: BTreeSet<u16> = verneeds.iter().map(|v| v.index).collect();
    let mut versions = Vec::with_capacity(symbols.len());
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let v = u16::from_le_bytes(*chunk);
        let ver_idx = v & VERSYM_INDEX_MASK;
        // Validate every undefined symbol's required version index against DT_VERNEED.
        // Defined symbols may carry version index >= 2 from a stripped/implicit version script.
        if idx > 0
            && symbols[idx].shndx == SHN_UNDEF
            && ver_idx >= 2
            && !valid_needs.contains(&ver_idx)
        {
            return Err(DynlinkError::Format(
                "DT_VERSYM undefined symbol references unknown DT_VERNEED index",
            ));
        }
        // Hidden bit on SHN_UNDEF is invalid per ELF gABI.
        if symbols[idx].shndx == SHN_UNDEF && v & VERSYM_HIDDEN_BIT != 0 {
            return Err(DynlinkError::Format(
                "DT_VERSYM hidden bit set on undefined symbol",
            ));
        }
        versions.push(v);
    }
    Ok(versions)
}

fn parse_relr_table(
    bytes: &[u8],
    loads: &[LoadSegment],
    va: u64,
    sz: u64,
    entsz: u64,
    out: &mut Vec<RelaEntry>,
) -> R<usize> {
    if sz == 0 {
        return Ok(0);
    }
    if entsz != 8 || !va.is_multiple_of(8) || !sz.is_multiple_of(8) {
        return Err(DynlinkError::Format(
            "invalid RELR table alignment/entry size",
        ));
    }
    let raw = va_to_file_slice(bytes, loads, va, sz)?;
    let before = out.len();
    let mut where_va: Option<u64> = None;
    let push_rel = |out: &mut Vec<RelaEntry>, target_va: u64| -> R<()> {
        if out.len() >= MAX_RELAS {
            return Err(DynlinkError::Limit("RELR count exceeds MAX_RELAS"));
        }
        let slot = va_to_file_slice(bytes, loads, target_va, 8)?;
        let addend = u64_at(slot, 0) as i64;
        out.push(RelaEntry {
            offset: target_va,
            r_type: R_AARCH64_RELATIVE,
            r_sym: 0,
            addend,
        });
        Ok(())
    };
    for chunk in raw.as_chunks::<8>().0 {
        let entry = u64_at(chunk, 0);
        if entry & 1 == 0 {
            push_rel(out, entry)?;
            where_va = Some(
                entry
                    .checked_add(8)
                    .ok_or(DynlinkError::Format("RELR address overflow"))?,
            );
        } else {
            let base = where_va.ok_or(DynlinkError::Format("RELR bitmap before address"))?;
            let mut bits = entry >> 1;
            let mut bit = 0u64;
            while bits != 0 {
                if bits & 1 != 0 {
                    let target = base
                        .checked_add(bit * 8)
                        .ok_or(DynlinkError::Format("RELR bitmap address overflow"))?;
                    push_rel(out, target)?;
                }
                bits >>= 1;
                bit += 1;
            }
            where_va = Some(
                base.checked_add(63 * 8)
                    .ok_or(DynlinkError::Format("RELR bitmap advance overflow"))?,
            );
        }
    }
    Ok(out.len() - before)
}

fn parse_rela_table(
    bytes: &[u8],
    loads: &[LoadSegment],
    va: u64,
    sz: u64,
    out: &mut Vec<RelaEntry>,
) -> R<()> {
    if sz == 0 {
        return Ok(());
    }
    if !va.is_multiple_of(8) || !sz.is_multiple_of(24) {
        return Err(DynlinkError::Format("unaligned RELA table"));
    }
    let count = sz / 24;
    if (out.len() as u64)
        .checked_add(count)
        .is_none_or(|n| n > MAX_RELAS as u64)
    {
        return Err(DynlinkError::Limit("RELA count exceeds MAX_RELAS"));
    }
    let raw = va_to_file_slice(bytes, loads, va, sz)?;
    for r in raw.as_chunks::<24>().0 {
        let offset = u64_at(r, 0);
        let info = u64_at(r, 8);
        let addend = u64_at(r, 16) as i64;
        let r_type = (info & 0xffff_ffff) as u32;
        let r_sym = (info >> 32) as usize;
        out.push(RelaEntry {
            offset,
            r_type,
            r_sym,
            addend,
        });
    }
    Ok(())
}

fn parse_dso<'a>(soname: &str, bytes: &'a [u8]) -> R<ParsedDso<'a>> {
    let image = inspect_elf64_aarch64(bytes)?;
    if image.kind != ElfKind::SharedObject {
        return Err(DynlinkError::Format("requires ET_DYN shared object"));
    }
    let loads = image.load_segments;
    // Reject overlapping 4 KiB pages across nonempty PT_LOADs in the same DSO.
    let mut prev_last_page: Option<u64> = None;
    for l in loads.iter().filter(|s| s.memory_size != 0) {
        if l.alignment > 1 && l.alignment > DSO_BIAS_ALIGN {
            return Err(DynlinkError::Limit("PT_LOAD alignment exceeds 64 KiB"));
        }
        let first_page = l.virtual_address / PAGE;
        let last_page = add(l.virtual_address, l.memory_size - 1)? / PAGE;
        if prev_last_page.is_some_and(|p| p >= first_page) {
            return Err(DynlinkError::OverlappingPages);
        }
        prev_last_page = Some(last_page);
    }

    let phoff = u64_at(bytes, 32);
    let phnum = u64::from(u16_at(bytes, 56));
    let phdrs = file_span(bytes, phoff, phnum * 56)?;

    let mut dyn_seg: Option<(u64, u64, u64)> = None;
    let mut relro: Option<RelroDesc> = None;
    let mut tls: Option<TlsDesc> = None;

    for p in phdrs.as_chunks::<56>().0 {
        let p_type = u32_at(p, 0);
        let p_flags = u32_at(p, 4);
        let p_offset = u64_at(p, 8);
        let p_vaddr = u64_at(p, 16);
        let p_filesz = u64_at(p, 32);
        let p_memsz = u64_at(p, 40);
        let p_align = u64_at(p, 48);

        match p_type {
            PT_NULL | PT_LOAD | PT_NOTE | PT_PHDR | PT_GNU_EH_FRAME | PT_GNU_PROPERTY => {}
            PT_GNU_STACK => {
                if p_flags & PF_X != 0 {
                    return Err(DynlinkError::Format("executable PT_GNU_STACK unsupported"));
                }
            }
            PT_INTERP => {
                return Err(DynlinkError::Format("PT_INTERP unsupported for DSO"));
            }
            PT_DYNAMIC => {
                if p_filesz == 0
                    || p_filesz != p_memsz
                    || !p_filesz.is_multiple_of(16)
                    || p_filesz > MAX_DYN_BYTES
                    || !p_vaddr.is_multiple_of(8)
                    || p_flags & PF_R == 0
                    || p_flags & !(PF_R | PF_W) != 0
                {
                    return Err(DynlinkError::Format("invalid PT_DYNAMIC header"));
                }
                if va_to_file_offset(&loads, p_vaddr, p_filesz)? != p_offset {
                    return Err(DynlinkError::Format(
                        "PT_DYNAMIC offset/vaddr mismatch with PT_LOAD",
                    ));
                }
                if dyn_seg.replace((p_vaddr, p_offset, p_filesz)).is_some() {
                    return Err(DynlinkError::Format("duplicate PT_DYNAMIC"));
                }
            }
            PT_GNU_RELRO => {
                if p_memsz == 0 || p_filesz > p_memsz {
                    return Err(DynlinkError::InvalidRelro("invalid RELRO sizes"));
                }
                add(p_vaddr, p_memsz)?;
                if relro
                    .replace(RelroDesc {
                        va: p_vaddr,
                        memsz: p_memsz,
                    })
                    .is_some()
                {
                    return Err(DynlinkError::InvalidRelro("duplicate PT_GNU_RELRO"));
                }
            }
            PT_TLS => {
                if p_memsz == 0
                    || p_filesz > p_memsz
                    || p_memsz > MAX_TLS_BYTES
                    || p_align > MAX_TLS_ALIGN
                    || (p_align > 0 && !p_align.is_power_of_two())
                {
                    return Err(DynlinkError::InvalidTls(
                        "invalid PT_TLS sizes or alignment",
                    ));
                }
                file_span(bytes, p_offset, p_filesz)?;
                let eff_align = p_align.max(1);
                let desc = TlsDesc {
                    offset: p_offset,
                    filesz: p_filesz,
                    memsz: p_memsz,
                    align: eff_align,
                    vaddr_mod_align: p_vaddr % eff_align,
                };
                if tls.replace(desc).is_some() {
                    return Err(DynlinkError::InvalidTls("duplicate PT_TLS"));
                }
            }
            _ => return Err(DynlinkError::Format("unsupported program header type")),
        }
    }

    // Validate PT_GNU_RELRO against PT_LOAD segments upfront so invalid partial
    // RELRO extents fail closed before mapping/relocating.
    if let Some(r) = relro {
        let r_end = add(r.va, r.memsz)?;
        let seg = loads
            .iter()
            .find(|s| {
                s.memory_size != 0
                    && r.va >= s.virtual_address
                    && r_end <= s.virtual_address.saturating_add(s.memory_size)
            })
            .ok_or(DynlinkError::InvalidRelro(
                "PT_GNU_RELRO not contained in a single PT_LOAD",
            ))?;
        if seg.flags != (PF_R | PF_W) {
            return Err(DynlinkError::InvalidRelro(
                "PT_GNU_RELRO must reside in an RW PT_LOAD",
            ));
        }
        let seg_start = seg.virtual_address;
        let seg_end = add(seg.virtual_address, seg.memory_size)?;
        let is_whole = r.va == seg_start && r_end == seg_end;
        if !is_whole {
            if r.va > seg_start && !r.va.is_multiple_of(PAGE) {
                return Err(DynlinkError::InvalidRelro(
                    "partial PT_GNU_RELRO start is not 4 KiB page-aligned",
                ));
            }
            if r_end < seg_end && !r_end.is_multiple_of(PAGE) {
                return Err(DynlinkError::InvalidRelro(
                    "partial PT_GNU_RELRO end is not 4 KiB page-aligned",
                ));
            }
        }
    }

    let (_, dyn_off, dyn_sz) = dyn_seg.ok_or(DynlinkError::Format("missing PT_DYNAMIC segment"))?;
    let dyn_slice = file_span(bytes, dyn_off, dyn_sz)?;

    let mut needed_offs = Vec::new();
    let mut tags: BTreeMap<u64, u64> = BTreeMap::new();
    let mut saw_null = false;

    for entry in dyn_slice.as_chunks::<16>().0 {
        let tag = u64_at(entry, 0);
        let val = u64_at(entry, 8);
        if saw_null {
            if tag != 0 || val != 0 {
                return Err(DynlinkError::Format("non-zero entry after DT_NULL"));
            }
            continue;
        }
        if tag == DT_NULL {
            if val != 0 {
                return Err(DynlinkError::Format("non-zero DT_NULL value"));
            }
            saw_null = true;
            continue;
        }
        match tag {
            DT_NEEDED => {
                needed_offs.push(val);
            }
            DT_PLTRELSZ | DT_PLTGOT | DT_HASH | DT_STRTAB | DT_SYMTAB | DT_RELA | DT_RELASZ
            | DT_RELAENT | DT_STRSZ | DT_SYMENT | DT_INIT | DT_FINI | DT_SONAME | DT_SYMBOLIC
            | DT_PLTREL | DT_JMPREL | DT_BIND_NOW | DT_INIT_ARRAY | DT_FINI_ARRAY
            | DT_INIT_ARRAYSZ | DT_FINI_ARRAYSZ | DT_FLAGS | DT_RELR | DT_RELRSZ | DT_RELRENT
            | DT_ANDROID_RELA | DT_ANDROID_RELASZ | DT_ANDROID_RELR | DT_ANDROID_RELRSZ
            | DT_ANDROID_RELRENT | DT_GNU_HASH | DT_VERSYM | DT_RELACOUNT | DT_FLAGS_1
            | DT_VERDEF | DT_VERDEFNUM | DT_VERNEED | DT_VERNEEDNUM | DT_AARCH64_BTI_PLT => {
                if tags.insert(tag, val).is_some() {
                    return Err(DynlinkError::Format("duplicate dynamic tag"));
                }
            }
            DT_REL | DT_RELSZ | DT_RELENT | DT_TEXTREL | DT_ANDROID_REL => {
                return Err(DynlinkError::UnsupportedTag(tag));
            }
            other => return Err(DynlinkError::UnsupportedTag(other)),
        }
    }
    if !saw_null {
        return Err(DynlinkError::Format("missing DT_NULL terminator"));
    }
    if tags.get(&DT_FLAGS).is_some_and(|f| f & DF_TEXTREL != 0) {
        return Err(DynlinkError::Format("DF_TEXTREL unsupported"));
    }

    // String table
    let strtab = if let Some(&str_va) = tags.get(&DT_STRTAB) {
        let strsz = *tags
            .get(&DT_STRSZ)
            .ok_or(DynlinkError::Format("DT_STRTAB without DT_STRSZ"))?;
        if strsz == 0 || strsz > MAX_STRTAB_BYTES {
            return Err(DynlinkError::Limit("invalid DT_STRSZ"));
        }
        va_to_file_slice(bytes, &loads, str_va, strsz)?
    } else {
        if tags.contains_key(&DT_STRSZ) || !needed_offs.is_empty() || tags.contains_key(&DT_SONAME)
        {
            return Err(DynlinkError::Format("missing DT_STRTAB"));
        }
        &[]
    };

    let elf_soname = if let Some(&soname_off) = tags.get(&DT_SONAME) {
        Some(read_cstr(strtab, soname_off)?)
    } else {
        None
    };

    let mut needed = Vec::with_capacity(needed_offs.len());
    for off in needed_offs {
        needed.push(read_cstr(strtab, off)?);
    }

    // Symbol table
    let symbols = if let Some(&symtab_va) = tags.get(&DT_SYMTAB) {
        let syment = *tags
            .get(&DT_SYMENT)
            .ok_or(DynlinkError::Format("DT_SYMTAB without DT_SYMENT"))?;
        if syment != 24 {
            return Err(DynlinkError::Format("DT_SYMENT must equal 24"));
        }
        if !symtab_va.is_multiple_of(8) {
            return Err(DynlinkError::Format("unaligned DT_SYMTAB"));
        }
        let sym_count = derive_sym_count(
            bytes,
            &loads,
            tags.get(&DT_HASH).copied(),
            tags.get(&DT_GNU_HASH).copied(),
        )?;
        let raw_syms = va_to_file_slice(bytes, &loads, symtab_va, sym_count as u64 * 24)?;
        let mut syms = Vec::with_capacity(sym_count);
        for s in raw_syms.as_chunks::<24>().0 {
            let st_name = u64::from(u32_at(s, 0));
            let st_info = s[4];
            let st_other = s[5];
            let st_shndx = u16_at(s, 6);
            let st_value = u64_at(s, 8);
            let name = if st_name == 0 {
                String::new()
            } else {
                read_cstr(strtab, st_name)?
            };
            syms.push(SymbolEntry {
                name,
                bind: st_info >> 4,
                sym_type: st_info & 0xf,
                vis: st_other & 3,
                shndx: st_shndx,
                value: st_value,
            });
        }
        syms
    } else {
        Vec::new()
    };

    // Symbol versioning (DT_VERDEF / DT_VERDEFNUM / DT_VERNEED / DT_VERNEEDNUM / DT_VERSYM)
    let _verdef_indices = match (tags.get(&DT_VERDEF), tags.get(&DT_VERDEFNUM)) {
        (Some(&vd_va), Some(&vd_num)) => parse_verdef(bytes, &loads, strtab, vd_va, vd_num)?,
        (None, None) => Vec::new(),
        _ => {
            return Err(DynlinkError::Format(
                "DT_VERDEF and DT_VERDEFNUM must appear together",
            ));
        }
    };
    let verneeds = match (tags.get(&DT_VERNEED), tags.get(&DT_VERNEEDNUM)) {
        (Some(&vn_va), Some(&vn_num)) => parse_verneed(bytes, &loads, strtab, vn_va, vn_num)?,
        (None, None) => Vec::new(),
        _ => {
            return Err(DynlinkError::Format(
                "DT_VERNEED and DT_VERNEEDNUM must appear together",
            ));
        }
    };
    let symbol_versions = if let Some(&vs_va) = tags.get(&DT_VERSYM) {
        parse_versym(bytes, &loads, vs_va, &symbols, &verneeds)?
    } else {
        Vec::new()
    };

    // Relocations (DT_RELA + DT_ANDROID_RELA + DT_JMPREL)
    let mut relas = Vec::new();
    if let Some(&rela_va) = tags.get(&DT_RELA) {
        let relasz = *tags
            .get(&DT_RELASZ)
            .ok_or(DynlinkError::Format("DT_RELA without DT_RELASZ"))?;
        let relaent = *tags
            .get(&DT_RELAENT)
            .ok_or(DynlinkError::Format("DT_RELA without DT_RELAENT"))?;
        if relaent != 24 {
            return Err(DynlinkError::Format("DT_RELAENT must equal 24"));
        }
        if let Some(&relacount) = tags.get(&DT_RELACOUNT)
            && relacount > relasz / 24
        {
            return Err(DynlinkError::Format("DT_RELACOUNT exceeds RELA count"));
        }
        parse_rela_table(bytes, &loads, rela_va, relasz, &mut relas)?;
    } else if tags.contains_key(&DT_RELASZ) {
        return Err(DynlinkError::Format("DT_RELASZ without DT_RELA"));
    }

    let android_rela_count = match (tags.get(&DT_ANDROID_RELA), tags.get(&DT_ANDROID_RELASZ)) {
        (Some(&ar_va), Some(&ar_sz)) => {
            parse_android_rela_aps2(bytes, &loads, ar_va, ar_sz, &mut relas)?
        }
        (None, None) => 0,
        _ => {
            return Err(DynlinkError::Format(
                "DT_ANDROID_RELA and DT_ANDROID_RELASZ must appear together",
            ));
        }
    };

    match (tags.get(&DT_RELR), tags.get(&DT_RELRSZ)) {
        (Some(&va), Some(&sz)) => {
            let entsz = tags.get(&DT_RELRENT).copied().unwrap_or(8);
            parse_relr_table(bytes, &loads, va, sz, entsz, &mut relas)?;
        }
        (None, None) => {}
        _ => {
            return Err(DynlinkError::Format(
                "DT_RELR and DT_RELRSZ must appear together",
            ));
        }
    }
    match (tags.get(&DT_ANDROID_RELR), tags.get(&DT_ANDROID_RELRSZ)) {
        (Some(&va), Some(&sz)) => {
            let entsz = tags.get(&DT_ANDROID_RELRENT).copied().unwrap_or(8);
            parse_relr_table(bytes, &loads, va, sz, entsz, &mut relas)?;
        }
        (None, None) => {}
        _ => {
            return Err(DynlinkError::Format(
                "DT_ANDROID_RELR and DT_ANDROID_RELRSZ must appear together",
            ));
        }
    }

    if let Some(&jmprel_va) = tags.get(&DT_JMPREL) {
        let pltrelsz = *tags
            .get(&DT_PLTRELSZ)
            .ok_or(DynlinkError::Format("DT_JMPREL without DT_PLTRELSZ"))?;
        let pltrel = *tags
            .get(&DT_PLTREL)
            .ok_or(DynlinkError::Format("DT_JMPREL without DT_PLTREL"))?;
        if pltrel != DT_RELA {
            return Err(DynlinkError::Format("DT_PLTREL must be DT_RELA (7)"));
        }
        parse_rela_table(bytes, &loads, jmprel_va, pltrelsz, &mut relas)?;
    }

    let init_array_va = match (tags.get(&DT_INIT_ARRAY), tags.get(&DT_INIT_ARRAYSZ)) {
        (Some(&va), Some(&sz)) => {
            if !va.is_multiple_of(8) || !sz.is_multiple_of(8) || sz > MAX_INIT_ARRAY_BYTES {
                return Err(DynlinkError::Format(
                    "invalid DT_INIT_ARRAY/DT_INIT_ARRAYSZ",
                ));
            }
            Some((va, sz))
        }
        (None, None) => None,
        _ => {
            return Err(DynlinkError::Format(
                "DT_INIT_ARRAY and DT_INIT_ARRAYSZ must appear together",
            ));
        }
    };

    Ok(ParsedDso {
        soname: soname.to_owned(),
        elf_soname,
        bytes,
        loads,
        bias: 0,
        needed,
        symbols,
        relas,
        android_rela_count,
        verneeds,
        symbol_versions,
        relro,
        tls,
        init_array_va,
    })
}

fn is_exported_def(sym: &SymbolEntry) -> bool {
    sym.shndx != SHN_UNDEF
        && sym.shndx != SHN_COMMON
        && !sym.name.is_empty()
        && matches!(sym.bind, STB_GLOBAL | STB_WEAK)
        && matches!(sym.vis, STV_DEFAULT | STV_PROTECTED)
}

fn def_address(bias: u64, sym: &SymbolEntry) -> R<u64> {
    if sym.sym_type == STT_GNU_IFUNC {
        return Err(DynlinkError::Format("STT_GNU_IFUNC unsupported"));
    }
    if sym.shndx == SHN_ABS {
        Ok(sym.value)
    } else {
        add(bias, sym.value)
    }
}

fn resolve_symbol(
    dsos: &[ParsedDso<'_>],
    imports: &BTreeMap<String, u64>,
    ref_dso_idx: usize,
    sym_idx: usize,
) -> R<u64> {
    let ref_dso = &dsos[ref_dso_idx];
    let sym = ref_dso
        .symbols
        .get(sym_idx)
        .ok_or(DynlinkError::Format("relocation symbol index out of range"))?;

    if sym.bind == STB_LOCAL {
        if sym.shndx == SHN_UNDEF {
            return Err(DynlinkError::UnresolvedSymbol {
                soname: ref_dso.soname.clone(),
                name: sym.name.clone(),
            });
        }
        return def_address(ref_dso.bias, sym);
    }

    if sym.name.is_empty() {
        return Err(DynlinkError::Format("non-local symbol with empty name"));
    }

    // 1. Prefer STB_GLOBAL definitions across loaded DSOs in order.
    for d in dsos {
        for cand in &d.symbols {
            if cand.bind == STB_GLOBAL && is_exported_def(cand) && cand.name == sym.name {
                return def_address(d.bias, cand);
            }
        }
    }

    // 2. Host-provided Bionic / bridge trap imports.
    if let Some(&addr) = imports.get(&sym.name) {
        return Ok(addr);
    }

    // 3. Fallback to STB_WEAK definitions across loaded DSOs.
    for d in dsos {
        for cand in &d.symbols {
            if cand.bind == STB_WEAK && is_exported_def(cand) && cand.name == sym.name {
                return def_address(d.bias, cand);
            }
        }
    }

    // 4. Undefined weak symbols resolve to 0.
    if sym.bind == STB_WEAK && sym.shndx == SHN_UNDEF {
        return Ok(0);
    }

    Err(DynlinkError::UnresolvedSymbol {
        soname: ref_dso.soname.clone(),
        name: sym.name.clone(),
    })
}

fn resolve_tls_tprel(
    dsos: &[ParsedDso<'_>],
    tls_info: Option<(usize, u64)>,
    ref_dso_idx: usize,
    sym_idx: usize,
    addend: i64,
) -> R<u64> {
    let Some((tls_dso_idx, tp_off)) = tls_info else {
        return Err(DynlinkError::InvalidTls("TLS relocation without PT_TLS"));
    };
    if sym_idx == 0 {
        if tls_dso_idx != ref_dso_idx {
            return Err(DynlinkError::InvalidTls(
                "anonymous TLS relocation in DSO without PT_TLS",
            ));
        }
        return tp_off
            .checked_add_signed(addend)
            .ok_or(DynlinkError::Memory(MemError::AddressOverflow));
    }

    let ref_dso = &dsos[ref_dso_idx];
    let sym = ref_dso
        .symbols
        .get(sym_idx)
        .ok_or(DynlinkError::Format("relocation symbol index out of range"))?;

    if sym.bind == STB_LOCAL {
        if sym.shndx == SHN_UNDEF {
            return Err(DynlinkError::UnresolvedSymbol {
                soname: ref_dso.soname.clone(),
                name: sym.name.clone(),
            });
        }
        if sym.sym_type != STT_TLS {
            return Err(DynlinkError::InvalidTls(
                "TLS relocation against non-STT_TLS local symbol",
            ));
        }
        if tls_dso_idx != ref_dso_idx {
            return Err(DynlinkError::InvalidTls(
                "local TLS symbol in DSO without PT_TLS",
            ));
        }
        let base_off = add(tp_off, sym.value)?;
        return base_off
            .checked_add_signed(addend)
            .ok_or(DynlinkError::Memory(MemError::AddressOverflow));
    }

    if sym.name.is_empty() {
        return Err(DynlinkError::Format("non-local symbol with empty name"));
    }

    for bind_pass in [STB_GLOBAL, STB_WEAK] {
        for (cand_idx, d) in dsos.iter().enumerate() {
            for cand in &d.symbols {
                if cand.bind == bind_pass && is_exported_def(cand) && cand.name == sym.name {
                    if cand.sym_type != STT_TLS {
                        return Err(DynlinkError::InvalidTls(
                            "TLS relocation against non-STT_TLS symbol",
                        ));
                    }
                    if tls_dso_idx != cand_idx {
                        return Err(DynlinkError::InvalidTls(
                            "defined TLS symbol in DSO without PT_TLS",
                        ));
                    }
                    let base_off = add(tp_off, cand.value)?;
                    return base_off
                        .checked_add_signed(addend)
                        .ok_or(DynlinkError::Memory(MemError::AddressOverflow));
                }
            }
        }
    }

    Err(DynlinkError::UnresolvedSymbol {
        soname: ref_dso.soname.clone(),
        name: sym.name.clone(),
    })
}

/// Deterministic Kahn topological sort over `DT_NEEDED` edges.
/// Dependencies appear before dependents; ties preserve caller input order.
fn topo_order_dsos<'a>(
    parsed: Vec<ParsedDso<'a>>,
    strict_needed: bool,
    allowed_virtual: &[&str],
) -> R<Vec<ParsedDso<'a>>> {
    let n = parsed.len();
    let mut name_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (i, p) in parsed.iter().enumerate() {
        name_to_idx.entry(p.soname.clone()).or_insert(i);
    }
    for (i, p) in parsed.iter().enumerate() {
        if let Some(ref es) = p.elf_soname {
            name_to_idx.entry(es.clone()).or_insert(i);
        }
    }

    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut seen_edges = BTreeSet::new();

    for (i, p) in parsed.iter().enumerate() {
        for req in &p.needed {
            if let Some(&dep_idx) = name_to_idx.get(req) {
                if dep_idx == i {
                    return Err(DynlinkError::CyclicDependency(p.soname.clone()));
                }
                if seen_edges.insert((dep_idx, i)) {
                    dependents[dep_idx].push(i);
                    indegree[i] += 1;
                }
            } else if strict_needed && !allowed_virtual.contains(&req.as_str()) {
                return Err(DynlinkError::MissingNeeded {
                    soname: p.soname.clone(),
                    needed: req.clone(),
                });
            }
        }
    }

    let mut ready: BTreeSet<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();
    let mut order = Vec::with_capacity(n);
    while let Some(u) = ready.pop_first() {
        order.push(u);
        for &v in &dependents[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                ready.insert(v);
            }
        }
    }

    if order.len() != n {
        let cyc = (0..n)
            .find(|&i| indegree[i] > 0)
            .map(|i| parsed[i].soname.clone())
            .unwrap_or_default();
        return Err(DynlinkError::CyclicDependency(cyc));
    }

    let mut slots: Vec<Option<ParsedDso<'a>>> = parsed.into_iter().map(Some).collect();
    Ok(order
        .into_iter()
        .map(|i| slots[i].take().expect("unique topo index"))
        .collect())
}

/// Pure read-only DSO parser/relocation/version auditor. Decodes `DT_ANDROID_RELA`
/// (`APS2`), `DT_VERSYM`/`DT_VERNEED`, and classifies undefined symbols against `imports`
/// without mapping into `GuestMemory` or executing guest code.
pub fn audit_dso(soname: &str, bytes: &[u8], imports: &BTreeMap<String, u64>) -> R<DsoAudit> {
    if soname.is_empty() {
        return Err(DynlinkError::Format("empty DSO soname"));
    }
    let p = parse_dso(soname, bytes)?;
    let _ = &p.symbol_versions;
    let mut resolved_imports = Vec::new();
    let mut unresolved_imports = Vec::new();
    for sym in &p.symbols {
        if sym.shndx == SHN_UNDEF && !sym.name.is_empty() {
            if imports.contains_key(&sym.name) {
                resolved_imports.push(sym.name.clone());
            } else {
                unresolved_imports.push(sym.name.clone());
            }
        }
    }
    Ok(DsoAudit {
        soname: p.soname,
        elf_soname: p.elf_soname,
        needed: p.needed,
        symbol_count: p.symbols.len(),
        rela_count: p.relas.len(),
        android_rela_count: p.android_rela_count,
        verneeds: p.verneeds,
        resolved_imports,
        unresolved_imports,
    })
}

pub fn link_dsos(dsos: &[(&str, &[u8])], imports: &BTreeMap<String, u64>) -> R<LinkedImage> {
    link_dsos_inner(DEFAULT_BASE, dsos, imports, false, &[])
}

pub fn link_dsos_at(
    base: u64,
    dsos: &[(&str, &[u8])],
    imports: &BTreeMap<String, u64>,
) -> R<LinkedImage> {
    link_dsos_inner(base, dsos, imports, false, &[])
}

/// Link DSOs in `DT_NEEDED` topological order and fail closed on any missing
/// dependency not present in `dsos` or `virtual_libs`.
pub fn link_dsos_strict(
    dsos: &[(&str, &[u8])],
    imports: &BTreeMap<String, u64>,
    virtual_libs: &[&str],
) -> R<LinkedImage> {
    link_dsos_inner(DEFAULT_BASE, dsos, imports, true, virtual_libs)
}

pub fn link_dsos_strict_at(
    base: u64,
    dsos: &[(&str, &[u8])],
    imports: &BTreeMap<String, u64>,
    virtual_libs: &[&str],
) -> R<LinkedImage> {
    link_dsos_inner(base, dsos, imports, true, virtual_libs)
}

fn link_dsos_inner(
    base: u64,
    dsos: &[(&str, &[u8])],
    imports: &BTreeMap<String, u64>,
    strict_needed: bool,
    allowed_virtual: &[&str],
) -> R<LinkedImage> {
    if dsos.is_empty() {
        return Err(DynlinkError::EmptyInput);
    }
    if dsos.len() > MAX_DSOS {
        return Err(DynlinkError::TooManyDsos);
    }
    if base == 0 || !base.is_multiple_of(DSO_BIAS_ALIGN) {
        return Err(DynlinkError::InvalidBias(base));
    }

    let mut seen_names = BTreeSet::new();
    let mut parsed = Vec::with_capacity(dsos.len());
    let mut total_relas: usize = 0;

    for &(soname, bytes) in dsos {
        if soname.is_empty() {
            return Err(DynlinkError::Format("empty DSO soname"));
        }
        if !seen_names.insert(soname) {
            return Err(DynlinkError::DuplicateSoname(soname.to_owned()));
        }
        let p = parse_dso(soname, bytes)?;
        total_relas = total_relas
            .checked_add(p.relas.len())
            .filter(|&n| n <= MAX_RELAS)
            .ok_or(DynlinkError::Limit("total RELA count exceeds MAX_RELAS"))?;
        parsed.push(p);
    }

    let mut parsed = topo_order_dsos(parsed, strict_needed, allowed_virtual)?;

    // Assign distinct 64 KiB-aligned load biases with non-overlapping page extents
    // and preflight total region & byte budgets.
    let mut cursor = base;
    let mut total_bytes: u64 = 0;
    let mut total_regions: usize = 0;

    for p in &mut parsed {
        let min_va = p
            .loads
            .iter()
            .filter(|s| s.memory_size != 0)
            .map(|s| s.virtual_address)
            .min()
            .ok_or(DynlinkError::Format("DSO has no nonempty PT_LOAD"))?;
        let min_page = min_va & !(PAGE - 1);
        let bias = if cursor >= min_page {
            align_up(cursor - min_page, DSO_BIAS_ALIGN)?
        } else {
            DSO_BIAS_ALIGN
        };
        if bias == 0 {
            return Err(DynlinkError::InvalidBias(bias));
        }
        let mut max_end = 0u64;
        for l in p.loads.iter().filter(|s| s.memory_size != 0) {
            let start = add(bias, l.virtual_address)?;
            let end = add(start, l.memory_size)?;
            if end > max_end {
                max_end = end;
            }
            total_bytes = add(total_bytes, l.memory_size)?;
            total_regions += 1;
            if p.relro.is_some() && l.flags == (PF_R | PF_W) {
                // Splitting RELRO can turn 1 RW region into up to 3 regions.
                total_regions += 2;
            }
        }
        if total_bytes > MAX_MAPPED_BYTES as u64 {
            return Err(DynlinkError::Memory(MemError::MemoryLimit));
        }
        if total_regions > MAX_REGIONS {
            return Err(DynlinkError::Memory(MemError::RegionLimit));
        }
        p.bias = bias;
        cursor = align_up(add(max_end, PAGE)?, DSO_BIAS_ALIGN)?;
    }

    // Map all PT_LOAD segments into GuestMemory (initially writable for RW segments
    // so relocations can be applied before PT_GNU_RELRO sealing).
    let mut memory = GuestMemory::new();
    for p in &parsed {
        for l in p.loads.iter().filter(|s| s.memory_size != 0) {
            let va = add(p.bias, l.virtual_address)?;
            let perms = Perms::from_flags(
                l.flags & PF_R != 0,
                l.flags & PF_W != 0,
                l.flags & PF_X != 0,
            )?;
            let data = file_span(p.bytes, l.file_offset, l.file_size)?;
            memory.map(va, host_usize(l.memory_size)?, perms, data)?;
        }
    }

    // Map Variant I TLS block if declared (at most one PT_TLS across the linked set
    // for local-exec / static TLS TPIDR_EL0) before applying relocations so static
    // TLS offsets are available to R_AARCH64_TLS_TPREL64 / R_AARCH64_TLSDESC.
    let mut tls_owner = None;
    for (idx, p) in parsed.iter().enumerate() {
        if let Some(t) = p.tls
            && tls_owner.replace((idx, p.bytes, t)).is_some()
        {
            return Err(DynlinkError::InvalidTls(
                "multiple DSOs with PT_TLS unsupported",
            ));
        }
    }

    let (tp, tls_offset, tls_template, tls_info) = if let Some((tls_dso_idx, bytes, t)) = tls_owner
    {
        if t.vaddr_mod_align != 0 {
            return Err(DynlinkError::InvalidTls(
                "PT_TLS p_vaddr not aligned to p_align",
            ));
        }
        let tp_off = align_up(TCB_BYTES, t.align)?;
        let block_len = add(tp_off, t.memsz)?;
        let tp_addr = cursor;
        let total_len = host_usize(block_len)?;
        let mut init_buf = vec![0u8; total_len];
        let tpl = file_span(bytes, t.offset, t.filesz)?;
        let start = host_usize(tp_off)?;
        init_buf[start..start + tpl.len()].copy_from_slice(tpl);
        memory.map(tp_addr, total_len, Perms::READ_WRITE, &init_buf)?;
        cursor = align_up(add(tp_addr, block_len)?, PAGE)?;
        (
            Some(tp_addr),
            Some(tp_off),
            Some(LinkedTlsTemplate {
                bytes: tpl.into(),
                mem_len: total_len - start,
                tp_offset: tp_off,
                alignment: t.align,
            }),
            Some((tls_dso_idx, tp_off)),
        )
    } else {
        (None, None, None, None)
    };

    let needs_tlsdesc_stub = parsed
        .iter()
        .any(|p| p.relas.iter().any(|r| r.r_type == R_AARCH64_TLSDESC));
    let tlsdesc_stub_va = if needs_tlsdesc_stub {
        let stub_va = cursor;
        let mut stub = [0u8; 8];
        // AAELF64 static TLSDESC resolver preserving all registers except X0:
        //   ldr x0, [x0, #8]  (0xf940_0400)
        //   ret               (0xd65f_03c0)
        stub[0..4].copy_from_slice(&0xf940_0400u32.to_le_bytes());
        stub[4..8].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        memory.map(stub_va, PAGE as usize, Perms::EXECUTE, &stub)?;
        cursor = add(stub_va, PAGE)?;
        Some(stub_va)
    } else {
        None
    };

    // Apply relocations across all DSOs; queue R_AARCH64_IRELATIVE resolvers
    // until all non-IFUNC GOT/TLS slots are patched.
    let mut irelative_jobs: Vec<(u64, u64)> = Vec::new();
    for dso_idx in 0..parsed.len() {
        let bias = parsed[dso_idx].bias;
        let rela_count = parsed[dso_idx].relas.len();
        for r_idx in 0..rela_count {
            let r = parsed[dso_idx].relas[r_idx];
            let target_va = add(bias, r.offset)?;
            let slot_bytes: u64 = if r.r_type == R_AARCH64_TLSDESC { 16 } else { 8 };
            // Must land inside a writable, non-executable PT_LOAD of this DSO.
            let in_rw = parsed[dso_idx].loads.iter().any(|s| {
                s.flags & PF_W != 0
                    && s.flags & PF_X == 0
                    && r.offset >= s.virtual_address
                    && s.memory_size.saturating_sub(r.offset - s.virtual_address) >= slot_bytes
            });
            if !in_rw {
                return Err(DynlinkError::Format(
                    "relocation target outside writable non-executable PT_LOAD",
                ));
            }
            if r.r_type == R_AARCH64_TLSDESC {
                let stub_va = tlsdesc_stub_va.expect("TLSDESC stub mapped when present");
                let tprel = resolve_tls_tprel(&parsed, tls_info, dso_idx, r.r_sym, r.addend)?;
                memory.write_u64(target_va, stub_va)?;
                memory.write_u64(add(target_va, 8)?, tprel)?;
                continue;
            }
            if r.r_type == R_AARCH64_IRELATIVE {
                if r.r_sym != 0 {
                    return Err(DynlinkError::Format(
                        "R_AARCH64_IRELATIVE with nonzero symbol index",
                    ));
                }
                let resolver_va = bias
                    .checked_add_signed(r.addend)
                    .ok_or(DynlinkError::Memory(MemError::AddressOverflow))?;
                if resolver_va & 3 != 0 {
                    return Err(DynlinkError::Format(
                        "unaligned R_AARCH64_IRELATIVE resolver address",
                    ));
                }
                irelative_jobs.push((target_va, resolver_va));
                continue;
            }
            let val = match r.r_type {
                R_AARCH64_RELATIVE => {
                    if r.r_sym != 0 {
                        return Err(DynlinkError::Format(
                            "R_AARCH64_RELATIVE with nonzero symbol index",
                        ));
                    }
                    bias.checked_add_signed(r.addend)
                        .ok_or(DynlinkError::Memory(MemError::AddressOverflow))?
                }
                R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => {
                    let sym_addr = resolve_symbol(&parsed, imports, dso_idx, r.r_sym)?;
                    sym_addr
                        .checked_add_signed(r.addend)
                        .ok_or(DynlinkError::Memory(MemError::AddressOverflow))?
                }
                R_AARCH64_TLS_TPREL64 => {
                    resolve_tls_tprel(&parsed, tls_info, dso_idx, r.r_sym, r.addend)?
                }
                other => {
                    return Err(DynlinkError::UnsupportedRelocation {
                        soname: parsed[dso_idx].soname.clone(),
                        r_type: other,
                    });
                }
            };
            memory.write_u64(target_va, val)?;
        }
    }

    if !irelative_jobs.is_empty() {
        let scratch_va = cursor;
        let scratch_len = (4 * PAGE) as usize;
        let mut arg_page = [0u8; 24];
        // Android Bionic sys/ifunc.h __ifunc_arg_t { _size=24, _hwcap, _hwcap2=0 }
        arg_page[0..8].copy_from_slice(&24u64.to_le_bytes());
        arg_page[8..16].copy_from_slice(&IFUNC_HWCAP_BASELINE.to_le_bytes());
        memory.map(scratch_va, scratch_len, Perms::READ_WRITE, &arg_page)?;
        let sp_reg = Reg::new(31, Reg31Role::StackPointer).expect("valid SP");
        let x0_reg = Reg::new(0, Reg31Role::Zero).expect("valid X0");
        let x1_reg = Reg::new(1, Reg31Role::Zero).expect("valid X1");
        let x30_reg = Reg::new(30, Reg31Role::Zero).expect("valid X30");
        let stack_top = add(scratch_va, scratch_len as u64 - 64)?;
        let mut dbt = DbtEngine::new();
        for (target_va, resolver_va) in irelative_jobs {
            let mut cpu = CpuState::default();
            cpu.set_pc(resolver_va)
                .map_err(|_| DynlinkError::Format("invalid R_AARCH64_IRELATIVE PC"))?;
            cpu.set_thread_pointer(tp.unwrap_or(0));
            cpu.write(sp_reg, Width::X64, stack_top);
            cpu.write(x0_reg, Width::X64, IFUNC_HWCAP_BASELINE | IFUNC_ARG_HWCAP);
            cpu.write(x1_reg, Width::X64, scratch_va);
            cpu.write(x30_reg, Width::X64, IFUNC_RETURN_SENTINEL);
            let report = dbt
                .run(&mut cpu, &mut memory, IFUNC_RETURN_SENTINEL, IFUNC_BUDGET)
                .map_err(|_| DynlinkError::Format("R_AARCH64_IRELATIVE resolver faulted"))?;
            if report.x0 == 0 || report.x0 & 3 != 0 {
                return Err(DynlinkError::Format(
                    "R_AARCH64_IRELATIVE resolver returned invalid address",
                ));
            }
            memory.write_u64(target_va, report.x0)?;
        }
        memory.unmap_exact(scratch_va, scratch_len)?;
    }

    // Collect DT_INIT_ARRAY entries (after relocations have patched pointers),
    // and apply PT_GNU_RELRO sealing.
    let mut loaded_dsos = Vec::with_capacity(parsed.len());
    for p in &parsed {
        let mut init_array = Vec::new();
        if let Some((va, sz)) = p.init_array_va {
            let base_va = add(p.bias, va)?;
            let count = (sz / 8) as usize;
            for i in 0..count {
                let entry_va = memory.read_u64(add(base_va, i as u64 * 8)?)?;
                if entry_va != 0 && entry_va != u64::MAX {
                    if entry_va & 3 != 0 {
                        return Err(DynlinkError::Format(
                            "unaligned DT_INIT_ARRAY entry address",
                        ));
                    }
                    init_array.push(entry_va);
                }
            }
        }

        let relro_range = if let Some(r) = p.relro {
            let r_start = add(p.bias, r.va)?;
            let r_end = add(r_start, r.memsz)?;
            let seg = p
                .loads
                .iter()
                .find(|s| {
                    s.memory_size != 0
                        && r.va >= s.virtual_address
                        && r.va + r.memsz <= s.virtual_address + s.memory_size
                })
                .ok_or(DynlinkError::InvalidRelro("missing RW PT_LOAD"))?;
            let seg_start = add(p.bias, seg.virtual_address)?;
            let seg_len = host_usize(seg.memory_size)?;
            let seg_end = add(seg_start, seg.memory_size)?;

            let mut seg_bytes = vec![0u8; seg_len];
            memory.read(seg_start, &mut seg_bytes)?;
            memory.unmap_exact(seg_start, seg_len)?;

            if r_start > seg_start {
                let prefix_len = host_usize(r_start - seg_start)?;
                memory.map(
                    seg_start,
                    prefix_len,
                    Perms::READ_WRITE,
                    &seg_bytes[..prefix_len],
                )?;
            }
            let relro_off = host_usize(r_start - seg_start)?;
            let relro_len = host_usize(r_end - r_start)?;
            memory.map(
                r_start,
                relro_len,
                Perms::READ,
                &seg_bytes[relro_off..relro_off + relro_len],
            )?;
            if r_end < seg_end {
                let suffix_off = relro_off + relro_len;
                let suffix_len = seg_len - suffix_off;
                memory.map(
                    r_end,
                    suffix_len,
                    Perms::READ_WRITE,
                    &seg_bytes[suffix_off..],
                )?;
            }
            Some((r_start, r_end))
        } else {
            None
        };

        loaded_dsos.push(LoadedDso {
            soname: p.soname.clone(),
            load_bias: p.bias,
            needed: p.needed.clone(),
            init_array,
            relro_range,
        });
    }

    // Export table: preserve first global definition (or first weak if no global)
    // in DSO load order, plus per-DSO maps.
    let mut exports = BTreeMap::new();
    let mut dso_exports = Vec::with_capacity(parsed.len());
    for p in &parsed {
        let mut per_dso = BTreeMap::new();
        for sym in &p.symbols {
            if is_exported_def(sym) && sym.sym_type != STT_GNU_IFUNC && sym.sym_type != STT_TLS {
                let addr = def_address(p.bias, sym)?;
                per_dso.entry(sym.name.clone()).or_insert(addr);
            }
        }
        dso_exports.push(per_dso);
    }
    // Global resolution priority: STB_GLOBAL before STB_WEAK.
    for bind_pass in [STB_GLOBAL, STB_WEAK] {
        for p in &parsed {
            for sym in &p.symbols {
                if sym.bind == bind_pass
                    && is_exported_def(sym)
                    && sym.sym_type != STT_GNU_IFUNC
                    && sym.sym_type != STT_TLS
                {
                    let addr = def_address(p.bias, sym)?;
                    exports.entry(sym.name.clone()).or_insert(addr);
                }
            }
        }
    }

    let elf_sonames = parsed.iter().map(|p| p.elf_soname.clone()).collect();

    Ok(LinkedImage {
        memory,
        dsos: loaded_dsos,
        tp,
        tls_offset,
        tls_template,
        exports,
        dso_exports,
        elf_sonames,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::Access;

    const RET_X30: u32 = 0xd65f_03c0;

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

    /// Build a realistic synthetic ET_DYN where `PT_LOAD` VAs differ from file offsets
    /// (verifying VA->file_offset translation, DT_GNU_HASH, RELATIVE, ABS64, GLOB_DAT,
    /// JUMP_SLOT, DT_INIT_ARRAY, PT_TLS, and optional PT_GNU_RELRO).
    fn build_synthetic_dso(
        use_gnu_hash: bool,
        relro_mode: Option<(u64, u64)>,
        include_tls: bool,
        extra_rela_type: Option<u32>,
    ) -> Vec<u8> {
        let mut b = vec![0u8; 0x3000];
        let ph_count = 3 + usize::from(relro_mode.is_some()) + usize::from(include_tls);
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELF64
        b[5] = 1; // LE
        b[6] = 1; // EV_CURRENT
        put16(&mut b, 16, 3); // ET_DYN
        put16(&mut b, 18, 183); // EM_AARCH64
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64); // e_phoff
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, ph_count as u16);

        // Layout:
        // File 0x0000..0x0800 -> VA 0x1000..0x1800 (PF_R, note VA != file_offset!)
        // File 0x1000..0x1100 -> VA 0x2000..0x2100 (PF_R | PF_X)
        // File 0x2000..0x2800 -> VA 0x3000..0x4000 (PF_R | PF_W, memsz=0x2000 if split RELRO)
        let rw_memsz = if relro_mode.is_some() { 0x2000 } else { 0x1000 };
        write_phdr(
            &mut b, 0, PT_LOAD, PF_R, 0x0000, 0x1000, 0x0800, 0x0800, 0x1000,
        );
        write_phdr(
            &mut b,
            1,
            PT_LOAD,
            PF_R | PF_X,
            0x1000,
            0x2000,
            0x0100,
            0x0100,
            0x1000,
        );
        write_phdr(
            &mut b,
            2,
            PT_LOAD,
            PF_R | PF_W,
            0x2000,
            0x3000,
            0x0800,
            rw_memsz,
            0x1000,
        );
        let mut next_ph = 3;
        if let Some((r_va, r_sz)) = relro_mode {
            write_phdr(
                &mut b,
                next_ph,
                PT_GNU_RELRO,
                PF_R,
                0x2000,
                r_va,
                r_sz,
                r_sz,
                1,
            );
            next_ph += 1;
        }
        if include_tls {
            // Template bytes at file 0x0700 (4 bytes = 0x12345678), memsz 16, align 32
            put32(&mut b, 0x0700, 0x1234_5678);
            write_phdr(&mut b, next_ph, PT_TLS, PF_R, 0x0700, 0x1700, 4, 16, 32);
        }

        // String table at file 0x0400 (VA 0x1400):
        // 0: ""
        // 1: "libtest.so"
        // 12: "exported_fn"
        // 24: "host_malloc"
        // 36: "ext_data"
        let strtab = b"\0libtest.so\0exported_fn\0host_malloc\0ext_data\0";
        b[0x0400..0x0400 + strtab.len()].copy_from_slice(strtab);

        // Symbol table at file 0x0300 (VA 0x1300): 4 symbols
        // 0: NULL
        // 1: "exported_fn" (GLOBAL FUNC, shndx=2, va=0x2000)
        // 2: "host_malloc" (GLOBAL FUNC, UND)
        // 3: "ext_data"    (GLOBAL OBJECT, UND)
        write_sym(&mut b, 0x0300 + 24, 12, STB_GLOBAL, 2, 2, 0x2000, 8);
        write_sym(&mut b, 0x0300 + 48, 24, STB_GLOBAL, 2, 0, 0, 0);
        write_sym(&mut b, 0x0300 + 72, 36, STB_GLOBAL, 1, 0, 0, 0);

        // Hash table at file 0x0500 (VA 0x1500)
        if use_gnu_hash {
            // nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=6
            put32(&mut b, 0x0500, 1);
            put32(&mut b, 0x0504, 1);
            put32(&mut b, 0x0508, 1);
            put32(&mut b, 0x050c, 6);
            put64(&mut b, 0x0510, 0xffff_ffff_ffff_ffff); // bloom[0]
            put32(&mut b, 0x0518, 1); // bucket[0] -> sym 1
            put32(&mut b, 0x051c, 0); // chain[0] (sym 1)
            put32(&mut b, 0x0520, 0); // chain[1] (sym 2)
            put32(&mut b, 0x0524, 1); // chain[2] (sym 3, stop bit=1 -> 4 symbols total!)
        } else {
            put32(&mut b, 0x0500, 1); // nbucket = 1
            put32(&mut b, 0x0504, 4); // nchain = 4
            put32(&mut b, 0x0508, 1); // bucket[0]
            put32(&mut b, 0x050c, 0);
            put32(&mut b, 0x0510, 2);
            put32(&mut b, 0x0514, 3);
            put32(&mut b, 0x0518, 0);
        }

        // Code at file 0x1000 (VA 0x2000): MOVZ X0, #77; RET
        put32(&mut b, 0x1000, 0xd280_09a0);
        put32(&mut b, 0x1004, RET_X30);

        // RELA at file 0x0600 (VA 0x1600):
        // [0] R_AARCH64_RELATIVE at 0x3000 (init_array[0]) -> base + 0x2000
        // [1] R_AARCH64_ABS64 at 0x3010 (ext_data + 4)
        // [2] R_AARCH64_GLOB_DAT at 0x3018 (ext_data)
        write_rela(&mut b, 0x0600, 0x3000, 0, R_AARCH64_RELATIVE, 0x2000);
        write_rela(&mut b, 0x0600 + 24, 0x3010, 3, R_AARCH64_ABS64, 4);
        write_rela(
            &mut b,
            0x0600 + 48,
            0x3018,
            3,
            extra_rela_type.unwrap_or(R_AARCH64_GLOB_DAT),
            0,
        );

        // JMPREL at file 0x0680 (VA 0x1680):
        // [0] R_AARCH64_JUMP_SLOT at 0x4000 (host_malloc) -> in RW tail if RELRO splits at 0x4000
        let jmprel_target = if relro_mode.is_some() { 0x4000 } else { 0x3020 };
        write_rela(&mut b, 0x0680, jmprel_target, 2, R_AARCH64_JUMP_SLOT, 0);

        // PT_DYNAMIC header + entries at file 0x2100 (VA 0x3100)
        // Put dynamic inside RW segment [0x3000..0x4000)
        let mut dyn_entries = vec![
            (DT_SONAME, 1),
            (DT_STRTAB, 0x1400),
            (DT_STRSZ, strtab.len() as u64),
            (DT_SYMTAB, 0x1300),
            (DT_SYMENT, 24),
            (if use_gnu_hash { DT_GNU_HASH } else { DT_HASH }, 0x1500),
            (DT_RELA, 0x1600),
            (DT_RELASZ, 72),
            (DT_RELAENT, 24),
            (DT_JMPREL, 0x1680),
            (DT_PLTRELSZ, 24),
            (DT_PLTREL, DT_RELA),
            (DT_INIT_ARRAY, 0x3000),
            (DT_INIT_ARRAYSZ, 8),
            (DT_NULL, 0),
        ];
        let dyn_sz = (dyn_entries.len() * 16) as u64;
        // Overwrite unused phdr slot? No, we need a PT_DYNAMIC phdr! Let's shift phdrs:
        // Actually add PT_DYNAMIC to phdrs by bumping ph_count!
        let dyn_ph_idx = ph_count;
        put16(&mut b, 56, (ph_count + 1) as u16);
        write_phdr(
            &mut b,
            dyn_ph_idx,
            PT_DYNAMIC,
            PF_R | PF_W,
            0x2100,
            0x3100,
            dyn_sz,
            dyn_sz,
            8,
        );
        for (i, (t, v)) in dyn_entries.drain(..).enumerate() {
            put64(&mut b, 0x2100 + i * 16, t);
            put64(&mut b, 0x2100 + i * 16 + 8, v);
        }
        b
    }

    #[test]
    fn links_existing_llvm_consumer_and_provider_fixtures() {
        let provider = include_bytes!("../fixtures/arm_function_import/libprovider42.so");
        let consumer = include_bytes!("../fixtures/arm_function_import/libconsumer.so");
        let imports = BTreeMap::new();
        let linked = link_dsos(
            &[("libprovider.so", provider), ("libconsumer.so", consumer)],
            &imports,
        )
        .unwrap();
        assert_eq!(linked.dsos.len(), 2);
        let p_fn = linked.lookup_symbol("guest_imported_u32").unwrap();
        let c_fn = linked.lookup_symbol("call_imported_u32").unwrap();
        assert_ne!(p_fn, c_fn);
        assert_eq!(linked.dsos[0].load_bias % 65_536, 0);
        assert_eq!(linked.dsos[1].load_bias % 65_536, 0);
        assert_ne!(linked.dsos[0].load_bias, linked.dsos[1].load_bias);
        // Consumer's GOT slot at bias + 0x20378 must point to provider's exported function!
        let got_slot = linked.dsos[1].load_bias + 0x20378;
        assert_eq!(linked.memory.read_u64(got_slot).unwrap(), p_fn);
    }

    #[test]
    fn linked_tls_template_is_independent_of_live_guest_memory() {
        let mut imports = BTreeMap::new();
        imports.insert("host_malloc".to_owned(), 0x1fff_0000);
        imports.insert("ext_data".to_owned(), 0x1fff_1000);
        for has_tls in [false, true] {
            let dso = build_synthetic_dso(true, None, has_tls, None);
            let mut linked = link_dsos(&[("libsynthetic.so", &dso)], &imports).unwrap();
            assert_eq!(linked.tls_template.is_some(), has_tls);
            if let Some(template) = &linked.tls_template {
                let tp = linked.tp.unwrap();
                assert_eq!(linked.tls_offset, Some(template.tp_offset));
                assert_eq!(template.tp_offset, 32);
                assert_eq!(template.alignment, 32);
                assert_eq!(template.mem_len, 16);
                linked
                    .memory
                    .write_u32(tp + template.tp_offset, 99)
                    .unwrap();
                assert_eq!(template.bytes(), &0x1234_5678u32.to_le_bytes());
            }
        }
    }

    #[test]
    fn va_translation_gnu_hash_tls_init_array_and_split_relro_work() {
        // Partial RELRO covering [0x3000, 0x4000) of [0x3000, 0x5000) RW segment
        let dso = build_synthetic_dso(true, Some((0x3000, 0x1000)), true, None);
        let mut imports = BTreeMap::new();
        imports.insert("host_malloc".to_owned(), 0x1fff_0000);
        imports.insert("ext_data".to_owned(), 0x5000_0100);

        let mut linked = link_dsos(&[("libtest.so", &dso)], &imports).unwrap();
        let bias = linked.dsos[0].load_bias;

        // Check relocations
        assert_eq!(
            linked.memory.read_u64(bias + 0x3000).unwrap(),
            bias + 0x2000
        );
        assert_eq!(linked.memory.read_u64(bias + 0x3010).unwrap(), 0x5000_0104);
        assert_eq!(linked.memory.read_u64(bias + 0x3018).unwrap(), 0x5000_0100);
        assert_eq!(linked.memory.read_u64(bias + 0x4000).unwrap(), 0x1fff_0000);

        // init_array resolved after relocation
        assert_eq!(linked.init_array_entries(), vec![bias + 0x2000]);

        // RELRO prefix [bias+0x3000, bias+0x4000) must be READ-ONLY now!
        assert_eq!(
            linked.memory.write_u64(bias + 0x3018, 0),
            Err(MemError::PermissionDenied {
                address: bias + 0x3018,
                access: Access::Write
            })
        );
        // Suffix [bias+0x4000, bias+0x5000) remains writable!
        linked.memory.write_u64(bias + 0x4008, 0xdead_beef).unwrap();

        // Variant I TLS block
        let tp = linked.thread_pointer().unwrap();
        assert_eq!(tp % 32, 0);
        let tls_val = linked.memory.read_u32(tp + 32).unwrap();
        assert_eq!(tls_val, 0x1234_5678);
        assert_eq!(linked.memory.read_u32(tp + 36).unwrap(), 0);
    }

    #[test]
    fn rejects_non_page_aligned_partial_relro_and_unsupported_relocs() {
        let imports = BTreeMap::from([
            ("host_malloc".to_owned(), 0x1fff_0000),
            ("ext_data".to_owned(), 0x5000_0100),
        ]);

        // Non-page-aligned partial RELRO (size 0x120 inside 0x2000-byte RW segment) MUST fail!
        let bad_relro = build_synthetic_dso(false, Some((0x3000, 0x120)), false, None);
        assert!(matches!(
            link_dsos(&[("libbadrelro.so", &bad_relro)], &imports),
            Err(DynlinkError::InvalidRelro(_))
        ));

        // Unsupported relocation type (e.g., 999) MUST fail closed!
        let bad_reloc = build_synthetic_dso(false, None, false, Some(999));
        assert!(matches!(
            link_dsos(&[("libbadreloc.so", &bad_reloc)], &imports),
            Err(DynlinkError::UnsupportedRelocation { r_type: 999, .. })
        ));
    }

    #[test]
    fn relr_even_and_bitmap_relocations_decode_implicit_addends() {
        let mut bytes = vec![0u8; 0x2000];
        let loads = vec![LoadSegment {
            flags: PF_R | PF_W,
            file_offset: 0x0,
            virtual_address: 0x0,
            file_size: 0x2000,
            memory_size: 0x2000,
            alignment: 0x1000,
        }];
        // Populate initial slot addends at 0x1000, 0x1008, 0x1018
        bytes[0x1000..0x1008].copy_from_slice(&0x1111u64.to_le_bytes());
        bytes[0x1008..0x1010].copy_from_slice(&0x2222u64.to_le_bytes());
        bytes[0x1018..0x1020].copy_from_slice(&0x3333u64.to_le_bytes());
        // RELR table at 0x0100: [0x1000 (even), bitmap with bits 0 and 2 set -> 0x1008 & 0x1018]
        bytes[0x0100..0x0108].copy_from_slice(&0x1000u64.to_le_bytes());
        let bitmap: u64 = 1 | (1 << 1) | (1 << 3); // bit 0=odd marker, bit 1->0x1008, bit 3->0x1018
        bytes[0x0108..0x0110].copy_from_slice(&bitmap.to_le_bytes());

        let mut out = Vec::new();
        let n = parse_relr_table(&bytes, &loads, 0x0100, 16, 8, &mut out).unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            (out[0].offset, out[0].r_type, out[0].addend),
            (0x1000, R_AARCH64_RELATIVE, 0x1111)
        );
        assert_eq!(
            (out[1].offset, out[1].r_type, out[1].addend),
            (0x1008, R_AARCH64_RELATIVE, 0x2222)
        );
        assert_eq!(
            (out[2].offset, out[2].r_type, out[2].addend),
            (0x1018, R_AARCH64_RELATIVE, 0x3333)
        );

        // Bitmap before any address must fail closed.
        bytes[0x0200..0x0208].copy_from_slice(&bitmap.to_le_bytes());
        assert!(parse_relr_table(&bytes, &loads, 0x0200, 8, 8, &mut Vec::new()).is_err());
        // Non-8 entsz must fail closed.
        assert!(parse_relr_table(&bytes, &loads, 0x0100, 16, 4, &mut Vec::new()).is_err());
    }

    #[test]
    fn tlsdesc_and_tprel64_relocations_resolve_and_execute_preserving_registers() {
        use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
        use crate::guest_dbt::DbtEngine;

        let imports = BTreeMap::from([
            ("host_malloc".to_owned(), 0x1fff_0000),
            ("ext_data".to_owned(), 0x5000_0100),
        ]);

        // 1. TLSDESC without PT_TLS must fail closed.
        let mut no_tls = build_synthetic_dso(false, None, false, None);
        write_rela(&mut no_tls, 0x0600 + 48, 0x3030, 0, R_AARCH64_TLSDESC, 0);
        assert!(matches!(
            link_dsos(&[("libnotls.so", &no_tls)], &imports),
            Err(DynlinkError::InvalidTls(_))
        ));

        // 2. TLSDESC crossing the end of RW PT_LOAD (only 8 bytes left at 0x3ff8) must fail closed.
        let mut short_rw = build_synthetic_dso(false, None, true, None);
        write_rela(&mut short_rw, 0x0600 + 48, 0x3ff8, 0, R_AARCH64_TLSDESC, 0);
        assert!(matches!(
            link_dsos(&[("libshort.so", &short_rw)], &imports),
            Err(DynlinkError::Format(_))
        ));

        // 3. Valid anonymous R_AARCH64_TLSDESC (at 0x3040, addend = 0) + R_AARCH64_TLS_TPREL64 (at 0x3050, addend = 0).
        let mut dso = build_synthetic_dso(false, None, true, None);
        write_rela(&mut dso, 0x0600 + 24, 0x3050, 0, R_AARCH64_TLS_TPREL64, 0);
        write_rela(&mut dso, 0x0600 + 48, 0x3040, 0, R_AARCH64_TLSDESC, 0);

        // Guest function at VA 0x2000 (file 0x1000), entered with X0 = bias + 0x3040 (GOT tlsdesc pair):
        //   mov  x19, x30          (0xaa1e_03f3)
        //   ldr  x1, [x0]          (0xf940_0001)
        //   blr  x1                (0xd63f_0020)
        //   mrs  x4, tpidr_el0     (0xd53b_d044)
        //   ldr  w0, [x4, x0]      (0xb860_6880)
        //   mov  x30, x19          (0xaa13_03fe)
        //   ret                    (0xd65f_03c0)
        put32(&mut dso, 0x1000, 0xaa1e_03f3);
        put32(&mut dso, 0x1004, 0xf940_0001);
        put32(&mut dso, 0x1008, 0xd63f_0020);
        put32(&mut dso, 0x100c, 0xd53b_d044);
        put32(&mut dso, 0x1010, 0xb860_6880);
        put32(&mut dso, 0x1014, 0xaa13_03fe);
        put32(&mut dso, 0x1018, RET_X30);

        let mut linked = link_dsos(&[("libtlsdesc.so", &dso)], &imports).unwrap();
        let bias = linked.dsos[0].load_bias;
        let tp = linked.thread_pointer().unwrap();
        let tp_off = linked.tls_offset.unwrap();
        assert_eq!(tp_off, 32);
        assert_eq!(linked.memory.read_u64(bias + 0x3050).unwrap(), tp_off);
        assert_eq!(linked.memory.read_u64(bias + 0x3048).unwrap(), tp_off);

        let mut cpu = CpuState::default();
        cpu.set_pc(bias + 0x2000).unwrap();
        cpu.set_thread_pointer(tp);
        let x0 = Reg::new(0, Reg31Role::Zero).unwrap();
        let x2 = Reg::new(2, Reg31Role::Zero).unwrap();
        let x3 = Reg::new(3, Reg31Role::Zero).unwrap();
        let x30 = Reg::new(30, Reg31Role::Zero).unwrap();
        cpu.write(x0, Width::X64, bias + 0x3040);
        cpu.write(x2, Width::X64, 0xcafe_babe_1122_3344);
        cpu.write(x3, Width::X64, 0xfeed_face_5566_7788);
        cpu.write(x30, Width::X64, 0x7000_0000);

        let mut dbt = DbtEngine::new();
        let report = dbt
            .run(&mut cpu, &mut linked.memory, 0x7000_0000, 64)
            .unwrap();
        assert_eq!(report.x0, 0x1234_5678);
        assert_eq!(cpu.read(x0, Width::X64), 0x1234_5678);
        // AAELF64 TLSDESC resolver must preserve caller registers X2/X3!
        assert_eq!(cpu.read(x2, Width::X64), 0xcafe_babe_1122_3344);
        assert_eq!(cpu.read(x3, Width::X64), 0xfeed_face_5566_7788);
    }

    #[test]
    fn irelative_ifunc_resolver_executes_with_bionic_ifunc_arg_and_unmaps_scratch() {
        let imports = BTreeMap::from([
            ("host_malloc".to_owned(), 0x1fff_0000),
            ("ext_data".to_owned(), 0x5000_0100),
        ]);

        // Nonzero r_sym on R_AARCH64_IRELATIVE must fail closed.
        let mut bad_sym = build_synthetic_dso(false, None, false, None);
        write_rela(
            &mut bad_sym,
            0x0600 + 48,
            0x3018,
            1,
            R_AARCH64_IRELATIVE,
            0x2000,
        );
        assert!(matches!(
            link_dsos(&[("libbadirel.so", &bad_sym)], &imports),
            Err(DynlinkError::Format(_))
        ));

        // Valid Bionic-style IFUNC resolver at VA 0x2010 (file 0x1010) inspecting
        // _IFUNC_ARG_HWCAP (bit 62 of X0) and __ifunc_arg_t->_size (24 at [X1, #0])
        // and selecting target VA 0x2000:
        //   bti  c                 (0xd503_245f)
        //   tbz  x0, #62, +0x10    (0xb6f0_0080) -> fail path returning 0
        //   ldr  x8, [x1]          (0xf940_0028)
        //   cmp  x8, #24           (0xf100_611f)
        //   b.ne +0x08             (0x5400_0041) -> fail path returning 0
        //   adr  x0, -0x24         (0x10ff_fee0) -> VA 0x2000 (from PC=0x2024)
        //   ret                    (0xd65f_03c0)
        //   movz x0, #0            (0xd280_0000)
        //   ret                    (0xd65f_03c0)
        let baseline_dso = build_synthetic_dso(false, None, false, None);
        let baseline_linked = link_dsos(&[("libbase.so", &baseline_dso)], &imports).unwrap();

        let mut dso = baseline_dso;
        put32(&mut dso, 0x1010, 0xd503_245f);
        put32(&mut dso, 0x1014, 0xb6f0_0080);
        put32(&mut dso, 0x1018, 0xf940_0028);
        put32(&mut dso, 0x101c, 0xf100_611f);
        put32(&mut dso, 0x1020, 0x5400_0041);
        put32(&mut dso, 0x1024, 0x10ff_fee0);
        put32(&mut dso, 0x1028, RET_X30);
        put32(&mut dso, 0x102c, 0xd280_0000);
        put32(&mut dso, 0x1030, RET_X30);
        write_rela(
            &mut dso,
            0x0600 + 48,
            0x3018,
            0,
            R_AARCH64_IRELATIVE,
            0x2010,
        );

        let linked = link_dsos(&[("libirel.so", &dso)], &imports).unwrap();
        let bias = linked.dsos[0].load_bias;
        assert_eq!(
            linked.memory.read_u64(bias + 0x3018).unwrap(),
            bias + 0x2000
        );
        // Temporary IFUNC scratch/stack mapping must be completely unmapped after link!
        assert_eq!(
            linked.memory.region_count(),
            baseline_linked.memory.region_count()
        );
        assert_eq!(
            linked.memory.mapped_bytes(),
            baseline_linked.memory.mapped_bytes()
        );
    }
}
