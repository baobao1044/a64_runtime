//! Narrow plan for an owned pair of ELF64 little-endian AArch64 DSOs.
//! No memory is mapped or written; these are not host-loadable pointers.
//! Supports two distinct first-party shapes: a single GLOB_DAT for immutable
//! data, or a single eager JUMP_SLOT for a defined function. No lazy resolver,
//! constructors, path search or general dynamic linking.

use crate::elf::{ElfKind, LoadSegment, PF_R, PF_W, PF_X, inspect_elf64_aarch64};
use crate::guest_mem::{MAX_MAPPED_BYTES, MAX_REGIONS};
use std::collections::BTreeMap;
use std::fmt;

const GLOB_DAT: u32 = 1025;
const JUMP_SLOT: u32 = 1026;
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConsumerEntry {
    Standalone,
    Jni,
    Memcpy,
}
impl ConsumerEntry {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Standalone => b"call_imported_u32",
            Self::Jni => b"Java_com_example_nativefixture_Smoke_nativeAnswer",
            Self::Memcpy => b"call_owned_memcpy",
        }
    }
    fn dependency(self) -> &'static [u8] {
        match self {
            Self::Standalone | Self::Jni => SONAME_PROVIDER,
            Self::Memcpy => b"libowned_memcpy_support.so",
        }
    }
    fn imported_symbol(self) -> &'static [u8] {
        match self {
            Self::Standalone | Self::Jni => OBJECT,
            Self::Memcpy => b"memcpy",
        }
    }
    fn provider_size(self) -> u64 {
        match self {
            Self::Standalone | Self::Jni => 8,
            Self::Memcpy => 32,
        }
    }
}
const SH_INFO_LINK: u64 = 0x40;
const SH_AARCH64_PURECODE: u64 = 0x2000_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavor {
    Data,
    Function(ConsumerEntry),
    Allocation,
}
const ALLOCATION_SONAME: &[u8] = b"libowned_alloc.so";
const ALLOCATION_ENTRY: &[u8] = b"call_owned_alloc";
const SONAME_CONSUMER: &[u8] = b"libconsumer.so";
const SONAME_PROVIDER: &[u8] = b"libprovider.so";
const OBJECT: &[u8] = b"guest_imported_u32";
const FUNCTION: &[u8] = b"read_imported_u32";
const MAX_FILE: usize = 1 << 20;
const PAGE: u64 = 4096;
const ALIGN: u64 = 65536;
const R: u32 = PF_R;
const RW: u32 = PF_R | PF_W;
const RX: u32 = PF_R | PF_X;
const SH_ALLOC: u64 = 2;
const SH_WRITE: u64 = 1;
const SH_EXEC: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportPlan {
    /// Biased guest address of the consumer's single 64-bit GOT slot.
    pub got_addr: u64,
    /// Biased guest address of the provider's immutable 32-bit object.
    pub object_addr: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionImportPlan {
    /// Biased guest VA of the consumer's unique PLT GOT slot.
    pub got_addr: u64,
    /// Biased guest VA of the provider's defined, file-backed RX function.
    pub function_addr: u64,
}

/// Bias-adjusted guest virtual addresses for the fixed dual allocation import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocationImportPlan {
    pub alloc_got: u64,
    pub free_got: u64,
    pub alloc_marker: u64,
    pub free_marker: u64,
    pub consumer_entry: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    Consumer(&'static str),
    Provider(&'static str),
    Pair(&'static str),
}
impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (part, reason) = match self {
            Self::Consumer(e) => ("consumer", e),
            Self::Provider(e) => ("provider", e),
            Self::Pair(e) => ("pair", e),
        };
        write!(f, "owned ARM import {part}: {reason}")
    }
}
impl std::error::Error for ImportError {}
type Check<T> = Result<T, &'static str>;

fn add(a: u64, b: u64) -> Check<u64> {
    a.checked_add(b).ok_or("address/size overflow")
}
fn us(v: u64) -> Check<usize> {
    usize::try_from(v).map_err(|_| "offset exceeds host range")
}
fn span(b: &[u8], at: u64, len: u64) -> Check<&[u8]> {
    b.get(us(at)?..us(add(at, len)?)?)
        .ok_or("file span outside input")
}
// All reads below are from the fixed-size checked record passed to the helper.
fn w16(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes(b[p..p + 2].try_into().unwrap())
}
fn w32(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}
fn w64(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}
fn expect(ok: bool, error: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn name(strings: &[u8], index: u64) -> Check<&[u8]> {
    let tail = strings
        .get(us(index)?..)
        .ok_or("string index out of bounds")?;
    let end = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated name")?;
    expect(end <= 128 && tail[..end].is_ascii(), "invalid/long name")?;
    Ok(&tail[..end])
}
fn biased_load_extent(loads: &[LoadSegment], base: u64) -> Check<(u64, u64, u64)> {
    expect(
        base != 0 && base.is_multiple_of(ALIGN),
        "expected nonzero 64 KiB aligned load bias",
    )?;
    let mut total = 0u64;
    let mut first = None;
    let mut last = None;
    let loaded = loads.iter().filter(|l| l.memory_size != 0);
    for load in loaded {
        expect(
            load.alignment == ALIGN && load.file_size == load.memory_size,
            "only fully file-backed, 64 KiB-aligned loads supported",
        )?;
        let start = add(base, load.virtual_address)? / PAGE;
        let end = (add(add(base, load.virtual_address)?, load.memory_size)? - 1) / PAGE;
        expect(last.is_none_or(|p| p < start), "LOADs share a guest page")?;
        total = add(total, load.memory_size)?;
        first.get_or_insert(start);
        last = Some(end);
    }
    Ok((
        first.ok_or("empty image")?,
        last.ok_or("empty image")?,
        total,
    ))
}

#[derive(Clone, Copy)]
struct Section {
    ty: u32,
    flags: u64,
    va: u64,
    off: u64,
    size: u64,
    link: usize,
    info: usize,
    entsize: u64,
}
impl Section {
    fn read(h: &[u8]) -> Self {
        Self {
            ty: w32(h, 4),
            flags: w64(h, 8),
            va: w64(h, 16),
            off: w64(h, 24),
            size: w64(h, 32),
            link: w32(h, 40) as usize,
            info: w32(h, 44) as usize,
            entsize: w64(h, 56),
        }
    }
    fn bytes(self, file: &[u8]) -> Check<&[u8]> {
        span(file, self.off, self.size)
    }
}

// Require the entire nonempty span in one LOAD with exactly these permissions.
fn vfile(loads: &[LoadSegment], va: u64, size: u64, permissions: u32) -> Check<u64> {
    for load in loads {
        if let Some(delta) = va.checked_sub(load.virtual_address)
            && load.flags == permissions
            && size != 0
            && delta < load.file_size
            && size <= load.file_size - delta
        {
            return add(load.file_offset, delta);
        }
    }
    Err("expected full file-backed LOAD span at exact permissions")
}

struct Profile<'a> {
    b: &'a [u8],
    sections: Vec<(Section, &'a [u8])>,
    tags: BTreeMap<u64, u64>,
    strings: &'a [u8],
    symbols: &'a [[u8; 24]],
    first: u64,
    last: u64,
    total: u64,
}

fn unique_type(sections: &[(Section, &[u8])], ty: u32, required: bool) -> Check<()> {
    expect(
        sections.iter().filter(|(s, _)| s.ty == ty).count() == usize::from(required),
        "unexpected number of typed sections",
    )
}
fn named(sections: &[(Section, &[u8])], n: &[u8]) -> Check<(usize, Section)> {
    let mut matches = sections
        .iter()
        .enumerate()
        .filter(|(_, (_, name))| *name == n);
    let (idx, (s, _)) = matches.next().ok_or("missing required section name")?;
    expect(matches.next().is_none(), "repeated section name")?;
    Ok((idx, *s))
}

fn inspect(b: &[u8], base: u64, consumer: bool, flavor: Flavor) -> Check<Profile<'_>> {
    expect(b.len() <= MAX_FILE, "image exceeds fixture size cap")?;
    let elf = inspect_elf64_aarch64(b).map_err(|e| e.reason)?;
    expect(
        elf.kind == ElfKind::SharedObject && elf.entry == 0,
        "expected ET_DYN with no entry",
    )?;
    let loads = &elf.load_segments;
    expect(
        loads.iter().map(|l| l.flags).eq([R, RX, RW]) && loads.iter().all(|l| l.memory_size != 0),
        "expected three nonempty R/RX/RW LOADs",
    )?;
    let (first, last, total) = biased_load_extent(loads, base)?;
    let mut file_loads = Vec::new();
    for l in loads {
        file_loads.push((l.file_offset, add(l.file_offset, l.file_size)?));
    }
    file_loads.sort_unstable();
    expect(
        file_loads.windows(2).all(|p| p[0].1 <= p[1].0),
        "aliased LOAD file bytes",
    )?;

    let h = &b[..64];
    let phoff = w64(h, 32);
    let phnum = u64::from(w16(h, 56));
    expect(phnum == 6, "expected six program headers")?;
    let phsize = phnum * 56;
    let mut phdr = false;
    let mut stack = false;
    let mut dynsegment = None;
    for p in span(b, phoff, phsize)?.as_chunks::<56>().0 {
        let (flags, off, va, fs, ms) = (w32(p, 4), w64(p, 8), w64(p, 16), w64(p, 32), w64(p, 40));
        match w32(p, 0) {
            1 => (),
            2 => {
                expect(
                    flags == RW
                        && fs == ms
                        && fs.is_multiple_of(16)
                        && (16..=256).contains(&fs)
                        && va.is_multiple_of(8)
                        && vfile(loads, va, fs, RW)? == off,
                    "invalid PT_DYNAMIC",
                )?;
                expect(
                    dynsegment.replace((va, off, fs)).is_none(),
                    "duplicate PT_DYNAMIC",
                )?;
            }
            6 => {
                expect(
                    !phdr
                        && flags == R
                        && off == phoff
                        && fs == phsize
                        && ms == fs
                        && vfile(loads, va, fs, R)? == off,
                    "invalid PT_PHDR",
                )?;
                phdr = true;
            }
            0x6474_e551 => {
                expect(
                    !stack && flags == RW && fs == 0 && ms == 0,
                    "unsupported PT_GNU_STACK",
                )?;
                stack = true;
            }
            _ => return Err("unsupported program header (including RELRO/TLS/interpreter)"),
        }
    }
    expect(phdr && stack, "missing PT_PHDR or PT_GNU_STACK")?;
    let (dynamic_va, dynamic_off, dynamic_size) = dynsegment.ok_or("missing PT_DYNAMIC")?;
    let profile_tags: &[u64] = match (consumer, flavor) {
        (true, Flavor::Data) => &[1, 7, 8, 9],
        (true, Flavor::Function(_) | Flavor::Allocation) => &[1, 2, 3, 20, 23],
        (false, _) => &[],
    };
    let mut tags = BTreeMap::new();
    let dyn_records = span(b, dynamic_off, dynamic_size)?.as_chunks::<16>().0;
    for (i, record) in dyn_records.iter().enumerate() {
        let (tag, value) = (w64(record, 0), w64(record, 8));
        if i + 1 == dyn_records.len() {
            expect(tag == 0 && value == 0, "missing terminal DT_NULL")?;
            continue;
        }
        expect(
            matches!(tag, 4 | 5 | 6 | 10 | 11 | 14) || profile_tags.contains(&tag),
            "unsupported dynamic tag",
        )?;
        expect(tags.insert(tag, value).is_none(), "duplicate dynamic tag")?;
    }
    expect(
        tags.len() == 6 + profile_tags.len(),
        "incomplete dynamic tags",
    )?;

    let shoff = w64(h, 40);
    let shcount = usize::from(w16(h, 60));
    expect(
        w16(h, 58) == 64 && shoff >= 64 && shoff.is_multiple_of(8) && (1..=32).contains(&shcount),
        "unsupported section table",
    )?;
    let table = span(b, shoff, shcount as u64 * 64)?.as_chunks::<64>().0;
    expect(table[0] == [0; 64], "invalid null section")?;
    let shname = table
        .get(usize::from(w16(h, 62)))
        .ok_or("bad shstrtab index")?;
    let shname = Section::read(shname);
    let shstr = shname.bytes(b)?;
    expect(
        shname.ty == 3
            && shname.flags == 0
            && shstr.first() == Some(&0)
            && shstr.last() == Some(&0)
            && shstr.len() <= 4096,
        "invalid section name table",
    )?;
    let mut sections = Vec::with_capacity(shcount);
    // No alternate section or header may overlap bytes consumed as metadata.
    let mut occupied = vec![
        (0, 64),
        (phoff, add(phoff, phsize)?),
        (shoff, add(shoff, shcount as u64 * 64)?),
    ];
    for (i, h) in table.iter().enumerate() {
        let s = Section::read(h);
        if i != 0 {
            expect(
                matches!(s.ty, 1 | 2 | 3 | 5 | 6 | 11) || (consumer && s.ty == 4),
                "unsupported section type",
            )?;
            expect(
                s.size != 0 && s.flags & (0x400 | 0x800) == 0,
                "empty/TLS/compressed section unsupported",
            )?;
            s.bytes(b)?;
            occupied.push((s.off, add(s.off, s.size)?));
            if s.flags & SH_ALLOC != 0 {
                let perms = PF_R
                    | if s.flags & SH_WRITE != 0 { PF_W } else { 0 }
                    | if s.flags & SH_EXEC != 0 { PF_X } else { 0 };
                expect(
                    vfile(loads, s.va, s.size, perms)? == s.off,
                    "section/LOAD VA or file offset differs",
                )?;
            }
        }
        sections.push((s, name(shstr, w32(h, 0).into())?));
    }
    occupied.sort_unstable();
    expect(
        occupied.windows(2).all(|p| p[0].1 <= p[1].0),
        "overlapping section/header file bytes",
    )?;
    unique_type(&sections, 4, consumer)?;
    for ty in [5, 6, 11] {
        unique_type(&sections, ty, true)?;
    }

    // Cross-check section reads against dynamic tags; neither may point at
    // different bytes merely because both ranges happen to be in a LOAD.
    let (sym_i, sym) = named(&sections, b".dynsym")?;
    let (str_i, strsec) = named(&sections, b".dynstr")?;
    let (_, hash) = named(&sections, b".hash")?;
    let (_, dynsec) = named(&sections, b".dynamic")?;
    expect(
        sym.ty == 11
            && sym.flags == SH_ALLOC
            && sym.va == tags[&6]
            && sym.entsize == 24
            && tags[&11] == 24
            && sym.link == str_i,
        "dynsym disagrees with dynamic metadata",
    )?;
    expect(
        strsec.ty == 3
            && strsec.flags == SH_ALLOC
            && strsec.va == tags[&5]
            && strsec.size == tags[&10]
            && strsec.size <= 4096,
        "dynstr disagrees with dynamic metadata",
    )?;
    expect(
        hash.ty == 5
            && hash.flags == SH_ALLOC
            && hash.va == tags[&4]
            && hash.link == sym_i
            && hash.entsize == 4,
        "hash disagrees with dynamic metadata",
    )?;
    expect(
        dynsec.ty == 6
            && dynsec.flags == SH_ALLOC | SH_WRITE
            && dynsec.link == str_i
            && dynsec.entsize == 16
            && (dynsec.va, dynsec.off, dynsec.size) == (dynamic_va, dynamic_off, dynamic_size),
        "dynamic section/program header mismatch",
    )?;
    let strings = strsec.bytes(b)?;
    expect(
        strings.first() == Some(&0) && strings.last() == Some(&0),
        "invalid dynstr bounds",
    )?;
    expect(
        name(strings, tags[&14])?
            == if consumer {
                SONAME_CONSUMER
            } else {
                match flavor {
                    Flavor::Data => SONAME_PROVIDER,
                    Flavor::Function(entry) => entry.dependency(),
                    Flavor::Allocation => ALLOCATION_SONAME,
                }
            },
        "unexpected DT_SONAME",
    )?;
    let expected_nchain = match (consumer, flavor) {
        (true, Flavor::Allocation) => 4,
        (false, Flavor::Allocation) | (true, _) => 3,
        (false, _) => 2,
    };
    let hash_bytes = hash.bytes(b)?;
    let hh = hash_bytes.get(..8).ok_or("truncated SysV hash header")?;
    let (buckets, chains) = (w32(hh, 0), w32(hh, 4));
    expect(
        (1..=32).contains(&buckets)
            && chains == expected_nchain
            && hash.size == 8 + 4 * u64::from(buckets + chains)
            && sym.size == 24 * u64::from(chains),
        "unexpected hash or dynamic symbol dimensions",
    )?;
    expect(
        hash_bytes[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .all(|w| u32::from_le_bytes(*w) < chains),
        "hash index outside dynamic symbol table",
    )?;
    let symbols = sym.bytes(b)?.as_chunks::<24>().0;
    expect(symbols[0] == [0; 24], "invalid null dynamic symbol")?;
    if consumer {
        let (rela_name, flag_mask, addr_tag, size_tag) = match flavor {
            Flavor::Data => (b".rela.dyn".as_slice(), SH_ALLOC, 7, 8),
            Flavor::Function(_) | Flavor::Allocation => {
                (b".rela.plt".as_slice(), SH_ALLOC | SH_INFO_LINK, 23, 2)
            }
        };
        let rela_len = if flavor == Flavor::Allocation { 48 } else { 24 };
        let (_, rela) = named(&sections, rela_name)?;
        expect(
            rela.ty == 4
                && rela.flags == flag_mask
                && rela.va == tags[&addr_tag]
                && rela.size == rela_len
                && tags[&size_tag] == rela.size
                && rela.entsize == 24
                && rela.link == sym_i,
            "rela section/dynamic metadata mismatch",
        )?;
        match flavor {
            Flavor::Data => expect(tags[&9] == rela.entsize, "bad DT_RELAENT")?,
            Flavor::Function(_) | Flavor::Allocation => {
                let (got_i, _) = named(&sections, b".got.plt")?;
                expect(
                    tags[&20] == 7 && rela.info == got_i,
                    "bad DT_PLTREL or ELF .rela.plt target section",
                )?;
            }
        }
    }
    Ok(Profile {
        b,
        sections,
        tags,
        strings,
        symbols,
        first,
        last,
        total,
    })
}

fn consumer_got(p: &Profile<'_>) -> Check<u64> {
    expect(
        name(p.strings, p.tags[&1])? == SONAME_PROVIDER,
        "unsupported dependency name",
    )?;
    let (_, rela) = named(&p.sections, b".rela.dyn")?;
    let rec = rela.bytes(p.b)?;
    let (addr, info) = (w64(rec, 0), w64(rec, 8));
    expect(
        info as u32 == GLOB_DAT && w64(rec, 16) == 0,
        "expected one explicit-addend GLOB_DAT with addend zero",
    )?;
    let idx = (info >> 32) as usize;
    expect(
        (1..p.symbols.len()).contains(&idx),
        "GLOB_DAT symbol index absent",
    )?;
    let import = &p.symbols[idx];
    expect(
        import[4] == 0x11
            && import[5] == 0
            && w16(import, 6) == 0
            && w64(import, 8) == 0
            && w64(import, 16) == 0
            && name(p.strings, w32(import, 0).into())? == OBJECT,
        "expected exact undefined GLOBAL DEFAULT STT_OBJECT",
    )?;
    // The only other non-null dynsym must be the owned 3-instruction entry.
    let function = &p.symbols[3 - idx];
    let (text_i, text) = named(&p.sections, b".text")?;
    let entry = w64(function, 8);
    let code_size = w64(function, 16);
    expect(
        function[4] == 0x12
            && function[5] == 0
            && usize::from(w16(function, 6)) == text_i
            && text.ty == 1
            && text.flags == SH_ALLOC | SH_EXEC
            && matches!(code_size, 12 | 16)
            && entry.is_multiple_of(4)
            && entry
                .checked_sub(text.va)
                .and_then(|v| v.checked_add(code_size))
                .is_some_and(|end| end <= text.size)
            && name(p.strings, w32(function, 0).into())? == FUNCTION,
        "expected exact defined fixture function",
    )?;
    let (_, got) = named(&p.sections, b".got")?;
    expect(
        got.ty == 1
            && got.flags == SH_ALLOC | SH_WRITE
            && got.size == 8
            && got.va == addr
            && addr.is_multiple_of(8)
            && got.bytes(p.b)? == [0; 8],
        "destination must be the initialized, exact writable GOT slot",
    )?;
    Ok(addr)
}

fn provider_object(p: &Profile<'_>) -> Check<u64> {
    let sym = &p.symbols[1];
    let (ro_i, ro) = named(&p.sections, b".rodata")?;
    let addr = w64(sym, 8);
    expect(
        sym[4] == 0x11
            && sym[5] == 0
            && usize::from(w16(sym, 6)) == ro_i
            && ro.ty == 1
            && ro.flags == SH_ALLOC
            && ro.size == 4
            && w64(sym, 16) == 4
            && addr == ro.va
            && addr.is_multiple_of(4)
            && name(p.strings, w32(sym, 0).into())? == OBJECT,
        "expected exact defined GLOBAL DEFAULT 4-byte object in immutable .rodata",
    )?;
    Ok(addr)
}

fn function_consumer_got(p: &Profile<'_>, entry: ConsumerEntry) -> Check<u64> {
    expect(
        name(p.strings, p.tags[&1])? == entry.dependency(),
        "unsupported function dependency name",
    )?;
    let (_, rela) = named(&p.sections, b".rela.plt")?;
    let rec = rela.bytes(p.b)?;
    let (addr, info) = (w64(rec, 0), w64(rec, 8));
    expect(
        info as u32 == JUMP_SLOT && w64(rec, 16) == 0,
        "expected one eager JUMP_SLOT with explicit addend zero",
    )?;
    let idx = (info >> 32) as usize;
    expect(
        (1..p.symbols.len()).contains(&idx),
        "PLT relocation symbol index absent",
    )?;
    let import = &p.symbols[idx];
    expect(
        import[4] == 0x12
            && import[5] == 0
            && w16(import, 6) == 0
            && w64(import, 8) == 0
            && w64(import, 16) == 0
            && name(p.strings, w32(import, 0).into())? == entry.imported_symbol(),
        "expected exact undefined GLOBAL DEFAULT STT_FUNC",
    )?;
    let symbol = &p.symbols[3 - idx];
    let (text_i, text) = named(&p.sections, b".text")?;
    expect(
        symbol[4] == 0x12
            && symbol[5] == 0
            && usize::from(w16(symbol, 6)) == text_i
            && text.ty == 1
            && text.flags == SH_ALLOC | SH_EXEC
            && text.size == 24
            && w64(symbol, 8) == text.va
            && text.va.is_multiple_of(4)
            && w64(symbol, 16) == text.size
            && name(p.strings, w32(symbol, 0).into())? == entry.name(),
        "expected exact defined consumer fixture entry",
    )?;
    let (_, plt) = named(&p.sections, b".plt")?;
    expect(
        plt.ty == 1
            && plt.flags == (SH_ALLOC | SH_EXEC | SH_AARCH64_PURECODE)
            && plt.size == 48
            && plt.va.is_multiple_of(16)
            && add(text.va, text.size)? == plt.va,
        "expected one A64 PLT0 and one regular PLT entry",
    )?;
    let (_, got) = named(&p.sections, b".got.plt")?;
    expect(
        got.ty == 1
            && got.flags == SH_ALLOC | SH_WRITE
            && got.size == 32
            && got.va == p.tags[&3]
            && addr == add(got.va, 24)?
            && addr.is_multiple_of(8),
        "JUMP_SLOT must target the only non-reserved writable PLT GOT entry",
    )?;
    let raw = got.bytes(p.b)?;
    // This exact LLD fixture uses three initially zero resolver words, then
    // the unrelocated VA of PLT0. The caller overwrites the fourth word before
    // exposing the image. Nothing in this profile installs a lazy resolver.
    expect(
        raw[..24] == [0; 24] && w64(raw, 24) == plt.va,
        "unexpected raw PLT GOT state",
    )?;
    Ok(addr)
}

fn provider_function(p: &Profile<'_>, entry: ConsumerEntry) -> Check<u64> {
    let symbol = &p.symbols[1];
    let (text_i, text) = named(&p.sections, b".text")?;
    let addr = w64(symbol, 8);
    expect(
        symbol[4] == 0x12
            && symbol[5] == 0
            && usize::from(w16(symbol, 6)) == text_i
            && text.ty == 1
            && text.flags == SH_ALLOC | SH_EXEC
            && text.size == entry.provider_size()
            && addr == text.va
            && addr.is_multiple_of(4)
            && w64(symbol, 16) == text.size
            && name(p.strings, w32(symbol, 0).into())? == entry.imported_symbol(),
        "expected exact defined GLOBAL DEFAULT provider function of the profile's size in RX .text",
    )?;
    Ok(addr)
}

#[derive(Clone, Copy)]
enum AllocRole {
    Allocate,
    Free,
}

impl AllocRole {
    fn parse(name: &[u8]) -> Check<Self> {
        match name {
            b"malloc" => Ok(Self::Allocate),
            b"free" => Ok(Self::Free),
            _ => Err("unsupported allocation symbol"),
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Allocate => 0,
            Self::Free => 1,
        }
    }

    fn marker_word(self) -> u32 {
        match self {
            Self::Allocate => 0xd420_e220, // LLVM BRK #0x711
            Self::Free => 0xd420_e240,     // LLVM BRK #0x712
        }
    }
}

struct AllocationConsumer {
    got: [u64; 2],
    entry: u64,
}

fn allocation_consumer(p: &Profile<'_>) -> Check<AllocationConsumer> {
    expect(
        name(p.strings, p.tags[&1])? == ALLOCATION_SONAME,
        "unsupported allocation dependency name",
    )?;
    let (text_i, text) = named(&p.sections, b".text")?;
    let (_, plt) = named(&p.sections, b".plt")?;
    let (_, got) = named(&p.sections, b".got.plt")?;
    expect(
        text.ty == 1
            && text.flags == SH_ALLOC | SH_EXEC
            && text.size == 56
            && text.va.is_multiple_of(4),
        "expected exact backed RX allocation consumer text",
    )?;
    expect(
        plt.ty == 1
            && plt.flags == SH_ALLOC | SH_EXEC | SH_AARCH64_PURECODE
            && plt.size == 64
            && plt.va.is_multiple_of(16)
            && add(text.va, text.size)? == plt.va,
        "expected exactly PLT0 and two A64 PLT stubs",
    )?;
    expect(
        got.ty == 1
            && got.flags == SH_ALLOC | SH_WRITE
            && got.size == 40
            && got.va == p.tags[&3]
            && got.va.is_multiple_of(8),
        "expected reserved PLT GOT prefix followed by two writable slots",
    )?;
    let raw = got.bytes(p.b)?;
    expect(
        raw[..24] == [0; 24] && w64(raw, 24) == plt.va && w64(raw, 32) == plt.va,
        "allocation GOT prefix or raw PLT0 pointers do not match",
    )?;

    let (_, rela) = named(&p.sections, b".rela.plt")?;
    let records = rela.bytes(p.b)?.as_chunks::<24>().0;
    let mut roles = [None; 2];
    let mut imported_indices = [false; 4];
    for record in records {
        let (addr, info) = (w64(record, 0), w64(record, 8));
        expect(
            info as u32 == JUMP_SLOT && w64(record, 16) == 0,
            "allocation PLT requires ordinary JUMP_SLOT and zero addend",
        )?;
        let idx = us(info >> 32)?;
        expect(
            (1..p.symbols.len()).contains(&idx) && !imported_indices[idx],
            "allocation PLT contains absent or repeated symbol index",
        )?;
        let sym = &p.symbols[idx];
        expect(
            sym[4] == 0x12
                && sym[5] == 0
                && w16(sym, 6) == 0
                && w64(sym, 8) == 0
                && w64(sym, 16) == 0,
            "expected undefined GLOBAL DEFAULT allocation STT_FUNC",
        )?;
        let role = AllocRole::parse(name(p.strings, w32(sym, 0).into())?)?;
        let i = role.index();
        expect(
            addr == add(got.va, 24 + 8 * i as u64)? && roles[i].is_none(),
            "allocation JUMP_SLOT has overlapping, repeated, or incorrect role address",
        )?;
        roles[i] = Some(addr);
        imported_indices[idx] = true;
    }
    let [Some(alloc), Some(free)] = roles else {
        return Err("both allocation roles are required");
    };
    let idx = imported_indices[1..]
        .iter()
        .position(|&imported| !imported)
        .ok_or("no consumer allocation entry symbol")?
        + 1;
    let entry = &p.symbols[idx];
    expect(
        entry[4] == 0x12
            && entry[5] == 0
            && usize::from(w16(entry, 6)) == text_i
            && w64(entry, 8) == text.va
            && w64(entry, 16) == text.size
            && name(p.strings, w32(entry, 0).into())? == ALLOCATION_ENTRY,
        "expected exact defined consumer allocation function",
    )?;
    Ok(AllocationConsumer {
        got: [alloc, free],
        entry: text.va,
    })
}

fn allocation_markers(p: &Profile<'_>) -> Check<[u64; 2]> {
    let (text_i, text) = named(&p.sections, b".text")?;
    expect(
        text.ty == 1
            && text.flags == SH_ALLOC | SH_EXEC
            && text.size == 8
            && text.va.is_multiple_of(4),
        "expected exactly two 4-byte backed RX allocation markers",
    )?;
    let code = text.bytes(p.b)?;
    let mut roles = [None; 2];
    for sym in &p.symbols[1..] {
        let role = AllocRole::parse(name(p.strings, w32(sym, 0).into())?)?;
        let i = role.index();
        let addr = add(text.va, i as u64 * 4)?;
        expect(
            sym[4] == 0x12
                && sym[5] == 0
                && usize::from(w16(sym, 6)) == text_i
                && w64(sym, 8) == addr
                && w64(sym, 16) == 4
                && roles[i].is_none()
                && w32(code, i * 4) == role.marker_word(),
            "allocation marker symbol, extent, or exact marker bytes do not match its role",
        )?;
        roles[i] = Some(addr);
    }
    let [Some(alloc), Some(free)] = roles else {
        return Err("both allocation marker roles are required");
    };
    Ok([alloc, free])
}

/// Plan the exact owned malloc/free imports. Both relocations are eager:
/// a caller must stage both writes before any guest visibility, and may use
/// their exact verified RX marker addresses only as its closed dispatch gates.
pub fn plan_allocation_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> Result<AllocationImportPlan, ImportError> {
    let c = inspect(consumer, consumer_base, true, Flavor::Allocation)
        .map_err(ImportError::Consumer)?;
    let p = inspect(provider, provider_base, false, Flavor::Allocation)
        .map_err(ImportError::Provider)?;
    check_pair(&c, &p)?;
    let allocation = allocation_consumer(&c).map_err(ImportError::Consumer)?;
    let [alloc_marker, free_marker] = allocation_markers(&p).map_err(ImportError::Provider)?;
    Ok(AllocationImportPlan {
        alloc_got: add(consumer_base, allocation.got[0]).map_err(ImportError::Consumer)?,
        free_got: add(consumer_base, allocation.got[1]).map_err(ImportError::Consumer)?,
        alloc_marker: add(provider_base, alloc_marker).map_err(ImportError::Provider)?,
        free_marker: add(provider_base, free_marker).map_err(ImportError::Provider)?,
        consumer_entry: add(consumer_base, allocation.entry).map_err(ImportError::Consumer)?,
    })
}

fn check_pair(c: &Profile<'_>, p: &Profile<'_>) -> Result<(), ImportError> {
    expect(
        c.last < p.first || p.last < c.first,
        "loaded image page extents overlap",
    )
    .map_err(ImportError::Pair)?;
    expect(
        add(c.total, p.total).map_err(ImportError::Pair)? <= MAX_MAPPED_BYTES as u64
            && 6 <= MAX_REGIONS,
        "pair exceeds guest memory bounds",
    )
    .map_err(ImportError::Pair)
}

/// Plan one eager function import between explicitly supplied first-party
/// consumer and provider. The caller must stage the write before the binary
/// is guest-visible. No DT_NEEDED path search or lazy binding is performed.
pub fn plan_function_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> Result<FunctionImportPlan, ImportError> {
    plan_function_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        ConsumerEntry::Standalone,
    )
}

/// Plan the alternate owned JNI fixture; requires precisely the public
/// Java_com_example_nativefixture_Smoke_nativeAnswer AArch64 export.
pub fn plan_jni_function_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> Result<FunctionImportPlan, ImportError> {
    plan_function_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        ConsumerEntry::Jni,
    )
}

/// Plan the separate owned C-ABI fixture with the sole eager dependency
/// libowned_memcpy_support.so and the defined memcpy symbol. This doesn't
/// execute the provider body or route calls to a native library.
pub fn plan_memcpy_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> Result<FunctionImportPlan, ImportError> {
    plan_function_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        ConsumerEntry::Memcpy,
    )
}

fn plan_function_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    entry: ConsumerEntry,
) -> Result<FunctionImportPlan, ImportError> {
    let c = inspect(consumer, consumer_base, true, Flavor::Function(entry))
        .map_err(ImportError::Consumer)?;
    let p = inspect(provider, provider_base, false, Flavor::Function(entry))
        .map_err(ImportError::Provider)?;
    check_pair(&c, &p)?;
    let got = function_consumer_got(&c, entry).map_err(ImportError::Consumer)?;
    let function = provider_function(&p, entry).map_err(ImportError::Provider)?;
    Ok(FunctionImportPlan {
        got_addr: add(consumer_base, got).map_err(ImportError::Consumer)?,
        function_addr: add(provider_base, function).map_err(ImportError::Provider)?,
    })
}

/// Link only the explicit owned consumer/provider input bytes. No other files
/// are discovered, even if an unsupported dependency name appears.
pub fn plan_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> Result<ImportPlan, ImportError> {
    let c = inspect(consumer, consumer_base, true, Flavor::Data).map_err(ImportError::Consumer)?;
    let p = inspect(provider, provider_base, false, Flavor::Data).map_err(ImportError::Provider)?;
    check_pair(&c, &p)?;
    let got = consumer_got(&c).map_err(ImportError::Consumer)?;
    let object = provider_object(&p).map_err(ImportError::Provider)?;
    Ok(ImportPlan {
        got_addr: add(consumer_base, got).map_err(ImportError::Consumer)?,
        object_addr: add(provider_base, object).map_err(ImportError::Provider)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const C: &[u8] = include_bytes!("../fixtures/arm_import/libconsumer.so");
    const P42: &[u8] = include_bytes!("../fixtures/arm_import/libprovider42.so");
    const P99: &[u8] = include_bytes!("../fixtures/arm_import/libprovider99.so");
    const CB: u64 = 0x4000_0000;
    const PB: u64 = 0x5000_0000;

    const F: &[u8] = include_bytes!("../fixtures/arm_function_import/libconsumer.so");
    const F42: &[u8] = include_bytes!("../fixtures/arm_function_import/libprovider42.so");
    const F99: &[u8] = include_bytes!("../fixtures/arm_function_import/libprovider99.so");

    #[test]
    fn true_plt_import_pairs_and_profiles_are_separate() {
        for (cb, pb) in [(CB, PB), (0x1_7000_0000, 0x1_6000_0000)] {
            for provider in [F42, F99] {
                assert_eq!(
                    plan_function_import_pair(F, cb, provider, pb),
                    Ok(FunctionImportPlan {
                        got_addr: cb + 0x20378,
                        function_addr: pb + 0x101fc,
                    })
                );
            }
        }
        assert!(plan_import_pair(F, CB, F42, PB).is_err());
        assert!(plan_jni_function_import_pair(F, CB, F42, PB).is_err());
        assert!(plan_function_import_pair(C, CB, F42, PB).is_err());
        assert!(plan_function_import_pair(F, CB, P42, PB).is_err());
        assert!(plan_function_import_pair(F, CB, F42, CB + ALIGN).is_err());
    }

    #[test]
    fn refuses_unsupported_plt_record_or_lazy_got_state() {
        for (offset, word) in [
            (0x240, 0x20370u64), // reserved resolver word, not the import slot
            (0x248, (2u64 << 32) | u64::from(GLOB_DAT)),
            (0x248, (3u64 << 32) | u64::from(JUMP_SLOT)),
            (0x250, 1), // nonzero addend
            (0x378, 0), // raw slot must point at the ordinary linker's PLT0
        ] {
            let mut consumer = F.to_vec();
            consumer[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
            assert!(matches!(
                plan_function_import_pair(&consumer, CB, F42, PB),
                Err(ImportError::Consumer(_))
            ));
        }
    }

    const ALLOC_C: &[u8] = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    const ALLOC_P: &[u8] = include_bytes!("../fixtures/arm_alloc/libowned_alloc.so");

    #[test]
    fn owned_dual_allocation_plan_resolves_by_role_not_record_order() {
        let mut reversed = ALLOC_C.to_vec();
        let (malloc, free) = reversed[0x258..0x288].split_at_mut(24);
        malloc.swap_with_slice(free);
        for (cb, pb) in [(CB, PB), (0x2_5000_0000, 0x1_4000_0000)] {
            let expected = Ok(AllocationImportPlan {
                alloc_got: cb + 0x203d8,
                free_got: cb + 0x203e0,
                alloc_marker: pb + 0x10218,
                free_marker: pb + 0x1021c,
                consumer_entry: cb + 0x10288,
            });
            assert_eq!(
                plan_allocation_import_pair(ALLOC_C, cb, ALLOC_P, pb),
                expected
            );
            assert_eq!(
                plan_allocation_import_pair(&reversed, cb, ALLOC_P, pb),
                expected
            );
        }
        assert!(plan_memcpy_import_pair(ALLOC_C, CB, ALLOC_P, PB).is_err());
        assert!(plan_function_import_pair(ALLOC_C, CB, ALLOC_P, PB).is_err());
        assert!(plan_jni_function_import_pair(ALLOC_C, CB, ALLOC_P, PB).is_err());
        assert!(plan_allocation_import_pair(F, CB, ALLOC_P, PB).is_err());
        assert!(plan_allocation_import_pair(ALLOC_C, CB, F42, PB).is_err());
        assert!(matches!(
            plan_allocation_import_pair(ALLOC_C, CB, ALLOC_P, CB + ALIGN),
            Err(ImportError::Pair(_))
        ));
    }

    #[test]
    fn refuses_wrong_allocation_slots_repeated_indices_and_markers() {
        for (offset, value) in [
            (0x258, 0x203e0u64),                          // malloc incorrectly uses free slot
            (0x270, 0x203d8),                             // free overlaps malloc GOT patch
            (0x278, (2u64 << 32) | u64::from(JUMP_SLOT)), // repeated symbol
            (0x260, (2u64 << 32) | u64::from(GLOB_DAT)),  // wrong relocation
            (0x268, 1),                                   // nonzero addend
            (0x3c0, 1),                                   // reserved raw GOT word isn't empty
            (0x3e0, 0x102c4),                             // wrong raw lazy pointer
        ] {
            let mut consumer = ALLOC_C.to_vec();
            consumer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            assert!(matches!(
                plan_allocation_import_pair(&consumer, CB, ALLOC_P, PB),
                Err(ImportError::Consumer(_))
            ));
        }
        let mut provider = ALLOC_P.to_vec();
        provider[0x218..0x21c].copy_from_slice(&0xd420_e240u32.to_le_bytes()); // free marker in malloc
        assert!(matches!(
            plan_allocation_import_pair(ALLOC_C, CB, &provider, PB),
            Err(ImportError::Provider(_))
        ));
    }

    const MEMCPY_CONSUMER: &[u8] = include_bytes!("../fixtures/arm_memcpy/libconsumer.so");
    const MEMCPY_PROVIDER: &[u8] =
        include_bytes!("../fixtures/arm_memcpy/libowned_memcpy_support.so");

    #[test]
    fn owned_memcpy_import_has_separate_symbol_and_soname_policy() {
        for (cb, pb) in [(CB, PB), (0x1_5000_0000, 0x2_4000_0000)] {
            assert_eq!(
                plan_memcpy_import_pair(MEMCPY_CONSUMER, cb, MEMCPY_PROVIDER, pb),
                Ok(FunctionImportPlan {
                    got_addr: cb + 0x20378,
                    function_addr: pb + 0x101fc
                })
            );
        }
        assert!(plan_function_import_pair(MEMCPY_CONSUMER, CB, MEMCPY_PROVIDER, PB).is_err());
        assert!(plan_jni_function_import_pair(MEMCPY_CONSUMER, CB, MEMCPY_PROVIDER, PB).is_err());
        assert!(plan_memcpy_import_pair(F, CB, MEMCPY_PROVIDER, PB).is_err());
        assert!(matches!(
            plan_memcpy_import_pair(MEMCPY_CONSUMER, CB, F42, PB),
            Err(ImportError::Provider(_))
        ));
        assert!(matches!(
            plan_memcpy_import_pair(MEMCPY_CONSUMER, CB, MEMCPY_PROVIDER, CB + ALIGN),
            Err(ImportError::Pair(_))
        ));
        let mut wrong_size = MEMCPY_PROVIDER.to_vec();
        // Provider's single defined dynsym record's st_size field.
        wrong_size[0x190 + 24 + 16..0x190 + 24 + 24].copy_from_slice(&8u64.to_le_bytes());
        assert!(matches!(
            plan_memcpy_import_pair(MEMCPY_CONSUMER, CB, &wrong_size, PB),
            Err(ImportError::Provider(_))
        ));
    }

    #[test]
    fn genuine_pairs_at_independent_bases() {
        for provider in [P42, P99] {
            for (cb, pb) in [(CB, PB), (PB + 0x10000, CB + 0x80000)] {
                assert_eq!(
                    plan_import_pair(C, cb, provider, pb),
                    Ok(ImportPlan {
                        got_addr: cb + 0x20320,
                        object_addr: pb + 0x1fc
                    }),
                );
            }
        }
    }

    #[test]
    fn rejects_overlapping_bias_ranges_and_wrap() {
        assert!(matches!(
            plan_import_pair(C, CB, P42, CB + ALIGN),
            Err(ImportError::Pair(_))
        ));
        assert!(matches!(
            plan_import_pair(C, 1, P42, PB),
            Err(ImportError::Consumer(_))
        ));
        assert!(matches!(
            plan_import_pair(C, CB, P42, !(ALIGN - 1)),
            Err(ImportError::Provider(_))
        ));
    }

    #[test]
    fn refuses_nonzero_addend_unresolved_index_and_fake_target() {
        for (offset, word) in [
            (0x250, 1u64),
            (0x248, u64::from(GLOB_DAT)),
            (0x240, 0x20270),
            (0x248, (2u64 << 32) | 1027),
        ] {
            let mut consumer = C.to_vec();
            consumer[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
            assert!(matches!(
                plan_import_pair(&consumer, CB, P42, PB),
                Err(ImportError::Consumer(_))
            ));
        }
    }

    #[test]
    fn refuses_name_mismatches_and_unsupported_sym_kinds() {
        let mut consumer = C.to_vec();
        let needed = consumer
            .windows(SONAME_PROVIDER.len())
            .position(|w| w == SONAME_PROVIDER)
            .unwrap();
        consumer[needed] = b'x';
        assert!(matches!(
            plan_import_pair(&consumer, CB, P42, PB),
            Err(ImportError::Consumer(_))
        ));
        let mut provider = P42.to_vec();
        provider[0x190 + 24 + 4] = 0x1a; // STT_GNU_IFUNC, not a scalar object.
        assert!(matches!(
            plan_import_pair(C, CB, &provider, PB),
            Err(ImportError::Provider(_))
        ));
    }
}
