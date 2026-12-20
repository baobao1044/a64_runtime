//! Run the *arithmetic kernel* at the entry of a static AArch64 fixture.
//! This is deliberately not a process loader: no guest address is mapped,
//! no imports or relocations are resolved, and no ELF bytes execute as host code.

use crate::decode::{self, DecodeError};
use crate::elf::{self, ElfError, ElfKind, PF_R, PF_X};
use crate::{RunError, native, reference};
use std::fmt;

const MAX_WORDS: usize = 4096;
const MAX_SECTIONS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Native,
    Reference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfRunError {
    Elf(ElfError),
    Layout(&'static str),
    Decode(DecodeError),
    Run(RunError),
}

impl fmt::Display for ElfRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => write!(f, "ELF inspection: {e}"),
            Self::Layout(reason) => write!(f, "unsupported entry fixture: {reason}"),
            Self::Decode(e) => write!(f, "entry decode: {e}"),
            Self::Run(e) => write!(f, "entry execution: {e}"),
        }
    }
}

impl std::error::Error for ElfRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Elf(e) => Some(e),
            Self::Decode(e) => Some(e),
            Self::Run(e) => Some(e),
            Self::Layout(_) => None,
        }
    }
}

fn field<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N], ElfRunError> {
    b.get(off..)
        .and_then(|s| s.first_chunk::<N>())
        .copied()
        .ok_or(ElfRunError::Layout("truncated header field"))
}

fn offset(n: u64) -> Result<usize, ElfRunError> {
    usize::try_from(n).map_err(|_| ElfRunError::Layout("file offset out of range"))
}

fn span(b: &[u8], at: usize, len: usize) -> Result<&[u8], ElfRunError> {
    b.get(at..)
        .and_then(|tail| tail.get(..len))
        .ok_or(ElfRunError::Layout("file range out of bounds"))
}

// The inspection API intentionally ignores non-LOAD records. Use allowlists
// here so unknown dynamic-linker/relocation formats cannot silently pass.
pub(crate) fn static_metadata(b: &[u8]) -> Result<(), ElfRunError> {
    static_metadata_with_profile(b, false)
}

/// Separately bounded TLS-template consumers opt in only after their own PH proof.
pub(crate) fn static_tls_metadata(b: &[u8]) -> Result<(), ElfRunError> {
    static_metadata_with_profile(b, true)
}

fn static_metadata_with_profile(b: &[u8], allow_tls: bool) -> Result<(), ElfRunError> {
    let phoff = offset(u64::from_le_bytes(field(b, 32)?))?;
    let phnum = usize::from(u16::from_le_bytes(field(b, 56)?));
    for p in span(b, phoff, phnum * 56)?.as_chunks::<56>().0 {
        match u32::from_le_bytes(field(p, 0)?) {
            7 if allow_tls => {} // separately validated PT_TLS
            0 | 1 | 6 => {}      // NULL, LOAD, PHDR
            0x6474_e551 if u32::from_le_bytes(field(p, 4)?) & PF_X == 0 => {} // GNU_STACK
            _ => return Err(ElfRunError::Layout("non-static or unknown program header")),
        }
    }

    let at = offset(u64::from_le_bytes(field(b, 40)?))?;
    let ent = usize::from(u16::from_le_bytes(field(b, 58)?));
    let num = usize::from(u16::from_le_bytes(field(b, 60)?));
    let names = usize::from(u16::from_le_bytes(field(b, 62)?));
    if at == 0 && num == 0 && names == 0 {
        return Ok(()); // stripped, no advertised section/relocation table
    }
    if at < 64 || ent != 64 || num == 0 || num > MAX_SECTIONS || names >= num {
        return Err(ElfRunError::Layout("invalid or extended section table"));
    }
    for (i, s) in span(b, at, num * ent)?.chunks_exact(ent).enumerate() {
        let ty = u32::from_le_bytes(field(s, 4)?);
        if i == 0 && ty != 0 {
            return Err(ElfRunError::Layout("section zero is not SHT_NULL"));
        }
        match ty {
            0 | 8 => {} // NULL, NOBITS (neither has file content)
            1..=3 => {
                // PROGBITS, SYMTAB, STRTAB
                let pos = offset(u64::from_le_bytes(field(s, 24)?))?;
                let size = offset(u64::from_le_bytes(field(s, 32)?))?;
                span(b, pos, size)?;
            }
            _ => {
                return Err(ElfRunError::Layout(
                    "unsupported section (including relocation or dynamic metadata)",
                ));
            }
        }
    }
    Ok(())
}

/// Interpret or locally translate the contiguous, file-backed suffix of the
/// fixture's sole RX load, from e_entry to p_filesz. No BSS is read. The suffix
/// must be 1..=4096 whole words ending exactly in RET X30, with no padding.
/// Every word (including unreachable ones) must decode to our closed X0 IR;
/// every branch must stay in that suffix. The budget includes RET.
pub fn run_entry(
    bytes: &[u8],
    initial: u64,
    budget: u64,
    backend: Backend,
) -> Result<u64, ElfRunError> {
    let image = elf::inspect_elf64_aarch64(bytes).map_err(ElfRunError::Elf)?;
    if image.kind != ElfKind::Executable || image.entry == 0 {
        return Err(ElfRunError::Layout("requires ET_EXEC with nonzero entry"));
    }
    static_metadata(bytes)?;
    let mut rx = image
        .load_segments
        .iter()
        .filter(|s| s.flags & PF_X != 0 && s.memory_size != 0);
    let s = rx
        .next()
        .ok_or(ElfRunError::Layout("missing executable load"))?;
    if rx.next().is_some() || s.flags != (PF_R | PF_X) {
        return Err(ElfRunError::Layout("requires exactly one nonempty RX load"));
    }
    let delta = image
        .entry
        .checked_sub(s.virtual_address)
        .ok_or(ElfRunError::Layout("entry outside RX load"))?;
    let length = s
        .file_size
        .checked_sub(delta)
        .ok_or(ElfRunError::Layout("entry not file-backed"))?;
    if length == 0 || length % 4 != 0 || length > (MAX_WORDS * 4) as u64 {
        return Err(ElfRunError::Layout("invalid or oversized entry code span"));
    }
    let start = s
        .file_offset
        .checked_add(delta)
        .ok_or(ElfRunError::Layout("entry offset overflow"))?;
    if start % 4 != 0 {
        return Err(ElfRunError::Layout("entry file offset not word aligned"));
    }
    let code = span(bytes, offset(start)?, length as usize)?;
    let words: Vec<u32> = code
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    let ops = decode::decode(&words).map_err(ElfRunError::Decode)?;
    match backend {
        Backend::Native => native::run(&ops, initial, budget),
        Backend::Reference => reference::run(&ops, initial, budget),
    }
    .map_err(ElfRunError::Run)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RET: u32 = 0xd65f_03c0;
    const ENTRY: u64 = 0x40_0100;

    fn put(b: &mut [u8], off: usize, value: &[u8]) {
        b[off..off + value.len()].copy_from_slice(value);
    }

    fn fixture(words: &[u32]) -> Vec<u8> {
        let mut b = vec![0; 0x100];
        put(&mut b, 0, b"\x7fELF\x02\x01\x01");
        put(&mut b, 16, &2u16.to_le_bytes());
        put(&mut b, 18, &183u16.to_le_bytes());
        put(&mut b, 20, &1u32.to_le_bytes());
        put(&mut b, 24, &ENTRY.to_le_bytes());
        put(&mut b, 32, &64u64.to_le_bytes());
        put(&mut b, 52, &64u16.to_le_bytes());
        put(&mut b, 54, &56u16.to_le_bytes());
        put(&mut b, 56, &1u16.to_le_bytes());
        put(&mut b, 64, &1u32.to_le_bytes());
        put(&mut b, 68, &5u32.to_le_bytes());
        put(&mut b, 72, &0x100u64.to_le_bytes());
        put(&mut b, 80, &ENTRY.to_le_bytes());
        let size = (words.len() * 4) as u64;
        put(&mut b, 96, &size.to_le_bytes());
        put(&mut b, 104, &size.to_le_bytes());
        put(&mut b, 112, &4u64.to_le_bytes());
        for w in words {
            b.extend_from_slice(&w.to_le_bytes());
        }
        b
    }

    fn result(b: &[u8]) -> Result<u64, ElfRunError> {
        run_entry(b, 7, 10, Backend::Reference)
    }

    #[test]
    fn executes_from_entry_not_from_segment_start() {
        let mut b = fixture(&[0, 0x9100_a800, RET]); // entry skips inert prefix; ADD X0,#42
        put(&mut b, 24, &(ENTRY + 4).to_le_bytes());
        assert_eq!(result(&b), Ok(49));
        assert_eq!(
            run_entry(&b, 7, 1, Backend::Reference),
            Err(ElfRunError::Run(RunError::Budget))
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(run_entry(&b, 7, 2, Backend::Native), Ok(49));
    }

    #[test]
    fn rejects_dynamic_loader_and_shared_objects() {
        for ty in [2u32, 3, 7] {
            // DYNAMIC, INTERP, TLS
            let mut b = fixture(&[RET]);
            put(&mut b, 56, &2u16.to_le_bytes());
            put(&mut b, 120, &ty.to_le_bytes());
            assert!(matches!(result(&b), Err(ElfRunError::Layout(_))));
        }
        let mut b = fixture(&[RET]);
        put(&mut b, 16, &3u16.to_le_bytes());
        assert!(matches!(result(&b), Err(ElfRunError::Layout(_))));
    }

    #[test]
    fn rejects_relocations_and_incomplete_section_headers() {
        for ty in [4u32, 9, 19, 0x6000_0002] {
            // RELA, REL, RELR, Android packed RELA
            let mut b = fixture(&[RET]);
            let at = 0x108usize;
            b.resize(at + 2 * 64, 0);
            put(&mut b, 40, &(at as u64).to_le_bytes());
            put(&mut b, 58, &64u16.to_le_bytes());
            put(&mut b, 60, &2u16.to_le_bytes());
            put(&mut b, at + 64 + 4, &ty.to_le_bytes());
            assert!(matches!(result(&b), Err(ElfRunError::Layout(_))));
            assert!(matches!(result(&b[..at + 64]), Err(ElfRunError::Layout(_))));
        }
    }

    #[test]
    fn validates_entire_bounded_code_range_before_either_backend() {
        for backend in [Backend::Reference, Backend::Native] {
            for words in [
                &[RET, 0xffff_ffff, RET][..],
                &[0x9100_0400],
                &[0xb5ff_ffe0, RET],
            ] {
                let b = fixture(words);
                assert!(matches!(
                    run_entry(&b, 0, 4, backend),
                    Err(ElfRunError::Decode(_))
                ));
            }
            let b = fixture(&vec![RET; MAX_WORDS + 1]);
            assert!(matches!(
                run_entry(&b, 0, 1, backend),
                Err(ElfRunError::Layout(_))
            ));
        }
    }

    #[test]
    fn rejects_bss_entry_and_overlapping_loads() {
        let mut b = fixture(&[RET]);
        put(&mut b, 104, &8u64.to_le_bytes());
        put(&mut b, 24, &(ENTRY + 4).to_le_bytes());
        assert!(matches!(result(&b), Err(ElfRunError::Elf(_))));
        let mut b = fixture(&[RET]);
        b.copy_within(64..120, 120);
        put(&mut b, 56, &2u16.to_le_bytes());
        assert!(matches!(result(&b), Err(ElfRunError::Elf(_))));
    }

    #[test]
    fn rejects_non_word_slices_and_missing_sections() {
        let mut b = fixture(&[RET]);
        put(&mut b, 96, &5u64.to_le_bytes());
        put(&mut b, 104, &5u64.to_le_bytes());
        b.push(0);
        assert!(matches!(result(&b), Err(ElfRunError::Layout(_))));
        let mut b = fixture(&[RET]);
        put(&mut b, 40, &u64::MAX.to_le_bytes());
        put(&mut b, 58, &64u16.to_le_bytes());
        put(&mut b, 60, &1u16.to_le_bytes());
        assert!(matches!(result(&b), Err(ElfRunError::Layout(_))));
    }
}
