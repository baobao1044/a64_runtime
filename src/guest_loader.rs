//! Map a supported static AArch64 executable into isolated guest byte vectors.
//! This is not a dynamic linker or a process launcher; it creates no host mapping.
use crate::elf::{self, ElfError, ElfKind, PF_R, PF_W, PF_X};
use crate::elf_exec::{self, ElfRunError};
use crate::guest_mem::{GuestMemory, MemError, Perms};
use std::fmt;

#[derive(Debug)]
pub struct MappedExec {
    pub entry: u64,
    pub memory: GuestMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    Elf(ElfError),
    Unsupported(&'static str),
    Metadata(ElfRunError),
    Memory(MemError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => write!(f, "ELF inspection: {e}"),
            Self::Unsupported(s) => f.write_str(s),
            Self::Metadata(e) => write!(f, "static mapping: {e}"),
            Self::Memory(e) => write!(f, "guest mapping: {e}"),
        }
    }
}
impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Elf(e) => Some(e),
            Self::Metadata(e) => Some(e),
            Self::Memory(e) => Some(e),
            Self::Unsupported(_) => None,
        }
    }
}

fn host_size(n: u64) -> Result<usize, LoadError> {
    usize::try_from(n).map_err(|_| LoadError::Unsupported("ELF range exceeds host size"))
}

/// Map every nonempty PT_LOAD, preserving its requested permissions. A fresh
/// address space is returned only after *all* ranges and metadata pass.
/// The file prefix is copied; any remaining bytes through p_memsz start at zero.
/// The entry must be nonzero, aligned and point into file-backed executable code.
pub fn map_static_exec(bytes: &[u8]) -> Result<MappedExec, LoadError> {
    let img = elf::inspect_elf64_aarch64(bytes).map_err(LoadError::Elf)?;
    if img.kind != ElfKind::Executable || img.entry == 0 {
        return Err(LoadError::Unsupported(
            "requires ET_EXEC with a nonzero entry",
        ));
    }
    elf_exec::static_metadata(bytes).map_err(LoadError::Metadata)?;
    map_validated_image(bytes, &img)
}

/// Internal, shared copy stage. Callers must prove metadata for this same
/// immutable image with their own explicitly supported loader profile.
pub(crate) fn map_validated_image(
    bytes: &[u8],
    img: &elf::ElfImage,
) -> Result<MappedExec, LoadError> {
    let mut memory = GuestMemory::new();
    for seg in img.load_segments.iter().filter(|s| s.memory_size != 0) {
        let data = bytes
            .get(host_size(seg.file_offset)?..)
            .and_then(|tail| tail.get(..usize::try_from(seg.file_size).ok()?))
            .ok_or(LoadError::Unsupported("load file range out of bounds"))?;
        let p = Perms::from_flags(
            seg.flags & PF_R != 0,
            seg.flags & PF_W != 0,
            seg.flags & PF_X != 0,
        )
        .map_err(LoadError::Memory)?;
        memory
            .map(seg.virtual_address, host_size(seg.memory_size)?, p, data)
            .map_err(LoadError::Memory)?;
    }
    Ok(MappedExec {
        entry: img.entry,
        memory,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::{Access, MAX_MAPPED_BYTES};

    const COUNTDOWN: &[u8] = include_bytes!("../fixtures/native/countdown.elf");
    const START: u64 = 0x400000;
    const DATA: u64 = 0x800000;

    // Construct a second PT_LOAD in the unused space of this first-party file.
    fn with_data(mem: u64, flags: u32) -> Vec<u8> {
        let mut b = COUNTDOWN.to_vec();
        assert_eq!(&b[32..40], &64u64.to_le_bytes());
        assert_eq!(&b[56..58], &1u16.to_le_bytes());
        assert!(u64::from_le_bytes(b[72..80].try_into().unwrap()) >= 176);
        let pos = b.len() as u64;
        b.extend_from_slice(&[10, 20, 30, 40]);
        b[56..58].copy_from_slice(&2u16.to_le_bytes());
        let p = &mut b[120..176];
        p.fill(0);
        p[..4].copy_from_slice(&1u32.to_le_bytes());
        p[4..8].copy_from_slice(&flags.to_le_bytes());
        p[8..16].copy_from_slice(&pos.to_le_bytes());
        p[16..24].copy_from_slice(&DATA.to_le_bytes());
        p[32..40].copy_from_slice(&4u64.to_le_bytes());
        p[40..48].copy_from_slice(&mem.to_le_bytes());
        p[48..56].copy_from_slice(&1u64.to_le_bytes());
        b
    }

    #[test]
    fn real_countdown_is_file_backed_read_execute_not_write() {
        let MappedExec { entry, mut memory } = map_static_exec(COUNTDOWN).unwrap();
        assert_eq!(entry, START);
        assert_eq!((memory.region_count(), memory.mapped_bytes()), (1, 20));
        assert_eq!(memory.fetch_u32(START), Ok(0xd28000a0)); // MOVZ X0, #5
        assert_eq!(memory.fetch_u32(START + 16), Ok(0xd65f03c0)); // RET
        let mut inst = [0; 4];
        memory.read(START, &mut inst).unwrap();
        assert_eq!(u32::from_le_bytes(inst), 0xd28000a0);
        assert_eq!(
            memory.write(START, &[99]),
            Err(MemError::PermissionDenied {
                address: START,
                access: Access::Write
            })
        );
        assert_eq!(
            memory.fetch_u32(START + 20),
            Err(MemError::Unmapped {
                address: START + 20
            })
        );
    }

    #[test]
    fn rw_load_copies_prefix_zero_fills_bss_and_never_executes() {
        let file = with_data(8, PF_R | PF_W);
        let MappedExec { mut memory, .. } = map_static_exec(&file).unwrap();
        drop(file);
        let mut data = [1u8; 8];
        memory.read(DATA, &mut data).unwrap();
        assert_eq!(data, [10, 20, 30, 40, 0, 0, 0, 0]);
        assert_eq!(
            memory.fetch_u32(DATA),
            Err(MemError::PermissionDenied {
                address: DATA,
                access: Access::Execute
            })
        );
        memory.write(DATA + 7, &[11]).unwrap();
        memory.read(DATA + 7, &mut data[..1]).unwrap();
        assert_eq!(data[0], 11);
    }

    #[test]
    fn rejects_wx_and_enforces_total_memory_budget_before_large_allocation() {
        assert!(matches!(
            map_static_exec(&with_data(8, PF_R | PF_W | PF_X)),
            Err(LoadError::Elf(_))
        ));
        assert_eq!(
            map_static_exec(&with_data(MAX_MAPPED_BYTES as u64, PF_R)).unwrap_err(),
            LoadError::Memory(MemError::MemoryLimit)
        );
    }

    #[test]
    fn rejects_absent_entry_shared_objects_and_runtime_linker_metadata() {
        let mut b = COUNTDOWN.to_vec();
        b[24..32].fill(0);
        assert!(matches!(
            map_static_exec(&b),
            Err(LoadError::Unsupported(_))
        ));
        let mut b = COUNTDOWN.to_vec();
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert!(matches!(
            map_static_exec(&b),
            Err(LoadError::Unsupported(_))
        ));
        for kind in [2u32, 3] {
            // PT_DYNAMIC and PT_INTERP
            let mut b = with_data(8, PF_R);
            b[120..124].copy_from_slice(&kind.to_le_bytes());
            assert!(matches!(map_static_exec(&b), Err(LoadError::Metadata(_))));
        }
        let mut b = COUNTDOWN.to_vec();
        let shoff = u64::from_le_bytes(b[40..48].try_into().unwrap()) as usize;
        b[shoff + 64 + 4..shoff + 64 + 8].copy_from_slice(&4u32.to_le_bytes()); // SHT_RELA
        assert!(matches!(map_static_exec(&b), Err(LoadError::Metadata(_))));
    }
}
