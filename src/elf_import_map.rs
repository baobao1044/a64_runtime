//! Stage validated cross-library imports in a fresh guest address space.
//! This is a bounded mapper for the owned ELF profile, not a platform loader.
//! All addresses are guest integers; backing bytes are never executed by the host.

use crate::elf::{ElfError, ElfKind, PF_R, PF_W, PF_X, inspect_elf64_aarch64};
use crate::elf_import::{
    ImportError, plan_allocation_import_pair, plan_function_import_pair, plan_import_pair,
    plan_jni_function_import_pair, plan_memcpy_import_pair,
};
use crate::guest_mem::{GuestMemory, MAX_MAPPED_BYTES, MAX_REGIONS, MemError, Perms};
use std::fmt;

const PAGE: u64 = 4096;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_RX: u32 = PF_R | PF_X;
const PF_RW: u32 = PF_R | PF_W;

#[derive(Debug)]
pub enum ImportMapError {
    Plan(ImportError),
    Layout(ElfError),
    Memory(MemError),
    Unsupported(&'static str),
}

impl fmt::Display for ImportMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(err) => write!(f, "ELF import plan: {err:?}"),
            Self::Layout(err) => write!(f, "ELF import layout: {err}"),
            Self::Memory(err) => write!(f, "ELF import guest memory: {err}"),
            Self::Unsupported(reason) => write!(f, "unsupported ELF import layout: {reason}"),
        }
    }
}

impl std::error::Error for ImportMapError {}
impl From<MemError> for ImportMapError {
    fn from(err: MemError) -> Self {
        Self::Memory(err)
    }
}
use ImportMapError::Unsupported;
type R<T> = Result<T, ImportMapError>;

struct Region<'a> {
    consumer: bool,
    base: u64,
    end: u64,
    flags: u32,
    file: &'a [u8],
}

impl Region<'_> {
    fn len(&self) -> R<usize> {
        as_usize(self.end - self.base)
    }

    fn backed_offset(&self, addr: u64, len: usize) -> Option<usize> {
        let at = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        self.file.get(at..at.checked_add(len)?)?;
        Some(at)
    }
}

fn add(a: u64, b: u64) -> R<u64> {
    a.checked_add(b).ok_or(MemError::AddressOverflow.into())
}

fn as_usize(value: u64) -> R<usize> {
    usize::try_from(value).map_err(|_| Unsupported("host offset conversion overflow"))
}

fn span(input: &[u8], offset: u64, len: u64) -> R<&[u8]> {
    input
        .get(as_usize(offset)?..as_usize(add(offset, len)?)?)
        .ok_or(Unsupported("invalid file span"))
}

fn reject_relro(input: &[u8]) -> R<()> {
    // Called only after the core inspector has validated the complete ELF header.
    let header = span(input, 0, 64)?;
    let start = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let count = u64::from(u16::from_le_bytes(header[56..58].try_into().unwrap()));
    let phdrs = span(input, start, count * 56)?;
    for phdr in phdrs.as_chunks::<56>().0 {
        if u32::from_le_bytes(phdr[..4].try_into().unwrap()) == PT_GNU_RELRO {
            // This narrow mapper has no RELRO sealing path. Never expose it RW.
            return Err(Unsupported("GNU_RELRO is not supported for import pairs"));
        }
    }
    Ok(())
}

fn collect_regions<'a>(
    output: &mut Vec<Region<'a>>,
    input: &'a [u8],
    bias: u64,
    consumer: bool,
) -> R<()> {
    let image = inspect_elf64_aarch64(input).map_err(ImportMapError::Layout)?;
    if image.kind != ElfKind::SharedObject || image.entry != 0 {
        return Err(Unsupported("expected an ET_DYN without an entry point"));
    }
    if bias == 0 || !bias.is_multiple_of(PAGE) {
        return Err(Unsupported("expected a nonzero page-aligned load bias"));
    }
    reject_relro(input)?;
    let count = image
        .load_segments
        .iter()
        .filter(|s| s.memory_size != 0)
        .count();
    if count > MAX_REGIONS - output.len() {
        return Err(MemError::RegionLimit.into());
    }
    output
        .try_reserve(count)
        .map_err(|_| MemError::AllocationFailed)?;
    for load in image.load_segments.iter().filter(|s| s.memory_size != 0) {
        if !matches!(load.flags, PF_R | PF_RX | PF_RW) {
            return Err(Unsupported("expected R, RX, or RW PT_LOAD"));
        }
        if load.alignment > 1 && !bias.is_multiple_of(load.alignment) {
            return Err(Unsupported("bias is incompatible with PT_LOAD alignment"));
        }
        let base = add(bias, load.virtual_address)?;
        output.push(Region {
            consumer,
            base,
            end: add(base, load.memory_size)?,
            flags: load.flags,
            file: span(input, load.file_offset, load.file_size)?,
        });
    }
    Ok(())
}

/// Map two bounded first-party shared objects and stage the consumer GOT word.
/// Reject shared load pages, unsupported GNU_RELRO layouts, and any GOT word
/// or pointee outside its intended file-backed consumer/provider segment.
pub fn map_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<GuestMemory> {
    let plan = plan_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportMapError::Plan)?;
    map_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        plan.got_addr,
        plan.object_addr,
        TargetKind::Object,
    )
}

/// Eagerly stage the sole validated function import in the consumer GOT slot.
/// The provider entry is a file-backed RX guest address, never a host pointer.
/// This does not run the PLT, perform lazy resolution, or execute either image.
pub fn map_function_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<GuestMemory> {
    let plan = plan_function_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportMapError::Plan)?;
    map_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        plan.got_addr,
        plan.function_addr,
        TargetKind::Function,
    )
}

/// Map the DEX/JNI test consumer and its one authorized guest provider. Its
/// distinct planner checks the JNI export profile before granting a mapping.
/// The eagerly populated GOT contains only a file-backed guest RX address.
pub fn map_jni_function_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<GuestMemory> {
    let plan = plan_jni_function_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportMapError::Plan)?;
    map_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        plan.got_addr,
        plan.function_addr,
        TargetKind::Function,
    )
}

/// Eagerly stage the owned `memcpy` fixture's one modeled import. The GOT
/// contains the validated guest function address only; this mapper does not
/// execute either image, resolve native symbols, or invoke host `memcpy`.
pub fn map_memcpy_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<GuestMemory> {
    let plan = plan_memcpy_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportMapError::Plan)?;
    map_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        plan.got_addr,
        plan.function_addr,
        TargetKind::ModeledMemcpy,
    )
}

/// Map the owned ARM64 allocation consumer and marker-only provider. Both
/// guest GOT words are populated before the fresh map is returned. Markers
/// remain original RX guest code; this mapper does not execute them or attach
/// a host allocator.
pub fn map_allocation_import_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<GuestMemory> {
    let plan = plan_allocation_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportMapError::Plan)?;
    if plan.alloc_marker == plan.free_marker {
        return Err(Unsupported("allocation markers must be distinct"));
    }
    map_staged_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        &[
            ImportWrite {
                got: plan.alloc_got,
                target: plan.alloc_marker,
                kind: TargetKind::ModeledAllocation(0xd420_e220),
            },
            ImportWrite {
                got: plan.free_got,
                target: plan.free_marker,
                kind: TargetKind::ModeledAllocation(0xd420_e240),
            },
        ],
        Some((plan.consumer_entry, 56)),
    )
}

#[derive(Clone, Copy)]
enum TargetKind {
    Object,
    Function,
    ModeledMemcpy,
    ModeledAllocation(u32),
}

struct ImportWrite {
    got: u64,
    target: u64,
    kind: TargetKind,
}

#[derive(Clone, Copy)]
struct StagedWord {
    region: usize,
    offset: usize,
    value: u64,
}

fn map_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    got_addr: u64,
    target_addr: u64,
    kind: TargetKind,
) -> R<GuestMemory> {
    map_staged_pair(
        consumer,
        consumer_base,
        provider,
        provider_base,
        &[ImportWrite {
            got: got_addr,
            target: target_addr,
            kind,
        }],
        None,
    )
}

fn map_staged_pair(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    writes: &[ImportWrite],
    consumer_entry: Option<(u64, usize)>,
) -> R<GuestMemory> {
    if !(1..=2).contains(&writes.len()) {
        return Err(Unsupported("unexpected staged import count"));
    }
    if writes
        .iter()
        .any(|w| !w.got.is_multiple_of(8) || !w.target.is_multiple_of(4))
    {
        return Err(Unsupported("unaligned import address"));
    }
    if writes.len() == 2 && writes[0].got == writes[1].got {
        return Err(Unsupported("multiple imports share a GOT word"));
    }
    let mut regions = Vec::new();
    collect_regions(&mut regions, consumer, consumer_base, true)?;
    collect_regions(&mut regions, provider, provider_base, false)?;
    regions.sort_unstable_by_key(|r| r.base);

    let mut mapped = 0usize;
    let mut last_page = None;
    for region in &regions {
        // A narrow pair never shares any load page. This rules out both byte
        // aliasing and a split W/X page, including where the two images meet.
        if last_page.is_some_and(|p| region.base / PAGE <= p) {
            return Err(Unsupported("PT_LOADs share a guest page"));
        }
        last_page = Some((region.end - 1) / PAGE);
        mapped = mapped
            .checked_add(region.len()?)
            .filter(|&n| n <= MAX_MAPPED_BYTES)
            .ok_or(MemError::MemoryLimit)?;
    }

    if let Some((addr, len)) = consumer_entry
        && (!addr.is_multiple_of(4)
            || !regions
                .iter()
                .any(|r| r.consumer && r.flags == PF_RX && r.backed_offset(addr, len).is_some()))
    {
        return Err(Unsupported("entry must be backed by a consumer RX load"));
    }

    // Check every write and target before allocating a map. Duplicate aligned
    // 64-bit slots cannot overlap; all target addresses remain guest integers.
    let mut staged_words = [None; 2];
    for (slot, write) in staged_words.iter_mut().zip(writes) {
        let (region, offset) = regions
            .iter()
            .enumerate()
            .filter(|(_, r)| r.consumer && r.flags == PF_RW)
            .find_map(|(i, r)| r.backed_offset(write.got, 8).map(|at| (i, at)))
            .ok_or(Unsupported("GOT word must be backed by a consumer RW load"))?;
        let (flags, len, reason, marker) = match write.kind {
            TargetKind::Object => (
                PF_R,
                4,
                "object must be backed by a provider R-only load",
                None,
            ),
            TargetKind::Function => (
                PF_RX,
                8,
                "function must be backed by a provider RX load",
                None,
            ),
            TargetKind::ModeledMemcpy => (
                PF_RX,
                32,
                "memcpy must be backed by a provider RX load",
                None,
            ),
            TargetKind::ModeledAllocation(expected) => (
                PF_RX,
                4,
                "allocation marker must match the word in a provider RX load",
                Some(expected.to_le_bytes()),
            ),
        };
        if !regions.iter().any(|r| {
            !r.consumer
                && r.flags == flags
                && r.backed_offset(write.target, len)
                    .is_some_and(|at| marker.is_none_or(|word| r.file[at..at + len] == word))
        }) {
            return Err(Unsupported(reason));
        }
        *slot = Some(StagedWord {
            region,
            offset,
            value: write.target,
        });
    }

    let mut memory = GuestMemory::new();
    for (i, region) in regions.iter().enumerate() {
        let perms = Perms::from_flags(
            region.flags & PF_R != 0,
            region.flags & PF_W != 0,
            region.flags & PF_X != 0,
        )?;
        let len = region.len()?;
        let region_words = staged_words.iter().flatten().filter(|w| w.region == i);
        if region_words.clone().next().is_some() {
            let mut staged = Vec::new();
            staged
                .try_reserve_exact(region.file.len())
                .map_err(|_| MemError::AllocationFailed)?;
            staged.extend_from_slice(region.file);
            for word in region_words {
                staged[word.offset..word.offset + 8].copy_from_slice(&word.value.to_le_bytes());
            }
            memory.map(region.base, len, perms, &staged)?;
        } else {
            memory.map(region.base, len, perms, region.file)?;
        }
    }
    Ok(memory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::Access;

    const CONSUMER: &[u8] = include_bytes!("../fixtures/arm_function_import/libconsumer.so");
    const PROVIDER42: &[u8] = include_bytes!("../fixtures/arm_function_import/libprovider42.so");
    const PROVIDER99: &[u8] = include_bytes!("../fixtures/arm_function_import/libprovider99.so");

    const ALLOC_CONSUMER: &[u8] = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    const ALLOC_PROVIDER: &[u8] = include_bytes!("../fixtures/arm_alloc/libowned_alloc.so");

    #[test]
    fn allocation_mapping_stages_both_got_words_and_preserves_permissions() {
        // Independent LLVM and guest oracle list these VAs in the fixture README.
        for (cb, pb) in [(0x4000_0000, 0x4010_0000), (0x4030_0000, 0x4020_0000)] {
            let mut mem =
                map_allocation_import_pair(ALLOC_CONSUMER, cb, ALLOC_PROVIDER, pb).unwrap();
            for (slot, rx, brk) in [
                (cb + 0x203d8, pb + 0x10218, 0xd420_e220),
                (cb + 0x203e0, pb + 0x1021c, 0xd420_e240),
            ] {
                assert_eq!(mem.read_u64(slot), Ok(rx));
                // Fetch checks memory permissions only. No guest instruction is executed.
                assert_eq!(mem.fetch_u32(rx), Ok(brk));
                assert_eq!(
                    mem.fetch_u32(slot),
                    Err(MemError::PermissionDenied {
                        address: slot,
                        access: Access::Execute,
                    })
                );
                assert_eq!(
                    mem.write_u32(rx, 0),
                    Err(MemError::PermissionDenied {
                        address: rx,
                        access: Access::Write,
                    })
                );
            }
            let mut entry = [0; 56];
            mem.read(cb + 0x10288, &mut entry).unwrap();
            assert_eq!(entry, ALLOC_CONSUMER[0x288..0x2c0]);
            assert!(mem.fetch_u32(cb + 0x10288).is_ok());
            assert_eq!(
                mem.write_u32(cb + 0x10288, 0),
                Err(MemError::PermissionDenied {
                    address: cb + 0x10288,
                    access: Access::Write,
                })
            );
            assert_eq!(
                mem.write_u32(pb, 0),
                Err(MemError::PermissionDenied {
                    address: pb,
                    access: Access::Write,
                })
            );
            // One returned map may modify its RW GOT without changing another.
            mem.write_u64(cb + 0x203d8, 0).unwrap();
            assert_eq!(mem.read_u64(cb + 0x203e0), Ok(pb + 0x1021c));
            let fresh = map_allocation_import_pair(ALLOC_CONSUMER, cb, ALLOC_PROVIDER, pb).unwrap();
            assert_eq!(fresh.read_u64(cb + 0x203d8), Ok(pb + 0x10218));
        }
        for offset in [0x3d8, 0x3e0] {
            assert_eq!(ALLOC_CONSUMER[offset..offset + 8], 0x102c0u64.to_le_bytes());
        }
        assert!(matches!(
            map_function_import_pair(ALLOC_CONSUMER, 0x4000_0000, ALLOC_PROVIDER, 0x4010_0000),
            Err(ImportMapError::Plan(_))
        ));
        assert!(matches!(
            map_allocation_import_pair(CONSUMER, 0x4000_0000, PROVIDER42, 0x4010_0000),
            Err(ImportMapError::Plan(_))
        ));
    }

    #[test]
    fn allocation_staging_rejects_conflicting_slots_or_a_wrong_second_target() {
        let (cb, pb) = (0x4000_0000, 0x4010_0000);
        // Test the mapper's independent checks even if a bad plan reaches it.
        let stage = |second_slot, second_target| {
            map_staged_pair(
                ALLOC_CONSUMER,
                cb,
                ALLOC_PROVIDER,
                pb,
                &[
                    ImportWrite {
                        got: cb + 0x203d8,
                        target: pb + 0x10218,
                        kind: TargetKind::ModeledAllocation(0xd420_e220),
                    },
                    ImportWrite {
                        got: second_slot,
                        target: second_target,
                        kind: TargetKind::ModeledAllocation(0xd420_e240),
                    },
                ],
                Some((cb + 0x10288, 56)),
            )
        };
        assert!(matches!(
            stage(cb + 0x203d8, pb + 0x1021c),
            Err(Unsupported("multiple imports share a GOT word"))
        ));
        assert!(matches!(
            stage(cb + 0x203e0, pb + 0x10218),
            Err(Unsupported(
                "allocation marker must match the word in a provider RX load"
            ))
        ));
        assert!(matches!(
            stage(cb + 0x10288, pb + 0x1021c),
            Err(Unsupported("GOT word must be backed by a consumer RW load"))
        ));
    }

    #[test]
    fn memcpy_mapping_uses_its_own_guest_profile_and_full_rx_span() {
        let consumer = include_bytes!("../fixtures/arm_memcpy/libconsumer.so");
        let provider = include_bytes!("../fixtures/arm_memcpy/libowned_memcpy_support.so");
        for (cb, pb) in [(0x4000_0000, 0x4010_0000), (0x4030_0000, 0x4020_0000)] {
            let mut mem = map_memcpy_import_pair(consumer, cb, provider, pb).unwrap();
            let got = cb + 0x20378; // sole GOT slot from llvm-readelf
            let rx = pb + 0x101fc;
            assert_eq!(mem.read_u64(got), Ok(rx));
            let mut bytes = [0; 32];
            mem.read(rx, &mut bytes).unwrap();
            assert_eq!(&bytes, &provider[0x1fc..0x21c]);
            // Check fetch permissions only. No instruction is run here.
            assert_eq!(mem.fetch_u32(rx + 28), Ok(0xd65f_03c0));
            assert_eq!(
                mem.fetch_u32(got),
                Err(MemError::PermissionDenied {
                    address: got,
                    access: Access::Execute,
                })
            );
            assert_eq!(
                mem.write_u32(rx + 28, 0),
                Err(MemError::PermissionDenied {
                    address: rx + 28,
                    access: Access::Write,
                })
            );
        }
        assert!(matches!(
            map_memcpy_import_pair(CONSUMER, 0x4000_0000, PROVIDER42, 0x4010_0000),
            Err(ImportMapError::Plan(_)),
        ));
        assert!(matches!(
            map_function_import_pair(consumer, 0x4000_0000, provider, 0x4010_0000),
            Err(ImportMapError::Plan(_)),
        ));
    }

    #[test]
    fn jni_mapping_rejects_an_ordinary_non_jni_function_consumer() {
        assert!(matches!(
            map_jni_function_import_pair(CONSUMER, 0x4000_0000, PROVIDER42, 0x4010_0000),
            Err(ImportMapError::Plan(_)),
        ));
    }

    #[test]
    fn stages_function_target_at_both_bias_orders_with_guest_rx_permissions() {
        for (cb, pb) in [(0x4000_0000, 0x4010_0000), (0x4030_0000, 0x4020_0000)] {
            for (provider, result) in [(PROVIDER42, 42u32), (PROVIDER99, 99)] {
                let mut memory = map_function_import_pair(CONSUMER, cb, provider, pb).unwrap();
                // Expected ELF addresses from the independent LLVM fixture report.
                let got = cb + 0x20378;
                let entry = pb + 0x101fc;
                assert_eq!(memory.read_u64(got), Ok(entry));
                assert_eq!(memory.fetch_u32(entry), Ok(0x5280_0000 | (result << 5)));
                assert_eq!(memory.fetch_u32(entry + 4), Ok(0xd65f_03c0));
                assert_eq!(
                    memory.fetch_u32(got),
                    Err(MemError::PermissionDenied {
                        address: got,
                        access: Access::Execute,
                    })
                );
                assert_eq!(
                    memory.write_u32(entry, 0),
                    Err(MemError::PermissionDenied {
                        address: entry,
                        access: Access::Write,
                    })
                );
            }
        }
        // Host file bytes retain the linker's unbound PLT0 VA, not a live pointer.
        assert_eq!(&CONSUMER[0x378..0x380], &0x10270u64.to_le_bytes());
    }
}
