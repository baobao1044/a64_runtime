//! End-to-end expectations from the owned fixture's llvm-readelf snapshot;
//! do not derive them from the production relocation planner.

use a64_runtime::{
    elf_relative_map::map_relative_image,
    guest_mem::{Access, MemError},
};

const ELF: &[u8] = include_bytes!("../fixtures/relative/librelative.so");
const BASE_A: u64 = 0x4000_0000;
const BASE_B: u64 = 0x4010_0000;

#[test]
fn actual_pointer_and_pointee_match_the_linker_at_two_biases() {
    // A zero initial slot distinguishes a real applied relocation from a
    // mapper that merely copied the already-correct answer out of the ELF.
    assert_eq!(&ELF[0x228..0x230], &[0u8; 8]);
    for (base, slot, target) in [
        (BASE_A, 0x4002_0228, 0x4000_0218u64),
        (BASE_B, 0x4012_0228, 0x4010_0218u64),
    ] {
        let mem = map_relative_image(ELF, base).unwrap();
        let mut word = [0; 8];
        mem.read(slot, &mut word).unwrap();
        assert_eq!(word, target.to_le_bytes());
        let mut pointee = [0; 8];
        mem.read(u64::from_le_bytes(word), &mut pointee).unwrap();
        assert_eq!(&pointee, b"RelaMark");
    }
}

#[test]
fn copied_loads_keep_their_individual_guest_permissions() {
    let mut mem = map_relative_image(ELF, BASE_A).unwrap();
    let text = BASE_A + 0x1_0220;
    let slot = BASE_A + 0x2_0228;
    let target = mem.read_u64(slot).unwrap();

    // Inspect RX bytes using the guest fetch API; never execute guest bytes.
    assert_eq!(mem.fetch_u32(text), Ok(0xd65f_03c0));
    for addr in [target, text] {
        assert_eq!(
            mem.write(addr, &[0]),
            Err(MemError::PermissionDenied {
                address: addr,
                access: Access::Write,
            })
        );
    }
    for addr in [slot, target] {
        assert_eq!(
            mem.fetch_u32(addr),
            Err(MemError::PermissionDenied {
                address: addr,
                access: Access::Execute,
            })
        );
    }
    // This test image deliberately has no RELRO; only its .data is mutable.
    mem.write_u64(slot, 7).unwrap();
    assert_eq!(mem.read_u64(slot), Ok(7));
    assert_eq!(mem.read_u64(target), Ok(u64::from_le_bytes(*b"RelaMark")));
}

#[test]
fn mappings_at_two_biases_are_independent_guest_images() {
    let mut a = map_relative_image(ELF, BASE_A).unwrap();
    let b = map_relative_image(ELF, BASE_B).unwrap();
    let a_slot = BASE_A + 0x2_0228;
    let b_slot = BASE_B + 0x2_0228;
    a.write_u64(a_slot, 0xfeed).unwrap();
    assert_eq!(b.read_u64(b_slot), Ok(BASE_B + 0x218));
    assert_eq!(
        b.read_u64(a_slot),
        Err(MemError::Unmapped { address: a_slot })
    );
    assert_eq!(
        a.read_u64(b_slot),
        Err(MemError::Unmapped { address: b_slot })
    );
}

#[test]
fn dereference_reads_the_fixture_payload_not_a_special_cased_marker() {
    // Only change the local read-only marker in a private copy; the relocation,
    // section layout, source file, and no-op sentinel are untouched.
    let mut changed = ELF.to_vec();
    changed[0x218..0x220].copy_from_slice(b"TestMark");
    let mem = map_relative_image(&changed, BASE_B).unwrap();
    let target = mem.read_u64(0x4012_0228).unwrap();
    assert_eq!(target, 0x4010_0218);
    let mut marker = [0; 8];
    mem.read(target, &mut marker).unwrap();
    assert_eq!(&marker, b"TestMark");
    assert_eq!(&ELF[0x218..0x220], b"RelaMark");
}
