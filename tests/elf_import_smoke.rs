//! Public loader checks against LLVM metadata and independent Unicorn fixtures.
//! Reads final guest memory only. It does not execute any guest instructions.

use a64_runtime::{
    elf_import::plan_import_pair,
    elf_import_map::map_import_pair,
    guest_mem::{Access, GuestMemory, MemError},
};

const CONSUMER: &[u8] = include_bytes!("../fixtures/arm_import/libconsumer.so");
const PROVIDER_42: &[u8] = include_bytes!("../fixtures/arm_import/libprovider42.so");
const PROVIDER_99: &[u8] = include_bytes!("../fixtures/arm_import/libprovider99.so");

// Independent evidence: fixtures/arm_import/llvm-{consumer,provider42}.txt.
const GOT_FILE_OFFSET: usize = 0x320;
const FUNC_VA: u64 = 0x1_0258;
const SLOT_VA: u64 = 0x2_0320;
const OBJ_VA: u64 = 0x1fc;
const A: (u64, u64) = (0x4000_0000, 0x4010_0000);
const B: (u64, u64) = (0x4030_0000, 0x4020_0000);

fn linked(provider: &[u8], (consumer_base, provider_base): (u64, u64)) -> GuestMemory {
    map_import_pair(CONSUMER, consumer_base, provider, provider_base).unwrap()
}

#[test]
fn planning_uses_consumer_and_provider_biases_separately() {
    for (consumer, provider) in [A, B] {
        for image in [PROVIDER_42, PROVIDER_99] {
            let plan = plan_import_pair(CONSUMER, consumer, image, provider).unwrap();
            assert_eq!(plan.got_addr, consumer + SLOT_VA);
            assert_eq!(plan.object_addr, provider + OBJ_VA);
        }
    }
}

#[test]
fn glob_dat_follows_the_provider_at_two_relative_placements() {
    assert_eq!(&CONSUMER[GOT_FILE_OFFSET..GOT_FILE_OFFSET + 8], &[0; 8]);
    // Only the provider payload differs, not the consumer, symbol or metadata.
    let differences: Vec<_> = PROVIDER_42
        .iter()
        .zip(PROVIDER_99.iter())
        .enumerate()
        .filter_map(|(i, (a, b))| (a != b).then_some(i))
        .collect();
    assert_eq!(PROVIDER_42.len(), PROVIDER_99.len());
    assert_eq!(differences, [0x1fc]);

    for ((consumer, provider), expected_slot, expected_object) in [
        (A, 0x4002_0320, 0x4010_01fc_u64),
        (B, 0x4032_0320, 0x4020_01fc_u64),
    ] {
        for (image, value) in [(PROVIDER_42, 42), (PROVIDER_99, 99)] {
            let mem = linked(image, (consumer, provider));
            let got = mem.read_u64(expected_slot).unwrap();
            assert_eq!(got, expected_object);
            assert_eq!(mem.read_u32(got), Ok(value));

            let mut word = [0; 8];
            mem.read(consumer + SLOT_VA, &mut word).unwrap();
            assert_eq!(word, expected_object.to_le_bytes());
        }
    }
}

#[test]
fn final_mappings_keep_got_rw_and_object_r_only() {
    let (consumer, provider) = A;
    let mut mem = linked(PROVIDER_42, A);
    let (slot, object, code) = (consumer + SLOT_VA, provider + OBJ_VA, consumer + FUNC_VA);
    // Fetch only a word to check permissions. No interpreter is involved.
    assert_eq!(mem.fetch_u32(code), Ok(0xf940_0001));
    for addr in [object, code] {
        assert_eq!(
            mem.write_u32(addr, 0),
            Err(MemError::PermissionDenied {
                address: addr,
                access: Access::Write,
            })
        );
    }
    for addr in [slot, object] {
        assert_eq!(
            mem.fetch_u32(addr),
            Err(MemError::PermissionDenied {
                address: addr,
                access: Access::Execute,
            })
        );
    }
    assert_eq!(mem.read_u32(object), Ok(42));
    mem.write_u64(slot, 0).unwrap();
    assert_eq!(mem.read_u64(slot), Ok(0));
    assert_eq!(mem.read_u32(object), Ok(42));
}

#[test]
fn linked_pairs_do_not_share_mutable_slot_or_provider_payload() {
    let a_object = A.1 + OBJ_VA;
    let a_slot = A.0 + SLOT_VA;
    let b_object = B.1 + OBJ_VA;
    let b_slot = B.0 + SLOT_VA;
    let mut a = linked(PROVIDER_42, A);
    let same_bias_other = linked(PROVIDER_99, A);
    let b = linked(PROVIDER_99, B);

    a.write_u64(a_slot, 0xCAFE).unwrap();
    assert_eq!(a.read_u64(a_slot), Ok(0xCAFE));
    assert_eq!(a.read_u32(a_object), Ok(42));
    assert_eq!(same_bias_other.read_u64(a_slot), Ok(a_object));
    assert_eq!(same_bias_other.read_u32(a_object), Ok(99));
    assert_eq!(b.read_u64(b_slot), Ok(b_object));
    assert_eq!(b.read_u32(b_object), Ok(99));
    for addr in [a_slot, a_object] {
        assert_eq!(b.read_u32(addr), Err(MemError::Unmapped { address: addr }));
    }
    for addr in [b_slot, b_object] {
        assert_eq!(a.read_u32(addr), Err(MemError::Unmapped { address: addr }));
    }
}

#[test]
fn rejects_overlapping_images_instead_of_publishing_a_partial_pair() {
    assert!(map_import_pair(CONSUMER, A.0, PROVIDER_42, A.0).is_err());
    assert!(map_import_pair(CONSUMER, A.0, PROVIDER_42, A.0 + 0x1_0000).is_err());
}
