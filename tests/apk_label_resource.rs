use a64_runtime::{
    apk,
    apk_label::{ApkLabelError, read_application_label},
    arsc_label::ArscLabelError,
};

// Unchanged, independently linked AAPT2 archives, not standalone ARSC extracts.
const A: &[u8] = include_bytes!("../fixtures/arsc_label/label-A.apk");
const B: &[u8] = include_bytes!("../fixtures/arsc_label/label-B.apk");
const TITLE_ID: u32 = 0x7f01_0001;

#[test]
fn same_binary_manifest_resolves_distinct_unicode_labels() {
    assert_eq!(
        apk::read_manifest(A).unwrap(),
        apk::read_manifest(B).unwrap()
    );
    for (archive, expected) in [(A, "Café 42 ☀"), (B, "Chào 99 ☂")] {
        assert_eq!(
            read_application_label(archive).unwrap(),
            (TITLE_ID, expected.to_owned())
        );
    }
}

#[test]
fn no_label_or_invalid_zip_never_yields_a_guessed_name() {
    let no_label = include_bytes!("../fixtures/launcher/launcher.apk");
    assert!(matches!(
        read_application_label(no_label),
        Err(ApkLabelError::LabelReference(_))
    ));
    assert!(matches!(
        read_application_label(&A[..A.len() - 1]),
        Err(ApkLabelError::ReadManifest(_))
    ));
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

// Work on an in-memory copy only. A has two ordinary ZIP headers naming the
// table; both CRC fields must be updated for a deliberate ARSC-level error.
fn edited_table(edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let table = apk::read_resource_table(A).unwrap();
    let mut out = A.to_vec();
    let start = A.windows(table.len()).position(|w| w == table).unwrap();
    let changed = &mut out[start..start + table.len()];
    edit(changed);
    let new_crc = crc32(changed).to_le_bytes();

    let name = b"resources.arsc";
    let offsets: Vec<_> = A
        .windows(name.len())
        .enumerate()
        .filter_map(|(pos, w)| (w == name).then_some(pos))
        .collect();
    assert_eq!(offsets.len(), 2);
    for (name_pos, header_len, crc_at, magic) in [
        (offsets[0], 30, 14, b"PK\x03\x04"),
        (offsets[1], 46, 16, b"PK\x01\x02"),
    ] {
        let header = name_pos - header_len;
        assert_eq!(&A[header..header + 4], magic);
        let field = header + crc_at;
        assert_eq!(A[field..field + 4], crc32(table).to_le_bytes());
        out[field..field + 4].copy_from_slice(&new_crc);
    }
    out
}

#[test]
fn no_entry_for_manifest_id_does_not_fall_back_to_another_string() {
    let other_package = edited_table(|table| {
        // RES_TABLE_HEADER, then global string pool; package ID is at +8.
        let pool = u16::from_le_bytes(table[2..4].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(table[pool + 4..pool + 8].try_into().unwrap()) as usize;
        let pkg = pool + len;
        assert_eq!(&table[pkg..pkg + 2], &0x0200u16.to_le_bytes());
        assert_eq!(&table[pkg + 8..pkg + 12], &0x7fu32.to_le_bytes());
        table[pkg + 8..pkg + 12].copy_from_slice(&0x7eu32.to_le_bytes());
    });
    let error = read_application_label(&other_package).unwrap_err();
    assert_eq!(
        error,
        ApkLabelError::Resolve {
            id: TITLE_ID,
            cause: ArscLabelError::NotFound
        }
    );
    assert!(error.to_string().contains("0x7f010001"));
}

#[test]
fn malformed_table_with_valid_zip_crc_is_rejected_by_the_resolver() {
    let invalid = edited_table(|table| table[4..8].copy_from_slice(&4u32.to_le_bytes()));
    assert!(matches!(
        read_application_label(&invalid),
        Err(ApkLabelError::Resolve {
            id: TITLE_ID,
            cause: ArscLabelError::Format(_)
        })
    ));
}
