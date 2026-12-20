//! Tests for >16 MiB static APK inspection, >4096 ZIP members, and shared manifest activities.
use a64_runtime::{apk, apk_inventory, manifest};
use std::process::Command;

fn crc32(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for &byte in b {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(c & 1));
        }
    }
    !c
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let total_local: usize = entries.iter().map(|(n, d)| 30 + n.len() + d.len()).sum();
    let total_cd: usize = entries.iter().map(|(n, _)| 46 + n.len()).sum();
    let mut out = Vec::with_capacity(total_local + total_cd + 22);
    let mut cd = Vec::with_capacity(total_cd);
    for &(name, data) in entries {
        let off = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        let nlen = name.len() as u16;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&nlen.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    let cd_len = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn static_readers_accept_over_16_mib_apk_and_cli_manifest() {
    let smoke = include_bytes!("../fixtures/smoke/smoke.apk");
    let manifest_bytes = apk::read_manifest(smoke).unwrap();
    let pad = vec![0x41u8; 17 * 1024 * 1024];
    let big_apk = build_stored_zip(&[
        ("AndroidManifest.xml", manifest_bytes.as_ref()),
        ("assets/big_blob.bin", &pad),
    ]);
    assert!(big_apk.len() > 17 * 1024 * 1024);

    let inv = apk_inventory::inspect_inventory(&big_apk).unwrap();
    assert!(inv.has_manifest);
    assert_eq!(inv.entry_count, 2);

    let parsed_manifest = apk::read_manifest(&big_apk).unwrap();
    let info = manifest::inspect_manifest(parsed_manifest.as_ref()).unwrap();
    assert_eq!(info.package, "com.example.smoke");

    let activities = manifest::inspect_activities(parsed_manifest.as_ref()).unwrap();
    assert_eq!(activities.len(), usize::from(info.launcher.is_some()));

    let tmp_path = std::env::temp_dir().join(format!(
        "a64_runtime_large_manifest_{}.apk",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &big_apk).unwrap();
    let bin = env!("CARGO_BIN_EXE_a64_runtime");
    let output = Command::new(bin)
        .args(["apk-manifest"])
        .arg(&tmp_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp_path);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("package=com.example.smoke"), "{stdout}");
}

#[test]
fn apk_reader_accepts_over_4096_members() {
    let smoke = include_bytes!("../fixtures/smoke/smoke.apk");
    let manifest_bytes = apk::read_manifest(smoke).unwrap();
    let names: Vec<String> = (0..4200).map(|i| format!("res/raw/f_{i}.bin")).collect();
    let mut entries: Vec<(&str, &[u8])> = Vec::with_capacity(4201);
    entries.push(("AndroidManifest.xml", manifest_bytes.as_ref()));
    for n in &names {
        entries.push((n.as_str(), b"x"));
    }
    let archive = build_stored_zip(&entries);
    let read = apk::read_manifest(&archive).unwrap();
    assert_eq!(read.as_ref(), manifest_bytes.as_ref());
    let inv = apk_inventory::inspect_inventory(&archive).unwrap();
    assert_eq!(inv.entry_count, 4201);
}

#[test]
fn manifest_inspect_activities_on_owned_button_apk() {
    let taps = include_bytes!("../fixtures/portable_button/portable-button-taps-v2.apk");
    let xml = apk::read_manifest(taps).unwrap();
    let info = manifest::inspect_manifest(xml.as_ref()).unwrap();
    let activities = manifest::inspect_activities(xml.as_ref()).unwrap();
    assert_eq!(activities.len(), 1);
    assert_eq!(activities[0].class_name, info.launcher.unwrap());
    assert!(activities[0].enabled);
    assert!(activities[0].exported);
    assert!(activities[0].is_launcher);
}

#[cfg(windows)]
#[test]
fn v2_content_digest_handles_over_16_mib_apk_layout() {
    let smoke = include_bytes!("../fixtures/smoke/smoke.apk");
    let manifest_bytes = apk::read_manifest(smoke).unwrap();
    let pad = vec![0x42u8; 17 * 1024 * 1024];
    let mut big = build_stored_zip(&[
        ("AndroidManifest.xml", manifest_bytes.as_ref()),
        ("assets/big_blob.bin", &pad),
    ]);
    let eocd_start = big.len() - 22;
    let cd_start =
        u32::from_le_bytes(big[eocd_start + 16..eocd_start + 20].try_into().unwrap()) as usize;
    let gap = 32usize;
    big.splice(cd_start..cd_start, std::iter::repeat_n(0u8, gap));
    let new_cd_start = cd_start + gap;
    let new_eocd_start = eocd_start + gap;
    big[new_eocd_start + 16..new_eocd_start + 20]
        .copy_from_slice(&(new_cd_start as u32).to_le_bytes());

    let d1 =
        a64_runtime::apk_v2_digest::content_digest(&big, cd_start, new_cd_start, new_eocd_start)
            .unwrap();
    let d2 =
        a64_runtime::apk_v2_digest::content_digest(&big, cd_start, new_cd_start, new_eocd_start)
            .unwrap();
    assert_eq!(d1, d2);
    apk::validate_signed_zip_entries(&big, cd_start, new_cd_start, new_eocd_start).unwrap();
}
