#![cfg(windows)]
use a64_runtime::{apk_v2_digest::sha256, signed_assets::read_signed_asset};
use std::{path::Path, process::Command};

const BASE: &[u8] = include_bytes!("../fixtures/signed_shader_splits/base.apk");
const A: &[u8] = include_bytes!("../fixtures/signed_shader_splits/feature-A.apk");
const B: &[u8] = include_bytes!("../fixtures/signed_shader_splits/feature-B.apk");
const HASH_VERTEX: &str = "53f02eb6c4ef5a3485c01a10eaf4fc8861d49add42e98733074ca6a0edd3f495";
const HASH_A: &str = "95a25e39b6ff630dbcfa43cf789bd765ce8d17d17b43e3d11004162914a2664c";
const HASH_B: &str = "e41f2ee4ddd4545d0e35aa0b2b60d48dfaf467e849c44831b8ad47e7223fa3dc";

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut output, "{b:02x}").unwrap();
    }
    output
}

#[test]
fn authenticates_exact_apk_supplied_source_bytes() {
    for (apk, expected) in [(A, HASH_A), (B, HASH_B)] {
        let vertex = read_signed_asset(&[BASE, apk], "vertex.glsl").unwrap();
        let fragment = read_signed_asset(&[BASE, apk], "fragment.glsl").unwrap();
        assert_eq!(hex(&sha256(&vertex.bytes).unwrap()), HASH_VERTEX);
        assert_eq!(hex(&sha256(&fragment.bytes).unwrap()), expected);
    }
}

#[test]
fn cli_reads_exact_signed_source_and_rejects_other_leaves() {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_shader_splits");
    let run = |name: &str| {
        Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
            .args(["apk-shader-source-verified", name])
            .arg(fixture_dir.join("base.apk"))
            .arg(fixture_dir.join("feature-B.apk"))
            .output()
            .unwrap()
    };
    let good = run("fragment.glsl");
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    let asset = read_signed_asset(&[BASE, B], "fragment.glsl").unwrap();
    assert_eq!(
        String::from_utf8_lossy(&good.stdout).trim(),
        format!("source_hex={}", hex(&asset.bytes))
    );
    let wrong = run("../fragment.glsl");
    assert!(!wrong.status.success());
    assert!(wrong.stdout.is_empty());
}
