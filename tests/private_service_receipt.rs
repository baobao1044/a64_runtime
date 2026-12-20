use a64_runtime::{apk, manifest, private_service_worker, verified_splits};

const SIGNED: &[u8] = include_bytes!("../fixtures/private_service/private-service-v2.apk");
const UNSIGNED: &[u8] = include_bytes!("../fixtures/private_service/private-service.apk");

#[test]
fn signed_service_metadata_matches_the_compiled_aapt2_oracle() {
    assert!(verified_splits::inspect_verified_set(&[SIGNED]).is_ok());
    let xml = apk::read_manifest(SIGNED).unwrap();
    let manifest = manifest::inspect_manifest(&xml).unwrap();
    assert_eq!(
        manifest.launcher.as_deref(),
        Some("com.example.privateservice.MainActivity")
    );
    let services = manifest::inspect_private_services(&xml).unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(
        services[0].class_name,
        "com.example.privateservice.EchoService"
    );
    assert_eq!(
        services[0].process_name,
        "com.example.privateservice:worker"
    );
}

#[test]
fn protocol_computes_dex_wraparound_and_rejects_noncanonical_arguments_and_wrong_sequences() {
    let mut out = Vec::new();
    private_service_worker::serve(
        SIGNED,
        &b"CALL 1 2147483647\nCALL 2 -7\nQUIT\n"[..],
        &mut out,
    )
    .unwrap();
    let text = std::str::from_utf8(&out).unwrap();
    assert!(text.ends_with("RESULT 1 -2147483642\nRESULT 2 0\nBYE\n"));
    for bad in [
        "CALL 2 35\n",
        "CALL 1 +35\n",
        "CALL 1 2147483648\n",
        "EXEC echo hi\n",
        "CALL 1 3 5\n",
    ] {
        let mut output = Vec::new();
        assert!(private_service_worker::serve(SIGNED, bad.as_bytes(), &mut output).is_err());
        let output = std::str::from_utf8(&output).unwrap();
        assert_eq!(output.lines().count(), 1);
        assert!(output.starts_with("READY "));
    }
}

#[test]
fn rejects_unsigned_tampered_and_other_valid_signer_without_readiness() {
    let mut modified = SIGNED.to_vec();
    let at = modified
        .windows(8)
        .position(|w| w == b"dex\n035\0")
        .unwrap();
    modified[at + 32] ^= 1;
    let other = include_bytes!("../fixtures/resource_ui/resource-ui-A-v2.apk");
    for archive in [UNSIGNED, modified.as_slice(), other.as_slice()] {
        let mut output = Vec::new();
        assert!(private_service_worker::serve(archive, &b"QUIT\n"[..], &mut output).is_err());
        assert!(output.is_empty());
    }
}
