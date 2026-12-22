//! Test-only, bounded private-pipe worker for an authenticated owned fixture.
//! This is a normal Windows process, not Binder, Android UIDs or a browser sandbox.
use crate::{
    apk, apk_v2_digest, classpath, dex, dex_scalar_cfg, manifest, private_service_lifecycle,
    verified_splits,
};
use std::io::{BufRead, Read, Write};

const FIXTURE: &[u8] = include_bytes!("../fixtures/private_service/private-service-v2.apk");
const MAX_REQUEST: usize = 64;
const MAX_CALLS: u32 = 32;
const METHOD_FUEL: u64 = 128;

fn line<R: BufRead>(input: &mut R) -> Result<String, String> {
    let mut data = Vec::with_capacity(MAX_REQUEST + 1);
    let n = input
        .by_ref()
        .take((MAX_REQUEST + 1) as u64)
        .read_until(b'\n', &mut data)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("unexpected EOF: missing QUIT".into());
    }
    if n > MAX_REQUEST || data.pop() != Some(b'\n') {
        return Err("malformed or overlength line".into());
    }
    if data.last() == Some(&b'\r') {
        data.pop();
    }
    if data.is_empty() || !data.iter().all(|&c| (b' '..=b'~').contains(&c)) {
        return Err("invalid request bytes".into());
    }
    String::from_utf8(data).map_err(|_| "invalid request text".into())
}

fn emit(output: &mut impl Write, s: &str) -> Result<(), String> {
    writeln!(output, "{s}")
        .and_then(|()| output.flush())
        .map_err(|e| e.to_string())
}

pub fn serve<R: BufRead, W: Write>(
    archive: &[u8],
    mut input: R,
    mut output: W,
) -> Result<(), String> {
    // Verify actual input signature/content before using its manifest, code or process name.
    verified_splits::inspect_verified_set(&[archive])
        .map_err(|e| format!("signature verification: {e:?}"))?;
    if apk_v2_digest::sha256(archive).map_err(|e| format!("input hash: {e:?}"))?
        != apk_v2_digest::sha256(FIXTURE).map_err(|e| format!("owned fixture: {e:?}"))?
    {
        return Err("only the unchanged project-owned private-service fixture is enabled".into());
    }
    let xml = apk::read_manifest(archive).map_err(|e| e.to_string())?;
    let declared = manifest::inspect_private_services(&xml).map_err(|e| e.to_string())?;
    let [service] = declared.as_slice() else {
        return Err("expected exactly one declared private-process service".into());
    };
    if service.class_name != "com.example.privateservice.EchoService"
        || service.process_name != "com.example.privateservice:worker"
    {
        return Err("unexpected service profile".into());
    }
    let desc = format!("L{};", service.class_name.replace('.', "/"));
    let unit = classpath::find_unit(archive, &desc).map_err(|e| format!("service class: {e:?}"))?;
    // The actual onBind returns null, so no Android Binder connection exists.
    private_service_lifecycle::check_owned_lifecycle(&unit.bytes, &desc)?;
    let method =
        dex::find_static_unary_i32_method(&unit.bytes, &desc, "mix").map_err(|e| e.to_string())?;
    let program = dex_scalar_cfg::ScalarProgram::verify_unary(method.registers, &method.code)
        .map_err(|e| e.to_string())?;
    emit(
        &mut output,
        &format!(
            "READY {} {} {}",
            std::process::id(),
            service.class_name,
            service.process_name
        ),
    )?;
    for seq in 1..=MAX_CALLS + 1 {
        let raw = line(&mut input)?;
        if raw == "QUIT" {
            emit(&mut output, "BYE")?;
            return Ok(());
        }
        if seq > MAX_CALLS {
            return Err("worker call limit reached".into());
        }
        let mut parts = raw.split(' ');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("CALL"), Some(provided), Some(arg), None) if provided == seq.to_string() => {
                let n = arg.parse::<i32>().map_err(|_| "invalid signed integer")?;
                if arg != n.to_string() {
                    return Err("non-canonical signed integer".into());
                }
                let result = program
                    .run_unary(n, METHOD_FUEL)
                    .map_err(|e| e.to_string())?;
                emit(&mut output, &format!("RESULT {seq} {}", result.value))?;
            }
            _ => return Err("unsupported method, malformed call or out-of-order sequence".into()),
        }
    }
    Err("worker call limit reached".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_rejects_oversize_binary_and_unterminated_lines() {
        for bad in [
            vec![b'X'; 65],
            b"CALL 1 1".to_vec(),
            b"\0\n".to_vec(),
            b"\n".to_vec(),
            vec![],
        ] {
            assert!(line(&mut bad.as_slice()).is_err());
        }
        assert_eq!(line(&mut &b"QUIT\r\n"[..]).unwrap(), "QUIT");
    }
    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn stops_after_32_calls_and_never_publishes_result_on_error() {
        let mut run = String::new();
        for i in 1..=33 {
            run.push_str(&format!("CALL {i} 35\n"));
        }
        let mut out = Vec::new();
        assert_eq!(
            serve(FIXTURE, run.as_bytes(), &mut out).unwrap_err(),
            "worker call limit reached"
        );
        let out = std::str::from_utf8(&out).unwrap();
        assert_eq!(out.lines().filter(|s| s.starts_with("RESULT ")).count(), 32);
        assert!(!out.contains("RESULT 33 "));
    }

    #[cfg(not(windows))]
    #[test]
    fn owned_signed_service_stays_closed_without_cng() {
        let mut out = Vec::new();
        let err = serve(FIXTURE, &b"QUIT\n"[..], &mut out).unwrap_err();
        assert!(err.starts_with("signature verification:") && err.contains("UnsupportedPlatform"), "{err}");
        assert!(out.is_empty());
    }
}
