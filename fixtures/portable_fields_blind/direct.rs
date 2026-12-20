use a64_runtime::{apk, manifest, portable_dex_worker::{evidence, run_manifest_lifecycle}};
use std::{env, fs, io::Read};
const PIN: [u8; 32] = [0x77, 0x44, 0x77, 0x31, 0x4a, 0xbd, 0x90, 0x02, 0x6f, 0x82, 0xc8, 0x49, 0x5c, 0xbb, 0x4a, 0xa3, 0xd3, 0xf2, 0x2e, 0xbd, 0xbe, 0xb7, 0xbb, 0x51, 0x88, 0x77, 0xf0, 0xbf, 0x4e, 0xe7, 0xbd, 0x63];

fn go() -> Result<(), String> {
    let mut args = env::args();
    let _ = args.next();
    let mode = args.next().unwrap_or_default();
    if args.next().is_some() {
        return Err("only a fixed test mode is accepted".into());
    }
    let (name, expected, fuel) = match mode.as_str() {
        "positive" => ("probe-v2.apk", PIN, 512),
        "unsigned" => ("probe.apk", PIN, 512),
        "tamper" => ("tamper.apk", PIN, 512),
        "wrong-pin" => ("probe-v2.apk", [0; 32], 512),
        "low-fuel" => ("probe-v2.apk", PIN, 1),
        _ => return Err("only a fixed fixture mode is accepted".into()),
    };
    let mut raw = Vec::new();
    fs::File::open(name).map_err(|e|e.to_string())?.take(65537)
        .read_to_end(&mut raw).map_err(|e|e.to_string())?;
    if raw.len() > 65536 || raw.is_empty() { return Err("owned file bounds".into()); }
    let value = run_manifest_lifecycle(&raw, &expected, fuel)?;
    let mx = apk::read_manifest(&raw).map_err(|e|e.to_string())?;
    let parsed = manifest::inspect_manifest(&mx).map_err(|e|e.to_string())?;
    let activity = parsed.launcher.ok_or("authenticated manifest had no launch target")?;
    println!("signed_manifest_package={} launcher={activity}", parsed.package);
    print!("{}", evidence(&value));
    Ok(())
}

fn main() {
    if let Err(e) = go() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
