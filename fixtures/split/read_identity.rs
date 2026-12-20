// Read a raw AndroidManifest.xml using the same parser as the Rust project.
#[path = "../../src/manifest.rs"]
mod manifest;

fn main() {
    let path = std::env::args_os().nth(1).expect("supply compiled manifest");
    let xml = std::fs::read(path).expect("read compiled manifest");
    let identity = manifest::inspect_identity(&xml).expect("decode manifest identity");
    println!("{}", identity.package);
    println!("{}", identity.split.as_deref().unwrap_or("(base)"));
    println!("{}", identity.version_code.expect("declared versionCode"));
}
