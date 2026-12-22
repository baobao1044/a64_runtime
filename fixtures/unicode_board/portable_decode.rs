// Offline decoding only: no APK signature check and no Android/GUI execution.
use a64_runtime::{axml_layout, portable_dex_vm::PortableProgram, text_frame};
use std::{fs, path::PathBuf};

const NFC: &str = "Ti\u{1ebf}ng Vi\u{1ec7}t \u{1f680} <&>";
const NFD: &str = "Tie\u{302}\u{301}ng Vie\u{323}\u{302}t \u{1f680} <&>";
const BOUND: &str = "12345678901234567890123456789012345\u{1f680}Z";

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("compiled fixture input directory"));
    let table = fs::read(root.join("resources.arsc")).unwrap();
    let xml = fs::read(root.join("label_board.xml")).unwrap();
    let tree = axml_layout::inflate_layout(&xml, Some(&table)).unwrap();
    assert_eq!(tree.tag, "LinearLayout");
    assert_eq!(tree.children.len(), 4);
    assert_eq!(tree.collect_texts(), [NFC, NFD]);
    assert_ne!(NFC, NFD);
    assert_eq!((NFC.chars().count(), NFC.encode_utf16().count(), NFC.len()), (16, 17, 23));
    assert_eq!((NFD.chars().count(), NFD.encode_utf16().count(), NFD.len()), (20, 21, 27));

    let mut files = fs::read_dir(&root).unwrap().map(|x| x.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "dex")).collect::<Vec<_>>();
    files.sort();
    let owned = files.iter().map(|p| fs::read(p).unwrap()).collect::<Vec<_>>();
    let units = owned.iter().map(Vec::as_slice).collect::<Vec<_>>();
    assert!(PortableProgram::from_dex_units(&units).unwrap()
        .class_unit("Lorg/a64runtime/unicodeboard/LabelBoard;").is_some());
    let svg = text_frame::render_text_frame("Portable Activity", BOUND).unwrap();
    assert!(svg.contains("12345678901234567890123456789012345\u{1f680}</text>"));
    assert!(svg.contains(">Z</text>"));
    println!("{}", concat!(r#"{"status":"passed","actual_compiled_layout":true,"#,
                     r#""actual_compiled_dex_linked":true,"signed_worker_executed":false,"#,
                     r#""boundary":[37,38,40],"nfc":[16,17,23],"nfd":[20,21,27]}"#));
}
