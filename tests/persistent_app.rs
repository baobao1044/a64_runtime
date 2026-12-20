use a64_runtime::persistent_app::{SessionFrame, run};
use std::{
    fs,
    io::ErrorKind,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const APK: &[u8] = include_bytes!("../fixtures/preferences/preferences.apk");
const PACKAGE: &str = "com.example.preferences";
const ACTIVITY: &str = "com.example.preferences.MainActivity";
// The guest's onCreate is 22 Dalvik instructions. The constructor is separate.
const BUDGET: u64 = 22;
static NONCE: AtomicUsize = AtomicUsize::new(0);

// Mint a previously nonexistent directory. Never reuse an existing path.
struct Scratch {
    parent: PathBuf,
    path: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        let parent = fs::canonicalize(std::env::temp_dir()).unwrap();
        let tick = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        loop {
            let id = NONCE.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("a64-prefs-it-{}-{tick}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self { parent, path },
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create isolated preference test root: {e}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Only clean up the direct temp child we exclusively created.
        if let Ok(actual) = fs::canonicalize(&self.path)
            && actual == self.path
            && actual.parent() == Some(self.parent.as_path())
        {
            let _ = fs::remove_dir_all(actual);
        }
    }
}

fn check_frame(frame: SessionFrame, value: &str, generation: u64) {
    assert_eq!(frame.package, PACKAGE);
    assert_eq!(frame.activity, ACTIVITY);
    assert_eq!(frame.text, value);
    assert_eq!(frame.generation, generation);
    // Compare all rendered text nodes, not a substring that might match coordinates or a title.
    let nodes: Vec<_> = frame
        .svg
        .split("<text ")
        .skip(1)
        .map(|part| {
            part.split_once('>')
                .unwrap()
                .1
                .split_once("</text>")
                .unwrap()
                .0
        })
        .collect();
    assert_eq!(nodes, [PACKAGE, value]);
}

#[test]
fn guest_counter_persists_across_relaunch_and_sessions_are_independent() {
    let scratch = Scratch::new();
    check_frame(run(APK, &scratch.path, "first", BUDGET).unwrap(), "1", 1);
    check_frame(run(APK, &scratch.path, "first", BUDGET).unwrap(), "2", 2);
    check_frame(run(APK, &scratch.path, "second", BUDGET).unwrap(), "1", 1);
    check_frame(run(APK, &scratch.path, "first", BUDGET).unwrap(), "3", 3);
}

#[test]
fn incomplete_launch_after_guest_commit_never_publishes_state() {
    let scratch = Scratch::new();
    for value in [1_u64, 2] {
        let error = run(APK, &scratch.path, "retry", BUDGET - 1).unwrap_err();
        assert!(error.to_ascii_lowercase().contains("budget"), "{error}");
        check_frame(
            run(APK, &scratch.path, "retry", BUDGET).unwrap(),
            &value.to_string(),
            value,
        );
    }
}
