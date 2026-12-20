//! Small host-managed integer store for a first-party test runtime, not Android's
//! SharedPreferences implementation. Only load/save touch the filesystem. The root
//! is a *host-selected existing private directory*, not a guest argument. Use
//! different session identifiers to isolate instances, reuse an identifier to resume.
//!
//! Commit writes and syncs a private staging file, then publishes via a same-volume
//! no-replace hard link; old generations are immutable. Requires hard-link support
//! (e.g. NTFS); never falls back to deleting an existing file. The host must prevent
//! untrusted writers from replacing directories/links while an operation runs.
//! Checksums detect accidental damage, not tampering. Windows does not promise that
//! directory metadata survives sudden power loss simply because the file was synced.

use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub const MAX_ITEMS: usize = 128;
pub const MAX_KEY_BYTES: usize = 64;
pub const MAX_FILE_BYTES: usize = 16 * 1024;
const MAX_GENERATIONS: u64 = 256;
const MAGIC: &[u8; 8] = b"APRFP01\0";
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum PrefError {
    InvalidScope,
    InvalidKey,
    ItemLimit,
    GenerationLimit,
    Conflict,
    Corrupt,
    UnsafePath,
    Io(io::Error),
}
impl fmt::Display for PrefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "preferences I/O: {e}"),
            e => write!(f, "preferences: {e:?}"),
        }
    }
}
impl std::error::Error for PrefError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}
impl From<io::Error> for PrefError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
type R<T> = Result<T, PrefError>;

#[derive(Clone, Debug)]
pub struct Preferences {
    app: String,
    session: String,
    at: u64,
    values: BTreeMap<String, i32>,
}
fn ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_KEY_BYTES
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}
fn valid_session(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
impl Preferences {
    pub fn new(app: &str, session: &str) -> R<Self> {
        if app.len() > 64 || !app.split('.').all(ident) || !valid_session(session) {
            return Err(PrefError::InvalidScope);
        }
        Ok(Self {
            app: app.into(),
            session: session.into(),
            at: 0,
            values: BTreeMap::new(),
        })
    }
    pub fn package(&self) -> &str {
        &self.app
    }
    pub fn session(&self) -> &str {
        &self.session
    }
    pub fn generation(&self) -> u64 {
        self.at
    }
    pub fn get_i32(&self, key: &str, default: i32) -> R<i32> {
        if !ident(key) {
            return Err(PrefError::InvalidKey);
        }
        Ok(*self.values.get(key).unwrap_or(&default))
    }
    pub fn set_i32(&mut self, key: &str, value: i32) -> R<()> {
        if !ident(key) {
            return Err(PrefError::InvalidKey);
        }
        if !self.values.contains_key(key) && self.values.len() >= MAX_ITEMS {
            return Err(PrefError::ItemLimit);
        }
        self.values.insert(key.into(), value);
        Ok(())
    }
    pub fn load(root: &Path, app: &str, session: &str) -> R<Self> {
        let mut p = Self::new(app, session)?;
        if let Some(dir) = namespace(root, app, session, false)? {
            let n = latest(&dir)?;
            if n > 0 {
                p.read_snapshot(&dir, n)?;
            }
        }
        Ok(p)
    }
    /// Save to the same host root used to load this state; stale writers must reload.
    /// Cap history explicitly; this version has no automatic deletion/compaction.
    pub fn save(&mut self, root: &Path) -> R<u64> {
        let dir = namespace(root, &self.app, &self.session, true)?.ok_or(PrefError::UnsafePath)?;
        let last = latest(&dir)?;
        if last != self.at {
            return Err(PrefError::Conflict);
        }
        if last >= MAX_GENERATIONS {
            return Err(PrefError::GenerationLimit);
        }
        // Do not silently supersede a damaged latest state.
        if last != 0 {
            Self::new(&self.app, &self.session)?.read_snapshot(&dir, last)?;
        }
        let n = last + 1;
        let bytes = self.encode(n);
        let mut stage = None;
        for _ in 0..32 {
            let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".tmp-{}-{id}", std::process::id()));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(f) => {
                    stage = Some((path, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let (temp, mut file) = stage.ok_or(PrefError::Conflict)?;
        let published = (|| -> R<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            match fs::hard_link(&temp, dir.join(gen_name(n))) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(PrefError::Conflict),
                Err(e) => Err(e.into()),
            }
        })();
        // Only remove our own create_new staging name, never a committed generation.
        let _ = fs::remove_file(&temp);
        published?;
        self.at = n;
        #[cfg(unix)]
        fs::File::open(&dir)?.sync_all()?;
        Ok(n)
    }
    fn encode(&self, n: u64) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend(n.to_le_bytes());
        for s in [&self.app, &self.session] {
            b.push(s.len() as u8);
            b.extend(s.as_bytes());
        }
        b.extend((self.values.len() as u16).to_le_bytes());
        for (k, v) in &self.values {
            b.push(k.len() as u8);
            b.extend(k.as_bytes());
            b.extend(v.to_le_bytes());
        }
        b.extend(crc(&b).to_le_bytes());
        debug_assert!(b.len() <= MAX_FILE_BYTES);
        b
    }
    fn read_snapshot(&mut self, dir: &Path, n: u64) -> R<()> {
        let path = dir.join(gen_name(n));
        let m = fs::symlink_metadata(&path)?;
        if special(&m) || !m.is_file() {
            return Err(PrefError::UnsafePath);
        }
        if m.len() > MAX_FILE_BYTES as u64 {
            return Err(PrefError::Corrupt);
        }
        let mut buf = Vec::new();
        fs::File::open(path)?
            .take((MAX_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_FILE_BYTES || buf.len() < 4 {
            return Err(PrefError::Corrupt);
        }
        let (body, sum) = buf.split_at(buf.len() - 4);
        if crc(body).to_le_bytes().as_slice() != sum {
            return Err(PrefError::Corrupt);
        }
        let mut r = body;
        if pull(&mut r, 8)? != MAGIC || pull(&mut r, 8)? != n.to_le_bytes() {
            return Err(PrefError::Corrupt);
        }
        if text(&mut r)? != self.app || text(&mut r)? != self.session {
            return Err(PrefError::Corrupt);
        }
        let count = u16::from_le_bytes(pull(&mut r, 2)?.try_into().unwrap()) as usize;
        if count > MAX_ITEMS {
            return Err(PrefError::Corrupt);
        }
        let mut values = BTreeMap::<String, i32>::new();
        for _ in 0..count {
            let k = text(&mut r)?;
            if !ident(k)
                || values
                    .last_key_value()
                    .is_some_and(|(prev, _)| prev.as_str() >= k)
            {
                return Err(PrefError::Corrupt);
            }
            let val = i32::from_le_bytes(pull(&mut r, 4)?.try_into().unwrap());
            values.insert(k.to_owned(), val);
        }
        if !r.is_empty() {
            return Err(PrefError::Corrupt);
        }
        self.values = values;
        self.at = n;
        Ok(())
    }
}
fn pull<'a>(r: &mut &'a [u8], n: usize) -> R<&'a [u8]> {
    let (a, b) = r.split_at_checked(n).ok_or(PrefError::Corrupt)?;
    *r = b;
    Ok(a)
}
fn text<'a>(r: &mut &'a [u8]) -> R<&'a str> {
    let len = pull(r, 1)?[0] as usize;
    std::str::from_utf8(pull(r, len)?).map_err(|_| PrefError::Corrupt)
}
fn crc(data: &[u8]) -> u32 {
    let mut x = !0u32;
    for &v in data {
        x ^= v as u32;
        for _ in 0..8 {
            x = (x >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(x & 1));
        }
    }
    !x
}
fn ns_name(prefix: &str, v: &str) -> String {
    let mut s = String::from(prefix);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in v.bytes() {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}
fn special(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    m.file_type().is_symlink()
}
fn good_dir(path: &Path) -> R<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || special(&m) {
        return Err(PrefError::UnsafePath);
    }
    Ok(())
}
fn namespace(root: &Path, app: &str, session: &str, create: bool) -> R<Option<PathBuf>> {
    if !root.is_absolute() || root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PrefError::UnsafePath);
    }
    // ancestors of D:\\foo contain D:\\ (but not drive-relative D:).
    let ancestors: Vec<_> = root.ancestors().filter(|a| a.is_absolute()).collect();
    for a in ancestors.into_iter().rev() {
        good_dir(a)?;
    }
    let mut dir = root.to_owned();
    for name in [ns_name("prefapp-", app), ns_name("prefs-", session)] {
        dir.push(name);
        if create {
            match fs::create_dir(&dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    fs::File::open(dir.parent().ok_or(PrefError::UnsafePath)?)?.sync_all()?;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        match good_dir(&dir) {
            Ok(()) => {}
            Err(PrefError::Io(e)) if !create && e.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Some(dir))
}
fn gen_name(n: u64) -> String {
    format!("g{n:04}.bin")
}
fn latest(dir: &Path) -> R<u64> {
    let mut seen = [false; MAX_GENERATIONS as usize];
    let mut max = 0;
    // Namespace belongs solely to this fixture; malformed commit names, gaps or
    // an overgrown namespace must not be mistaken for an empty or older save.
    for (i, e) in fs::read_dir(dir)?.enumerate() {
        if i >= MAX_GENERATIONS as usize + 64 {
            return Err(PrefError::Corrupt);
        }
        let e = e?;
        let f = e.file_name();
        let f = f.to_str().ok_or(PrefError::Corrupt)?;
        if f.starts_with(".tmp-") {
            continue;
        }
        let n = f
            .strip_prefix('g')
            .and_then(|s| s.strip_suffix(".bin"))
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(PrefError::Corrupt)?;
        if !(1..=MAX_GENERATIONS).contains(&n) || gen_name(n) != f {
            return Err(PrefError::Corrupt);
        }
        let m = fs::symlink_metadata(e.path())?;
        if !m.is_file() || special(&m) {
            return Err(PrefError::UnsafePath);
        }
        seen[(n - 1) as usize] = true;
        max = max.max(n);
    }
    if seen[..max as usize].contains(&false) {
        return Err(PrefError::Corrupt);
    }
    Ok(max)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let base = std::env::temp_dir();
            loop {
                let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
                let p = base.join(format!("a64_fixture_pref_test_{}_{id}", std::process::id()));
                match fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("temp dir: {e}"),
                }
            }
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> Preferences {
        Preferences::new("org.example.fixture", "run-A").unwrap()
    }
    fn dir(root: &Path, p: &Preferences) -> PathBuf {
        namespace(root, p.package(), p.session(), false)
            .unwrap()
            .unwrap()
    }
    fn write_with_checksum(path: &Path, mut body: Vec<u8>) {
        body.extend(crc(&body).to_le_bytes());
        fs::write(path, body).unwrap();
    }
    #[test]
    fn empty_load_and_in_memory_only() {
        let t = Scratch::new();
        let mut p = Preferences::load(&t.0, "org.example.fixture", "run-A").unwrap();
        assert_eq!(p.generation(), 0);
        assert_eq!(p.get_i32("missing", -8).unwrap(), -8);
        p.set_i32("a", 5).unwrap();
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 0);
        let mut q = p.clone();
        q.set_i32("a", 9).unwrap();
        assert_eq!(p.get_i32("a", 0).unwrap(), 5);
    }
    #[test]
    fn snapshots_isolated_and_immutable() {
        let t = Scratch::new();
        let mut p = fixture();
        p.set_i32("Val", i32::MIN).unwrap();
        assert_eq!(p.save(&t.0).unwrap(), 1);
        let path = dir(&t.0, &p).join(gen_name(1));
        let original = fs::read(&path).unwrap();
        let mut q = Preferences::load(&t.0, p.package(), p.session()).unwrap();
        assert_eq!(q.get_i32("Val", 0).unwrap(), i32::MIN);
        q.set_i32("Val", i32::MAX).unwrap();
        assert_eq!(q.save(&t.0).unwrap(), 2);
        assert_eq!(fs::read(path).unwrap(), original);
        for (a, s) in [
            (p.package(), "run-B"),
            ("org.example.Other", p.session()),
            ("org.example.Fixture", p.session()),
            (p.package(), "run-a"),
        ] {
            assert_eq!(
                Preferences::load(&t.0, a, s)
                    .unwrap()
                    .get_i32("Val", 123)
                    .unwrap(),
                123
            );
        }
        assert_eq!(
            Preferences::load(&t.0, p.package(), p.session())
                .unwrap()
                .get_i32("Val", -3)
                .unwrap(),
            i32::MAX
        );
        assert!(matches!(p.save(&t.0), Err(PrefError::Conflict)));
    }
    #[test]
    fn bounds_identifiers_and_traversal() {
        let mut p = fixture();
        for s in [
            "", "../a", "x/y", "x:y", "5name", "x.y", "a-b", "uë", "\\name", "A\0B",
        ] {
            assert!(p.set_i32(s, 7).is_err());
            assert!(p.get_i32(s, 0).is_err());
        }
        assert!(p.set_i32(&"k".repeat(65), 0).is_err());
        for a in ["..", "x../a", "foo..bar", "C:", "/abs"] {
            assert!(Preferences::new(a, "ok").is_err());
        }
        for s in ["..", "../a", "C:", "/abs", ""] {
            assert!(Preferences::new("ok", s).is_err());
        }
        for i in 0..MAX_ITEMS {
            p.set_i32(&format!("K{i}"), i as i32).unwrap();
        }
        p.set_i32("K1", 321).unwrap();
        assert!(matches!(p.set_i32("NewItem", 0), Err(PrefError::ItemLimit)));
        assert!(matches!(
            p.save(Path::new("relative")),
            Err(PrefError::UnsafePath)
        ));
        let t = Scratch::new();
        assert!(matches!(
            p.save(&t.0.join("foo").join("..")),
            Err(PrefError::UnsafePath)
        ));
    }
    #[test]
    fn corrupted_latest_never_rolls_back_or_overwrites() {
        let t = Scratch::new();
        let mut p = fixture();
        p.save(&t.0).unwrap();
        p.set_i32("v", 42).unwrap();
        p.save(&t.0).unwrap();
        let path = dir(&t.0, &p).join(gen_name(2));
        fs::write(&path, b"bad").unwrap();
        assert!(matches!(
            Preferences::load(&t.0, p.package(), p.session()),
            Err(PrefError::Corrupt)
        ));
        assert!(matches!(p.save(&t.0), Err(PrefError::Corrupt)));
        assert_eq!(fs::read(&path).unwrap(), b"bad");
        fs::write(&path, vec![b'x'; MAX_FILE_BYTES + 1]).unwrap();
        assert!(matches!(
            Preferences::load(&t.0, p.package(), p.session()),
            Err(PrefError::Corrupt)
        ));
    }
    #[test]
    fn reject_well_checksummed_but_malformed_state() {
        let t = Scratch::new();
        let mut p = fixture();
        p.set_i32("abc", 1).unwrap();
        p.save(&t.0).unwrap();
        let path = dir(&t.0, &p).join(gen_name(1));
        let good = p.encode(1);
        let body = &good[..good.len() - 4];
        let count_at = 8 + 8 + 1 + p.package().len() + 1 + p.session().len();
        let mut wrong_version = body.to_vec();
        wrong_version[5] = b'9';
        let mut wrong_count = body.to_vec();
        wrong_count[count_at..count_at + 2].copy_from_slice(&(129u16).to_le_bytes());
        let mut duplicate = body.to_vec();
        duplicate[count_at] = 2;
        duplicate.extend_from_slice(&body[count_at + 2..]);
        let mut wrong_key = body.to_vec();
        wrong_key[count_at + 3] = b'/';
        let mut wrong_gen = body.to_vec();
        wrong_gen[8] = 2;
        let mut trailing = body.to_vec();
        trailing.push(0);
        let mut wrong_scope = body.to_vec();
        wrong_scope[17] = b'X';
        for bad in [
            wrong_version,
            wrong_count,
            duplicate,
            wrong_key,
            wrong_gen,
            trailing,
            wrong_scope,
            body[..body.len() - 1].to_vec(),
        ] {
            write_with_checksum(&path, bad);
            assert!(matches!(
                Preferences::load(&t.0, p.package(), p.session()),
                Err(PrefError::Corrupt)
            ));
        }
    }
    #[test]
    fn scope_staging_gaps_and_nonfile_traps() {
        let t = Scratch::new();
        let mut p = fixture();
        p.save(&t.0).unwrap();
        let d = dir(&t.0, &p);
        fs::write(d.join(".tmp-crashed"), b"incomplete").unwrap();
        assert_eq!(
            Preferences::load(&t.0, p.package(), p.session())
                .unwrap()
                .generation(),
            1
        );
        fs::create_dir(d.join(gen_name(2))).unwrap();
        assert!(matches!(
            Preferences::load(&t.0, p.package(), p.session()),
            Err(PrefError::UnsafePath)
        ));
        fs::remove_dir(d.join(gen_name(2))).unwrap();
        fs::write(d.join(gen_name(3)), b"bad").unwrap();
        assert!(matches!(
            Preferences::load(&t.0, p.package(), p.session()),
            Err(PrefError::Corrupt)
        ));
    }
    #[test]
    fn simultaneous_writers_have_one_winner() {
        use std::sync::{Arc, Barrier};
        let t = Scratch::new();
        let mut p = fixture();
        p.save(&t.0).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let launch = |val| {
            let mut q = p.clone();
            q.set_i32("val", val).unwrap();
            let b = Arc::clone(&barrier);
            let root = t.0.clone();
            std::thread::spawn(move || {
                b.wait();
                q.save(&root)
            })
        };
        let a = launch(71);
        let b = launch(39);
        let r = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(r.iter().filter(|v| matches!(v, Ok(2))).count(), 1);
        assert_eq!(
            r.iter()
                .filter(|v| matches!(v, Err(PrefError::Conflict)))
                .count(),
            1
        );
        let got = Preferences::load(&t.0, p.package(), p.session())
            .unwrap()
            .get_i32("val", 0)
            .unwrap();
        assert!([71, 39].contains(&got));
    }
    #[cfg(unix)]
    #[test]
    fn refuse_directory_symlink_and_snapshot_symlink() {
        let t = Scratch::new();
        let other = Scratch::new();
        let mut p = fixture();
        let proxy = t.0.join("proxy");
        std::os::unix::fs::symlink(&other.0, &proxy).unwrap();
        assert!(matches!(p.save(&proxy), Err(PrefError::UnsafePath)));
        p.save(&t.0).unwrap();
        let d = dir(&t.0, &p);
        std::os::unix::fs::symlink(d.join(gen_name(1)), d.join(gen_name(2))).unwrap();
        assert!(matches!(
            Preferences::load(&t.0, p.package(), p.session()),
            Err(PrefError::UnsafePath)
        ));
    }
}
