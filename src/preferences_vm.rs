//! Deliberately narrow execution profile for the SharedPreferences counter fixture.
//! Verify each instruction, its encoded registers, and each resolved method/type ID.
//! The proven register types let the implementation use Rust locals rather than a heap.
//! This is not a general DEX interpreter, nor a host Android service.
use crate::dex::{LifecycleMethod, PreferencesReferences};
use crate::preferences::Preferences;
use std::fmt;

#[derive(Debug)]
pub struct Outcome {
    pub preferences: Preferences,
    pub text: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefVmError {
    Shape,
    Budget,
    BadInstruction(usize),
    StringRef(usize),
    BadNamespace,
    Store,
}
impl fmt::Display for PrefVmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape => write!(f, "unsupported preferences method register layout"),
            Self::Budget => write!(f, "preferences guest instruction budget exhausted"),
            Self::BadInstruction(pc) => write!(
                f,
                "unsupported preferences instruction or operands at code unit {pc}"
            ),
            Self::StringRef(pc) => write!(f, "missing or ambiguous guest string at code unit {pc}"),
            Self::BadNamespace => write!(f, "only private counter preferences are supported"),
            Self::Store => write!(f, "guest preference operation was rejected"),
        }
    }
}
impl std::error::Error for PrefVmError {}
type R<T> = Result<T, PrefVmError>;

struct Cursor<'a> {
    code: &'a [u16],
    pc: usize,
    fuel: u64,
}
impl Cursor<'_> {
    fn instruction(&mut self, n: usize) -> R<&[u16]> {
        if self.fuel == 0 {
            return Err(PrefVmError::Budget);
        }
        let start = self.pc;
        let end = start
            .checked_add(n)
            .ok_or(PrefVmError::BadInstruction(start))?;
        let words = self
            .code
            .get(start..end)
            .ok_or(PrefVmError::BadInstruction(start))?;
        self.fuel -= 1;
        self.pc = end;
        Ok(words)
    }
    fn exact(&mut self, expected: &[u16]) -> R<()> {
        let start = self.pc;
        if self.instruction(expected.len())? != expected {
            return Err(PrefVmError::BadInstruction(start));
        }
        Ok(())
    }
    // All supported 35c calls use at most three one-word arguments; unused nibbles
    // must be zero in this strict profile. Register order includes the receiver.
    fn call(&mut self, opcode: u16, id: u16, args: &[u16]) -> R<()> {
        let packed = args
            .iter()
            .enumerate()
            .fold(0, |acc, (i, x)| acc | (*x << (4 * i)));
        self.exact(&[opcode | ((args.len() as u16) << 12), id, packed])
    }
    fn string<'s>(&mut self, strings: &'s [(u32, String)]) -> R<&'s str> {
        let start = self.pc;
        let words = self.instruction(2)?;
        if words[0] != 0x001a {
            return Err(PrefVmError::BadInstruction(start));
        } // const-string v0
        let mut it = strings.iter().filter(|s| s.0 == u32::from(words[1]));
        let value = it.next().ok_or(PrefVmError::StringRef(start))?;
        if it.next().is_some() {
            return Err(PrefVmError::StringRef(start));
        }
        Ok(&value.1)
    }
}

/// Run a complete guest onCreate without touching disk. Only the returned snapshot
/// may be persisted; fuel exhaustion or rejection even *after* guest commit rolls
/// back the whole host transaction. The supported private file name is `counter`.
pub fn run(
    method: &LifecycleMethod,
    refs: &PreferencesReferences,
    super_on_create: u16,
    prior: &Preferences,
    fuel: u64,
) -> R<Outcome> {
    if (method.registers, method.incoming) != (9, 2) {
        return Err(PrefVmError::Shape);
    }
    let mut c = Cursor {
        code: &method.code,
        pc: 0,
        fuel,
    };
    // v7: Activity, v8: Bundle. All results below must be consumed by the next,
    // correctly typed move-result; no untyped register can become an object.
    c.call(0x6f, super_on_create, &[7, 8])?;
    let file = c.string(&refs.ui.strings)?;
    c.exact(&[0x0112])?; // const/4 v1, #0: MODE_PRIVATE; also getInt default
    c.call(0x6e, refs.get_shared_preferences, &[7, 0, 1])?;
    if file != "counter" {
        return Err(PrefVmError::BadNamespace);
    }
    c.exact(&[0x020c])?; // v2: SharedPreferences
    let key = c.string(&refs.ui.strings)?;
    c.call(0x72, refs.get_int, &[2, 0, 1])?;
    let value = prior.get_i32(key, 0).map_err(|_| PrefVmError::Store)?;
    c.exact(&[0x030a])?; // v3: int
    let at = c.pc;
    let add = c.instruction(2)?; // add-int/lit8 v3, v3, signed byte
    if add[0] != 0x03d8 || add[1] & 0xff != 3 {
        return Err(PrefVmError::BadInstruction(at));
    }
    let updated = value.wrapping_add(i32::from((add[1] >> 8) as i8));
    c.call(0x72, refs.edit, &[2])?;
    c.exact(&[0x040c])?; // v4: Editor
    c.call(0x72, refs.put_int, &[4, 0, 3])?; // staging: (key, updated)
    c.exact(&[0x040c])?;
    c.call(0x72, refs.commit, &[4])?;
    let mut preferences = prior.clone();
    preferences
        .set_i32(key, updated)
        .map_err(|_| PrefVmError::Store)?;
    c.exact(&[0x050a])?; // v5: boolean success; unsupported failures above abort
    c.call(0x71, refs.int_to_string, &[3])?;
    let rendered = updated.to_string(); // modeled Integer.toString of v3, not a literal
    c.exact(&[0x000c])?; // v0: String
    c.exact(&[0x0622, refs.ui.textview_type])?; // v6: uninitialized TextView
    c.call(0x70, refs.ui.textview_ctor, &[6, 7])?;
    c.call(0x6e, refs.ui.set_text, &[6, 0])?;
    c.call(0x6e, refs.ui.set_content_view, &[7, 6])?;
    c.exact(&[0x000e])?;
    if c.pc != c.code.len() {
        return Err(PrefVmError::BadInstruction(c.pc));
    }
    Ok(Outcome {
        preferences,
        text: rendered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::{find_activity_lifecycle, find_preferences_references};
    fn sample() -> (LifecycleMethod, PreferencesReferences, u16, Preferences) {
        let dex = crate::apk::extract_classes_dex(include_bytes!(
            "../fixtures/preferences/preferences.apk"
        ))
        .unwrap();
        let app = find_activity_lifecycle(dex, "Lcom/example/preferences/MainActivity;").unwrap();
        (
            app.on_create,
            find_preferences_references(dex).unwrap(),
            app.super_on_create,
            Preferences::new("com.example.preferences", "vmtest").unwrap(),
        )
    }
    #[test]
    fn run_real_fixture_twice_without_touching_prior() {
        let (m, r, s, p) = sample();
        let first = run(&m, &r, s, &p, 22).unwrap();
        let second = run(&m, &r, s, &first.preferences, 22).unwrap();
        assert_eq!((first.text.as_str(), second.text.as_str()), ("1", "2"));
        assert_eq!(second.preferences.get_i32("launches", 0).unwrap(), 2);
        assert_eq!(first.preferences.get_i32("launches", 0).unwrap(), 1);
        assert_eq!(p.get_i32("launches", 0).unwrap(), 0);
    }
    #[test]
    fn reject_every_short_budget_even_after_guest_commit() {
        let (m, r, s, p) = sample();
        for n in 0..22 {
            assert_eq!(run(&m, &r, s, &p, n).unwrap_err(), PrefVmError::Budget);
        }
        assert_eq!(p.get_i32("launches", 0).unwrap(), 0);
    }
    #[test]
    fn reject_wrong_commit_or_result_kind_receiver_and_trailing_code() {
        let (m, r, s, p) = sample();
        for (needle, offset, replacement) in [
            (0x1072, 1, r.commit), // edit is now invoking commit
            (0x040c, 0, 0x040a),   // object result consumed as int
            (0x3072, 2, 0x1007),   // getInt receives Activity, not preferences
        ] {
            let mut wrong = m.clone();
            let at = wrong.code.iter().position(|w| *w == needle).unwrap();
            wrong.code[at + offset] = replacement;
            assert!(run(&wrong, &r, s, &p, 100).is_err());
        }
        let mut tail = m.clone();
        tail.code.push(0x0000);
        assert!(matches!(
            run(&tail, &r, s, &p, 100),
            Err(PrefVmError::BadInstruction(_))
        ));
        assert_eq!(p.get_i32("launches", 0).unwrap(), 0);
    }
    #[test]
    fn guest_signed_delta_wrapping_and_guest_key_are_not_hardcoded() {
        let (mut m, mut r, s, mut p) = sample();
        let plus = m.code.iter().position(|w| *w == 0x03d8).unwrap();
        m.code[plus + 1] = 0xff03; // add v3, v3, -1
        r.ui.strings
            .iter_mut()
            .find(|(_, v)| v == "launches")
            .unwrap()
            .1 = "alternate".into();
        p.set_i32("alternate", i32::MIN).unwrap();
        let out = run(&m, &r, s, &p, 22).unwrap();
        assert_eq!(out.text, i32::MAX.to_string());
        assert_eq!(out.preferences.get_i32("alternate", 0).unwrap(), i32::MAX);
        assert_eq!(out.preferences.get_i32("launches", 0).unwrap(), 0);
    }
}
