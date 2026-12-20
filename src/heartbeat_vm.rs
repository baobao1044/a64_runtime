//! A checked Dalvik fragment for the owned heartbeat fixture, not a general Android VM.
//! No wall clock, scheduling, APK input, or native side effects here. The DEX
//! loader resolves and validates all referenced class/method/field signatures.
use crate::dex::{Heartbeat, LifecycleMethod};
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatError {
    Budget,
    Unsupported(&'static str),
}
impl fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Budget => f.write_str("heartbeat Dalvik instruction budget exhausted"),
            Self::Unsupported(reason) => write!(f, "unsupported heartbeat Dalvik: {reason}"),
        }
    }
}
impl std::error::Error for HeartbeatError {}

type R<T> = Result<T, HeartbeatError>;
use HeartbeatError::Unsupported as Bad;

/// Position is measured in 16-bit DEX code units, budget in complete instructions.
struct Reader<'a> {
    code: &'a [u16],
    budget: u64,
}
impl<'a> Reader<'a> {
    fn new(m: &'a LifecycleMethod, budget: u64) -> Self {
        Self {
            code: &m.code,
            budget,
        }
    }
    fn next<const N: usize>(&mut self, opcode: u8) -> R<[u16; N]> {
        let (instruction, rest) = self
            .code
            .split_at_checked(N)
            .ok_or(Bad("truncated instruction"))?;
        let ins: [u16; N] = instruction
            .try_into()
            .map_err(|_| Bad("instruction width"))?;
        if ins[0] as u8 != opcode {
            return Err(Bad("unexpected opcode"));
        }
        self.budget = self.budget.checked_sub(1).ok_or(HeartbeatError::Budget)?;
        self.code = rest;
        Ok(ins)
    }
    fn invoke(&mut self, op: u8, id: u16, args: &[u16]) -> R<()> {
        let [head, reference, regs] = self.next::<3>(op)?;
        // 35c encodes up to five argument words as C,D,E,F,G.
        let encoded = [
            regs & 15,
            (regs >> 4) & 15,
            (regs >> 8) & 15,
            regs >> 12,
            (head >> 8) & 15,
        ];
        if reference != id
            || usize::from(head >> 12) != args.len()
            || encoded.get(..args.len()) != Some(args)
        {
            return Err(Bad("invoke target or argument registers"));
        }
        Ok(())
    }
    fn new_object(&mut self, ty: u16, locals: u16) -> R<u16> {
        let [head, reference] = self.next::<2>(0x22)?;
        let dst = head >> 8;
        if reference != ty || dst >= locals {
            return Err(Bad("new-instance type or local register"));
        }
        Ok(dst)
    }
    fn finish(&mut self) -> R<()> {
        let [ins] = self.next::<1>(0x0e)?;
        if ins != 0x000e || !self.code.is_empty() {
            return Err(Bad("trailing code or malformed return"));
        }
        Ok(())
    }
}

fn locals(m: &LifecycleMethod, incoming: u16) -> R<u16> {
    // Supported 35c register window for the owned fixture; no /range invokes.
    if m.incoming != incoming || m.registers < incoming || m.registers > 16 {
        return Err(Bad("register frame"));
    }
    Ok(m.registers - incoming)
}

/// Interpret onCreate as an ordered list of delayed callback requests, without submitting them.
/// A post's boolean result is unused, which is legal; move-result and arbitrary APIs are not modeled.
pub fn plan(meta: &Heartbeat, budget: u64) -> Result<Vec<u64>, HeartbeatError> {
    let m = &meta.activity.on_create;
    let n = locals(m, 2)?;
    let mut r = Reader::new(m, budget);
    r.invoke(0x6f, meta.activity.super_on_create, &[n, n + 1])?;
    let handler = r.new_object(meta.handler_type, n)?;
    r.invoke(0x70, meta.handler_ctor, &[handler])?;
    let tick = r.new_object(meta.tick_type, n)?;
    if handler == tick {
        return Err(Bad("live Handler overwritten"));
    }
    r.invoke(0x70, meta.tick_ctor, &[tick])?;
    let mut out = Vec::new();
    while r.code.first().is_some_and(|u| *u as u8 == 0x16) {
        if out.len() >= 8 {
            return Err(Bad("more than eight posts"));
        }
        let [head, literal] = r.next::<2>(0x16)?;
        let lo = head >> 8;
        let hi = lo + 1;
        if hi >= n || [lo, hi].contains(&handler) || [lo, hi].contains(&tick) {
            return Err(Bad("wide local out of bounds or overlaps a live object"));
        }
        let delay = u64::try_from(literal as i16)
            .map_err(|_| Bad("negative delay outside fixture contract"))?;
        r.invoke(0x6e, meta.post_delayed, &[handler, tick, lo, hi])?;
        out.push(delay);
    }
    if out.is_empty() {
        return Err(Bad("onCreate did not post a callback"));
    }
    r.finish()?;
    Ok(out)
}

/// Interpret exactly Tick.run's guest field load, signed literal addition and field store.
/// The caller receives a value only after the return has been reached.
pub fn tick(meta: &Heartbeat, previous: i32, budget: u64) -> Result<i32, HeartbeatError> {
    let m = &meta.runnable;
    let n = locals(m, 1)?;
    let mut r = Reader::new(m, budget);
    let [get, read_id] = r.next::<2>(0x60)?;
    let src = get >> 8;
    if read_id != meta.count_field || src >= n {
        return Err(Bad("sget field or register"));
    }
    let [add, operands] = r.next::<2>(0xd8)?;
    let dst = add >> 8;
    if dst >= n || (operands & 0xff) != src {
        return Err(Bad("addition uses invalid or undefined local"));
    }
    let result = previous.wrapping_add(i32::from((operands >> 8) as i8));
    let [put, write_id] = r.next::<2>(0x67)?;
    if write_id != meta.count_field || put >> 8 != dst {
        return Err(Bad("sput field or register"));
    }
    r.finish()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::AppMethods;

    fn method(regs: u16, incoming: u16, code: Vec<u16>) -> LifecycleMethod {
        LifecycleMethod {
            registers: regs,
            incoming,
            code,
        }
    }
    fn meta() -> Heartbeat {
        let mut c = vec![
            0x206f, 1, 0x54, // invoke-super p0,p1
            0x22, 2, 0x1070, 3, 0, // Handler v0 initialized
            0x122, 4, 0x1070, 5, 1, // Tick v1 initialized
        ];
        for delay in [15, 0, 1024] {
            c.extend([0x216, delay, 0x406e, 6, 0x3210]);
        }
        c.push(0xe);
        Heartbeat {
            activity: AppMethods {
                constructor: method(1, 1, vec![]),
                on_create: method(6, 2, c),
                super_ctor: 0,
                super_on_create: 1,
            },
            handler_type: 2,
            handler_ctor: 3,
            tick_type: 4,
            tick_ctor: 5,
            post_delayed: 6,
            count_field: 7,
            runnable: method(2, 1, vec![0x60, 7, 0xd8, 0x0100, 0x67, 7, 0xe]),
        }
    }
    #[test]
    fn delays_from_guest_and_exact_instruction_budget() {
        let m = meta();
        assert_eq!(plan(&m, 12), Ok(vec![15, 0, 1024]));
        assert_eq!(plan(&m, 11), Err(HeartbeatError::Budget));
    }
    #[test]
    fn changed_register_allocation_and_reordered_delays_are_not_literal_matched() {
        let mut m = meta();
        let c = &mut m.activity.on_create.code;
        c[3] = 0x122;
        c[7] = 1;
        c[8] = 0x22;
        c[12] = 0;
        for i in [17, 22, 27] {
            c[i] = 0x3201;
        }
        c[14] = 32767;
        c[19] = 321;
        c[24] = 123;
        assert_eq!(plan(&m, 12), Ok(vec![32767, 321, 123]));
    }
    #[test]
    fn plan_rejects_bad_targets_uninitialized_and_overlapping_registers() {
        for (offset, word) in [
            (1, 9),
            (2, 0x45),
            (4, 4),
            (6, 5),
            (7, 1),
            (8, 0x22),
            (9, 2),
            (11, 3),
            (12, 0),
            (13, 0x116),
            (13, 0x316),
            (14, 0xffff),
            (15, 0x306e),
            (16, 1),
            (17, 0x2310),
            (17, 0x4210),
            (17, 0x3201),
            (28, 0x10e),
        ] {
            let mut m = meta();
            m.activity.on_create.code[offset] = word;
            assert!(
                plan(&m, 100).is_err(),
                "mutated {offset} to {word:x} unexpectedly accepted"
            );
        }
    }
    #[test]
    fn plan_rejects_truncation_excess_posts_and_ignored_code() {
        let mut m = meta();
        for end in 0..m.activity.on_create.code.len() {
            let mut t = meta();
            t.activity.on_create.code.truncate(end);
            assert!(plan(&t, 100).is_err(), "truncated {end}");
        }
        let c = &mut m.activity.on_create.code;
        c.pop();
        for _ in 0..6 {
            c.extend([0x216, 9, 0x406e, 6, 0x3210]);
        }
        c.push(0xe);
        assert!(plan(&m, 100).is_err());
        let mut m = meta();
        m.activity.on_create.code.insert(18, 0x000a); // move-result
        assert!(plan(&m, 100).is_err());
        let mut m = meta();
        m.activity.on_create.code.push(0xe);
        assert!(plan(&m, 100).is_err());
        let mut m = meta();
        m.activity.on_create.code.truncate(13);
        m.activity.on_create.code.push(0xe);
        assert!(plan(&m, 100).is_err());
    }
    #[test]
    fn tick_checks_flow_uses_signed_guest_literal_and_wraps() {
        let mut m = meta();
        assert_eq!(tick(&m, i32::MAX, 4), Ok(i32::MIN));
        assert_eq!(tick(&m, 0, 3), Err(HeartbeatError::Budget));
        m.runnable = method(3, 1, vec![0x0160, 7, 0xd8, 0xfe01, 0x67, 7, 0xe]);
        assert_eq!(tick(&m, 1, 4), Ok(-1));
        for (i, w) in [
            (0, 0x260),
            (1, 6),
            (2, 0x2d8),
            (3, 0xfe00),
            (4, 0x167),
            (5, 9),
            (6, 0x0f),
        ] {
            let mut t = meta();
            t.runnable = m.runnable.clone();
            t.runnable.code[i] = w;
            assert!(tick(&t, 1, 4).is_err(), "expected failure at {i}");
        }
    }
    #[test]
    fn malformed_frames_fail_closed() {
        let mut m = meta();
        m.activity.on_create.incoming = 3;
        assert!(plan(&m, 100).is_err());
        m.runnable.registers = 0;
        assert!(tick(&m, 1, 4).is_err());
    }
}
