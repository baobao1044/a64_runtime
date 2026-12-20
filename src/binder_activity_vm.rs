//! Guest-driven bind request for the single compiled MainActivity profile.
//! A positive return models acceptance of an explicit request, not connection
//! delivery. No Android callbacks, OS handles or framework implementation here.
use crate::dex::{self, BinderActivityMetadata, LifecycleMethod};

const ACTIVITY: &str = "Lcom/example/binderactivity/MainActivity;";
pub(super) const SERVICE: &str = "Lcom/example/binderactivity/EchoService;";
const CONNECTION: &str = "Lcom/example/binderactivity/EchoConnection;";

#[derive(Debug, PartialEq, Eq)]
pub struct BindRequest {
    pub service_descriptor: &'static str,
    pub bind_flags: i32,
    pub bind_return: bool,
}

type Result<T> = std::result::Result<T, String>;

// No pointers, guest handles, globals, or aliased heap storage escape the runner.
// This exact profile has no moves; each allocation site executes at most once.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Slot {
    Empty,
    This,
    Bundle,
    UninitIntent,
    Target(&'static str),
    Intent(&'static str),
    UninitConnection,
    Connection,
    Int(i32),
}

pub(super) fn step(fuel: &mut u64) -> Result<()> {
    *fuel = fuel
        .checked_sub(1)
        .ok_or("guest instruction budget exhausted")?;
    Ok(())
}

/// Only the 35c form; cap at four args, require canonical unused nibbles.
pub(super) fn operands<const N: usize>(first: u16, packed: u16) -> Result<[usize; N]> {
    if N > 4 || first >> 8 != (N as u16) << 4 || u32::from(packed) >> (4 * N) != 0 {
        return Err("invalid invoke operands".into());
    }
    Ok(std::array::from_fn(|i| {
        usize::from((packed >> (4 * i)) & 15)
    }))
}

/// Execute the compiled constructor (invoke-direct on the one incoming
/// receiver and return-void). Only the resolved framework parent is modeled
/// as a no-op. The caller chooses the allocation/receiver, not the guest.
pub(super) fn call_constructor(m: &LifecycleMethod, parent: u16, fuel: &mut u64) -> Result<()> {
    if m.incoming != 1 || !(1..=16).contains(&m.registers) {
        return Err("invalid guest constructor frame".into());
    }
    let &[invoke, target, args, ret] = m.code.as_slice() else {
        return Err("invalid guest constructor length".into());
    };
    step(fuel)?;
    if invoke as u8 != 0x70
        || target != parent
        || operands::<1>(invoke, args)? != [usize::from(m.registers - 1)]
    {
        return Err("invalid guest constructor super call".into());
    }
    step(fuel)?;
    if ret != 0x000e {
        return Err("expected constructor return-void".into());
    }
    Ok(())
}

pub(super) fn load<T: Copy>(regs: &[T], index: usize) -> Result<T> {
    regs.get(index)
        .copied()
        .ok_or_else(|| "read outside register frame".into())
}
pub(super) fn store<T>(regs: &mut [T], index: usize, value: T) -> Result<()> {
    *regs.get_mut(index).ok_or("write outside register frame")? = value;
    Ok(())
}

fn execute(meta: &BinderActivityMetadata, fuel: &mut u64) -> Result<BindRequest> {
    call_constructor(&meta.activity.constructor, meta.activity.super_ctor, fuel)?;
    let m = &meta.activity.on_create;
    if m.incoming != 2 || !(2..=16).contains(&m.registers) || m.code.len() > 64 {
        return Err("invalid Activity frame or length".into());
    }
    let mut regs = vec![Slot::Empty; usize::from(m.registers)];
    let p0 = regs.len() - 2;
    regs[p0] = Slot::This;
    regs[p0 + 1] = Slot::Bundle;
    let mut pc = 0;
    let mut super_called = false;
    let (mut new_intent, mut new_conn, mut got_class, mut got_flags) = (false, false, false, false);
    let mut request = None;
    while let Some(&word) = m.code.get(pc) {
        step(fuel)?;
        let opcode = word as u8;
        if !super_called && opcode != 0x6f {
            return Err("expected initial super onCreate".into());
        }
        if request.is_some() && opcode != 0x0e {
            return Err("expected return after bind".into());
        }
        match opcode {
            0x6e..=0x70 => {
                let &[target, packed] = m.code.get(pc + 1..pc + 3).ok_or("truncated invoke")?
                else {
                    unreachable!()
                };
                match (opcode, target) {
                    (0x6f, t) if t == meta.activity.super_on_create && !super_called => {
                        let [r, b] = operands(word, packed)?;
                        if (load(&regs, r)?, load(&regs, b)?) != (Slot::This, Slot::Bundle) {
                            return Err("invalid Activity.onCreate receiver or Bundle".into());
                        }
                        super_called = true;
                    }
                    (0x70, t) if t == meta.intent_ctor => {
                        let [i, r, c] = operands(word, packed)?;
                        let (Slot::UninitIntent, Slot::This, Slot::Target(class)) =
                            (load(&regs, i)?, load(&regs, r)?, load(&regs, c)?)
                        else {
                            return Err("invalid explicit Intent constructor operands".into());
                        };
                        store(&mut regs, i, Slot::Intent(class))?;
                    }
                    (0x70, t) if t == meta.connection_ctor => {
                        let [c] = operands(word, packed)?;
                        if load(&regs, c)? != Slot::UninitConnection {
                            return Err("invalid EchoConnection receiver".into());
                        }
                        call_constructor(&meta.connection_constructor, meta.object_ctor, fuel)?;
                        store(&mut regs, c, Slot::Connection)?;
                    }
                    (0x6e, t) if t == meta.bind_service => {
                        let [r, i, c, f] = operands(word, packed)?;
                        let (
                            Slot::This,
                            Slot::Intent(service_descriptor),
                            Slot::Connection,
                            Slot::Int(bind_flags),
                        ) = (
                            load(&regs, r)?,
                            load(&regs, i)?,
                            load(&regs, c)?,
                            load(&regs, f)?,
                        )
                        else {
                            return Err("invalid bindService receiver or typed arguments".into());
                        };
                        if bind_flags != 1 {
                            return Err("expected BIND_AUTO_CREATE".into());
                        }
                        request = Some(BindRequest {
                            service_descriptor,
                            bind_flags,
                            bind_return: true,
                        });
                    }
                    _ => return Err("unsupported Activity invoke target or dispatch".into()),
                }
                pc += 3;
            }
            0x22 | 0x1c => {
                let id = *m.code.get(pc + 1).ok_or("truncated type id")?;
                let value = match (opcode, id) {
                    (0x22, t) if t == meta.intent_type && !new_intent => {
                        new_intent = true;
                        Slot::UninitIntent
                    }
                    (0x22, t) if t == meta.connection_type && !new_conn => {
                        new_conn = true;
                        Slot::UninitConnection
                    }
                    (0x1c, t) if t == meta.service_type && !got_class => {
                        got_class = true;
                        Slot::Target(SERVICE)
                    }
                    _ => return Err("unsupported or duplicate allocation/class literal".into()),
                };
                store(&mut regs, usize::from(word >> 8), value)?;
                pc += 2;
            }
            0x12 if !got_flags => {
                got_flags = true;
                let signed = i32::from((word as i16) >> 12);
                store(&mut regs, usize::from(word >> 8 & 15), Slot::Int(signed))?;
                pc += 1;
            }
            0x0e if word == 0x000e && pc + 1 == m.code.len() => {
                return request.ok_or_else(|| "returned without an accepted bindService".into());
            }
            _ => return Err(format!("unsupported Activity instruction at {pc}")),
        }
    }
    Err("missing Activity return".into())
}

/// The worker verifies APK identity separately. Only these owned classes are
/// supported; method/type IDs are looked up in this DEX, never inferred by index.
pub fn run(
    dex: &[u8],
    activity: &str,
    service: &str,
    connection: &str,
    mut fuel: u64,
) -> Result<BindRequest> {
    if (activity, service, connection) != (ACTIVITY, SERVICE, CONNECTION) {
        return Err("unsupported Activity profile".into());
    }
    let metadata = dex::find_binder_activity_metadata(dex).map_err(|e| e.to_string())?;
    execute(&metadata, &mut fuel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BinderActivityMetadata {
        let raw = include_bytes!("../fixtures/binder_activity/binder-activity.apk");
        let dex = crate::apk::read_classes_dex(raw).unwrap();
        dex::find_binder_activity_metadata(&dex).unwrap()
    }

    #[test]
    fn complete_request_requires_guest_and_nested_constructor_fuel() {
        let m = sample();
        for mut fuel in 0..13 {
            assert!(execute(&m, &mut fuel).is_err(), "too little fuel");
        }
        let mut fuel = 13;
        assert_eq!(
            execute(&m, &mut fuel).unwrap(),
            BindRequest {
                service_descriptor: SERVICE,
                bind_flags: 1,
                bind_return: true
            }
        );
        assert_eq!(fuel, 0);
        assert!(run(&[], ACTIVITY, SERVICE, CONNECTION, 128).is_err());
    }

    #[test]
    fn bind_uses_live_argument_registers_not_fixed_slots() {
        let mut m = sample();
        // After Intent(this,EchoService.class) reassign the two locals for
        // Connection and flags. Rewrite constructor receiver and call arguments.
        let code = &mut m.activity.on_create.code;
        assert_eq!(
            [code[10], code[14], code[15], code[18]],
            [0x0022, 0, 0x1112, 0x1032]
        );
        code[10] = 0x0122;
        code[14] = 1;
        code[15] = 0x1012;
        code[18] = 0x0132;
        execute(&m, &mut 13).unwrap();
        m.activity.on_create.code[18] = 0x1032;
        assert!(execute(&m, &mut 13).is_err());
    }

    #[test]
    fn rejects_bad_dispatch_targets_unconstructed_objects_and_wrong_flags() {
        let m = sample();
        for (pc, word) in [
            (0, 0x206e),
            (1, m.object_ctor),
            (2, 0x23),
            (3, 0xff22),
            (4, m.connection_type),
            (6, m.intent_type),
            (7, 0x3170),
            (8, m.connection_ctor),
            (9, 0x0022),
            (9, 0x2030),
            (11, m.service_type),
            (12, 0x106f),
            (13, m.object_ctor),
            (14, 3),
            (15, 0x2112),
            (15, 0xf112),
            (16, 0x306e),
            (17, m.intent_ctor),
            (18, 0x1302),
            (18, 0xf032),
            (19, 0x010e),
        ] {
            let mut b = m.clone();
            b.activity.on_create.code[pc] = word;
            assert!(execute(&b, &mut 128).is_err(), "pc={pc}, word={word:04x}");
        }
        // Remove the guest connection constructor but keep the allocation.
        let mut b = m.clone();
        b.activity.on_create.code.drain(12..15);
        assert!(execute(&b, &mut 128).is_err());
        let mut b = m.clone();
        b.connection_constructor.code[1] = m.binder_super_ctor;
        assert!(execute(&b, &mut 128).is_err());
        let mut b = m;
        b.activity.constructor.code[3] = 0x11;
        assert!(execute(&b, &mut 128).is_err());
    }

    #[test]
    fn rejects_incomplete_extra_or_invalid_framing() {
        let m = sample();
        for end in 0..m.activity.on_create.code.len() {
            let mut b = m.clone();
            b.activity.on_create.code.truncate(end);
            assert!(execute(&b, &mut 128).is_err(), "prefix ending at {end}");
        }
        for (registers, incoming) in [(0, 2), (2, 2), (16, 2), (17, 2), (4, 1)] {
            let mut b = m.clone();
            b.activity.on_create.registers = registers;
            b.activity.on_create.incoming = incoming;
            assert!(execute(&b, &mut 128).is_err());
        }
        let mut b = m;
        b.activity.on_create.code.extend([0x000e; 65]);
        assert!(execute(&b, &mut 128).is_err());
    }
}
