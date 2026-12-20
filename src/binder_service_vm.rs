//! Exact service-side construction and object return for the owned APK. A
//! validated symbolic object, not a kernel Binder or process-wide reference.
use crate::binder_activity_vm::{SERVICE, call_constructor, load, operands, step, store};
use crate::dex::{self, BinderActivityMetadata};

const BINDER: &str = "Lcom/example/binderactivity/EchoBinder;";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ref {
    Empty,
    ThisService,
    ExplicitIntent,
    UninitializedBinder,
    ConstructedBinder,
}

fn execute(meta: &BinderActivityMetadata, mut fuel: u64) -> Result<(), String> {
    call_constructor(
        &meta.service.constructor,
        meta.service.super_ctor,
        &mut fuel,
    )?;
    let m = &meta.service.on_bind;
    if m.incoming != 2 || !(2..=16).contains(&m.registers) {
        return Err("invalid onBind register frame".into());
    }
    // Every instruction in the body must be part of this object lifecycle;
    // reject e.g. unreachable suffixes and calls to other guest constructors.
    let &[new, ty, invoke, target, packed, ret] = m.code.as_slice() else {
        return Err("unexpected onBind body length".into());
    };
    let mut regs = vec![Ref::Empty; usize::from(m.registers)];
    let p0 = regs.len() - 2;
    regs[p0] = Ref::ThisService;
    regs[p0 + 1] = Ref::ExplicitIntent;

    step(&mut fuel)?;
    if new as u8 != 0x22 || ty != meta.binder_type {
        return Err("expected new EchoBinder".into());
    }
    store(&mut regs, usize::from(new >> 8), Ref::UninitializedBinder)?;

    step(&mut fuel)?;
    if invoke as u8 != 0x70 || target != meta.binder_ctor {
        return Err("expected EchoBinder.<init>".into());
    }
    let [receiver] = operands(invoke, packed)?;
    if load(&regs, receiver)? != Ref::UninitializedBinder {
        return Err("wrong binder constructor receiver".into());
    }
    call_constructor(&meta.binder_constructor, meta.binder_super_ctor, &mut fuel)?;
    store(&mut regs, receiver, Ref::ConstructedBinder)?;

    step(&mut fuel)?;
    if ret as u8 != 0x11 || load(&regs, usize::from(ret >> 8))? != Ref::ConstructedBinder {
        return Err("onBind did not return the constructed binder".into());
    }
    Ok(())
}

/// Exercises Service.<init>, onBind(Intent), and the returned object's guest
/// constructor. The separately scoped host broker may issue a modeled handle
/// only after activation succeeds. This does not execute guest onTransact.
pub fn activate_endpoint(dex: &[u8], service: &str, binder: &str) -> Result<(), String> {
    if (service, binder) != (SERVICE, BINDER) {
        return Err("unsupported Binder service profile".into());
    }
    let m = dex::find_supported_binder_component_metadata(dex).map_err(|e| e.to_string())?;
    execute(&m, 7)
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
    fn service_executes_real_constructors_and_returns_new_endpoint() {
        let m = sample();
        for budget in 0..7 {
            assert!(execute(&m, budget).is_err(), "{budget}");
        }
        execute(&m, 7).unwrap();
        assert!(activate_endpoint(&[], SERVICE, BINDER).is_err());
        assert!(activate_endpoint(&[], BINDER, BINDER).is_err());
    }

    #[test]
    fn service_rejects_bad_registers_targets_and_framing() {
        let m = sample();
        let code = &m.service.on_bind.code;
        let other = if code[0] >> 8 == 0 { 1 } else { 0 };
        for (index, value) in [
            (0, 0xff22),
            (0, 0x011c),
            (1, m.connection_type),
            (2, 0x106e),
            (2, 0x1170),
            (3, m.connection_ctor),
            (4, other),
            (4, 0x0100 | code[4]),
            (5, (other << 8) | 0x11),
            (5, 0xff11),
            (5, 0x000e),
        ] {
            let mut b = m.clone();
            b.service.on_bind.code[index] = value;
            assert!(execute(&b, 100).is_err(), "index={index} value={value:04x}");
        }
        let mut b = m.clone();
        b.service.on_bind.code.push(0x000e);
        assert!(execute(&b, 100).is_err());
        let mut b = m.clone();
        b.service.on_bind.registers = 17;
        assert!(execute(&b, 100).is_err());
        let mut b = m;
        b.service.on_bind.incoming = 1;
        assert!(execute(&b, 100).is_err());
    }

    #[test]
    fn service_and_binder_each_execute_their_own_compiled_super_call() {
        let m = sample();
        let mut b = m.clone();
        b.service.constructor.code[1] = m.binder_super_ctor;
        assert!(execute(&b, 7).is_err());
        let mut b = m.clone();
        b.binder_constructor.code[1] = m.service.super_ctor;
        assert!(execute(&b, 7).is_err());
        let mut b = m.clone();
        b.binder_constructor.code[2] = 15;
        assert!(execute(&b, 7).is_err());
        let mut b = m;
        b.binder_constructor.code[3] = 0;
        assert!(execute(&b, 7).is_err());
    }
}
