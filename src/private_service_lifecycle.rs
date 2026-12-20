//! Counted lifecycle execution for the source-owned, private Service fixture.
//! This models one no-op superclass constructor and a null-returning callback.
//! There is no Binder, native reference, Intent access, or framework scheduler.
use crate::dex::{self, LifecycleMethod};
use crate::lifecycle_vm::{self, Phase};

const CTOR_FUEL: u64 = 2;
const BIND_FUEL: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuestRef {
    Null,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Register {
    Receiver,
    Intent,
    Reference(GuestRef),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindError {
    InvalidFrame { registers: u16, incoming: u16 },
    InvalidLength { units: usize },
    WrongOpcode { pc: usize, word: u16 },
    NonzeroConstant { word: u16 },
    InvalidRegister { pc: usize, reg: u16 },
    UnwrittenNull { reg: u16 },
    BudgetExhausted { pc: usize },
}

fn execute_constructor(method: &LifecycleMethod, super_ctor: u16) -> Result<(), String> {
    // The reader resolves Landroid/app/Service;-><init>()V in the same DEX.
    // Reuse the strict invoke-direct/return-void VM's no-op Constructor path.
    lifecycle_vm::run(
        Phase::Constructor,
        method.registers,
        method.incoming,
        &method.code,
        super_ctor,
        CTOR_FUEL,
    )
    .map_err(|e| format!("Service.<init>: {e}"))
}

fn execute_on_bind(
    registers: u16,
    incoming: u16,
    code: &[u16],
    mut fuel: u64,
) -> Result<GuestRef, BindError> {
    if (registers, incoming) != (2, 2) {
        return Err(BindError::InvalidFrame {
            registers,
            incoming,
        });
    }
    // Exact profile: no other instruction, reachable or otherwise.
    let &[constant, ret] = code else {
        return Err(BindError::InvalidLength { units: code.len() });
    };
    let mut charge = |pc| -> Result<(), BindError> {
        fuel = fuel
            .checked_sub(1)
            .ok_or(BindError::BudgetExhausted { pc })?;
        Ok(())
    };
    let mut frame = [Register::Receiver, Register::Intent];
    charge(0)?;
    if constant as u8 != 0x12 {
        return Err(BindError::WrongOpcode {
            pc: 0,
            word: constant,
        });
    }
    // Dalvik 11n is B|A|op. Only literal zero in this callback may be
    // materialized; it becomes a tagged guest null, never a host address.
    if (constant >> 12) != 0 {
        return Err(BindError::NonzeroConstant { word: constant });
    }
    let dest = (constant >> 8) & 0xf;
    *frame
        .get_mut(usize::from(dest))
        .ok_or(BindError::InvalidRegister { pc: 0, reg: dest })? =
        Register::Reference(GuestRef::Null);

    charge(1)?;
    if ret as u8 != 0x11 {
        return Err(BindError::WrongOpcode { pc: 1, word: ret });
    }
    // Dalvik 11x: AA|op. The only available return value comes from the
    // const/4 above; neither symbolic incoming slot can be returned.
    let source = ret >> 8;
    match frame
        .get(usize::from(source))
        .ok_or(BindError::InvalidRegister { pc: 1, reg: source })?
    {
        Register::Reference(reference) => Ok(*reference),
        Register::Receiver | Register::Intent => Err(BindError::UnwrittenNull { reg: source }),
    }
}

/// Check genuine guest constructor and onBind bytecode before the owned worker
/// may report ready. The caller supplies DEX from its separately authorized
/// fixture; this routine is not a signature, manifest or installation check.
///
/// Success means Service.<init>()V returned through the modeled no-op and
/// onBind(Intent) returned null. It does not publish an Android Binder. Any
/// separate host stdio diagnostic belongs outside these two guest callbacks.
pub fn check_owned_lifecycle(dex: &[u8], descriptor: &str) -> Result<(), String> {
    let methods = dex::find_service_methods(dex, descriptor)
        .map_err(|e| format!("service DEX lifecycle metadata: {e}"))?;
    execute_constructor(&methods.constructor, methods.super_ctor)?;
    let bind = methods.on_bind;
    match execute_on_bind(bind.registers, bind.incoming, &bind.code, BIND_FUEL)
        .map_err(|e| format!("Service.onBind: {e:?}"))?
    {
        GuestRef::Null => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BindError::*;

    const DESC: &str = "Lcom/example/privateservice/EchoService;";
    const BIND: [u16; 2] = [0x0112, 0x0111];

    #[test]
    fn genuine_compiled_constructor_and_callback_run() {
        let fixture = include_bytes!("../fixtures/private_service/private-service-v2.apk");
        let dex = crate::apk::read_classes_dex(fixture).unwrap();
        let methods = dex::find_service_methods(&dex, DESC).unwrap();
        assert_eq!(
            methods.constructor.code,
            [0x1070, methods.super_ctor, 0x0000, 0x000e]
        );
        assert_eq!(methods.on_bind.code, BIND);
        assert_eq!(check_owned_lifecycle(&dex, DESC), Ok(()));
        assert!(check_owned_lifecycle(&dex, "Lcom/example/privateservice/MainActivity;").is_err());
        assert!(check_owned_lifecycle(&[], DESC).is_err());
    }

    #[test]
    fn constructor_rejects_other_target_and_bad_receiver() {
        let mut ctor = LifecycleMethod {
            registers: 1,
            incoming: 1,
            code: vec![0x1070, 5, 0, 0x000e],
        };
        assert_eq!(execute_constructor(&ctor, 5), Ok(()));
        assert!(execute_constructor(&ctor, 6).is_err());
        ctor.code[2] = 1;
        assert!(execute_constructor(&ctor, 5).is_err());
    }

    #[test]
    fn on_bind_cannot_return_an_argument_or_wrong_register() {
        assert_eq!(execute_on_bind(2, 2, &BIND, 2), Ok(GuestRef::Null));
        assert_eq!(
            execute_on_bind(2, 2, &[0x0012, 0x0011], 2),
            Ok(GuestRef::Null)
        );
        assert_eq!(
            execute_on_bind(2, 2, &[0x0112, 0x0011], 2),
            Err(UnwrittenNull { reg: 0 })
        );
        assert_eq!(
            execute_on_bind(2, 2, &[0x0012, 0x0111], 2),
            Err(UnwrittenNull { reg: 1 })
        );
        assert_eq!(
            execute_on_bind(2, 2, &[0x0212, 0x0211], 2),
            Err(InvalidRegister { pc: 0, reg: 2 })
        );
        assert_eq!(
            execute_on_bind(2, 2, &[0x0112, 0xff11], 2),
            Err(InvalidRegister { pc: 1, reg: 255 })
        );
    }

    #[test]
    fn on_bind_fails_closed_on_unsupported_literal_opcode_and_body_shape() {
        for code in [
            &[][..],
            &[0x0111],
            &[0x0112],
            &[0x0112, 0x0111, 0],
            &[0x0112, 0x0112, 0x0111],
        ] {
            assert_eq!(
                execute_on_bind(2, 2, code, 2),
                Err(InvalidLength { units: code.len() })
            );
        }
        for constant in [0x1112, 0xf112] {
            assert_eq!(
                execute_on_bind(2, 2, &[constant, 0x0111], 2),
                Err(NonzeroConstant { word: constant })
            );
        }
        assert_eq!(
            execute_on_bind(2, 2, &[0x0113, 0x0111], 2),
            Err(WrongOpcode {
                pc: 0,
                word: 0x0113
            })
        );
        for word in [0x010f, 0x000e, 0x1070] {
            assert_eq!(
                execute_on_bind(2, 2, &[0x0112, word], 2),
                Err(WrongOpcode { pc: 1, word })
            );
        }
    }

    #[test]
    fn on_bind_enforces_frame_and_exact_fuel() {
        for (registers, incoming) in [(2, 0), (2, 1), (1, 2), (3, 2), (3, 3), (u16::MAX, 2)] {
            assert_eq!(
                execute_on_bind(registers, incoming, &BIND, 2),
                Err(InvalidFrame {
                    registers,
                    incoming
                })
            );
        }
        for pc in 0..2 {
            assert_eq!(
                execute_on_bind(2, 2, &BIND, pc as u64),
                Err(BudgetExhausted { pc })
            );
        }
        assert_eq!(execute_on_bind(2, 2, &BIND, BIND_FUEL), Ok(GuestRef::Null));
    }
}
