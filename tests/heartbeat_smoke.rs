//! End-to-end checks against actual ZIP/AXML/DEX bytes, using virtual time only.
use a64_runtime::app_heartbeat::{HeartbeatFixture, TickReport};

const APK: &[u8] = include_bytes!("../fixtures/heartbeat/heartbeat.apk");
const OTHER_ACTIVITY: &[u8] = include_bytes!("../fixtures/launcher/launcher.apk");
const NO_ACTIVITY: &[u8] = include_bytes!("../fixtures/smoke/smoke.apk");
const SETUP_FUEL: u64 = 100;
const CALLBACK_FUEL: u64 = 4; // sget, add-int/lit8, sput, return-void.

fn boot() -> HeartbeatFixture {
    HeartbeatFixture::from_apk(APK, SETUP_FUEL).expect("boot heartbeat APK")
}

fn report(due_ms: u64, counter: i32) -> TickReport {
    TickReport { due_ms, counter }
}

#[test]
fn guest_posts_and_updates_its_counter_on_exact_deadlines() {
    let mut app = boot();
    assert_eq!(app.package, "com.example.heartbeat");
    assert_eq!(app.activity, "com.example.heartbeat.MainActivity");
    assert!(app.poll(999, 0).unwrap().is_empty());
    for (when, count) in [(1000, 1), (2000, 2), (3000, 3)] {
        assert!(app.poll(when - 1, 0).unwrap().is_empty());
        assert_eq!(
            app.poll(when, CALLBACK_FUEL).unwrap(),
            [report(when, count)]
        );
        assert!(app.poll(when, 0).unwrap().is_empty());
    }
    assert!(app.poll(5000, 0).unwrap().is_empty());
}

#[test]
fn one_poll_drains_all_due_callbacks_in_order_and_only_once() {
    let mut app = boot();
    assert_eq!(
        app.poll(3100, CALLBACK_FUEL).unwrap(),
        [report(1000, 1), report(2000, 2), report(3000, 3)]
    );
    assert!(app.poll(3100, CALLBACK_FUEL).unwrap().is_empty());
}

#[test]
fn backwards_poll_rejects_without_rewinding_guest_state() {
    let mut app = boot();
    assert_eq!(app.poll(1750, CALLBACK_FUEL).unwrap(), [report(1000, 1)]);
    assert!(app.poll(1749, CALLBACK_FUEL).is_err());
    assert!(app.poll(1750, 0).unwrap().is_empty());
    assert_eq!(
        app.poll(3000, CALLBACK_FUEL).unwrap(),
        [report(2000, 2), report(3000, 3)]
    );
}

#[test]
fn insufficient_callback_fuel_rolls_back_queue_counter_and_clock() {
    for budget in 0..CALLBACK_FUEL {
        let mut app = boot();
        assert_eq!(app.poll(1100, CALLBACK_FUEL).unwrap(), [report(1000, 1)]);
        assert!(app.poll(3000, budget).is_err(), "budget={budget}");
        // Even a failure after sput must commit neither the counter nor virtual time.
        assert!(app.poll(1100, 0).unwrap().is_empty(), "budget={budget}");
        assert_eq!(
            app.poll(3000, CALLBACK_FUEL).unwrap(),
            [report(2000, 2), report(3000, 3)],
            "budget={budget}"
        );
    }
}

#[test]
fn rejects_unrelated_apks_and_exhausted_setup() {
    assert!(HeartbeatFixture::from_apk(OTHER_ACTIVITY, SETUP_FUEL).is_err());
    assert!(HeartbeatFixture::from_apk(NO_ACTIVITY, SETUP_FUEL).is_err());
    assert!(HeartbeatFixture::from_apk(APK, 0).is_err());
}
