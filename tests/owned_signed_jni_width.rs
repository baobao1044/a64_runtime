//! Independent sessions through the signer-pinned D8/AArch64 PLT ClickArg JNI fixture.
//! Linux checks can compile this harness, but real authentication requires Windows CNG.
use a64_runtime::{activity_session::ClickOutcome, signed_click_arg_jni::SignedClickArgJni};
use std::{
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

const APK: &[u8] = include_bytes!("../fixtures/signed_click_arg_jni/click-arg-jni.apk");
const APK_SHA256: &str = "318f5e14ea35953cf045f59ae73b65d2fbdab84e07b32d1da054cceff15f5f61";
const LAST: i32 = 65_537;
const CUTS: [i32; 4] = [128, 256, 32_768, 65_536];
const SAMPLE: [i32; 17] = [
    1, 2, 127, 128, 254, 255, 256, 257, 32_760, 32_761, 32_767, 32_768, 65_528, 65_529,
    65_535, 65_536, LAST,
];
const WAIT: Duration = Duration::from_secs(180);

fn state(app: &SignedClickArgJni<'_>, count: i32) {
    assert_eq!(app.committed_arguments(), count as u64);
    if count == 0 {
        assert_eq!(app.last_argument(), None);
        assert_eq!(app.label(), "0");
    } else {
        assert_eq!(app.last_argument(), Some(count));
        assert_eq!(app.label(), (count + 7).to_string(), "JNI display at argument {count}");
    }
}

fn fresh() -> SignedClickArgJni<'static> {
    let app = SignedClickArgJni::launch(APK, 11).expect("authenticate and launch the owned APK");
    assert_eq!(app.startup_steps(), 11);
    state(&app, 0);
    app
}

fn step(app: &mut SignedClickArgJni<'_>, count: i32) -> i32 {
    assert_eq!(
        app.click(app.view(), 26).expect("accepted real guest Button click"),
        ClickOutcome::Published { guest_steps: 26 },
        "click number {count}"
    );
    state(app, count);
    app.label().parse().expect("DEX produced a decimal jint result")
}

fn checkpoint(receiver: &Receiver<()>, stage: &str) {
    receiver
        .recv_timeout(WAIT)
        .unwrap_or_else(|_| panic!("did not receive expected peer checkpoint: {stage}"));
}

#[test]
#[cfg_attr(not(windows), ignore = "Windows CNG required for signed APK authentication")]
fn signed_dex_jni_integer_width_and_session_cold_start() {
    let started = Instant::now();
    let mut a = fresh();
    let mut seen = vec![(1, step(&mut a, 1))];
    let mut rolled_back = Vec::new();
    let (main_to_peer, peer_rx) = mpsc::channel();
    let (peer_to_main, main_rx) = mpsc::channel();

    let (peer_displays, cold_displays) = thread::scope(|scope| {
        let peer = scope.spawn(move || {
            let mut b = fresh(); // A has already incremented while this separate session starts cold.
            let mut outputs = vec![step(&mut b, 1), step(&mut b, 2)];
            assert_eq!(outputs, [8, 9]);
            peer_to_main.send(()).unwrap();
            checkpoint(&peer_rx, "A finished its width checks and cold-started C");
            state(&b, 2); // A reached LAST and C wrote 1; neither is visible in B.
            outputs.push(step(&mut b, 3));
            assert_eq!(outputs[2], 10);
            peer_to_main.send(()).unwrap();
            checkpoint(&peer_rx, "A and C closed");
            state(&b, 3);
            outputs.push(step(&mut b, 4));
            assert_eq!(outputs[3], 11);
            outputs
        });
        checkpoint(&main_rx, "B is live and held at 2");
        state(&a, 1); // B already reached 2 without advancing A.

        for n in 2..=LAST {
            if CUTS.contains(&n) {
                let rejection = a
                    .click(a.view(), 25)
                    .expect_err("must reject before publishing at exhausted guest budget");
                assert!(rejection.contains("Budget"), "cut at {n}: {rejection}");
                state(&a, n - 1);
                rolled_back.push(n);
            }
            let result = step(&mut a, n);
            if SAMPLE.contains(&n) {
                seen.push((n, result));
            }
        }
        assert_eq!(rolled_back, CUTS);
        assert_eq!(seen.iter().map(|(arg, _)| *arg).collect::<Vec<_>>(), SAMPLE);

        let mut c = fresh(); // A and B both remain live.
        let cold_displays = [c.label().parse::<i32>().unwrap(), step(&mut c, 1)];
        assert_eq!(cold_displays, [0, 8]);
        state(&a, LAST);
        main_to_peer.send(()).unwrap();
        checkpoint(&main_rx, "B continued while A and C were live");
        state(&a, LAST);
        state(&c, 1);
        drop(a);
        drop(c);
        main_to_peer.send(()).unwrap();
        let peer_displays = peer.join().expect("B continued after A and C closed");
        (peer_displays, cold_displays)
    });

    // Only measured integer results and fixed fixture/proof labels are printed.
    let samples = seen
        .iter()
        .map(|(arg, shown)| format!("[{arg},{shown}]"))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        concat!(
            "\nJNI_WAVE20_EVIDENCE {{\"apk_sha256\":\"{}\",",
            "\"apk_bytes\":{},\"accepted_a\":{},",
            "\"argument_and_display_samples\":[{}],\"budget_rollbacks\":{:?},",
            "\"b_arguments\":[1,2,3,4],\"b_displays\":{:?},",
            "\"c_cold_displays\":{:?},\"host_thread_sessions_isolated\":true,",
            "\"guest_tls_tested\":false,\"elapsed_ms\":{}}}"
        ),
        APK_SHA256,
        APK.len(),
        LAST,
        samples,
        rolled_back,
        peer_displays,
        cold_displays,
        started.elapsed().as_millis()
    );
}
