//! Each decoded guest program has a specified result, independent of both backends.
//! Golden instruction words checked with llvm-mc -triple=aarch64 -show-encoding.
#[cfg(all(windows, target_arch = "x86_64"))]
use a64_runtime::native;
use a64_runtime::{RunError, decode, reference};

const RET: u32 = 0xd65f_03c0;
const ADD1: u32 = 0x9100_0400;
const SUB1: u32 = 0xd100_0400;
const CBNZ_FWD_2: u32 = 0xb500_0040;
const CBNZ_BACK_1: u32 = 0xb5ff_ffe0;
const CBNZ_SELF: u32 = 0xb500_0000;

fn check(words: &[u32], x0: u64, fuel: u64, want: Result<u64, RunError>) {
    let ops = decode::decode(words).expect("valid fixture");
    assert_eq!(
        reference::run(&ops, x0, fuel),
        want,
        "reference, x0={x0:#x}, fuel={fuel}, words={words:x?}"
    );
    #[cfg(all(windows, target_arch = "x86_64"))]
    assert_eq!(
        native::run(&ops, x0, fuel),
        want,
        "native, x0={x0:#x}, fuel={fuel}, words={words:x?}"
    );
}

#[test]
fn return_costs_one_and_preserves_full_guest_register() {
    for x in [0, 1, 0x8000_0000_1111_eeee, u64::MAX] {
        check(&[RET], x, 0, Err(RunError::Budget));
        check(&[RET], x, 1, Ok(x));
        check(&[RET], x, u64::MAX, Ok(x));
    }
}

#[test]
fn movz_sets_the_chosen_halfword_and_clears_the_rest() {
    for (word, want) in [
        (0xd294_2fc0, 0xa17e),
        (0xd2b4_2fc0, 0xa17e_0000),
        (0xd2d4_2fc0, 0x0000_a17e_0000_0000),
        (0xd2f4_2fc0, 0xa17e_0000_0000_0000),
    ] {
        check(&[word, RET], u64::MAX, 2, Ok(want));
    }
}

#[test]
fn shifted_immediates_and_wrapping_arithmetic() {
    // (#0xabc - #0x123) * 4096 = 0x999000.
    check(&[0x916a_f000, 0xd144_8c00, RET], 7, 3, Ok(0x99_9007));
    check(&[ADD1, RET], u64::MAX, 2, Ok(0));
    check(&[SUB1, RET], 0, 2, Ok(u64::MAX));
}

#[test]
fn forward_branch_takes_only_executed_instructions_from_fuel() {
    let p = [CBNZ_FWD_2, ADD1, RET];
    check(&p, 0, 3, Ok(1));
    check(&p, 0, 2, Err(RunError::Budget));
    // The low 32 bits are zero: CBNZ must inspect all 64 bits of X0.
    check(&p, 1u64 << 48, 2, Ok(1u64 << 48));
    check(&p, 1u64 << 48, 1, Err(RunError::Budget));
}

#[test]
fn backwards_countdown_needs_two_steps_per_iteration_plus_return() {
    let p = [SUB1, CBNZ_BACK_1, RET];
    for n in [1, 2, 3, 17, 257] {
        check(&p, n, 2 * n, Err(RunError::Budget));
        check(&p, n, 2 * n + 1, Ok(0));
    }
    let init_3 = [0xd280_0060, SUB1, CBNZ_BACK_1, RET];
    check(&init_3, 88, 7, Err(RunError::Budget));
    check(&init_3, 88, 8, Ok(0));
}

#[test]
fn zero_offset_is_a_self_branch_not_fallthrough() {
    let p = [CBNZ_SELF, RET];
    check(&p, 0, 2, Ok(0));
    for fuel in [0, 1, 2, 127] {
        check(&p, 1, fuel, Err(RunError::Budget));
    }
}

#[test]
fn generated_straight_line_programs_match_a_modulo_2_64_sum() {
    // This oracle accumulates a mathematical signed delta in i128, not guest ops.
    // A fixed seed permits reproduction without dependencies or OS randomness.
    let mut seed = 0x0123_4567_89ab_cdefu64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed ^ (seed >> 29)
    };
    for len in 1..=32 {
        let initial = next();
        let mut delta = 0i128;
        let mut words = Vec::with_capacity(len + 1);
        for _ in 0..len {
            let r = next();
            let imm12 = (r >> 8) as u32 & 0xfff;
            let shifted = (r & 1) as u32;
            let add = r & 2 != 0;
            let amount = (imm12 as i128) << (12 * shifted);
            delta += if add { amount } else { -amount };
            let base = if add { 0x9100_0000 } else { 0xd100_0000 };
            words.push(base | (shifted << 22) | (imm12 << 10));
        }
        words.push(RET);
        let want = ((initial as i128 + delta).rem_euclid(1i128 << 64)) as u64;
        check(&words, initial, len as u64 + 1, Ok(want));
        check(&words, initial, len as u64, Err(RunError::Budget));
    }
}

#[test]
fn unsupported_or_out_of_range_words_are_not_executed() {
    for words in [
        &[0x0000_0000, RET][..], // outside the supported instruction set
        &[0xb5ff_ffe0, RET][..], // target before the first word
        &[0xb500_0040, RET][..], // target one past the final word
        &[0x9100_0401, RET][..], // writes x1 rather than x0
        &[0x1100_0400, RET][..], // ADD W0,W0,#1, not ADD X0,X0,#1
    ] {
        assert!(
            decode::decode(words).is_err(),
            "unexpectedly accepted {words:x?}"
        );
    }
}
