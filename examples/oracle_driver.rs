use a64_runtime::{RunError, decode::decode, native, reference};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let s = line.unwrap();
        let mut args = s.split_ascii_whitespace();
        let initial = args.next().unwrap().parse().unwrap();
        let budget = args.next().unwrap().parse().unwrap();
        let words: Vec<_> = args.map(|n| u32::from_str_radix(n, 16).unwrap()).collect();
        let ops = decode(&words).unwrap();
        let ref_result = reference::run(&ops, initial, budget);
        let result = native::run(&ops, initial, budget);
        assert_eq!(ref_result, result);
        match result {
            Ok(v) => println!("{v}"),
            Err(RunError::Budget) => println!("budget"),
            Err(e) => panic!("{e}"),
        }
    }
}
