//! Short random-input smoke test. Not libFuzzer; it only checks that
//! garbage and lightly mutated real files do not panic.
#![forbid(unsafe_code)]

use fe_evtx::{visit_events, Settings};
use std::time::Instant;

fn main() {
    let seconds: u64 = std::env::args().nth(1).unwrap_or_else(|| "120".into()).parse().unwrap_or(120);
    let started = Instant::now();
    let mut cases = 0u64;
    let mut panics = 0u64;
    let mut state = 0x1234_5678_9abc_def0u64;
    let seed = std::fs::read("data/security.evtx").unwrap_or_default();
    while started.elapsed().as_secs() < seconds {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let kind = state % 3;
        let bytes = if kind == 0 || seed.is_empty() {
            let len = (state % 12_000) as usize;
            (0..len).map(|i| state.wrapping_add(i as u64).rotate_left(3) as u8).collect()
        } else {
            let mut copy = seed.clone();
            let flips = (state % 8) + 1;
            for n in 0..flips {
                let at = (state.wrapping_add(n * 97) as usize) % copy.len();
                copy[at] ^= 0xff;
            }
            if state % 5 == 0 {
                copy.truncate(copy.len() / 2);
            }
            copy
        };
        let result = std::panic::catch_unwind(|| {
            let _ = visit_events(&bytes, Settings::default(), |_| {});
            let _ = fe_mft::parse_mft(&bytes, 1);
        });
        if result.is_err() {
            panics += 1;
        }
        cases += 1;
    }
    println!("cases={cases} panics={panics} seconds={seconds}");
}
