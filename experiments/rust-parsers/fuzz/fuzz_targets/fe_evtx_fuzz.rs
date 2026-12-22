#![no_main]

use fe_evtx::{visit_events, Settings};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = visit_events(
        data,
        Settings {
            threads: 1,
            timestamp_micros: true,
        },
        |_| {},
    );
});
