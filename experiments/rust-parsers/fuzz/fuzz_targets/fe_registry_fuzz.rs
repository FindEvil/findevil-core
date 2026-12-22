#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = fe_registry::parse_hive(data);
    // Also exercise the log-replay entry point with splits of the same blob.
    let mid = data.len() / 2;
    let (a, b) = data.split_at(mid);
    let _ = fe_registry::parse_hive_with_logs(data, Some(a), Some(b));
    let _ = fe_registry::parse_hive_with_logs(a, Some(b), None);
});
