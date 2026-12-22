//! Benchmark and robustness-smoke fe-evtx and fe-mft.
//!
//! Usage: compare DATA_DIR
//! Writes DATA_DIR/compare.json and a short text summary on stdout.
#![forbid(unsafe_code)]

use fe_evtx::{visit_file, Settings};
use fe_mft::parse_mft;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn main() {
    let data = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "data".into()));
    let mut report = Map::new();
    report.insert(
        "evtx".into(),
        Value::Array(evtx_files(&data).iter().map(|p| evtx_file(p)).collect()),
    );
    report.insert(
        "mft".into(),
        Value::Array(mft_files(&data).iter().map(|p| mft_file(p)).collect()),
    );
    report.insert("robustness".into(), robustness(&data));
    let text = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into());
    let out = data.join("compare.json");
    let _ = fs::write(&out, &text);
    println!("{text}");
    eprintln!("wrote {}", out.display());
}

fn evtx_files(data: &Path) -> Vec<PathBuf> {
    [
        "security.evtx",
        "system.evtx",
        "attack-a.evtx",
        "attack-b.evtx",
        "large.evtx",
    ]
    .into_iter()
    .map(|n| data.join(n))
    .filter(|p| p.is_file())
    .collect()
}

fn mft_files(data: &Path) -> Vec<PathBuf> {
    ["sample.mft", "public.mft", "large.mft"]
        .into_iter()
        .map(|n| data.join(n))
        .filter(|p| p.is_file())
        .collect()
}

fn evtx_file(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_default();
    let mut count = 0u64;
    let summary = visit_file(path, Settings::default(), |_| {
        count += 1;
    });
    let mut perf = Vec::new();
    // Large files carry the timing numbers. Small files are still timed once so the
    // table has a row, but the five-run median is reserved for files over 1 MiB.
    let runs = if bytes.len() > 1_000_000 { 5 } else { 1 };
    let path_s = path.display().to_string();
    for threads in [1usize, 4] {
        let t = threads.to_string();
        perf.push(time_bin(
            "fe-evtx",
            &["--bench", "--threads", &t, &path_s],
            runs,
        ));
    }
    json!({
        "file": path.file_name().and_then(|s| s.to_str()).unwrap_or("evtx"),
        "bytes": bytes.len(),
        "ours_records": count,
        "ours_failed": summary.as_ref().map(|s| s.failed_records).unwrap_or(0),
        "ours_resyncs": summary.as_ref().map(|s| s.resyncs).unwrap_or(0),
        "perf": perf,
    })
}

fn mft_file(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_default();
    let (rows, summary) = parse_mft(&bytes, 1).unwrap_or_default();
    let runs = if bytes.len() > 1_000_000 { 5 } else { 1 };
    let path_s = path.display().to_string();
    let mut perf = vec![time_bin(
        "fe-mft",
        &["--bench", "--threads", "1", &path_s],
        runs,
    )];
    if bytes.len() > 1_000_000 {
        perf.push(time_bin(
            "fe-mft",
            &["--bench", "--threads", "4", &path_s],
            runs,
        ));
    }
    json!({
        "file": path.file_name().and_then(|s| s.to_str()).unwrap_or("mft"),
        "bytes": bytes.len(),
        "ours_records": rows.len(),
        "ours_fixup_mismatches": summary.fixup_mismatches,
        "perf": perf,
    })
}

fn clip(text: &str) -> String {
    if text.len() > 180 {
        format!("{}…", &text[..180])
    } else {
        text.to_string()
    }
}

fn time_bin(name: &str, args: &[&str], runs: usize) -> Value {
    let bin = locate(name);
    let mut millis = Vec::new();
    let mut rss = Vec::new();
    let mut last = String::new();
    for _ in 0..runs {
        let started = std::time::Instant::now();
        let output = Command::new(&bin)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        let wall = started.elapsed().as_millis();
        match output {
            Ok(output) => {
                last = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let parsed = parse_stats(&last);
                millis.push(parsed.0.unwrap_or(wall));
                rss.push(parsed.1);
            }
            Err(err) => {
                last = err.to_string();
                millis.push(wall);
                rss.push(0);
            }
        }
    }
    millis.sort();
    rss.sort();
    let mid = millis.len() / 2;
    let bytes = args
        .last()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let secs = millis[mid] as f64 / 1000.0;
    let mb_s = if secs > 0.0 {
        (bytes as f64 / 1_000_000.0) / secs
    } else {
        0.0
    };
    json!({
        "tool": name,
        "args": args[..args.len().saturating_sub(1)],
        "runs": runs,
        "median_millis": millis[mid],
        "median_rss_kb": rss[mid],
        "mb_per_s": (mb_s * 10.0).round() / 10.0,
        "line": last,
    })
}

fn parse_stats(line: &str) -> (Option<u128>, u64) {
    let mut millis = None;
    let mut rss = 0u64;
    for part in line.split_whitespace() {
        if let Some(v) = part.strip_prefix("millis=") {
            millis = v.parse().ok();
        }
        if let Some(v) = part.strip_prefix("rss_kb=") {
            rss = v.parse().unwrap_or(0);
        }
    }
    (millis, rss)
}

fn locate(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
            if let Some(parent) = dir.parent() {
                let up = parent.join(name);
                if up.is_file() {
                    return up;
                }
            }
        }
    }
    PathBuf::from(name)
}

fn robustness(data: &Path) -> Value {
    let evtx = data.join("security.evtx");
    let mft = data.join("sample.mft");
    let mut cases = Vec::new();
    if evtx.is_file() {
        if let Ok(bytes) = fs::read(&evtx) {
            cases.extend(mutate_evtx(&bytes));
        }
    }
    if mft.is_file() {
        if let Ok(bytes) = fs::read(&mft) {
            cases.extend(mutate_mft(&bytes));
        }
    }
    json!(cases)
}

fn mutate_evtx(original: &[u8]) -> Vec<Value> {
    let mut cases = Vec::new();
    cases.push(run_mut(
        "evtx",
        "truncate-100",
        &original[..100.min(original.len())],
    ));
    cases.push(run_mut(
        "evtx",
        "truncate-half",
        &original[..original.len() / 2],
    ));
    let mut flipped = original.to_vec();
    if flipped.len() > 8000 {
        flipped[8000] ^= 0xff;
    }
    cases.push(run_mut("evtx", "flip-byte", &flipped));
    let mut crc = original.to_vec();
    if crc.len() > 128 {
        crc[124..128].fill(0);
    }
    cases.push(run_mut("evtx", "zero-file-crc", &crc));
    let mut chunk = original.to_vec();
    if chunk.len() > 4096 + 65536 {
        chunk[4096..4096 + 65536].fill(0);
    }
    cases.push(run_mut("evtx", "zero-first-chunk", &chunk));
    let mut huge = original.to_vec();
    if huge.len() > 4096 + 512 + 8 {
        huge[4096 + 512 + 4..4096 + 512 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    cases.push(run_mut("evtx", "huge-record-size", &huge));
    cases
}

fn mutate_mft(original: &[u8]) -> Vec<Value> {
    let mut cases = Vec::new();
    cases.push(run_mut(
        "mft",
        "truncate-100",
        &original[..100.min(original.len())],
    ));
    let mut fix = original.to_vec();
    if fix.len() > 42 * 1024 + 512 {
        fix[42 * 1024 + 510] ^= 0xff;
    }
    cases.push(run_mut("mft", "broken-fixup", &fix));
    let mut huge = original.to_vec();
    if huge.len() > 1024 + 0x38 + 8 {
        huge[1024 + 0x38 + 4..1024 + 0x38 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    cases.push(run_mut("mft", "huge-attribute-length", &huge));
    let mut zeroed = original.to_vec();
    if zeroed.len() > 2048 {
        zeroed[1024..2048].fill(0);
    }
    cases.push(run_mut("mft", "zero-one-record", &zeroed));
    cases
}

fn run_mut(kind: &str, name: &str, bytes: &[u8]) -> Value {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("fe-mut-{kind}-{name}.bin"));
    let _ = fs::write(&path, bytes);
    let ours_bin = if kind == "evtx" { "fe-evtx" } else { "fe-mft" };
    let ours = timed_ok(
        &locate(ours_bin),
        &["--bench", "--threads", "1", &path.display().to_string()],
    );
    let _ = fs::remove_file(&path);
    json!({"kind": kind, "case": name, "ours": ours})
}

fn timed_ok(bin: &Path, args: &[&str]) -> Value {
    let mut child = match Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => return json!({"status": "spawn-failed", "error": err.to_string()}),
    };
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            return json!({"status": "timeout"});
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                let mut err = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    use std::io::Read;
                    let _ = stdout.read_to_string(&mut out);
                }
                if let Some(mut stderr) = child.stderr.take() {
                    use std::io::Read;
                    let _ = stderr.read_to_string(&mut err);
                }
                let panic = err.contains("panic");
                return json!({
                    "status": status.code().unwrap_or(-1),
                    "panic": panic,
                    "stdout": clip(&out),
                    "stderr": clip(&err),
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => return json!({"status": "wait-failed", "error": err.to_string()}),
        }
    }
}
