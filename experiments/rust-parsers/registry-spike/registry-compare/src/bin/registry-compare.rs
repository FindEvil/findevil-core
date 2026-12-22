//! Emit JSONL for fe-registry and/or notatin on one hive.
//!
//! Usage:
//!   registry-compare --reader fe-registry|notatin|both \
//!     --hive HIVE [--log1 LOG1] [--log2 LOG2] \
//!     --out-dir DIR [--group NAME]
//!
//! Writes `<out-dir>/<group>.<reader>.jsonl` and a small `<group>.meta.json`.
#![forbid(unsafe_code)]

use registry_compare::{count_records, read_fe_registry, read_notatin, write_jsonl, ReaderOutput};
use serde_json::json;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    // Spec: harness must not panic on truncated/corrupt input.
    match std::panic::catch_unwind(run) {
        Ok(code) => code,
        Err(_) => {
            eprintln!("registry-compare: caught panic (treated as truncated/partial failure)");
            ExitCode::from(1)
        }
    }
}

fn run() -> ExitCode {
    let mut reader = String::from("both");
    let mut hive: Option<PathBuf> = None;
    let mut log1: Option<PathBuf> = None;
    let mut log2: Option<PathBuf> = None;
    let mut out_dir = PathBuf::from("output");
    let mut group = String::from("hive");

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--reader" => reader = args.next().unwrap_or_default(),
            "--hive" => hive = args.next().map(PathBuf::from),
            "--log1" => log1 = args.next().map(PathBuf::from),
            "--log2" => log2 = args.next().map(PathBuf::from),
            "--out-dir" => out_dir = PathBuf::from(args.next().unwrap_or_default()),
            "--group" => group = args.next().unwrap_or_else(|| "hive".into()),
            "-h" | "--help" => {
                eprintln!(
                    "Usage: registry-compare --reader fe-registry|notatin|both \\\n\
                     \t--hive HIVE [--log1 L1] [--log2 L2] --out-dir DIR [--group NAME]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unexpected argument {other}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(hive_path) = hive else {
        eprintln!("--hive is required");
        return ExitCode::from(2);
    };
    if let Err(err) = fs::create_dir_all(&out_dir) {
        eprintln!("create out-dir: {err}");
        return ExitCode::from(1);
    }

    let mut meta = json!({
        "group": group,
        "hive": hive_path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        "readers": {},
        "notatin_pin": {
            "crate": "notatin",
            "version": "1.0.1",
            "nom_pin": "7.1.3",
            "note": "nom pinned in registry-spike Cargo.lock (open nom>=6 resolves to nom 8 and fails to build)"
        }
    });

    let want_fe = reader == "fe-registry" || reader == "both";
    let want_notatin = reader == "notatin" || reader == "both";

    if want_fe {
        match run_fe(&hive_path, log1.as_deref(), log2.as_deref(), &out_dir, &group) {
            Ok(out) => {
                meta["readers"]["fe-registry"] = reader_meta(&out);
            }
            Err(err) => {
                eprintln!("fe-registry: {err}");
                return ExitCode::from(1);
            }
        }
    }

    if want_notatin {
        let mut logs: Vec<&Path> = Vec::new();
        if let Some(ref p) = log1 {
            logs.push(p.as_path());
        }
        if let Some(ref p) = log2 {
            logs.push(p.as_path());
        }
        match run_notatin(&hive_path, &logs, &out_dir, &group) {
            Ok(out) => {
                meta["readers"]["notatin"] = reader_meta(&out);
            }
            Err(err) => {
                eprintln!("notatin: {err}");
                return ExitCode::from(1);
            }
        }
    }

    let meta_path = out_dir.join(format!("{group}.meta.json"));
    if let Err(err) = fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap_or_default())
    {
        eprintln!("write meta: {err}");
        return ExitCode::from(1);
    }
    eprintln!("wrote {}", meta_path.display());
    ExitCode::SUCCESS
}

fn run_fe(
    hive: &Path,
    log1: Option<&Path>,
    log2: Option<&Path>,
    out_dir: &Path,
    group: &str,
) -> Result<ReaderOutput, String> {
    let hive_bytes = fs::read(hive).map_err(|e| format!("read hive: {e}"))?;
    let log1_bytes = match log1 {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read log1: {e}"))?),
        None => None,
    };
    let log2_bytes = match log2 {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read log2: {e}"))?),
        None => None,
    };
    let out = read_fe_registry(
        &hive_bytes,
        log1_bytes.as_deref(),
        log2_bytes.as_deref(),
    )?;
    let path = out_dir.join(format!("{group}.fe-registry.jsonl"));
    write_jsonl(&path, &out.records).map_err(|e| e.to_string())?;
    eprintln!("wrote {} ({} records)", path.display(), out.records.len());
    Ok(out)
}

fn run_notatin(
    hive: &Path,
    logs: &[&Path],
    out_dir: &Path,
    group: &str,
) -> Result<ReaderOutput, String> {
    let out = read_notatin(hive, logs)?;
    let path = out_dir.join(format!("{group}.notatin.jsonl"));
    write_jsonl(&path, &out.records).map_err(|e| e.to_string())?;
    eprintln!("wrote {} ({} records)", path.display(), out.records.len());
    Ok(out)
}

fn reader_meta(out: &ReaderOutput) -> serde_json::Value {
    json!({
        "counts": count_records(&out.records),
        "truncated": out.truncated,
        "recovered_from_logs": out.recovered_from_logs,
        "old_format_log_skipped": out.old_format_log_skipped,
        "notatin_versions": {
            "keys_with_versions": out.notatin_versions.keys_with_versions,
            "key_version_entries": out.notatin_versions.key_version_entries,
            "values_with_versions": out.notatin_versions.values_with_versions,
            "value_version_entries": out.notatin_versions.value_version_entries,
        }
    })
}
