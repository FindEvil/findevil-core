//! Emit one JSONL object per registry value.
//!
//! Fields: key_path, value_name, type, sha256, data_size, last_write_time,
//! is_deleted, deleted_kind, recovered_from_logs.
//!
//! Usage: `fe-registry [--meta] HIVE_FILE [LOG1] [LOG2]`
#![forbid(unsafe_code)]

use fe_registry::parse_hive_with_logs;
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut paths: Vec<String> = Vec::new();
    let mut show_meta = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--meta" => show_meta = true,
            "-h" | "--help" => {
                eprintln!("Usage: fe-registry [--meta] HIVE_FILE [LOG1] [LOG2]");
                eprintln!("  Prints JSONL value records to stdout.");
                eprintln!("  Optional LOG1/LOG2 enable new-format (HvLE) replay.");
                eprintln!("  --meta  also print a final JSON object with flags to stderr");
                return ExitCode::SUCCESS;
            }
            other => paths.push(other.to_string()),
        }
    }
    if paths.is_empty() {
        eprintln!("Usage: fe-registry [--meta] HIVE_FILE [LOG1] [LOG2]");
        return ExitCode::from(2);
    }

    let hive_path = &paths[0];
    let data = match std::fs::read(hive_path) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("read {hive_path}: {err}");
            return ExitCode::from(1);
        }
    };

    let log1 = if paths.len() >= 2 {
        match std::fs::read(&paths[1]) {
            Ok(d) => Some(d),
            Err(err) => {
                eprintln!("read {}: {err}", paths[1]);
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };
    let log2 = if paths.len() >= 3 {
        match std::fs::read(&paths[2]) {
            Ok(d) => Some(d),
            Err(err) => {
                eprintln!("read {}: {err}", paths[2]);
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    let result = match parse_hive_with_logs(
        &data,
        log1.as_deref(),
        log2.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };

    let mut out = io::BufWriter::new(io::stdout());
    for rec in &result.records {
        if writeln!(out, "{}", rec.to_jsonl_line()).is_err() {
            return ExitCode::from(1);
        }
    }
    let _ = out.flush();

    if show_meta {
        eprintln!(
            "{{\"truncated\":{},\"record_count\":{},\"security_keys_seen\":{},\"recovered_from_logs\":{},\"old_format_log_skipped\":{}}}",
            result.truncated,
            result.records.len(),
            result.security_keys_seen,
            result.recovered_from_logs,
            result.old_format_log_skipped
        );
    } else if result.truncated {
        eprintln!("fe-registry: truncated=true (partial output)");
    }

    ExitCode::SUCCESS
}
