//! Find Evil MFT parser CLI (`fe-mft`): CSV / JSON / JSONL / ocsf-bulk / resident-extract / bench.
#![forbid(unsafe_code)]

use fe_mft::bulk_stream::{
    normalize_drive_letter, BulkStreamOptions, DEFAULT_SEARCH_BLOB_MAX_BYTES,
};
use fe_mft::{
    generate, visit_bulk_stream_file, visit_csv_file, visit_extract_resident_file, visit_file,
};
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut output_format: Option<String> = None;
    let mut extract_dir: Option<PathBuf> = None;
    let mut threads = 1usize;
    let mut case_name = String::new();
    let mut system_name = String::new();
    let mut drive = String::new();
    let mut search_blob_max_bytes = DEFAULT_SEARCH_BLOB_MAX_BYTES;
    let mut bench = false;
    let mut generate_path: Option<String> = None;
    let mut entries = 1024u64;
    let mut file: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-o" | "--output-format" => {
                output_format = Some(args.next().unwrap_or_else(|| "csv".to_string()));
            }
            "--extract-resident-streams" => {
                extract_dir = args.next().map(PathBuf::from);
            }
            "--no-confirm-overwrite" | "-v" | "--verbose" => {}
            "--bench" => bench = true,
            "--threads" => {
                threads = args.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            }
            "--case" => {
                case_name = args.next().unwrap_or_default();
            }
            "--system" => {
                system_name = args.next().unwrap_or_default();
            }
            "--drive" => {
                drive = args.next().unwrap_or_default();
            }
            "--search-blob-max-bytes" => {
                search_blob_max_bytes = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(DEFAULT_SEARCH_BLOB_MAX_BYTES);
            }
            "--generate" => generate_path = args.next(),
            "--entries" => {
                entries = args.next().and_then(|s| s.parse().ok()).unwrap_or(1024);
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                // Ignore unknown harmless flags Find Evil Core may pass.
            }
            other if file.is_none() => file = Some(other.to_string()),
            other => {
                eprintln!("unexpected argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(path) = generate_path {
        let image = generate(entries);
        if let Err(err) = std::fs::write(&path, &image) {
            eprintln!("cannot write {path}: {err}");
            return ExitCode::from(1);
        }
        eprintln!(
            "wrote {} bytes ({} entries) to {path}",
            image.len(),
            entries.max(64)
        );
        return ExitCode::SUCCESS;
    }
    let Some(file) = file else {
        print_usage();
        return ExitCode::from(2);
    };
    let path = Path::new(&file);
    let mut out = io::BufWriter::new(io::stdout());

    if bench {
        let started = Instant::now();
        let mut json_bytes = 0u64;
        let summary = match visit_file(path, threads, |line| {
            json_bytes += line.len() as u64 + 1;
        }) {
            Ok(summary) => summary,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        };
        println!(
            "records={} skipped_empty={} bad_signature={} fixup_mismatches={} json_bytes={} millis={} rss_kb={}",
            summary.records,
            summary.skipped_empty,
            summary.bad_signature,
            summary.fixup_mismatches,
            json_bytes,
            started.elapsed().as_millis(),
            peak_rss_kb()
        );
        return ExitCode::SUCCESS;
    }

    let emit_summary = output_format.is_some() || extract_dir.is_some();
    let format = output_format.unwrap_or_else(|| {
        if extract_dir.is_some() {
            "csv".to_string()
        } else {
            "json".to_string()
        }
    });

    let summary = match format.to_ascii_lowercase().as_str() {
        "csv" => visit_csv_file(path, threads, extract_dir.as_deref(), |row| {
            let _ = writeln!(out, "{row}");
        }),
        "json" | "jsonl" => {
            if let Some(dir) = extract_dir.as_deref() {
                if let Err(err) = visit_csv_file(path, threads, Some(dir), |_| {}) {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }
            visit_file(path, threads, |line| {
                let _ = writeln!(out, "{line}");
            })
        }
        "ocsf-bulk" => {
            let opts = BulkStreamOptions {
                case_name,
                system_name,
                drive_letter: normalize_drive_letter(&drive),
                search_blob_max_bytes,
            };
            visit_bulk_stream_file(path, threads, &opts, |line| {
                let _ = writeln!(out, "{line}");
            })
        }
        "none" => match extract_dir.as_deref() {
            Some(dir) => visit_extract_resident_file(path, threads, dir),
            None => {
                eprintln!("-o none requires --extract-resident-streams DIR");
                return ExitCode::from(2);
            }
        },
        other => {
            eprintln!("unsupported output format: {other}");
            return ExitCode::from(2);
        }
    };

    match summary {
        Ok(summary) => {
            let _ = out.flush();
            if emit_summary {
                // Content-free skip counters for the testbed / parity tool (#347).
                // Never print paths, names, or record contents on stderr.
                eprintln!(
                    "fe-mft-summary records={} skipped_empty={} bad_signature={} fixup_mismatches={}",
                    summary.records,
                    summary.skipped_empty,
                    summary.bad_signature,
                    summary.fixup_mismatches
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk|none] [--case NAME] [--system NAME] \
         [--drive LETTER] [--search-blob-max-bytes N] [--extract-resident-streams DIR] \
         [--threads N] [--no-confirm-overwrite] [-v] [--bench] [--generate OUT --entries N] FILE"
    );
}

fn peak_rss_kb() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next().unwrap_or("0").parse().unwrap_or(0);
        }
    }
    0
}
