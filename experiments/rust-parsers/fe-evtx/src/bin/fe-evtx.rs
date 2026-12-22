//! Find Evil EVTX parser CLI (`fe-evtx`): JSONL/JSON output, ocsf-bulk, and benchmark mode.
#![forbid(unsafe_code)]

use fe_evtx::bulk_stream::{parse_ingest_iso, BulkStreamOptions, DEFAULT_SEARCH_BLOB_MAX_BYTES};
use fe_evtx::{visit_bulk_stream_file, visit_bulk_stream_jsonl_file, visit_file, Settings};
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Instant;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut threads = 1usize;
    let mut bench = false;
    let mut output_format: Option<String> = None;
    let mut separate_attrs = false;
    let mut case_name = String::new();
    let mut system_name = String::new();
    let mut search_blob_max_bytes = DEFAULT_SEARCH_BLOB_MAX_BYTES;
    let mut parity_ingest_time = fe_evtx::bulk_stream::ingest_now_from_env();
    let mut from_jsonl = false;
    let mut file: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--from-jsonl" => from_jsonl = true,
            "--bench" => bench = true,
            "--no-confirm-overwrite" => {}
            "--separate-json-attributes" => separate_attrs = true,
            "-o" | "--output-format" => {
                output_format = Some(args.next().unwrap_or_else(|| "jsonl".to_string()));
            }
            "-t" | "--num-threads" | "--threads" => {
                threads = args.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            }
            "--case" => case_name = args.next().unwrap_or_default(),
            "--system" => system_name = args.next().unwrap_or_default(),
            "--search-blob-max-bytes" => {
                search_blob_max_bytes = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(DEFAULT_SEARCH_BLOB_MAX_BYTES);
            }
            "--parity-ingest-time" => {
                if let Some(raw) = args.next() {
                    parity_ingest_time = parse_ingest_iso(&raw);
                }
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {}
            other if file.is_none() => file = Some(other.to_string()),
            other => {
                eprintln!("unexpected argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(file) = file else {
        print_usage();
        return ExitCode::from(2);
    };
    if let Some(fmt) = output_format.as_deref() {
        let fmt = fmt.to_ascii_lowercase();
        if !matches!(fmt.as_str(), "jsonl" | "json" | "ocsf-bulk") {
            eprintln!("unsupported output format: {fmt}");
            return ExitCode::from(2);
        }
    }
    let ocsf_bulk = output_format
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("ocsf-bulk"))
        == Some(true);
    // Production ``fe-evtx`` uses ``--separate-json-attributes`` (microsecond strings).
    let timestamp_micros = !bench && (ocsf_bulk || output_format.is_some() || separate_attrs);
    let started = Instant::now();
    let stdout = io::stdout();
    let mut out = io::BufWriter::with_capacity(256 * 1024, stdout.lock());
    let path = std::path::Path::new(&file);
    let settings = Settings {
        threads,
        timestamp_micros,
    };

    if output_format
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("ocsf-bulk"))
        == Some(true)
    {
        let opts = BulkStreamOptions {
            case_name,
            system_name,
            search_blob_max_bytes,
            parity_ingest_time,
        };
        let emit = |line: &str| {
            if !bench {
                let _ = writeln!(out, "{line}");
            }
        };
        if from_jsonl {
            match visit_bulk_stream_jsonl_file(path, &opts, emit) {
                Ok(()) => {
                    let _ = out.flush();
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }
        }
        match visit_bulk_stream_file(path, settings, &opts, emit) {
            Ok(summary) => {
                if bench {
                    println!(
                        "records={} failed={} recovered={} millis={} rss_kb={}",
                        summary.events,
                        summary.failed_records,
                        summary.recovered,
                        started.elapsed().as_millis(),
                        peak_rss_kb()
                    );
                }
                let _ = out.flush();
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        }
    }

    let mut json_bytes = 0u64;
    let mut pipe_closed = false;
    let summary = match visit_file(path, settings, |event| {
        if bench {
            json_bytes += event.json.len() as u64 + 1;
        } else if !pipe_closed {
            let res = if event.recovered && event.json.ends_with('}') && event.json.len() > 2 {
                let prefix = &event.json[..event.json.len() - 1];
                writeln!(out, r#"{prefix},"_fe_recovered":true}}"#)
            } else {
                writeln!(out, "{}", event.json)
            };
            if let Err(err) = res {
                pipe_closed = err.kind() == io::ErrorKind::BrokenPipe;
                if !pipe_closed {
                    eprintln!("write failed: {err}");
                }
            }
        }
    }) {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };
    let _ = out.flush();
    if bench {
        println!(
            "records={} failed={} recovered={} resyncs={} bad_file_crc={} bad_chunk_header_crc={} bad_chunk_data_crc={} json_bytes={} millis={} rss_kb={}",
            summary.events,
            summary.failed_records,
            summary.recovered,
            summary.resyncs,
            summary.bad_file_crc,
            summary.bad_chunk_header_crc,
            summary.bad_chunk_data_crc,
            json_bytes,
            started.elapsed().as_millis(),
            peak_rss_kb()
        );
    }
    ExitCode::SUCCESS
}

fn print_usage() {
    eprintln!(
        "Usage: fe-evtx [--separate-json-attributes] [-o jsonl|json|ocsf-bulk] [--from-jsonl] \
         [--case NAME] [--system NAME] [--search-blob-max-bytes N] [--parity-ingest-time ISO] \
         [-t N] [--threads N] [--no-confirm-overwrite] [--bench] FILE"
    );
}

fn peak_rss_kb() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .split_whitespace()
                .next()
                .unwrap_or("0")
                .parse()
                .unwrap_or(0);
        }
    }
    0
}
