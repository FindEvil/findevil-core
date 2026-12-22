//! Dump frnsc-prefetch fields that Find Evil Core's prefetch `record_to_ocsf` path uses.
//! Comparison-only: not wired into production or `make check`.

use forensic_rs::prelude::*;
use frnsc_prefetch::prelude::*;
use serde::Serialize;
use std::env;
use std::path::Path;
use std::process;
use std::time::Instant;

#[derive(Serialize)]
struct VolumeOut {
    index: usize,
    device_path: String,
    serial_number: String,
    /// FILETIME (100 ns since 1601-01-01 UTC), when non-zero.
    creation_filetime: u64,
    /// Second-truncated UTC derived via forensic-rs Filetime (may disagree with
    /// libscca / correct UTC near some year boundaries — see eval report).
    creation_time_seconds_forensic_rs: String,
    creation_time_raw_forensic_rs: String,
}

#[derive(Serialize)]
struct Dump {
    status: String,
    reader: String,
    sample_id: String,
    path: String,
    artifact_name: String,
    executable_name: Option<String>,
    /// Prefetch hash from the conventional `NAME-HHHHHHHH.pf` filename (uppercase hex).
    /// frnsc-prefetch validates this against the SCCA header but does not expose the field.
    prefetch_hash: Option<String>,
    format_version: Option<u32>,
    run_count: Option<String>,
    /// FILETIME integers for each last-run slot present in the file.
    last_run_filetimes: Vec<u64>,
    /// Second-truncated strings via forensic-rs Filetime, padded to 8 with N/A
    /// (production shape). Prefer comparing `last_run_filetimes` for correctness.
    last_run_times_seconds_forensic_rs: Vec<String>,
    last_run_times_raw_forensic_rs: Vec<String>,
    loaded_files: Vec<String>,
    file_metrics_filenames: Vec<String>,
    volumes: Vec<VolumeOut>,
    error: Option<String>,
    /// Wall seconds for this single parse (one process start).
    parse_wall_seconds: f64,
}

fn main() {
    let mut args = env::args().skip(1);
    let path = match args.next() {
        Some(p) => p,
        None => {
            eprintln!("usage: prefetch-compare <path-to.pf> [sample-id]");
            process::exit(2);
        }
    };
    let sample_id = args.next().unwrap_or_else(|| {
        Path::new(&path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.clone())
    });
    let artifact_name = Path::new(&path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());

    let t0 = Instant::now();
    let result = parse_one(&path, &artifact_name);
    let wall = t0.elapsed().as_secs_f64();

    let dump = match result {
        Ok(mut d) => {
            d.sample_id = sample_id;
            d.path = path;
            d.parse_wall_seconds = wall;
            d
        }
        Err(e) => Dump {
            status: "unsupported".into(),
            reader: "frnsc-prefetch".into(),
            sample_id,
            path,
            artifact_name,
            executable_name: None,
            prefetch_hash: None,
            format_version: None,
            run_count: None,
            last_run_filetimes: vec![],
            last_run_times_seconds_forensic_rs: vec![],
            last_run_times_raw_forensic_rs: vec![],
            loaded_files: vec![],
            file_metrics_filenames: vec![],
            volumes: vec![],
            error: Some(e),
            parse_wall_seconds: wall,
        },
    };

    println!("{}", serde_json::to_string(&dump).expect("serialize"));
}

fn parse_one(path: &str, artifact_name: &str) -> Result<Dump, String> {
    let mut fs = StdVirtualFS::new();
    let file = fs
        .open(Path::new(path))
        .map_err(|e| format!("open: {e}"))?;

    // Spec: if frnsc cannot decompress MAM on Linux, surface as unsupported.
    let pf = read_prefetch_file(artifact_name, file).map_err(|e| format!("{e}"))?;

    let hash = hash_from_name(artifact_name);

    let mut times_sec = Vec::with_capacity(8);
    let mut times_raw = Vec::with_capacity(8);
    let mut filetimes = Vec::with_capacity(8);
    for t in &pf.last_run_times {
        let ft = t.filetime();
        filetimes.push(ft);
        times_sec.push(format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ));
        times_raw.push(format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minute(),
            t.second(),
            t.millis()
        ));
    }
    while times_sec.len() < 8 {
        times_sec.push("N/A".into());
        times_raw.push("N/A".into());
    }

    let loaded: Vec<String> = pf.metrics.iter().map(|m| m.file.clone()).collect();
    // frnsc metrics are the file-metrics / loaded-file table; filenames match.
    let metrics_names = loaded.clone();

    let volumes: Vec<VolumeOut> = pf
        .volume
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let ct = Filetime::new(v.creation_time);
            VolumeOut {
                index: i,
                device_path: v.device_path.clone(),
                serial_number: format!("{:X}", v.serial_number),
                creation_filetime: v.creation_time,
                creation_time_seconds_forensic_rs: format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                    ct.year(),
                    ct.month(),
                    ct.day(),
                    ct.hour(),
                    ct.minute(),
                    ct.second()
                ),
                creation_time_raw_forensic_rs: format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
                    ct.year(),
                    ct.month(),
                    ct.day(),
                    ct.hour(),
                    ct.minute(),
                    ct.second(),
                    ct.millis()
                ),
            }
        })
        .collect();

    Ok(Dump {
        status: "ok".into(),
        reader: "frnsc-prefetch".into(),
        sample_id: String::new(),
        path: String::new(),
        artifact_name: artifact_name.to_string(),
        executable_name: Some(pf.name),
        prefetch_hash: hash,
        format_version: Some(pf.version),
        run_count: Some(pf.run_count.to_string()),
        last_run_filetimes: filetimes,
        last_run_times_seconds_forensic_rs: times_sec,
        last_run_times_raw_forensic_rs: times_raw,
        loaded_files: loaded,
        file_metrics_filenames: metrics_names,
        volumes,
        error: None,
        parse_wall_seconds: 0.0,
    })
}

fn hash_from_name(name: &str) -> Option<String> {
    let stem = name.trim_end_matches(".pf").trim_end_matches(".PF");
    let (_, hex) = stem.rsplit_once('-')?;
    if hex.chars().all(|c| c.is_ascii_hexdigit()) && (1..=8).contains(&hex.len()) {
        Some(hex.to_uppercase())
    } else {
        None
    }
}
