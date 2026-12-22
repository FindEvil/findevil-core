//! Windows XML Event Log (EVTX) reader.
//!
//! The file header, 64 KiB chunks, record framing, and CRCs follow the
//! published EVTX specification. A chunk or record that fails a check is
//! skipped or scanned for the next intact record instead of aborting the file.
//! Checksum coverage that the spec leaves unnamed ("event records data",
//! "first 120 bytes and bytes 128 to 512") was confirmed by computing CRC-32
//! over a public sample and matching the stored fields.

#![forbid(unsafe_code)]

pub mod bulk_stream;
mod bxml;
pub mod json_util;
pub mod ocsf;

use chrono::{DateTime, NaiveDate, SecondsFormat, TimeZone, Utc};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

const FILE_HEADER: usize = 4096;
const CHUNK: usize = 65536;
const CHUNK_HEADER: usize = 512;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not an EVTX file")]
    NotEvtx,
    #[error("truncated binary xml at {0}")]
    Truncated(usize),
    #[error("unexpected token {0:#x} at offset {1}")]
    BadToken(u8, usize),
    #[error("bad name at offset {0}")]
    BadName(usize),
    #[error("binary xml limit exceeded")]
    Limit,
    #[error("empty binary xml record")]
    Empty,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub record_id: u64,
    pub written_filetime: u64,
    pub json: String,
    pub recovered: bool,
}

#[derive(Debug, Default, Clone)]
pub struct Summary {
    pub events: u64,
    pub failed_records: u64,
    pub recovered: u64,
    pub chunks: u64,
    pub resyncs: u64,
    pub bad_file_crc: bool,
    pub bad_chunk_header_crc: u64,
    pub bad_chunk_data_crc: u64,
    pub bad_chunk_magic: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub threads: usize,
    /// When true, FILETIME/SYSTEMTIME JSON strings use microsecond precision
    /// (Find Evil Core `fe-evtx` compatibility). Library tests keep nanoseconds.
    pub timestamp_micros: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            threads: 1,
            timestamp_micros: false,
        }
    }
}

/// Stream ocsf-bulk lines from an EVTX file, parallelizing both BXML and OCSF mapping per chunk.
pub fn visit_bulk_stream_file(
    path: &Path,
    settings: Settings,
    opts: &bulk_stream::BulkStreamOptions,
    mut on_line: impl FnMut(&str),
) -> Result<Summary, Error> {
    let ingest = bulk_stream::effective_ingest_now(opts);
    let file = File::open(path).map_err(|_| Error::NotEvtx)?;
    let len = file.metadata().map_err(|_| Error::NotEvtx)?.len() as usize;
    let header_len = len.min(FILE_HEADER);
    let mut header = vec![0u8; header_len];
    if header_len > 0 {
        read_at(&file, &mut header, 0)?;
    }
    if header.len() < 8 || &header[..8] != b"ElfFile\0" {
        return Err(Error::NotEvtx);
    }
    let mut summary = Summary::default();
    if header.len() >= 128 {
        summary.bad_file_crc = crc32(&header[..120]) != u32_at(&header, 124);
    }
    let origin = header_origin(&header);
    let mut chunks = Vec::new();
    let mut at = origin;
    while at + 8 <= len {
        let end = (at + CHUNK).min(len);
        chunks.push(at);
        if end - at < CHUNK {
            break;
        }
        at = end;
    }
    summary.chunks = chunks.len() as u64;
    let threads = if settings.threads == 0 {
        1
    } else {
        settings.threads
    };
    let micros = settings.timestamp_micros;
    let mut emitted = HashSet::new();

    if threads <= 1 {
        let mut buf = vec![0u8; CHUNK];
        let mut line = String::with_capacity(4096);
        for start in chunks {
            let n = read_at(&file, &mut buf, start as u64)?;
            let (events, part) = walk_chunk(&buf[..n], micros);
            add_summary(&mut summary, &part);
            for event in events {
                if event.recovered && !emitted.insert(event.record_id) {
                    summary.recovered = summary.recovered.saturating_sub(1);
                    summary.events = summary.events.saturating_sub(1);
                    continue;
                }
                emitted.insert(event.record_id);
                line.clear();
                if bulk_stream::append_bulk_line_from_event_json_at(
                    &event.json,
                    opts,
                    ingest,
                    event.recovered,
                    &mut line,
                )
                .is_ok()
                    && !line.is_empty()
                {
                    on_line(line.trim_end());
                }
            }
        }
    } else {
        let file = Arc::new(file.try_clone().map_err(|_| Error::NotEvtx)?);
        let batch = threads.max(1);
        for group in chunks.chunks(batch) {
            type MappedRecord = (u64, bool, String);
            let mapped: Vec<(Vec<MappedRecord>, Summary)> = group
                .par_iter()
                .map(|start| {
                    let mut buf = vec![0u8; CHUNK];
                    let n = read_at(&file, &mut buf, *start as u64).unwrap_or(0);
                    let (events, part) = walk_chunk(&buf[..n], micros);
                    let mut out = Vec::with_capacity(events.len());
                    for event in events {
                        let mut line = String::with_capacity(4096);
                        if bulk_stream::append_bulk_line_from_event_json_at(
                            &event.json,
                            opts,
                            ingest,
                            event.recovered,
                            &mut line,
                        )
                        .is_ok()
                            && !line.is_empty()
                        {
                            out.push((event.record_id, event.recovered, line));
                        }
                    }
                    (out, part)
                })
                .collect();
            for (records, part) in mapped {
                add_summary(&mut summary, &part);
                for (record_id, recovered, line) in records {
                    if recovered && !emitted.insert(record_id) {
                        summary.recovered = summary.recovered.saturating_sub(1);
                        summary.events = summary.events.saturating_sub(1);
                        continue;
                    }
                    emitted.insert(record_id);
                    on_line(line.trim_end());
                }
            }
        }
    }
    Ok(summary)
}

/// Map a JSONL file (one EVTX event per line) to ocsf-bulk lines.
pub fn visit_bulk_stream_jsonl_file(
    path: &Path,
    opts: &bulk_stream::BulkStreamOptions,
    mut on_line: impl FnMut(&str),
) -> Result<(), Error> {
    use std::io::{BufRead, BufReader};
    let file = File::open(path).map_err(|_| Error::NotEvtx)?;
    let reader = BufReader::new(file);
    let mut buf = String::new();
    for line in reader.lines() {
        let line = line.map_err(|_| Error::NotEvtx)?;
        if line.trim().is_empty() {
            continue;
        }
        buf.clear();
        if bulk_stream::append_bulk_line_from_event_json(&line, opts, &mut buf).is_ok()
            && !buf.is_empty()
        {
            on_line(buf.trim_end());
        }
    }
    Ok(())
}

pub fn visit_file(
    path: &Path,
    settings: Settings,
    mut on_event: impl FnMut(Event),
) -> Result<Summary, Error> {
    let file = File::open(path).map_err(|_| Error::NotEvtx)?;
    let len = file.metadata().map_err(|_| Error::NotEvtx)?.len() as usize;
    let header_len = len.min(FILE_HEADER);
    let mut header = vec![0u8; header_len];
    if header_len > 0 {
        read_at(&file, &mut header, 0)?;
    }
    visit_file_inner(&file, len, &header, settings, &mut on_event)
}

pub fn visit_events(
    bytes: &[u8],
    settings: Settings,
    mut on_event: impl FnMut(Event),
) -> Result<Summary, Error> {
    // In-memory entry point used by tests and tiny buffers. The file path
    // streams chunk-sized reads; this one only borrows the caller's bytes.
    if bytes.is_empty() {
        return Err(Error::NotEvtx);
    }
    let header_len = bytes.len().min(FILE_HEADER);
    visit_bytes(bytes, &bytes[..header_len], settings, &mut on_event)
}

fn visit_file_inner(
    file: &File,
    len: usize,
    header: &[u8],
    settings: Settings,
    on_event: &mut impl FnMut(Event),
) -> Result<Summary, Error> {
    if header.len() < 8 || &header[..8] != b"ElfFile\0" {
        return Err(Error::NotEvtx);
    }
    let mut summary = Summary::default();
    if header.len() >= 128 {
        summary.bad_file_crc = crc32(&header[..120]) != u32_at(header, 124);
    }
    let origin = header_origin(header);
    let mut chunks = Vec::new();
    let mut at = origin;
    while at + 8 <= len {
        let end = (at + CHUNK).min(len);
        chunks.push(at);
        if end - at < CHUNK {
            break;
        }
        at = end;
    }
    summary.chunks = chunks.len() as u64;
    let threads = if settings.threads == 0 {
        1
    } else {
        settings.threads
    };
    let mut emitted = HashSet::new();
    let micros = settings.timestamp_micros;
    if threads <= 1 {
        let mut buf = vec![0u8; CHUNK];
        for start in chunks {
            let n = read_at(file, &mut buf, start as u64)?;
            emit_chunk(&buf[..n], micros, &mut summary, &mut emitted, on_event);
        }
    } else {
        let file = Arc::new(file.try_clone().map_err(|_| Error::NotEvtx)?);
        let batch = threads.max(1);
        for group in chunks.chunks(batch) {
            let parsed: Vec<(Vec<Event>, Summary)> = group
                .par_iter()
                .map(|start| {
                    let mut buf = vec![0u8; CHUNK];
                    let n = read_at(&file, &mut buf, *start as u64).unwrap_or(0);
                    walk_chunk(&buf[..n], micros)
                })
                .collect();
            for (events, part) in parsed {
                add_summary(&mut summary, &part);
                for event in events {
                    deliver(event, &mut summary, &mut emitted, on_event);
                }
            }
        }
    }
    Ok(summary)
}

fn visit_bytes(
    bytes: &[u8],
    header: &[u8],
    settings: Settings,
    on_event: &mut impl FnMut(Event),
) -> Result<Summary, Error> {
    if header.len() < 8
        || (&header[..8] != b"ElfFile\0" && !bytes.windows(8).any(|w| w == b"ElfChnk\0"))
    {
        return Err(Error::NotEvtx);
    }
    let mut summary = Summary::default();
    if header.len() >= 128 && header.starts_with(b"ElfFile\0") {
        summary.bad_file_crc = crc32(&header[..120]) != u32_at(header, 124);
    }
    let origin = if header.starts_with(b"ElfFile\0") {
        header_origin(header)
    } else {
        bytes
            .windows(8)
            .position(|w| w == b"ElfChnk\0")
            .unwrap_or(0)
    };
    let mut ranges = Vec::new();
    let mut at = origin;
    while at + 8 <= bytes.len() {
        let end = (at + CHUNK).min(bytes.len());
        ranges.push((at, end));
        if end - at < CHUNK {
            break;
        }
        at = end;
    }
    summary.chunks = ranges.len() as u64;
    let threads = if settings.threads == 0 {
        1
    } else {
        settings.threads
    };
    let micros = settings.timestamp_micros;
    let mut emitted = HashSet::new();
    if threads <= 1 {
        for (start, end) in ranges {
            emit_chunk(
                &bytes[start..end],
                micros,
                &mut summary,
                &mut emitted,
                on_event,
            );
        }
    } else {
        let batch = threads.max(1);
        for group in ranges.chunks(batch) {
            let parsed: Vec<(Vec<Event>, Summary)> = group
                .par_iter()
                .map(|(start, end)| walk_chunk(&bytes[*start..*end], micros))
                .collect();
            for (events, part) in parsed {
                add_summary(&mut summary, &part);
                for event in events {
                    deliver(event, &mut summary, &mut emitted, on_event);
                }
            }
        }
    }
    Ok(summary)
}

fn emit_chunk(
    chunk: &[u8],
    timestamp_micros: bool,
    summary: &mut Summary,
    emitted: &mut HashSet<u64>,
    on_event: &mut impl FnMut(Event),
) {
    let (events, part) = walk_chunk(chunk, timestamp_micros);
    add_summary(summary, &part);
    for event in events {
        deliver(event, summary, emitted, on_event);
    }
}

fn deliver(
    event: Event,
    summary: &mut Summary,
    emitted: &mut HashSet<u64>,
    on_event: &mut impl FnMut(Event),
) {
    if event.recovered && !emitted.insert(event.record_id) {
        summary.recovered = summary.recovered.saturating_sub(1);
        summary.events = summary.events.saturating_sub(1);
        return;
    }
    emitted.insert(event.record_id);
    on_event(event);
}

fn read_at(file: &File, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
    let mut got = 0;
    while got < buf.len() {
        match file.read_at(&mut buf[got..], offset + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::NotEvtx),
        }
    }
    Ok(got)
}

fn add_summary(total: &mut Summary, part: &Summary) {
    total.events += part.events;
    total.failed_records += part.failed_records;
    total.recovered += part.recovered;
    total.resyncs += part.resyncs;
    total.bad_chunk_header_crc += part.bad_chunk_header_crc;
    total.bad_chunk_data_crc += part.bad_chunk_data_crc;
    total.bad_chunk_magic += part.bad_chunk_magic;
}

fn header_origin(bytes: &[u8]) -> usize {
    if bytes.len() < 42 || &bytes[..8] != b"ElfFile\0" {
        return find_chunk(bytes).unwrap_or(FILE_HEADER);
    }
    let block = u16_at(bytes, 40) as usize;
    if (128..bytes.len()).contains(&block) && block % 512 == 0 {
        block
    } else {
        FILE_HEADER
    }
}

fn find_chunk(bytes: &[u8]) -> Option<usize> {
    bytes.windows(8).position(|w| w == b"ElfChnk\0")
}

struct Gate {
    next: usize,
    id: u64,
    ticks: u64,
    xml_at: usize,
    xml_end: usize,
}

fn gate(chunk: &[u8], pos: usize) -> Option<Gate> {
    if pos + 28 > chunk.len() || &chunk[pos..pos + 4] != b"\x2a\x2a\x00\x00" {
        return None;
    }
    let size = u32_at(chunk, pos + 4) as usize;
    if size < 28 || pos + size > chunk.len() {
        return None;
    }
    let copy = u32_at(chunk, pos + size - 4) as usize;
    if copy != size {
        return None;
    }
    Some(Gate {
        next: pos + size,
        id: u64_at(chunk, pos + 8),
        ticks: u64_at(chunk, pos + 16),
        xml_at: pos + 24,
        xml_end: pos + size - 4,
    })
}

fn walk_chunk(chunk: &[u8], timestamp_micros: bool) -> (Vec<Event>, Summary) {
    let mut summary = Summary::default();
    let mut events = Vec::new();
    let magic_ok = chunk.len() >= 8 && &chunk[..8] == b"ElfChnk\0";
    if !magic_ok {
        summary.bad_chunk_magic = 1;
    }
    let mut free = chunk.len();
    if magic_ok && chunk.len() >= CHUNK_HEADER {
        let stored_header = u32_at(chunk, 124);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&chunk[..120]);
        hasher.update(&chunk[128..512]);
        if hasher.finalize() != stored_header {
            summary.bad_chunk_header_crc = 1;
        }
        let declared = u32_at(chunk, 48) as usize;
        if declared > CHUNK_HEADER && declared <= chunk.len() {
            free = declared;
            let stored_data = u32_at(chunk, 52);
            if crc32(&chunk[CHUNK_HEADER..free]) != stored_data {
                summary.bad_chunk_data_crc = 1;
            }
        }
    }
    let mut seen = HashSet::new();
    let mut templates = bxml::Cache::new(timestamp_micros);
    let main_end = if magic_ok { free } else { chunk.len() };
    harvest(
        chunk,
        CHUNK_HEADER.min(chunk.len()),
        main_end,
        false,
        &mut seen,
        &mut events,
        &mut summary,
        &mut templates,
    );
    if magic_ok && free < chunk.len() {
        harvest(
            chunk,
            free,
            chunk.len(),
            true,
            &mut seen,
            &mut events,
            &mut summary,
            &mut templates,
        );
    }
    (events, summary)
}

#[allow(clippy::too_many_arguments)]
fn harvest(
    chunk: &[u8],
    mut pos: usize,
    limit: usize,
    recovered: bool,
    seen: &mut HashSet<u64>,
    events: &mut Vec<Event>,
    summary: &mut Summary,
    templates: &mut bxml::Cache,
) {
    if limit > chunk.len() {
        return;
    }
    while pos + 28 <= limit {
        if chunk[pos] == 0
            && chunk.get(pos + 1) == Some(&0)
            && chunk.get(pos + 2) == Some(&0)
            && chunk.get(pos + 3) == Some(&0)
        {
            break;
        }
        if let Some(g) = gate(chunk, pos) {
            let mut json = String::new();
            match bxml::write_record_json(chunk, g.xml_at, g.xml_end, templates, &mut json) {
                Err(err) => {
                    if !recovered {
                        if std::env::var_os("FE_EVTX_LOG").is_some() && summary.failed_records < 8 {
                            eprintln!(
                                "record {} xml failed at chunk offset {}: {err}",
                                g.id, g.xml_at
                            );
                        }
                        summary.failed_records += 1;
                    }
                }
                Ok(()) => {
                    let fresh = seen.insert(g.id);
                    if recovered && !fresh {
                        pos = g.next;
                        continue;
                    }
                    if recovered {
                        summary.recovered += 1;
                    }
                    summary.events += 1;
                    events.push(Event {
                        record_id: g.id,
                        written_filetime: g.ticks,
                        json,
                        recovered,
                    });
                }
            }
            pos = g.next;
        } else {
            summary.resyncs += 1;
            match next_gate(chunk, pos + 1, limit) {
                Some(found) => pos = found,
                None => break,
            }
        }
    }
}

fn next_gate(chunk: &[u8], from: usize, limit: usize) -> Option<usize> {
    let last = limit.min(chunk.len());
    let mut p = from;
    while p + 4 <= last {
        if chunk[p] == 0x2a && gate(chunk, p).is_some() {
            return Some(p);
        }
        p += 1;
    }
    None
}

pub(crate) fn filetime_value(ticks: u64, micros: bool) -> String {
    let fmt = if micros {
        SecondsFormat::Micros
    } else {
        SecondsFormat::Nanos
    };
    filetime(ticks)
        .map(|dt| dt.to_rfc3339_opts(fmt, true))
        .unwrap_or_default()
}

pub(crate) fn filetime(ticks: u64) -> Option<DateTime<Utc>> {
    const EPOCH_TICKS: i128 = 116_444_736_000_000_000;
    let delta = ticks as i128 - EPOCH_TICKS;
    let secs = delta.div_euclid(10_000_000);
    let nanos = (delta.rem_euclid(10_000_000) * 100) as u32;
    if !(i64::MIN as i128..=i64::MAX as i128).contains(&secs) {
        return None;
    }
    DateTime::from_timestamp(secs as i64, nanos)
}

pub(crate) fn systemtime_value(raw: &[u8], micros: bool) -> Option<String> {
    if raw.len() < 16 {
        return None;
    }
    let year = u16_at(raw, 0) as i32;
    let month = u16_at(raw, 2) as u32;
    let day = u16_at(raw, 6) as u32;
    let hour = u16_at(raw, 8) as u32;
    let minute = u16_at(raw, 10) as u32;
    let second = u16_at(raw, 12) as u32;
    let millis = u16_at(raw, 14) as u32;
    if year == 0 {
        return None;
    }
    let dt = NaiveDate::from_ymd_opt(year, month, day)?
        .and_hms_milli_opt(hour, minute, second, millis)?;
    let fmt = if micros {
        SecondsFormat::Micros
    } else {
        SecondsFormat::Nanos
    };
    Some(Utc.from_utc_datetime(&dt).to_rfc3339_opts(fmt, true))
}

/// NT SID layout: revision, sub-authority count, 6-byte big-endian authority,
/// then little-endian sub-authorities. Returns the text and bytes consumed.
pub(crate) fn sid_string(raw: &[u8]) -> (String, usize) {
    if raw.len() < 8 {
        return (String::new(), raw.len());
    }
    let revision = raw[0];
    let count = raw[1] as usize;
    if count > 15 {
        return (format!("S-{revision}-?"), 8);
    }
    let need = 8 + count * 4;
    if raw.len() < need {
        return (format!("S-{revision}-?"), raw.len().min(need));
    }
    let mut authority = 0u64;
    for byte in &raw[2..8] {
        authority = (authority << 8) | *byte as u64;
    }
    let mut text = format!("S-{revision}-{authority}");
    for i in 0..count {
        let at = 8 + i * 4;
        let sub = u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        text.push('-');
        text.push_str(&sub.to_string());
    }
    (text, need)
}

fn crc32(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

fn u16_at(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}
fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}
fn u64_at(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_rfc1952_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn sid_local_system() {
        let raw = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid_string(&raw).0, "S-1-5-18");
    }

    #[test]
    fn filetime_year_1601() {
        let text = filetime_value(0, false);
        assert!(text.starts_with("1601-01-01"));
        let micros = filetime_value(0, true);
        assert!(micros.starts_with("1601-01-01"));
        assert!(micros.contains('.') || micros.ends_with('Z'));
    }

    #[test]
    fn public_sample_header_crc_if_present() {
        let path = std::env::var("FE_EVTX_SAMPLE").ok();
        let Some(path) = path else {
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        let mut n = 0u64;
        let summary = visit_events(&bytes, Settings::default(), |_| n += 1).unwrap();
        assert!(n > 0, "expected events, summary {summary:?}");
        assert!(!summary.bad_file_crc);
    }

    proptest::proptest! {
        #[test]
        fn random_input_does_not_panic(blob in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8192)) {
            let _ = visit_events(&blob, Settings::default(), |_| {});
        }
    }

    /// Regression for ASan stack-overflow under cargo-fuzz (crash-5216d371…).
    /// Nested / cyclic BXML templates must return Limit, never overflow the stack.
    #[test]
    fn fuzz_corpus_nested_bxml_no_stack_overflow() {
        let bytes = include_bytes!("../tests/fixtures/fuzz_stack_overflow_nested_bxml.raw");
        let _ = visit_events(bytes, Settings::default(), |_| {});
    }
}
