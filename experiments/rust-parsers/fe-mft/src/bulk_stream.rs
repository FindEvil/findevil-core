//! Bulk-source stream: one Elasticsearch document per line (#339 T3 / #352).
//!
//! Line format: `<_id as a JSON string><TAB><_source JSON>`.
//!
//! Mapping consumes [`crate::csv_rows::FlatRow`] only (G4) — the same cells
//! `backend/processor/parsers/mft/mft.py` reads — then applies the fields
//! `mft2es.py` adds (`type`, `case_name`, `system_name`, `reference_number`,
//! `@timestamp`, `device.name` fill-in, `search_blob`, `_id`).
//!
//! Quirks from Grill Q3 are copied deliberately (not "fixed").

use crate::csv_rows::FlatRow;
use crate::time_fmt::{format_es_at_timestamp, format_rfc3339_autosi_z};
use chrono::{DateTime, Datelike, Timelike, Utc};
use serde_json::{Map, Value};
use std::fmt::Write as _;
use std::io::{self, Write};

/// Default `SEARCH_BLOB_MAX_BYTES` from `backend/processor/parsers/search_blob.py`.
pub const DEFAULT_SEARCH_BLOB_MAX_BYTES: usize = 8192;

const OCSF_CLASS_UID_FILE_ACTIVITY: i64 = 1001;
const OCSF_CATEGORY_UID_SYSTEM_ACTIVITY: i64 = 1;
const OCSF_SEVERITY_ID_INFORMATIONAL: i64 = 1;

/// SI/FN columns in the same order as `mft.py::TIMESTAMP_FIELDS`.
const TIMESTAMP_FIELDS: &[(&str, fn(&FlatRow) -> &str)] = &[
    ("StandardInfoLastModified", |r| &r.standard_info_last_modified),
    ("StandardInfoLastAccess", |r| &r.standard_info_last_access),
    ("StandardInfoCreated", |r| &r.standard_info_created),
    ("FileNameLastModified", |r| &r.file_name_last_modified),
    ("FileNameLastAccess", |r| &r.file_name_last_access),
    ("FileNameCreated", |r| &r.file_name_created),
];

/// ADS single-event preference order (`mft.py::ADS_TIMESTAMP_PREFERENCE`).
const ADS_TIMESTAMP_PREFERENCE: &[(&str, fn(&FlatRow) -> &str)] = &[
    ("StandardInfoCreated", |r| &r.standard_info_created),
    ("FileNameCreated", |r| &r.file_name_created),
    ("StandardInfoLastModified", |r| &r.standard_info_last_modified),
    ("FileNameLastModified", |r| &r.file_name_last_modified),
    ("StandardInfoLastAccess", |r| &r.standard_info_last_access),
    ("FileNameLastAccess", |r| &r.file_name_last_access),
];

/// Inputs Python passes into the stream mode (case / system / drive / blob cap).
#[derive(Clone, Debug)]
pub struct BulkStreamOptions {
    pub case_name: String,
    pub system_name: String,
    /// Drive prefix as Python would pass after normalization (e.g. `C:/`).
    pub drive_letter: String,
    pub search_blob_max_bytes: usize,
}

impl Default for BulkStreamOptions {
    fn default() -> Self {
        Self {
            case_name: String::new(),
            system_name: String::new(),
            drive_letter: String::new(),
            search_blob_max_bytes: DEFAULT_SEARCH_BLOB_MAX_BYTES,
        }
    }
}

/// Normalize `--drive` the way `mft.py` main does.
pub fn normalize_drive_letter(raw: &str) -> String {
    let drive = raw.trim();
    if drive.is_empty() {
        return String::new();
    }
    if drive.ends_with('/') || drive.ends_with(':') {
        drive.to_string()
    } else {
        format!("{drive}:/")
    }
}

/// Per-worker scratch buffers for the ocsf-bulk hot path (#435).
///
/// Reused across rows so document JSON is built without fresh `String` /
/// `IndexMap` allocations on every event.
#[derive(Clone, Debug, Default)]
pub struct BulkLineScratch {
    /// Document `_source` JSON without `search_blob` (reused as the blob text).
    body: String,
    /// `drive + full_path` when a drive letter is set.
    full_path: String,
    /// `entry-sequence` reference number.
    reference_number: String,
    /// Document `_id` before JSON quoting.
    doc_id: String,
    /// File basename derived from `full_path`.
    file_name: String,
    /// ADS parent path when `is_ads`.
    parent_path: String,
    /// Pre-serialized `unmapped` object JSON for the current event.
    unmapped: String,
}

impl BulkLineScratch {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Emit one bulk-source line per final ES document for a flat row.
pub fn lines_for_flat_row(row: &FlatRow, opts: &BulkStreamOptions) -> Vec<String> {
    let mut buf = String::new();
    let mut scratch = BulkLineScratch::new();
    append_stream_lines_for_flat_row(row, opts, &mut scratch, &mut buf);
    buf.lines().map(|l| l.to_string()).collect()
}

/// Build `(document_id, _source)` pairs for one FlatRow (may fan out).
///
/// Map-based oracle used by unit tests and callers that need structured
/// documents. The dump hot path uses [`append_stream_lines_for_flat_row`].
pub fn documents_for_flat_row(
    row: &FlatRow,
    opts: &BulkStreamOptions,
) -> Vec<(String, Map<String, Value>)> {
    let events = row_to_ocsf_events(row, &opts.drive_letter);
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let (id, source) = enrich_action(event, opts);
        out.push((id, source));
    }
    out
}

fn format_stream_line(id: &str, source: &Map<String, Value>) -> String {
    let mut line = String::new();
    // `_id` as a JSON string — never contains a raw tab.
    push_json_string(&mut line, id);
    line.push('\t');
    push_json_object(&mut line, source);
    line
}

/// Write a stream line to any writer (used by the CLI).
pub fn write_stream_line<W: Write>(
    out: &mut W,
    id: &str,
    source: &Map<String, Value>,
) -> io::Result<()> {
    let line = format_stream_line(id, source);
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    Ok(())
}

fn enrich_action(
    mut record: Map<String, Value>,
    opts: &BulkStreamOptions,
) -> (String, Map<String, Value>) {
    // Key order (Grill Q2): OCSF keys from `_make_event`, then type / case /
    // system / reference_number / @timestamp; device.name overwritten in place;
    // search_blob last.
    record.insert("type".into(), Value::String("mft".into()));
    record.insert(
        "case_name".into(),
        Value::String(opts.case_name.clone()),
    );
    record.insert(
        "system_name".into(),
        Value::String(opts.system_name.clone()),
    );

    let ref_number = record
        .get("unmapped")
        .and_then(|u| u.as_object())
        .and_then(|u| u.get("reference_number"))
        .cloned();
    if let Some(ref_val) = ref_number {
        record.insert("reference_number".into(), ref_val);
    }

    let time_ms = record.get("time").and_then(|v| v.as_i64()).unwrap_or(0);
    let at_ts = if time_ms != 0 {
        format_es_at_timestamp(time_ms)
    } else {
        // Grill Q3 #4: when time == 0, use now() (parity normalizes this).
        format_rfc3339_autosi_z(Utc::now())
    };
    record.insert("@timestamp".into(), Value::String(at_ts));

    if let Some(Value::Object(device)) = record.get_mut("device") {
        let name = device
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if name.is_empty() || name == "unknown" {
            let fill = if opts.system_name.is_empty() {
                "unknown"
            } else {
                opts.system_name.as_str()
            };
            device.insert("name".into(), Value::String(fill.into()));
        }
    }

    let id = mft_document_id(&opts.case_name, &opts.system_name, &record);
    let blob = build_search_blob(&record, opts.search_blob_max_bytes);
    record.insert("search_blob".into(), Value::String(blob));
    (id, record)
}

fn mft_document_id(case_name: &str, system_name: &str, doc: &Map<String, Value>) -> String {
    let unmapped = doc.get("unmapped").and_then(|v| v.as_object());
    let ref_number = unmapped
        .and_then(|u| u.get("reference_number"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            doc.get("reference_number")
                .and_then(|v| v.as_str())
        })
        .unwrap_or("");
    let time_ms = doc
        .get("time")
        .map(|v| match v {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let activity = doc
        .get("activity_id")
        .map(|v| match v {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let is_ads = unmapped
        .and_then(|u| u.get("is_ads"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ads = if is_ads { "1" } else { "0" };
    let stream = unmapped
        .and_then(|u| u.get("stream_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    format!("{case_name}|{system_name}|{ref_number}|{time_ms}|{activity}|{ads}|{stream}")
}

fn build_search_blob(doc: &Map<String, Value>, max_bytes: usize) -> String {
    // Serialize the whole document excluding prior search_blob (none yet).
    let mut text = String::new();
    push_json_object(&mut text, doc);
    let raw = text.as_bytes();
    if raw.len() <= max_bytes {
        return text;
    }
    // Python: `raw[:max].decode("utf-8", errors="ignore")` — drop incomplete
    // trailing multi-byte sequence (no U+FFFD).
    match std::str::from_utf8(&raw[..max_bytes]) {
        Ok(s) => s.to_string(),
        Err(err) => {
            let valid = err.valid_up_to();
            // valid_up_to is a char boundary into the truncated slice.
            String::from_utf8(raw[..valid].to_vec()).unwrap_or_default()
        }
    }
}

fn row_to_ocsf_events(row: &FlatRow, drive_letter: &str) -> Vec<Map<String, Value>> {
    // EntryId/Sequence always present on FlatRow; mirror the Python guard.
    let reference_number = format!("{}-{}", row.entry_id, row.sequence);
    let mut full_path = row.full_path.clone();
    if !drive_letter.is_empty() && !full_path.is_empty() {
        full_path = format!("{drive_letter}{full_path}");
    }

    let stream_name = py_strip(&row.stream_name);
    let is_ads = row.is_ads;
    let is_dir = (!is_ads) && row.is_a_directory;
    let file_size = row.file_size as i64;

    let file_obj = build_file_obj(row, &full_path, is_dir, file_size);

    let mut unmapped = Map::new();
    unmapped.insert(
        "reference_number".into(),
        Value::String(reference_number),
    );
    // Grill Q3 #5: IsDeleted is the string "true"/"false", not a bool.
    unmapped.insert(
        "IsDeleted".into(),
        Value::String(if row.is_deleted {
            "true".into()
        } else {
            "false".into()
        }),
    );

    if is_ads {
        let parent_path = parent_path_from_ads(&full_path, &stream_name);
        unmapped.insert("is_ads".into(), Value::Bool(true));
        unmapped.insert("stream_name".into(), Value::String(stream_name));
        unmapped.insert(
            "stream_resident".into(),
            Value::Bool(row.stream_resident),
        );
        unmapped.insert("parent_path".into(), Value::String(parent_path));
        let zone_id = py_strip(&row.zone_id);
        let host_url = py_strip(&row.host_url);
        let referrer_url = py_strip(&row.referrer_url);
        if !zone_id.is_empty() {
            unmapped.insert("zone_id".into(), Value::String(zone_id));
        }
        if !host_url.is_empty() {
            unmapped.insert("host_url".into(), Value::String(host_url));
        }
        if !referrer_url.is_empty() {
            unmapped.insert("referrer_url".into(), Value::String(referrer_url));
        }

        let Some((ts, field)) = ads_single_timestamp(row) else {
            return Vec::new();
        };
        let activity_id = field_to_activity_id(field);
        let mut unmapped_ev = unmapped;
        unmapped_ev.insert(
            "event_types".into(),
            Value::Array(vec![Value::String(field.to_string())]),
        );
        return vec![make_event(
            datetime_to_unix_ms(ts),
            activity_id,
            file_obj,
            unmapped_ev,
        )];
    }

    // Parent / normal file row. FE CSV always has HasAlternateDataStreams.
    if row.has_alternate_data_streams {
        unmapped.insert("has_ads".into(), Value::Bool(true));
        let ads_names = parse_ads_names(&row.ads_names);
        if !ads_names.is_empty() {
            unmapped.insert(
                "ads_names".into(),
                Value::Array(ads_names.into_iter().map(Value::String).collect()),
            );
        }
    } else {
        // Grill Q3 #5: has_ads: false always written (column always present).
        unmapped.insert("has_ads".into(), Value::Bool(false));
    }

    let parsed = parse_timestamps(row);
    let mut events = Vec::with_capacity(parsed.len());
    for (ts, fields) in parsed {
        let activity_id = field_to_activity_id(fields[0]);
        let mut unmapped_ev = unmapped.clone();
        unmapped_ev.insert(
            "event_types".into(),
            Value::Array(
                fields
                    .iter()
                    .map(|f| Value::String((*f).to_string()))
                    .collect(),
            ),
        );
        events.push(make_event(
            datetime_to_unix_ms(ts),
            activity_id,
            file_obj.clone(),
            unmapped_ev,
        ));
    }
    events
}

fn make_event(
    time_ms: i64,
    activity_id: i64,
    file_obj: Map<String, Value>,
    unmapped: Map<String, Value>,
) -> Map<String, Value> {
    let type_uid = OCSF_CLASS_UID_FILE_ACTIVITY * 100 + activity_id;
    let mut event = Map::new();
    // Exact `_make_event` key order (Grill Q2).
    event.insert("class_uid".into(), Value::from(OCSF_CLASS_UID_FILE_ACTIVITY));
    event.insert("type_uid".into(), Value::from(type_uid));
    event.insert("activity_id".into(), Value::from(activity_id));
    event.insert(
        "category_uid".into(),
        Value::from(OCSF_CATEGORY_UID_SYSTEM_ACTIVITY),
    );
    event.insert(
        "severity_id".into(),
        Value::from(OCSF_SEVERITY_ID_INFORMATIONAL),
    );
    event.insert("time".into(), Value::from(time_ms));
    event.insert("file".into(), Value::Object(file_obj));
    let mut device = Map::new();
    device.insert("name".into(), Value::String("unknown".into()));
    device.insert("type_id".into(), Value::from(0i64));
    event.insert("device".into(), Value::Object(device));
    event.insert("unmapped".into(), Value::Object(unmapped));
    let mut metadata = Map::new();
    metadata.insert("version".into(), Value::String("1.7.0".into()));
    let mut product = Map::new();
    product.insert("name".into(), Value::String("FindEvil MFT Parser".into()));
    product.insert("version".into(), Value::String("1.0".into()));
    metadata.insert("product".into(), Value::Object(product));
    metadata.insert(
        "profiles".into(),
        Value::Array(vec![Value::String("host".into())]),
    );
    event.insert("metadata".into(), Value::Object(metadata));
    event
}

fn build_file_obj(
    row: &FlatRow,
    full_path: &str,
    is_dir: bool,
    file_size: i64,
) -> Map<String, Value> {
    // Grill Q3 #8 / mft.py: empty full_path → "Unknown"; otherwise last segment
    // after `\` then `/`. A post-split empty basename stays "" (Python does not
    // remap it to "Unknown").
    let mut file_name = if full_path.is_empty() {
        "Unknown".to_string()
    } else {
        full_path
            .rsplit('\\')
            .next()
            .unwrap_or(full_path)
            .to_string()
    };
    if file_name.contains('/') {
        file_name = file_name
            .rsplit('/')
            .next()
            .unwrap_or(&file_name)
            .to_string();
    }

    let mut file_obj = Map::new();
    file_obj.insert("name".into(), Value::String(file_name));
    file_obj.insert("path".into(), Value::String(full_path.to_string()));
    file_obj.insert("type_id".into(), Value::from(if is_dir { 2i64 } else { 1 }));
    file_obj.insert("size".into(), Value::from(file_size));

    // Grill Q3 #3: SI or FN with Python truthiness (0 ms falls through to FN).
    if let Some(ms) = parse_optional_ts_ms(row.standard_info_created.as_str())
        .or_else(|| parse_optional_ts_ms(row.file_name_created.as_str()))
    {
        file_obj.insert("created_time".into(), Value::from(ms));
    }
    if let Some(ms) = parse_optional_ts_ms(row.standard_info_last_modified.as_str())
        .or_else(|| parse_optional_ts_ms(row.file_name_last_modified.as_str()))
    {
        file_obj.insert("modified_time".into(), Value::from(ms));
    }
    if let Some(ms) = parse_optional_ts_ms(row.standard_info_last_access.as_str())
        .or_else(|| parse_optional_ts_ms(row.file_name_last_access.as_str()))
    {
        file_obj.insert("accessed_time".into(), Value::from(ms));
    }
    file_obj
}

fn parent_path_from_ads(full_path: &str, stream_name: &str) -> String {
    if stream_name.is_empty() {
        return full_path.to_string();
    }
    let suffix = format!(":{stream_name}");
    if full_path.ends_with(&suffix) {
        return full_path[..full_path.len() - suffix.len()].to_string();
    }
    // Case-insensitive fallback (Zone.Identifier variants).
    let lower = full_path.to_ascii_lowercase();
    let lower_suffix = suffix.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_suffix(&lower_suffix) {
        // Use original casing for the kept prefix (same length).
        return full_path[..stripped.len()].to_string();
    }
    full_path.to_string()
}

/// Grill Q3 #6: join (already on FlatRow) then re-split on `;`, strip, drop empties.
fn parse_ads_names(raw: &str) -> Vec<String> {
    if py_strip(raw).is_empty() {
        return Vec::new();
    }
    raw.split(';')
        .map(py_strip)
        .filter(|p| !p.is_empty())
        .collect()
}

fn field_to_activity_id(field: &str) -> i64 {
    match field {
        "StandardInfoCreated" | "FileNameCreated" => 1,
        "StandardInfoLastAccess" | "FileNameLastAccess" => 2,
        "StandardInfoLastModified" | "FileNameLastModified" => 3,
        _ => 99,
    }
}

fn ads_single_timestamp(row: &FlatRow) -> Option<(DateTime<Utc>, &'static str)> {
    for &(name, getter) in ADS_TIMESTAMP_PREFERENCE {
        let value = getter(row);
        if value.is_empty() {
            continue;
        }
        if let Some(ts) = parse_iso_timestamp(value) {
            return Some((ts, name));
        }
    }
    None
}

/// Group by microsecond-truncated datetime; preserve first-seen order (TIMESTAMP_FIELDS).
fn parse_timestamps(row: &FlatRow) -> Vec<(DateTime<Utc>, Vec<&'static str>)> {
    let mut parsed: Vec<(DateTime<Utc>, Vec<&'static str>)> = Vec::new();
    for &(name, getter) in TIMESTAMP_FIELDS {
        let value = getter(row);
        if value.is_empty() {
            continue;
        }
        let Some(ts) = parse_iso_timestamp(value) else {
            continue;
        };
        if let Some((_, fields)) = parsed.iter_mut().find(|(existing, _)| *existing == ts) {
            fields.push(name);
        } else {
            parsed.push((ts, vec![name]));
        }
    }
    parsed
}

fn parse_optional_ts_ms(value: &str) -> Option<i64> {
    if value.is_empty() {
        return None;
    }
    let ts = parse_iso_timestamp(value)?;
    let ms = datetime_to_unix_ms(ts);
    // Python truthiness: 0 ms is falsy and falls through to FN.
    if ms == 0 {
        None
    } else {
        Some(ms)
    }
}

fn parse_iso_timestamp(value: &str) -> Option<DateTime<Utc>> {
    // Match `datetime.fromisoformat(value.replace("Z", "+00:00"))`.
    // Python's datetime only accepts years 1..=9999; chrono will happily parse
    // far-future FILETIME strings (e.g. u64::MAX → year +60056) that the CSV
    // → Python oracle drops via ValueError. Reject those so ocsf-bulk matches.
    let normalized = if let Some(stripped) = value.strip_suffix('Z') {
        format!("{stripped}+00:00")
    } else {
        value.to_string()
    };
    let parsed = DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| {
            // Some AutoSi forms omit offset; treat as UTC.
            DateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S%.f%:z")
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        })?;
    let year = parsed.year();
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some(truncate_to_microseconds(parsed))
}

fn truncate_to_microseconds(ts: DateTime<Utc>) -> DateTime<Utc> {
    // `fmt_time` / CSV already drops sub-microsecond; mirror for safety.
    let nanos = ts.nanosecond();
    ts.with_nanosecond((nanos / 1000) * 1000).unwrap_or(ts)
}

/// Grill Q3 #1: `int(dt.timestamp() * 1000)` via float math on microsecond time.
fn datetime_to_unix_ms(dt: DateTime<Utc>) -> i64 {
    let us = dt.timestamp_micros();
    // trunc((us as f64 / 1e6) * 1000.0) — toward zero, like Python int().
    ((us as f64 / 1e6) * 1000.0).trunc() as i64
}

/// Grill Q3 #7: Python `str.strip()` / `str.isspace`.
pub fn py_strip(s: &str) -> String {
    py_strip_ref(s).to_string()
}

fn py_strip_ref(s: &str) -> &str {
    s.trim_matches(is_python_space)
}

fn is_python_space(c: char) -> bool {
    // CPython `Py_UNICODE_ISSPACE` for the BMP code points that appear in MFT
    // cells: ASCII whitespace, C0 separators `\x1c`–`\x1f`, NEL (U+0085), and
    // NBSP (U+00A0).
    matches!(
        c,
        '\t'
            | '\n'
            | '\u{0b}'
            | '\u{0c}'
            | '\r'
            | ' '
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{1f}'
            | '\u{85}'
            | '\u{a0}'
    )
}

// --- Direct ocsf-bulk emitter (no per-document IndexMap) ---

/// Append ocsf-bulk lines for one FlatRow into `out` (each line ends with `\n`).
///
/// Fast path: writes OCSF fields straight into reused buffers (no per-document
/// `IndexMap`), with byte-scan JSON string escaping. Output is byte-identical
/// to the Map-based [`documents_for_flat_row`] + [`format_stream_line`] path.
pub fn append_stream_lines_for_flat_row(
    row: &FlatRow,
    opts: &BulkStreamOptions,
    scratch: &mut BulkLineScratch,
    out: &mut String,
) {
    scratch.reference_number.clear();
    let _ = write!(
        &mut scratch.reference_number,
        "{}-{}",
        row.entry_id, row.sequence
    );

    scratch.full_path.clear();
    if !opts.drive_letter.is_empty() && !row.full_path.is_empty() {
        scratch.full_path.push_str(&opts.drive_letter);
        scratch.full_path.push_str(&row.full_path);
    } else {
        scratch.full_path.push_str(&row.full_path);
    }

    let stream_name = py_strip_ref(&row.stream_name);
    let is_ads = row.is_ads;
    let is_dir = (!is_ads) && row.is_a_directory;
    let file_size = row.file_size as i64;

    fill_file_name(&mut scratch.file_name, &scratch.full_path);

    let created_time = parse_optional_ts_ms(row.standard_info_created.as_str())
        .or_else(|| parse_optional_ts_ms(row.file_name_created.as_str()));
    let modified_time = parse_optional_ts_ms(row.standard_info_last_modified.as_str())
        .or_else(|| parse_optional_ts_ms(row.file_name_last_modified.as_str()));
    let accessed_time = parse_optional_ts_ms(row.standard_info_last_access.as_str())
        .or_else(|| parse_optional_ts_ms(row.file_name_last_access.as_str()));

    let device_name = if opts.system_name.is_empty() {
        "unknown"
    } else {
        opts.system_name.as_str()
    };

    if is_ads {
        fill_parent_path_from_ads(&mut scratch.parent_path, &scratch.full_path, stream_name);
        let Some((ts, field)) = ads_single_timestamp(row) else {
            return;
        };
        let activity_id = field_to_activity_id(field);
        let time_ms = datetime_to_unix_ms(ts);
        let zone_id = py_strip_ref(&row.zone_id);
        let host_url = py_strip_ref(&row.host_url);
        let referrer_url = py_strip_ref(&row.referrer_url);
        let event_types = [field];
        scratch.unmapped.clear();
        push_ads_unmapped(
            &mut scratch.unmapped,
            &scratch.reference_number,
            row.is_deleted,
            stream_name,
            row.stream_resident,
            &scratch.parent_path,
            zone_id,
            host_url,
            referrer_url,
            &event_types,
        );
        finish_ocsf_line(
            out,
            scratch,
            opts,
            time_ms,
            activity_id,
            is_dir,
            file_size,
            created_time,
            modified_time,
            accessed_time,
            device_name,
            true,
            stream_name,
        );
        return;
    }

    let ads_names = if row.has_alternate_data_streams {
        parse_ads_names(&row.ads_names)
    } else {
        Vec::new()
    };
    let parsed = parse_timestamps(row);
    for (ts, fields) in parsed {
        let activity_id = field_to_activity_id(fields[0]);
        let time_ms = datetime_to_unix_ms(ts);
        scratch.unmapped.clear();
        push_parent_unmapped(
            &mut scratch.unmapped,
            &scratch.reference_number,
            row.is_deleted,
            row.has_alternate_data_streams,
            &ads_names,
            &fields,
        );
        finish_ocsf_line(
            out,
            scratch,
            opts,
            time_ms,
            activity_id,
            is_dir,
            file_size,
            created_time,
            modified_time,
            accessed_time,
            device_name,
            false,
            "",
        );
    }
}

fn fill_file_name(file_name: &mut String, full_path: &str) {
    file_name.clear();
    if full_path.is_empty() {
        file_name.push_str("Unknown");
        return;
    }
    let after_bs = full_path.rsplit('\\').next().unwrap_or(full_path);
    if after_bs.contains('/') {
        file_name.push_str(after_bs.rsplit('/').next().unwrap_or(after_bs));
    } else {
        file_name.push_str(after_bs);
    }
}

fn fill_parent_path_from_ads(parent: &mut String, full_path: &str, stream_name: &str) {
    parent.clear();
    if stream_name.is_empty() {
        parent.push_str(full_path);
        return;
    }
    let suffix = format!(":{stream_name}");
    if full_path.ends_with(&suffix) {
        parent.push_str(&full_path[..full_path.len() - suffix.len()]);
        return;
    }
    let lower = full_path.to_ascii_lowercase();
    let lower_suffix = suffix.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_suffix(&lower_suffix) {
        parent.push_str(&full_path[..stripped.len()]);
        return;
    }
    parent.push_str(full_path);
}

fn finish_ocsf_line(
    out: &mut String,
    scratch: &mut BulkLineScratch,
    opts: &BulkStreamOptions,
    time_ms: i64,
    activity_id: i64,
    is_dir: bool,
    file_size: i64,
    created_time: Option<i64>,
    modified_time: Option<i64>,
    accessed_time: Option<i64>,
    device_name: &str,
    is_ads: bool,
    stream_name: &str,
) {
    let type_uid = OCSF_CLASS_UID_FILE_ACTIVITY * 100 + activity_id;
    let at_ts = if time_ms != 0 {
        format_es_at_timestamp(time_ms)
    } else {
        format_rfc3339_autosi_z(Utc::now())
    };

    // Split scratch fields so body/doc_id can be mutated while reading path pieces.
    let BulkLineScratch {
        body,
        full_path,
        reference_number,
        doc_id,
        file_name,
        unmapped,
        ..
    } = scratch;

    body.clear();
    body.push('{');
    // Exact `_make_event` + enrich key order (Grill Q2). Fixed keys are ASCII-safe.
    body.push_str("\"class_uid\":");
    push_i64(body, OCSF_CLASS_UID_FILE_ACTIVITY);
    body.push_str(",\"type_uid\":");
    push_i64(body, type_uid);
    body.push_str(",\"activity_id\":");
    push_i64(body, activity_id);
    body.push_str(",\"category_uid\":");
    push_i64(body, OCSF_CATEGORY_UID_SYSTEM_ACTIVITY);
    body.push_str(",\"severity_id\":");
    push_i64(body, OCSF_SEVERITY_ID_INFORMATIONAL);
    body.push_str(",\"time\":");
    push_i64(body, time_ms);

    body.push_str(",\"file\":{");
    body.push_str("\"name\":");
    push_json_string(body, file_name);
    body.push_str(",\"path\":");
    push_json_string(body, full_path);
    body.push_str(",\"type_id\":");
    push_i64(body, if is_dir { 2 } else { 1 });
    body.push_str(",\"size\":");
    push_i64(body, file_size);
    if let Some(ms) = created_time {
        body.push_str(",\"created_time\":");
        push_i64(body, ms);
    }
    if let Some(ms) = modified_time {
        body.push_str(",\"modified_time\":");
        push_i64(body, ms);
    }
    if let Some(ms) = accessed_time {
        body.push_str(",\"accessed_time\":");
        push_i64(body, ms);
    }
    body.push('}');

    body.push_str(",\"device\":{\"name\":");
    push_json_string(body, device_name);
    body.push_str(",\"type_id\":0}");

    body.push_str(",\"unmapped\":");
    body.push_str(unmapped);

    body.push_str(",\"metadata\":{\"version\":\"1.7.0\",\"product\":{\"name\":\"FindEvil MFT Parser\",\"version\":\"1.0\"},\"profiles\":[\"host\"]}");

    body.push_str(",\"type\":\"mft\",\"case_name\":");
    push_json_string(body, &opts.case_name);
    body.push_str(",\"system_name\":");
    push_json_string(body, &opts.system_name);
    body.push_str(",\"reference_number\":");
    push_json_string(body, reference_number);
    body.push_str(",\"@timestamp\":");
    push_json_string(body, &at_ts);
    body.push('}');

    doc_id.clear();
    doc_id.push_str(&opts.case_name);
    doc_id.push('|');
    doc_id.push_str(&opts.system_name);
    doc_id.push('|');
    doc_id.push_str(reference_number);
    doc_id.push('|');
    let _ = write!(doc_id, "{time_ms}|{activity_id}|");
    doc_id.push(if is_ads { '1' } else { '0' });
    doc_id.push('|');
    doc_id.push_str(stream_name);

    // `"id"\t{body without closing brace},"search_blob":"<body truncated>"}`
    push_json_string(out, doc_id);
    out.push('\t');
    debug_assert!(body.ends_with('}'));
    out.push_str(&body[..body.len() - 1]);
    out.push_str(",\"search_blob\":");
    push_search_blob_string(out, body, opts.search_blob_max_bytes);
    out.push('}');
    out.push('\n');
}

fn push_ads_unmapped(
    body: &mut String,
    reference_number: &str,
    is_deleted: bool,
    stream_name: &str,
    stream_resident: bool,
    parent_path: &str,
    zone_id: &str,
    host_url: &str,
    referrer_url: &str,
    event_types: &[&str],
) {
    body.push('{');
    body.push_str("\"reference_number\":");
    push_json_string(body, reference_number);
    body.push_str(",\"IsDeleted\":");
    push_json_string(body, if is_deleted { "true" } else { "false" });
    body.push_str(",\"is_ads\":true,\"stream_name\":");
    push_json_string(body, stream_name);
    body.push_str(",\"stream_resident\":");
    body.push_str(if stream_resident { "true" } else { "false" });
    body.push_str(",\"parent_path\":");
    push_json_string(body, parent_path);
    if !zone_id.is_empty() {
        body.push_str(",\"zone_id\":");
        push_json_string(body, zone_id);
    }
    if !host_url.is_empty() {
        body.push_str(",\"host_url\":");
        push_json_string(body, host_url);
    }
    if !referrer_url.is_empty() {
        body.push_str(",\"referrer_url\":");
        push_json_string(body, referrer_url);
    }
    body.push_str(",\"event_types\":");
    push_string_array(body, event_types.iter().copied());
    body.push('}');
}

fn push_parent_unmapped(
    body: &mut String,
    reference_number: &str,
    is_deleted: bool,
    has_ads: bool,
    ads_names: &[String],
    event_types: &[&str],
) {
    body.push('{');
    body.push_str("\"reference_number\":");
    push_json_string(body, reference_number);
    body.push_str(",\"IsDeleted\":");
    push_json_string(body, if is_deleted { "true" } else { "false" });
    if has_ads {
        body.push_str(",\"has_ads\":true");
        if !ads_names.is_empty() {
            body.push_str(",\"ads_names\":");
            push_string_array(body, ads_names.iter().map(String::as_str));
        }
    } else {
        body.push_str(",\"has_ads\":false");
    }
    body.push_str(",\"event_types\":");
    push_string_array(body, event_types.iter().copied());
    body.push('}');
}

fn push_string_array<'a, I>(out: &mut String, items: I)
where
    I: IntoIterator<Item = &'a str>,
{
    out.push('[');
    let mut first = true;
    for item in items {
        if !first {
            out.push(',');
        }
        first = false;
        push_json_string(out, item);
    }
    out.push(']');
}

fn push_i64(out: &mut String, n: i64) {
    let _ = write!(out, "{n}");
}

fn push_search_blob_string(out: &mut String, body: &str, max_bytes: usize) {
    let raw = body.as_bytes();
    if raw.len() <= max_bytes {
        push_json_string(out, body);
        return;
    }
    let truncated = match std::str::from_utf8(&raw[..max_bytes]) {
        Ok(s) => s,
        Err(err) => {
            // valid_up_to is a char boundary into the truncated slice (== body).
            &body[..err.valid_up_to()]
        }
    };
    push_json_string(out, truncated);
}

// --- JSON writers matching `json.dumps(..., ensure_ascii=False, separators=(",",":"))` ---

fn push_json_object(out: &mut String, obj: &Map<String, Value>) {
    out.push('{');
    let mut first = true;
    for (key, value) in obj {
        if !first {
            out.push(',');
        }
        first = false;
        push_json_string(out, key);
        out.push(':');
        push_json_value(out, value);
    }
    out.push('}');
}

fn push_json_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            // serde_json numbers are already canonical; ints stay ints.
            let _ = write!(out, "{n}");
        }
        Value::String(s) => push_json_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => push_json_object(out, map),
    }
}

/// Escape like Python `json.dumps(..., ensure_ascii=False)` (UTF-8 kept raw;
/// short escapes for the usual controls; `\u00XX` lowercase for other controls).
///
/// Fast path (#435): copy runs of bytes that need no escaping; only special /
/// control bytes take the slow branch. Breaks only on ASCII bytes, so UTF-8
/// sequences stay intact and indices remain char boundaries.
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let mut j = i;
        while j < bytes.len() {
            let b = bytes[j];
            if b < 0x20 || b == b'"' || b == b'\\' {
                break;
            }
            j += 1;
        }
        if j > i {
            // i/j are on ASCII boundaries inside a valid UTF-8 `str`.
            out.push_str(&s[i..j]);
        }
        if j >= bytes.len() {
            break;
        }
        match bytes[j] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b => {
                let _ = write!(out, "\\u{:04x}", b as u32);
            }
        }
        i = j + 1;
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csv_rows::{flat_rows_for_record, FlatRow};
    use crate::{filetime, FileRec, StreamInfo, StdInfo};
    use proptest::prelude::*;

    fn base_row() -> FlatRow {
        FlatRow {
            signature: "FILE".into(),
            entry_id: 100,
            sequence: 1,
            base_entry_id: 0,
            base_entry_sequence: 0,
            hard_link_count: 1,
            flags: "ALLOCATED".into(),
            used_entry_size: 512,
            total_entry_size: 1024,
            file_size: 10,
            is_a_directory: false,
            is_deleted: false,
            has_alternate_data_streams: false,
            ads_names: String::new(),
            is_ads: false,
            stream_name: String::new(),
            stream_resident: false,
            zone_id: String::new(),
            host_url: String::new(),
            referrer_url: String::new(),
            standard_info_flags: "FILE_ATTRIBUTE_ARCHIVE".into(),
            standard_info_last_modified: "2024-01-02T10:00:00Z".into(),
            standard_info_last_access: "2024-01-02T10:00:00Z".into(),
            standard_info_created: "2024-01-02T10:00:00Z".into(),
            file_name_flags: String::new(),
            file_name_last_modified: "2024-01-02T10:00:00Z".into(),
            file_name_last_access: "2024-01-02T10:00:00Z".into(),
            file_name_created: "2024-01-02T10:00:00Z".into(),
            full_path: "Users/alice/a.txt".into(),
        }
    }

    fn opts() -> BulkStreamOptions {
        BulkStreamOptions {
            case_name: "contoso".into(),
            system_name: "WS-01".into(),
            drive_letter: String::new(),
            search_blob_max_bytes: DEFAULT_SEARCH_BLOB_MAX_BYTES,
        }
    }

    #[test]
    fn py_strip_removes_c0_separators() {
        assert_eq!(py_strip("\x1cfoo\x1f"), "foo");
        assert_eq!(py_strip("  bar\t"), "bar");
        assert_eq!(py_strip(""), "");
        // NEL + NBSP (Python str.isspace in 0x00–0xFF).
        assert_eq!(py_strip("\u{85}baz\u{a0}"), "baz");
    }

    #[test]
    fn rejects_timestamps_outside_python_year_range() {
        // FILETIME 0xFFFFFFFFFFFFFFFF formats (via fmt_time / chrono) as a
        // far-future year that Python datetime.fromisoformat rejects.
        let far = "+60056-05-28T05:36:10.955161Z";
        assert!(parse_iso_timestamp(far).is_none());
        assert!(parse_iso_timestamp("10000-01-01T00:00:00Z").is_none());
        assert!(parse_iso_timestamp("0000-01-01T00:00:00Z").is_none());
        // Boundary years Python accepts.
        assert!(parse_iso_timestamp("0001-01-01T00:00:00Z").is_some());
        assert!(parse_iso_timestamp("9999-12-31T23:59:59Z").is_some());

        // FlatRow carrying the far-future SI string must emit zero events
        // (same as Python dropping the ValueError row timestamps).
        let mut row = base_row();
        row.standard_info_last_modified = far.into();
        row.standard_info_last_access = far.into();
        row.standard_info_created = far.into();
        row.file_name_last_modified = far.into();
        row.file_name_last_access = far.into();
        row.file_name_created = far.into();
        assert!(documents_for_flat_row(&row, &opts()).is_empty());

        // ADS preference path also rejects the same string.
        let mut ads = row;
        ads.is_ads = true;
        ads.stream_name = "Zone.Identifier".into();
        ads.stream_resident = true;
        assert!(documents_for_flat_row(&ads, &opts()).is_empty());
    }

    #[test]
    fn float_ms_edge_matches_python_truncation() {
        // 1978-08-31T21:42:17.923Z → Python int(ts*1000) = …922
        let ts = parse_iso_timestamp("1978-08-31T21:42:17.923Z").unwrap();
        assert_eq!(datetime_to_unix_ms(ts), 273_447_737_922);
    }

    #[test]
    fn pre_1970_truncates_toward_zero() {
        let ts = parse_iso_timestamp("1969-12-31T23:59:59.500Z").unwrap();
        let ms = datetime_to_unix_ms(ts);
        assert!(ms < 0);
        // Toward zero from -0.5s * 1000 = -500.
        assert_eq!(ms, -500);
    }

    #[test]
    fn at_timestamp_omits_zero_fraction() {
        assert_eq!(
            format_es_at_timestamp(1_000),
            "1970-01-01T00:00:01+00:00"
        );
        assert_eq!(
            format_es_at_timestamp(1_234),
            "1970-01-01T00:00:01.234000+00:00"
        );
    }

    #[test]
    fn ads_names_resplit_on_semicolon() {
        assert_eq!(
            parse_ads_names("Zone.Identifier;evil;name"),
            vec!["Zone.Identifier", "evil", "name"]
        );
        // A name that itself contained `;` was already joined — re-split breaks it.
        assert_eq!(
            parse_ads_names("a;b;c"),
            vec!["a", "b", "c"]
        );
        assert_eq!(parse_ads_names("  ; ;x; "), vec!["x"]);
    }

    #[test]
    fn file_name_from_empty_path_is_unknown() {
        let mut row = base_row();
        row.full_path.clear();
        let file = build_file_obj(&row, "", false, 0);
        assert_eq!(file.get("name").and_then(|v| v.as_str()), Some("Unknown"));
    }

    #[test]
    fn file_name_keeps_empty_basename_after_split() {
        // Python: path "Users/alice/" → basename "" (not remapped to Unknown).
        let row = base_row();
        let file = build_file_obj(&row, "Users/alice/", false, 1);
        assert_eq!(file.get("name").and_then(|v| v.as_str()), Some(""));
    }

    #[test]
    fn file_name_splits_backslash_then_slash() {
        let row = base_row();
        let file = build_file_obj(&row, r"C:\Users/alice/a.txt", false, 1);
        assert_eq!(file.get("name").and_then(|v| v.as_str()), Some("a.txt"));
    }

    #[test]
    fn is_deleted_is_string_and_has_ads_false_written() {
        let docs = documents_for_flat_row(&base_row(), &opts());
        assert!(!docs.is_empty());
        let source = &docs[0].1;
        let unmapped = source.get("unmapped").unwrap().as_object().unwrap();
        assert_eq!(
            unmapped.get("IsDeleted").and_then(|v| v.as_str()),
            Some("false")
        );
        assert_eq!(unmapped.get("has_ads"), Some(&Value::Bool(false)));
    }

    #[test]
    fn equal_si_fn_timestamps_group_into_one_event() {
        let docs = documents_for_flat_row(&base_row(), &opts());
        assert_eq!(docs.len(), 1);
        let unmapped = docs[0].1.get("unmapped").unwrap().as_object().unwrap();
        let types = unmapped.get("event_types").unwrap().as_array().unwrap();
        assert_eq!(types.len(), 6);
        assert_eq!(types[0].as_str(), Some("StandardInfoLastModified"));
        assert_eq!(
            docs[0].1.get("activity_id").and_then(|v| v.as_i64()),
            Some(3)
        );
    }

    #[test]
    fn document_id_format() {
        let docs = documents_for_flat_row(&base_row(), &opts());
        let id = &docs[0].0;
        assert!(id.starts_with("contoso|WS-01|100-1|"));
        assert!(id.contains("|3|0|"));
    }

    #[test]
    fn key_order_matches_make_event_then_enrichment() {
        let docs = documents_for_flat_row(&base_row(), &opts());
        let keys: Vec<&str> = docs[0].1.keys().map(|s| s.as_str()).collect();
        assert_eq!(
            &keys[..10],
            [
                "class_uid",
                "type_uid",
                "activity_id",
                "category_uid",
                "severity_id",
                "time",
                "file",
                "device",
                "unmapped",
                "metadata",
            ]
        );
        assert_eq!(
            &keys[10..],
            [
                "type",
                "case_name",
                "system_name",
                "reference_number",
                "@timestamp",
                "search_blob",
            ]
        );
    }

    #[test]
    fn search_blob_cuts_on_character_boundary() {
        let mut row = base_row();
        // Oversized path with a multi-byte character near the cut.
        row.full_path = format!("Users/alice/{}", "é".repeat(6000));
        let opts = BulkStreamOptions {
            search_blob_max_bytes: 64,
            ..opts()
        };
        let docs = documents_for_flat_row(&row, &opts);
        let blob = docs[0]
            .1
            .get("search_blob")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(blob.len() <= 64);
        // Must be valid UTF-8 with no replacement char from a torn sequence.
        assert!(!blob.contains('\u{FFFD}'));
        assert!(std::str::from_utf8(blob.as_bytes()).is_ok());
    }

    #[test]
    fn stream_line_splits_on_first_tab() {
        let docs = documents_for_flat_row(&base_row(), &opts());
        let line = format_stream_line(&docs[0].0, &docs[0].1);
        let (id_json, source_json) = line.split_once('\t').expect("tab separator");
        let id: String = serde_json::from_str(id_json).unwrap();
        assert_eq!(id, docs[0].0);
        let parsed: Value = serde_json::from_str(source_json).unwrap();
        assert!(parsed.get("search_blob").is_some());
        assert_eq!(
            parsed.get("case_name").and_then(|v| v.as_str()),
            Some("contoso")
        );
    }

    #[test]
    fn ads_row_emits_single_event_with_motw() {
        let rec = FileRec {
            entry: 100,
            sequence: 1,
            flags: 0x0001,
            in_use: true,
            is_directory: false,
            base_entry: 0,
            base_sequence: 0,
            hard_link_count: 1,
            used_entry_size: 512,
            total_entry_size: 1024,
            fixup_ok: true,
            signature: "FILE".into(),
            names: vec![],
            standard: Some(StdInfo {
                created: filetime(132_537_600_000_000_000),
                modified: filetime(132_537_600_000_000_000),
                changed: filetime(132_537_600_000_000_000),
                accessed: filetime(132_537_600_000_000_000),
                file_flags: 0x20,
            }),
            size: 0,
            data_resident: true,
            attribute_list: vec![],
            attribute_list_nonresident: false,
            streams: vec![StreamInfo {
                name: "Zone.Identifier".into(),
                size: 64,
                resident: true,
                data: Some(
                    b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://files.contoso.com/drop.zip\r\nReferrerUrl=https://mail.contoso.com/\r\n"
                        .to_vec(),
                ),
            }],
            resident_data: vec![],
            filename: "drop.zip".into(),
            parent: 5,
            path: r"Users\alice\Downloads\drop.zip".into(),
        };
        let flat = flat_rows_for_record(&rec);
        assert_eq!(flat.len(), 2);
        let ads_docs = documents_for_flat_row(&flat[1], &opts());
        assert_eq!(ads_docs.len(), 1);
        let unmapped = ads_docs[0].1.get("unmapped").unwrap().as_object().unwrap();
        assert_eq!(unmapped.get("is_ads"), Some(&Value::Bool(true)));
        assert_eq!(
            unmapped.get("zone_id").and_then(|v| v.as_str()),
            Some("3")
        );
        assert_eq!(
            unmapped.get("host_url").and_then(|v| v.as_str()),
            Some("https://files.contoso.com/drop.zip")
        );
        let id = &ads_docs[0].0;
        assert!(id.ends_with("|1|Zone.Identifier") || id.contains("|1|Zone.Identifier"));
    }

    #[test]
    fn json_string_keeps_non_ascii() {
        let mut s = String::new();
        push_json_string(&mut s, "café");
        assert_eq!(s, "\"café\"");
    }

    #[test]
    fn json_string_byte_scan_matches_escapes() {
        let mut s = String::new();
        push_json_string(&mut s, "a\"b\\c\n\t\u{01}x");
        assert_eq!(s, "\"a\\\"b\\\\c\\n\\t\\u0001x\"");

        // Controls: NUL, BS, FF, CR — short escapes / \u00XX like Python.
        s.clear();
        push_json_string(&mut s, "\0\u{08}\u{0c}\r");
        assert_eq!(s, "\"\\u0000\\b\\f\\r\"");

        // U+2028 / U+2029 stay raw UTF-8 under ensure_ascii=False.
        s.clear();
        push_json_string(&mut s, "\u{2028}\u{2029}");
        assert_eq!(s, "\"\u{2028}\u{2029}\"");

        // Unicode file path (non-ASCII kept raw).
        s.clear();
        push_json_string(&mut s, r"Users\alice\ドキュメント\café.txt");
        assert_eq!(s, "\"Users\\\\alice\\\\ドキュメント\\\\café.txt\"");
    }

    fn oracle_lines_for_row(row: &FlatRow, opts: &BulkStreamOptions) -> String {
        let mut expected = String::new();
        for (id, source) in documents_for_flat_row(row, opts) {
            expected.push_str(&format_stream_line(&id, &source));
            expected.push('\n');
        }
        expected
    }

    #[test]
    fn direct_writer_matches_map_oracle() {
        // Fast path must stay byte-identical to Map + format_stream_line.
        let cases = [
            base_row(),
            {
                let mut row = base_row();
                row.full_path = "Users\\alice\\path with \"quotes\".txt".into();
                row.standard_info_last_modified = "2024-01-02T11:00:00Z".into();
                row.standard_info_last_access = "2024-01-02T12:00:00Z".into();
                row.standard_info_created = "2024-01-02T09:00:00Z".into();
                row.file_name_last_modified = "2024-01-02T11:00:00Z".into();
                row.file_name_last_access = "2024-01-02T12:00:00Z".into();
                row.file_name_created = "2024-01-02T09:00:00Z".into();
                row
            },
            {
                let mut row = base_row();
                row.has_alternate_data_streams = true;
                row.ads_names = "Zone.Identifier;evil".into();
                row
            },
            {
                let mut row = base_row();
                row.is_ads = true;
                row.stream_name = "Zone.Identifier".into();
                row.stream_resident = true;
                row.zone_id = "3".into();
                row.host_url = "https://files.contoso.com/drop.zip".into();
                row.referrer_url = "https://mail.contoso.com/".into();
                row.full_path = r"Users\alice\Downloads\drop.zip:Zone.Identifier".into();
                row
            },
            {
                // Unicode path + controls (NUL/BS/FF/CR/U+2028/U+2029) must escape
                // identically on the direct path.
                let mut row = base_row();
                row.full_path =
                    "Users\\alice\\ドキュメント\\café\0\u{08}\u{0c}\r\u{2028}\u{2029}.txt".into();
                row
            },
        ];
        let opts = opts();
        for row in cases {
            let expected = oracle_lines_for_row(&row, &opts);
            let mut got = String::new();
            let mut scratch = BulkLineScratch::new();
            append_stream_lines_for_flat_row(&row, &opts, &mut scratch, &mut got);
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn scratch_reuse_across_rows_matches_oracle() {
        // One BulkLineScratch across long→short and multi-timestamp→single
        // must not leak prior field bytes into later lines.
        let long_multi = {
            let mut row = base_row();
            row.full_path = format!(
                r"Users\alice\long\{}",
                "ドキュメント_path_segment_".repeat(40)
            );
            row.standard_info_last_modified = "2024-01-02T11:00:00Z".into();
            row.standard_info_last_access = "2024-01-02T12:00:00Z".into();
            row.standard_info_created = "2024-01-02T09:00:00Z".into();
            row.file_name_last_modified = "2024-01-02T11:00:00Z".into();
            row.file_name_last_access = "2024-01-02T12:00:00Z".into();
            row.file_name_created = "2024-01-02T09:00:00Z".into();
            row.host_url = "https://files.contoso.com/very/long/path/drop.zip".into();
            row.referrer_url = "https://mail.contoso.com/inbox/message".into();
            row
        };
        let short_single = {
            let mut row = base_row();
            row.entry_id = 7;
            row.sequence = 2;
            row.full_path = "a.txt".into();
            // All six timestamps equal → one event.
            row
        };
        let ads_short = {
            let mut row = base_row();
            row.entry_id = 8;
            row.is_ads = true;
            row.stream_name = "Zone.Identifier".into();
            row.stream_resident = true;
            row.zone_id = "3".into();
            row.full_path = "b.txt:Zone.Identifier".into();
            row
        };
        let opts = opts();
        let mut scratch = BulkLineScratch::new();
        for row in [long_multi, short_single, ads_short] {
            let expected = oracle_lines_for_row(&row, &opts);
            let mut got = String::new();
            append_stream_lines_for_flat_row(&row, &opts, &mut scratch, &mut got);
            assert_eq!(got, expected);
            assert!(!got.is_empty());
        }
    }

    #[test]
    fn direct_writer_search_blob_cuts_on_character_boundary() {
        let mut row = base_row();
        // Oversized path with a multi-byte character near the cut.
        row.full_path = format!("Users/alice/{}", "é".repeat(6000));
        let opts = BulkStreamOptions {
            search_blob_max_bytes: 64,
            ..opts()
        };
        let mut got = String::new();
        let mut scratch = BulkLineScratch::new();
        append_stream_lines_for_flat_row(&row, &opts, &mut scratch, &mut got);
        let expected = oracle_lines_for_row(&row, &opts);
        assert_eq!(got, expected);

        let line = got.lines().next().expect("line");
        let source_json = line.split_once('\t').expect("tab").1;
        let parsed: Value = serde_json::from_str(source_json).unwrap();
        let blob = parsed
            .get("search_blob")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(blob.len() <= 64);
        assert!(!blob.contains('\u{FFFD}'));
        assert!(std::str::from_utf8(blob.as_bytes()).is_ok());
    }

    #[test]
    fn zero_created_time_falls_through_to_fn() {
        let mut row = base_row();
        // Epoch 0 as SI created — Python truthiness skips it.
        row.standard_info_created = "1970-01-01T00:00:00Z".into();
        row.file_name_created = "2024-06-01T00:00:00Z".into();
        let file = build_file_obj(&row, &row.full_path, false, 1);
        let created = file.get("created_time").and_then(|v| v.as_i64()).unwrap();
        assert_eq!(created, datetime_to_unix_ms(
            parse_iso_timestamp("2024-06-01T00:00:00Z").unwrap()
        ));
    }

    proptest::proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn stream_lines_always_split_into_id_and_json(
            entry in 1u64..10_000,
            seq in 1u16..50,
            deleted in any::<bool>(),
            path in "[A-Za-z0-9_/\\\\.]{0,80}",
        ) {
            let mut row = base_row();
            row.entry_id = entry;
            row.sequence = seq;
            row.is_deleted = deleted;
            row.full_path = path;
            let lines = lines_for_flat_row(&row, &opts());
            for line in lines {
                let (id_json, source_json) = line.split_once('\t').expect("tab");
                let id: String = serde_json::from_str(id_json).expect("id json");
                assert!(!id.is_empty());
                let parsed: Value = serde_json::from_str(source_json).expect("source json");
                assert!(parsed.is_object());
                assert!(parsed.get("search_blob").is_some());
            }
        }
    }

    #[test]
    fn ads_control_char_stream_name_escapes_id_and_source() {
        let mut row = base_row();
        row.is_ads = true;
        row.stream_name = "\u{0005}SummaryInformation".into();
        row.full_path = format!("{}:{}", row.full_path, row.stream_name);
        let lines = lines_for_flat_row(&row, &opts());
        assert_eq!(lines.len(), 1);
        let (id_json, source_json) = lines[0].split_once('\t').expect("tab");
        assert!(!id_json.bytes().any(|b| b < 0x20));
        assert!(!source_json.bytes().any(|b| b < 0x20));
        let id: String = serde_json::from_str(id_json).expect("id json");
        assert!(id.ends_with("|\u{0005}SummaryInformation"));
        let parsed: Value = serde_json::from_str(source_json).expect("source json");
        assert_eq!(
            parsed["unmapped"]["stream_name"].as_str(),
            Some("\u{0005}SummaryInformation")
        );
    }
}
