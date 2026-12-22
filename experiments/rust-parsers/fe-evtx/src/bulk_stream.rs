//! Elasticsearch bulk-source stream for EVTX (``_id`` tab ``_source`` per line).

use crate::json_util::{
    dumps_python_default, push_json_object_fe, push_json_string_fe, push_json_value_fe,
};
use crate::ocsf::{compute_evtx_document_id_map, evtx_to_ocsf};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use serde_json::{Map, Value};
use std::io::{self, Write};

pub const DEFAULT_SEARCH_BLOB_MAX_BYTES: usize = 8192;

/// Per-stream options mirroring ``EVTXParser`` ingest + parity harness.
#[derive(Clone, Debug)]
pub struct BulkStreamOptions {
    pub case_name: String,
    pub system_name: String,
    pub search_blob_max_bytes: usize,
    /// Fixed ingest instant for ``@timestamp`` / ``metadata.ingest_time`` (parity).
    pub parity_ingest_time: Option<DateTime<Utc>>,
}

impl Default for BulkStreamOptions {
    fn default() -> Self {
        Self {
            case_name: String::new(),
            system_name: String::new(),
            search_blob_max_bytes: DEFAULT_SEARCH_BLOB_MAX_BYTES,
            parity_ingest_time: ingest_now_from_env(),
        }
    }
}

pub fn ingest_now_from_env() -> Option<DateTime<Utc>> {
    let raw = std::env::var("FE_EVTX_PARITY_INGEST_TIME")
        .ok()
        .filter(|s| !s.trim().is_empty())?;
    parse_ingest_iso(&raw)
}

pub fn parse_ingest_iso(raw: &str) -> Option<DateTime<Utc>> {
    let normalized = raw.trim().replace('Z', "+00:00");
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| {
            DateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S%z")
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        })
}

fn wall_clock_ingest() -> DateTime<Utc> {
    Utc::now()
}

pub fn effective_ingest_now(opts: &BulkStreamOptions) -> DateTime<Utc> {
    opts.parity_ingest_time.unwrap_or_else(wall_clock_ingest)
}

fn effective_ingest(opts: &BulkStreamOptions) -> DateTime<Utc> {
    effective_ingest_now(opts)
}

/// Match Python ``datetime.isoformat()`` for aware UTC datetimes (+00:00; fractional only when non-zero).
fn python_utc_isoformat(dt: DateTime<Utc>) -> String {
    if dt.timestamp_subsec_micros() == 0 {
        dt.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        dt.to_rfc3339_opts(SecondsFormat::Micros, false)
    }
}

/// Mirror ``evtx.py::_sanitize_ocsf_for_index``.
pub fn sanitize_ocsf_for_index(doc: &mut Map<String, Value>) {
    let unmapped = doc.get_mut("unmapped").and_then(|v| v.as_object_mut());
    if let Some(unmapped) = unmapped {
        unmapped.remove("raw_evtx_event");
        let event_data = unmapped.get("evtx_event_data").cloned();
        let has_top_level = doc.contains_key("event_data");
        if let Some(Value::Object(ed)) = event_data {
            if !ed.is_empty() && !has_top_level {
                let flat = flatten_event_data_leaves(&ed, "");
                if !flat.is_empty() {
                    doc.insert("event_data".to_string(), Value::Object(flat));
                }
            }
        }
    }
}

fn flatten_event_data_leaves(event_data: &Map<String, Value>, prefix: &str) -> Map<String, Value> {
    let mut flat = Map::new();
    for (key, value) in event_data {
        if value.is_null() {
            continue;
        }
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            Value::Object(nested) => {
                flat.extend(flatten_event_data_leaves(nested, &path));
            }
            Value::Array(_) => {
                flat.insert(path, Value::String(dumps_python_default(value)));
            }
            other => {
                flat.insert(path, other.clone());
            }
        }
    }
    flat
}

/// Mirror ``evtx.py::_apply_index_timestamps``.
pub fn apply_index_timestamps(doc: &mut Map<String, Value>, ingest: DateTime<Utc>) {
    let meta = doc
        .entry("metadata")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(meta) = meta {
        meta.insert(
            "ingest_time".to_string(),
            Value::String(python_utc_isoformat(ingest)),
        );
    }

    let ingest_iso = python_utc_isoformat(ingest);
    if let Some(time_ms) = doc.get("time").and_then(|v| v.as_i64()) {
        if let Some(dt) = Utc.timestamp_millis_opt(time_ms).single() {
            doc.insert(
                "@timestamp".to_string(),
                Value::String(python_utc_isoformat(dt)),
            );
            return;
        }
        doc.entry("unmapped")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(unmapped) = doc.get_mut("unmapped").unwrap() {
            unmapped.insert("time_status".to_string(), Value::String("invalid".into()));
        }
    } else {
        doc.insert("@timestamp".to_string(), Value::String(ingest_iso));
        let unmapped = doc
            .entry("unmapped")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(unmapped) = unmapped {
            let status = unmapped
                .get("time_status")
                .and_then(|v| v.as_str())
                .unwrap_or("ok");
            if status == "ok" || status.is_empty() {
                unmapped.insert("time_status".to_string(), Value::String("missing".into()));
            }
        }
    }
}

/// Mirror ``search_blob.build_search_blob`` (native Rust; matches Python key order via ``preserve_order``).
pub fn build_search_blob(doc: &Map<String, Value>, max_bytes: usize) -> String {
    build_search_blob_rust(doc, max_bytes)
}

pub fn build_search_blob_rust(doc: &Map<String, Value>, max_bytes: usize) -> String {
    let omit_evtx_event_data =
        doc.get("type").and_then(|v| v.as_str()) == Some("evtx") && doc.contains_key("event_data");
    let mut text = String::with_capacity(max_bytes.min(4096));
    text.push('{');
    let mut first = true;
    for (k, v) in doc {
        if k == "search_blob" {
            continue;
        }
        if !first {
            text.push(',');
        }
        first = false;
        push_json_string_fe(&mut text, k);
        text.push(':');
        if omit_evtx_event_data && k == "unmapped" {
            if let Value::Object(unmapped) = v {
                text.push('{');
                let mut ufirst = true;
                for (uk, uv) in unmapped {
                    if uk == "evtx_event_data" {
                        continue;
                    }
                    if !ufirst {
                        text.push(',');
                    }
                    ufirst = false;
                    push_json_string_fe(&mut text, uk);
                    text.push(':');
                    push_json_value_fe(&mut text, uv);
                }
                text.push('}');
            } else {
                push_json_value_fe(&mut text, v);
            }
        } else {
            push_json_value_fe(&mut text, v);
        }
        if text.len() > max_bytes {
            break;
        }
    }
    if text.len() <= max_bytes {
        text.push('}');
    }
    truncate_utf8_prefix(&text, max_bytes)
}

fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> String {
    let raw = text.as_bytes();
    if raw.len() <= max_bytes {
        return text.to_string();
    }
    match std::str::from_utf8(&raw[..max_bytes]) {
        Ok(s) => s.to_string(),
        Err(err) => String::from_utf8(raw[..err.valid_up_to()].to_vec()).unwrap_or_default(),
    }
}

/// Build enriched ``_source`` + ``_id`` with a caller-supplied ingest timestamp (zero full-map clones).
pub fn document_from_raw_event_at(
    raw_event: &Value,
    opts: &BulkStreamOptions,
    ingest: DateTime<Utc>,
    recovered: bool,
) -> (String, Map<String, Value>) {
    let mut ocsf = match evtx_to_ocsf(raw_event) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    if ocsf.is_empty() {
        return (String::new(), ocsf);
    }
    if recovered {
        let unmapped = ocsf
            .entry("unmapped".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(map) = unmapped {
            map.insert("evtx_recovered".to_string(), Value::Bool(true));
        }
    }
    sanitize_ocsf_for_index(&mut ocsf);
    ocsf.insert("case_name".into(), Value::String(opts.case_name.clone()));
    ocsf.insert(
        "system_name".into(),
        Value::String(opts.system_name.clone()),
    );
    ocsf.insert("type".into(), Value::String("evtx".into()));
    apply_index_timestamps(&mut ocsf, ingest);
    let id =
        compute_evtx_document_id_map(&ocsf, &opts.case_name, &opts.system_name, Some(raw_event));
    let blob = build_search_blob(&ocsf, opts.search_blob_max_bytes);
    ocsf.insert("search_blob".to_string(), Value::String(blob));
    (id, ocsf)
}

/// Build enriched ``_source`` + ``_id`` matching ``EVTXParser._action_from_raw_event`` + ``attach_search_blob``.
pub fn document_from_raw_event(
    raw_event: &Value,
    opts: &BulkStreamOptions,
) -> (String, Map<String, Value>) {
    document_from_raw_event_at(raw_event, opts, effective_ingest(opts), false)
}

pub fn format_stream_line(id: &str, source: &Map<String, Value>) -> String {
    let mut line = String::with_capacity(id.len() + 2048);
    push_json_string_fe(&mut line, id);
    line.push('\t');
    push_json_object_fe(&mut line, source);
    line
}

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

pub fn append_bulk_line_from_event_json_at(
    event_json: &str,
    opts: &BulkStreamOptions,
    ingest: DateTime<Utc>,
    recovered: bool,
    out: &mut String,
) -> Result<(), serde_json::Error> {
    let mut raw: Value = serde_json::from_str(event_json)?;
    let flag_recovered = raw
        .as_object_mut()
        .and_then(|m| m.shift_remove("_fe_recovered"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (id, source) = document_from_raw_event_at(&raw, opts, ingest, recovered || flag_recovered);
    if id.is_empty() {
        return Ok(());
    }
    push_json_string_fe(out, &id);
    out.push('\t');
    push_json_object_fe(out, &source);
    out.push('\n');
    Ok(())
}

pub fn append_bulk_line_from_event_json(
    event_json: &str,
    opts: &BulkStreamOptions,
    out: &mut String,
) -> Result<(), serde_json::Error> {
    append_bulk_line_from_event_json_at(event_json, opts, effective_ingest(opts), false, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn opts() -> BulkStreamOptions {
        BulkStreamOptions {
            case_name: "contoso".into(),
            system_name: "WS-01".into(),
            search_blob_max_bytes: DEFAULT_SEARCH_BLOB_MAX_BYTES,
            parity_ingest_time: parse_ingest_iso("2024-01-02T03:04:05+00:00"),
        }
    }

    #[test]
    fn tier1_4624_network_fixture_doc_id_matches_python() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("repo root");
        let script = format!(
            r#"
import importlib.util, json, sys
from pathlib import Path
sys.path.insert(0, str(Path({repo:?}) / "backend"))
from processor.parsers.evtx import tier1_fixtures as fx
print(json.dumps(fx.raw_4624_network()))
"#,
            repo = repo
        );
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("fixture");
        assert!(out.status.success());
        let raw: Value = serde_json::from_slice(&out.stdout).unwrap();
        let (id, src) = document_from_raw_event(&raw, &opts());
        assert_eq!(
            id,
            "158f06c162ff497415b0097bd2c7983dd9c2d2117bf4cddddcea93286ad67a0d"
        );
        let mut py_cmd = std::process::Command::new("python3");
        py_cmd
            .arg("-c")
            .arg(
                r#"
import json, os, sys
os.environ["FE_EVTX_PARITY_INGEST_TIME"] = sys.argv[1]
sys.path.insert(0, sys.argv[2] + "/backend")
from processor.parsers.evtx.evtx import _sanitize_ocsf_for_index, _apply_index_timestamps, _ingest_now_for_actions
from processor.parsers.evtx.evtx_ocsf import evtx_to_ocsf
from processor.parsers.search_blob import build_search_blob
raw = json.loads(sys.stdin.read())
ocsf = evtx_to_ocsf(raw)
ocsf = _sanitize_ocsf_for_index(ocsf)
ocsf["case_name"] = "contoso"; ocsf["system_name"] = "WS-01"; ocsf["type"] = "evtx"
_apply_index_timestamps(ocsf, _ingest_now_for_actions())
print(build_search_blob(ocsf))
"#,
            )
            .arg("2024-01-02T03:04:05+00:00")
            .arg(repo.display().to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        let mut py_child = py_cmd.spawn().expect("py blob");
        if let Some(mut stdin) = py_child.stdin.take() {
            use std::io::Write;
            let _ = writeln!(stdin, "{}", serde_json::to_string(&raw).unwrap());
        }
        let py_blob = py_child.wait_with_output().expect("py blob wait");
        assert!(py_blob.status.success());
        let rs_blob = src
            .get("search_blob")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let py_blob = String::from_utf8_lossy(&py_blob.stdout).trim().to_string();
        assert_eq!(rs_blob, py_blob, "search_blob parity");
    }

    #[test]
    fn tier1_4624_bulk_line_shape() {
        let raw = json!({
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "HOST01.example.local",
                    "EventID": 4624,
                    "EventRecordID": 100,
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
                },
                "EventData": {
                    "TargetUserName": "jdoe",
                    "TargetDomainName": "EXAMPLE",
                    "LogonType": 3,
                    "IpAddress": "192.168.1.10",
                }
            }
        });
        let (id, source) = document_from_raw_event(&raw, &opts());
        assert!(!id.is_empty());
        assert_eq!(source.get("type").and_then(|v| v.as_str()), Some("evtx"));
        assert!(source.get("search_blob").is_some());
        assert!(source.get("event_data").is_some());
        let line = format_stream_line(&id, &source);
        assert!(line.contains('\t'));
    }

    #[test]
    fn dedupe_unmapped_omits_evtx_event_data_without_reordering() {
        let mut doc = Map::new();
        doc.insert("type".into(), json!("evtx"));
        doc.insert(
            "unmapped".into(),
            json!({
                "is_rdp": false,
                "evtx_event_data": {"a": 1},
                "logon_id": "0x1",
                "evtx_system": {"c": 1}
            }),
        );
        doc.insert("event_data".into(), json!({"a": 1}));
        let blob = build_search_blob_rust(&doc, DEFAULT_SEARCH_BLOB_MAX_BYTES);
        let parsed: Value = serde_json::from_str(&blob).unwrap();
        let keys: Vec<String> = parsed
            .get("unmapped")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        assert_eq!(
            keys,
            vec![
                "is_rdp".to_string(),
                "logon_id".to_string(),
                "evtx_system".to_string()
            ]
        );
    }

    #[test]
    fn recovered_flag_marks_unmapped_without_leaking_marker() {
        let raw = json!({
            "Event": {
                "System": {
                    "Channel": "Custom/Test",
                    "Computer": "WS-01",
                    "EventID": 9999,
                    "EventRecordID": 7,
                    "TimeCreated_attributes": {"SystemTime": "2024-01-02T03:04:05.000000Z"}
                },
                "EventData": {"Foo": "bar"}
            },
            "_fe_recovered": true
        });
        let mut line = String::new();
        append_bulk_line_from_event_json(&raw.to_string(), &opts(), &mut line).unwrap();
        let (_, src_json) = line.trim_end().split_once('\t').unwrap();
        let src: Value = serde_json::from_str(src_json).unwrap();
        assert_eq!(src["unmapped"]["evtx_recovered"], json!(true));
        assert!(src["evtx_raw"].get("_fe_recovered").is_none());

        let (_, normal_src) = document_from_raw_event(
            &json!({
                "Event": {
                    "System": {
                        "Channel": "Custom/Test",
                        "Computer": "WS-01",
                        "EventID": 9999,
                        "EventRecordID": 8,
                        "TimeCreated_attributes": {"SystemTime": "2024-01-02T03:04:05.000000Z"}
                    }
                }
            }),
            &opts(),
        );
        assert!(normal_src["unmapped"].get("evtx_recovered").is_none());
    }

    #[test]
    fn search_blob_omits_duplicate_evtx_event_data_when_flattened_present() {
        let mut doc = Map::new();
        doc.insert("type".into(), json!("evtx"));
        doc.insert(
            "unmapped".into(),
            json!({"evtx_event_data": {"Foo": "bar"}, "channel": "Security"}),
        );
        doc.insert("event_data".into(), json!({"Foo": "bar"}));
        let blob = build_search_blob_rust(&doc, DEFAULT_SEARCH_BLOB_MAX_BYTES);
        assert!(!blob.contains("evtx_event_data"));
        assert!(blob.contains("event_data"));
    }
}
