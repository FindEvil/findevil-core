//! Deterministic document ids (``document_id.hashed_document_id`` + EVTX identity).

use crate::json_util::dumps_sorted_python_default_str;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn hashed_document_id(parts: &[&str]) -> String {
    let payload = parts.join("|");
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    sha256_hex(hasher.finalize())
}

fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn evtx_fingerprint(event: &Value) -> String {
    let ev = event.get("Event").unwrap_or(event);
    let payload = dumps_sorted_python_default_str(ev);
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    sha256_hex(hasher.finalize())[..32].to_string()
}

pub fn compute_evtx_document_id_map(
    ocsf: &serde_json::Map<String, Value>,
    case_name: &str,
    system_name: &str,
    raw_event: Option<&Value>,
) -> String {
    let meta = ocsf.get("metadata").and_then(|v| v.as_object());
    let unmapped = ocsf.get("unmapped").and_then(|v| v.as_object());
    let device = ocsf.get("device").and_then(|v| v.as_object());

    let mut record_id = meta
        .and_then(|m| m.get("original_event_uid"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if record_id.is_empty() {
        if let Some(raw) = raw_event {
            record_id = evtx_fingerprint(raw);
        }
    }

    let channel = meta
        .and_then(|m| m.get("log_name"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            unmapped
                .and_then(|u| u.get("channel"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("");
    let computer = device
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let time = ocsf
        .get("time")
        .map(|v| match v {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();

    hashed_document_id(&[case_name, system_name, channel, computer, &record_id, &time])
}

pub fn compute_evtx_document_id(
    ocsf: &Value,
    case_name: &str,
    system_name: &str,
    raw_event: Option<&Value>,
) -> String {
    match ocsf.as_object() {
        Some(map) => compute_evtx_document_id_map(map, case_name, system_name, raw_event),
        None => hashed_document_id(&[case_name, system_name, "", "", "", ""]),
    }
}
