//! Event.System metadata and timestamps.

use crate::ocsf::event_data::{event_id, event_root};
use crate::ocsf::util::{parse_i64_auto_base, value_as_str};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use serde_json::{Map, Value};

pub fn system_time_raw(event: &Value) -> Option<Value> {
    let system = event_root(event).get("System")?.as_object()?;
    let time_attrs = system
        .get("TimeCreated_attributes")
        .or_else(|| system.get("TimeCreated"))?;
    let obj = time_attrs.as_object()?;
    if let Some(st) = obj.get("SystemTime") {
        return Some(st.clone());
    }
    if let Some(Value::Object(inner)) = obj.get("#attributes") {
        if let Some(st) = inner.get("SystemTime") {
            return Some(st.clone());
        }
    }
    None
}

pub fn evtx_time_to_unix_ms(event: &Value) -> Option<i64> {
    let system_time = system_time_raw(event)?;
    match &system_time {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f > 1e12 {
                    return Some(f as i64);
                }
                return Some((f * 1000.0) as i64);
            }
            n.as_i64()
        }
        other => {
            let s = value_as_str(other).trim().trim_end_matches('Z').to_string();
            if s.contains('T') {
                let has_offset = s
                    .find('T')
                    .map(|i| {
                        s[i..].contains('+') || s[i..].rfind('-').map(|j| j > 0).unwrap_or(false)
                    })
                    .unwrap_or(false);
                let with_tz = if has_offset {
                    s.clone()
                } else {
                    format!("{s}+00:00")
                };
                if let Ok(dt) = DateTime::parse_from_rfc3339(&with_tz) {
                    return Some(dt.timestamp_millis());
                }
            }
            let slice = s.chars().take(19).collect::<String>();
            if let Ok(naive) = NaiveDateTime::parse_from_str(&slice, "%Y-%m-%d %H:%M:%S") {
                return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
            }
            if let Ok(naive) = NaiveDateTime::parse_from_str(&slice, "%Y-%m-%dT%H:%M:%S") {
                return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
            }
            None
        }
    }
}

pub fn evtx_time_status(event: &Value, time_ms: Option<i64>) -> &'static str {
    if time_ms.is_some() {
        return "ok";
    }
    match system_time_raw(event) {
        None => "missing",
        Some(Value::String(s)) if s.trim().is_empty() => "missing",
        Some(_) => "invalid",
    }
}

pub fn evtx_metadata_from_system(event: &Value) -> Map<String, Value> {
    let system = match event_root(event).get("System").and_then(|v| v.as_object()) {
        Some(s) => s,
        None => return Map::new(),
    };
    let mut meta = Map::new();
    if let Some(eid) = event_id(event) {
        meta.insert("event_code".into(), Value::String(eid.to_string()));
    }
    if let Some(ch) = system.get("Channel").and_then(|v| v.as_str()) {
        meta.insert("log_name".into(), Value::String(ch.to_string()));
        meta.insert(
            "log_source".into(),
            Value::String(format!("Microsoft-Windows-EVTX/{ch}")),
        );
    }
    if let Some(Value::Object(prov)) = system.get("Provider") {
        let attr = prov
            .get("#attributes")
            .or_else(|| prov.get("Attributes"))
            .and_then(|v| v.as_object());
        if let Some(attr) = attr {
            if let Some(name) = attr.get("Name").and_then(|v| v.as_str()) {
                meta.insert("log_provider".into(), Value::String(name.to_string()));
            }
        }
    }
    if let Some(erid) = system.get("EventRecordID") {
        meta.insert("original_event_uid".into(), Value::String(erid.to_string()));
    }
    if let Some(tc) = system
        .get("TimeCreated_attributes")
        .or_else(|| system.get("TimeCreated"))
        .and_then(|v| v.as_object())
    {
        let st = tc.get("SystemTime").or_else(|| {
            tc.get("#attributes")
                .and_then(|v| v.as_object())
                .and_then(|inner| inner.get("SystemTime"))
        });
        if let Some(st) = st {
            meta.insert(
                "original_time".into(),
                Value::String(value_as_str(st).trim().to_string()),
            );
        }
    }
    if let Some(Value::Object(corr)) = system.get("Correlation") {
        let ca = corr
            .get("#attributes")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        if let Some(aid) = ca.get("ActivityID") {
            meta.insert("correlation_uid".into(), Value::String(aid.to_string()));
        }
    }
    meta.insert("log_format".into(), Value::String("json".into()));
    if !meta.contains_key("log_provider") {
        meta.insert("log_provider".into(), Value::String("Windows".into()));
    }
    meta
}

pub fn evtx_system_summary(event: &Value) -> Map<String, Value> {
    let system = match event_root(event).get("System").and_then(|v| v.as_object()) {
        Some(s) => s,
        None => return Map::new(),
    };
    let mut out = Map::new();
    if let Some(ch) = system.get("Channel") {
        out.insert("channel".into(), ch.clone());
    }
    if let Some(comp) = system.get("Computer") {
        out.insert("computer".into(), comp.clone());
    }
    if let Some(Value::Number(n)) = system.get("EventID") {
        out.insert("event_id".into(), Value::Number(n.clone()));
    } else if let Some(Value::Object(eid)) = system.get("EventID") {
        if let Some(v) = eid.get("Value") {
            if let Some(i) = v.as_i64().or_else(|| parse_i64_auto_base(&v.to_string())) {
                out.insert("event_id".into(), Value::Number(i.into()));
            }
        }
    }
    if let Some(ver) = system.get("Version") {
        out.insert("version".into(), ver.clone());
    }
    for key in ["Level", "Task", "Opcode", "Keywords"] {
        if let Some(val) = system.get(key) {
            out.insert(key.to_lowercase(), val.clone());
        }
    }
    if let Some(Value::Object(prov)) = system.get("Provider") {
        let attr = prov
            .get("#attributes")
            .or_else(|| prov.get("Attributes"))
            .and_then(|v| v.as_object());
        if let Some(attr) = attr {
            if let Some(name) = attr.get("Name") {
                out.insert("provider_name".into(), name.clone());
            }
            if let Some(guid) = attr.get("Guid") {
                out.insert("provider_guid".into(), guid.clone());
            }
        }
    }
    if let Some(erid) = system.get("EventRecordID") {
        out.insert("event_record_id".into(), erid.clone());
    }
    if let Some(Value::Object(corr)) = system.get("Correlation") {
        let ca = corr
            .get("#attributes")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        if let Some(aid) = ca.get("ActivityID") {
            out.insert("correlation_activity_id".into(), aid.clone());
        }
    }
    if let Some(Value::Object(exe)) = system.get("Execution") {
        let ea = exe
            .get("#attributes")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        if let Some(pid) = ea.get("ProcessID").or_else(|| ea.get("ProcessId")) {
            out.insert("execution_process_id".into(), pid.clone());
        }
        if let Some(tid) = ea.get("ThreadID").or_else(|| ea.get("ThreadId")) {
            out.insert("execution_thread_id".into(), tid.clone());
        }
    }
    if let Some(tc) = system
        .get("TimeCreated_attributes")
        .or_else(|| system.get("TimeCreated"))
        .and_then(|v| v.as_object())
    {
        let st = tc.get("SystemTime").or_else(|| {
            tc.get("#attributes")
                .and_then(|v| v.as_object())
                .and_then(|inner| inner.get("SystemTime"))
        });
        if let Some(st) = st {
            out.insert("system_time".into(), st.clone());
        }
    }
    out
}

pub fn system_security_userid(event: &Value) -> Option<String> {
    let system = event_root(event).get("System")?.as_object()?;
    let sec = system.get("Security")?.as_object()?;
    let attrs = sec
        .get("#attributes")
        .or_else(|| sec.get("Attributes"))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let raw = sec
        .get("UserID")
        .or_else(|| sec.get("UserId"))
        .or_else(|| attrs.get("UserID"))
        .or_else(|| attrs.get("UserId"));
    super::util::normalize_trustworthy_sid(raw)
}

pub fn extract_6011_hostname_change(raw_event: &Value) -> Option<Map<String, Value>> {
    let ev_id = event_id(raw_event)?;
    let system_node = event_root(raw_event).get("System")?.as_object()?;
    let ch =
        super::constants::normalize_channel(system_node.get("Channel").and_then(|v| v.as_str()));
    if ev_id != 6011 || ch != super::constants::normalize_channel(Some("System")) {
        return None;
    }
    let ed = event_root(raw_event).get("EventData")?.as_object()?;
    let data = ed.get("Data")?.as_array()?;
    if data.len() < 2 {
        return None;
    }
    let old_name = data[0].as_str().unwrap_or("").trim().to_string();
    let new_name = data[1].as_str().unwrap_or("").trim().to_string();
    if old_name.is_empty() {
        return None;
    }
    let time_ms = evtx_time_to_unix_ms(raw_event);
    let mut out = Map::new();
    if let Some(t) = time_ms {
        out.insert("time_ms".into(), Value::Number(t.into()));
    } else {
        out.insert("time_ms".into(), Value::Null);
    }
    out.insert("old_name".into(), Value::String(old_name));
    out.insert("new_name".into(), Value::String(new_name));
    Some(out)
}
