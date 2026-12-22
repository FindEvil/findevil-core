//! Sigma Security EventData → OCSF merge.

use crate::ocsf::constants::{channel_security, SIGMA_SECURITY_EVENTDATA_TO_OCSF};
use crate::ocsf::event_data::{channel, event_data};
use crate::ocsf::util::{
    json_i64, normalize_endpoint_ip, normalize_trustworthy_sid, parse_optional_pid,
    process_fields_from_path, set_doc_path, sigma_skip_value, value_as_str,
};
use serde_json::{Map, Value};

pub fn merge_sigma_security_eventdata(event: &Value, doc: &mut Map<String, Value>) {
    if channel(event) != channel_security() {
        return;
    }
    let data = event_data(event);
    if data.is_empty() {
        return;
    }
    let meta = doc
        .get("metadata")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    for (evtx_key, ocsf_path) in SIGMA_SECURITY_EVENTDATA_TO_OCSF {
        let Some(val) = data.get(*evtx_key).or_else(|| {
            data.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(evtx_key))
                .map(|(_, v)| v)
        }) else {
            continue;
        };
        if sigma_skip_value(val) {
            continue;
        }
        if *evtx_key == "EventID" && meta.get("event_code").is_some() {
            continue;
        }
        if *ocsf_path == "metadata.log_provider" {
            let existing = meta
                .get("log_provider")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !existing.is_empty() && existing != "Windows" {
                continue;
            }
        }

        if *ocsf_path == "process.file.path" {
            let path_str = value_as_str(val).trim().to_string();
            if path_str.is_empty() || path_str == "-" {
                continue;
            }
            let mut proc = doc
                .get("process")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            proc.extend(process_fields_from_path(&path_str));
            doc.insert("process".into(), Value::Object(proc));
            continue;
        }

        let out_val = match (*ocsf_path, *evtx_key) {
            ("metadata.event_code", _) => Value::String(value_as_str(val)),
            ("metadata.log_provider", _) => Value::String(value_as_str(val).trim().to_string()),
            ("src_endpoint.ip", _) => {
                let Some(ip) = normalize_endpoint_ip(Some(&value_as_str(val))) else {
                    continue;
                };
                Value::String(ip)
            }
            ("logon_type_id", _) => {
                if val.is_boolean() {
                    val.clone()
                } else if let Ok(i) = value_as_str(val).parse::<i64>() {
                    json_i64(i)
                } else if let Some(i) = val.as_i64() {
                    json_i64(i)
                } else {
                    val.clone()
                }
            }
            ("actor.user.uid", _) | ("user.uid", _) => {
                let Some(sid) = normalize_trustworthy_sid(Some(val)) else {
                    continue;
                };
                Value::String(sid)
            }
            ("process.pid", _) => {
                let Some(pid) = parse_optional_pid(Some(val)) else {
                    continue;
                };
                json_i64(pid)
            }
            (_, "IpPort") | (_, "DestPort") | (_, "SourcePort") => {
                if let Ok(i) = value_as_str(val).trim().parse::<i64>() {
                    json_i64(i)
                } else {
                    val.clone()
                }
            }
            _ => val.clone(),
        };
        set_doc_path(doc, ocsf_path, out_val);
    }
}
