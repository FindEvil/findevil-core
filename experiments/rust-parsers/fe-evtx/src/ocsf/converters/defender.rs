use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{event_data, event_data_get, event_id};
use super::super::system::evtx_time_to_unix_ms;
use super::super::util::{basename_path, value_as_str};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

fn defender_finding_uid(time_ms: Option<i64>, parts: &[&str]) -> String {
    let mut key = String::new();
    if let Some(t) = time_ms {
        key.push_str(&t.to_string());
    }
    for p in parts {
        if !p.is_empty() {
            if !key.is_empty() {
                key.push(':');
            }
            key.push_str(p);
        }
    }
    let hash = Sha256::digest(key.as_bytes());
    hash.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn convert_defender_detection(
    event: &Value,
    activity_id: i64,
    type_uid: i64,
) -> Map<String, Value> {
    let data = event_data(event);
    let threat = event_data_get(&data, &["Threat Name", "ThreatName", "threat_name"]);
    let path = event_data_get(&data, &["Path", "path"]);
    let action = event_data_get(&data, &["Action Name", "ActionName", "action_name"]);
    let category = event_data_get(&data, &["Category Name", "CategoryName", "category_name"]);
    let detection_user = event_data_get(&data, &["Detection User", "DetectionUser", "User"]);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("is_rdp".into(), Value::Bool(false));
    unmapped_extra.insert("evtx_event_data".into(), Value::Object(data.clone()));
    if let Some(c) = category {
        unmapped_extra.insert("detection_category".into(), c.clone());
    }
    if let Some(a) = action {
        unmapped_extra.insert("defender_action".into(), a.clone());
    }
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_DETECTION_FINDING,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_FINDINGS,
        detection_user.map(value_as_str),
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    );
    doc.insert("is_alert".into(), Value::Bool(true));
    doc.insert(
        "severity_id".into(),
        Value::Number(OCSF_SEVERITY_ID_HIGH.into()),
    );
    let threat_s = threat.map(value_as_str);
    let path_s = path.map(value_as_str);
    if threat_s.is_some() || path_s.is_some() {
        let uid = defender_finding_uid(
            time_ms,
            &[
                threat_s.as_deref().unwrap_or(""),
                path_s.as_deref().unwrap_or(""),
                &event_id(event).unwrap_or(0).to_string(),
            ],
        );
        let mut finding = Map::new();
        finding.insert("uid".into(), Value::String(uid));
        if let Some(ref t) = threat_s {
            finding.insert("title".into(), Value::String(t.clone()));
        }
        if let Some(ref p) = path_s {
            finding.insert("desc".into(), Value::String(p.clone()));
        }
        doc.insert("finding_info".into(), Value::Object(finding));
        if let Some(ref t) = threat_s {
            let mut msg = format!("Microsoft Defender: {t}");
            if let Some(ref p) = path_s {
                msg.push_str(&format!(" ({p})"));
            }
            doc.insert("message".into(), Value::String(msg));
        }
    }
    if let Some(ref p) = path_s {
        let name = basename_path(p);
        let file = Map::from_iter([
            ("path".into(), Value::String(p.clone())),
            (
                "name".into(),
                Value::String(if name.is_empty() { p.clone() } else { name }),
            ),
            ("type_id".into(), Value::Number(1.into())),
        ]);
        doc.insert("file".into(), Value::Object(file));
        let obs = Map::from_iter([
            ("type_id".into(), Value::Number(45.into())),
            ("value".into(), Value::String(p.clone())),
        ]);
        doc.insert("observables".into(), Value::Array(vec![Value::Object(obs)]));
    }
    doc
}

pub fn convert_1116(event: &Value) -> Map<String, Value> {
    convert_defender_detection(
        event,
        OCSF_ACTIVITY_ID_CREATE,
        OCSF_TYPE_UID_DETECTION_CREATE,
    )
}

pub fn convert_1117(event: &Value) -> Map<String, Value> {
    convert_defender_detection(
        event,
        OCSF_ACTIVITY_ID_UPDATE,
        OCSF_TYPE_UID_DETECTION_UPDATE,
    )
}
