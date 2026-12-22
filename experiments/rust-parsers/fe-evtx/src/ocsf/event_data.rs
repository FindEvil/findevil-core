//! EventData expansion (positional / named Data[] layouts).

use crate::ocsf::constants::*;
pub use crate::ocsf::util::{event_data_get, event_root, value_as_str};
use serde_json::{Map, Value};
use std::collections::HashMap;

pub fn event_id(event: &Value) -> Option<i64> {
    let system = event_root(event).get("System")?.as_object()?;
    if let Some(Value::Number(n)) = system.get("EventID") {
        return n.as_i64();
    }
    if let Some(Value::Object(eid)) = system.get("EventID") {
        if let Some(Value::Number(n)) = eid.get("Value") {
            return n.as_i64();
        }
    }
    None
}

pub fn channel(event: &Value) -> String {
    let ch = event_root(event)
        .get("System")
        .and_then(|s| s.get("Channel"))
        .and_then(|v| v.as_str());
    super::constants::normalize_channel(ch)
}

pub fn computer(event: &Value) -> String {
    let c = event_root(event)
        .get("System")
        .and_then(|s| s.get("Computer"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if c.is_empty() {
        "unknown".to_string()
    } else {
        c.to_string()
    }
}

fn named_data_item_to_pair(item: &Value) -> Option<(String, Value)> {
    let obj = item.as_object()?;
    let attrs = obj
        .get("#attributes")
        .or_else(|| obj.get("Attributes"))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let name = obj
        .get("Name")
        .or_else(|| obj.get("name"))
        .or_else(|| attrs.get("Name"))
        .or_else(|| attrs.get("name"))
        .and_then(|v| v.as_str())?
        .to_string();
    let val = if let Some(t) = obj.get("#text") {
        t.clone()
    } else if let Some(v) = obj.get("Value") {
        v.clone()
    } else if let Some(v) = obj.get("value") {
        v.clone()
    } else {
        let skip = ["Name", "name", "#attributes", "Attributes"];
        let rest: Map<String, Value> = obj
            .iter()
            .filter(|(k, _)| !skip.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        match rest.len() {
            0 => Value::Null,
            1 => rest.values().next().unwrap().clone(),
            _ => Value::Object(rest),
        }
    };
    Some((name, val))
}

fn expand_named_data_list(data_list: &[Value]) -> Map<String, Value> {
    let mut out = Map::new();
    for item in data_list {
        if let Some((name, val)) = named_data_item_to_pair(item) {
            out.insert(name, val);
        }
    }
    out
}

fn data_list_name_order(chan: &str, ev_id: i64) -> &'static [&'static str] {
    let sec = channel_security();
    let sys = channel_system();
    let ts = channel_ts_lsm();
    static EMPTY: &[&str] = &[];
    static L4634: &[&str] = &[
        "TargetUserName",
        "TargetDomainName",
        "TargetLogonId",
        "LogonType",
    ];
    static L4647: &[&str] = &["TargetUserName", "TargetDomainName", "TargetLogonId"];
    static L4648: &[&str] = &[
        "SubjectUserName",
        "SubjectDomainName",
        "TargetUserName",
        "TargetDomainName",
    ];
    static L104: &[&str] = &[
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "Channel",
    ];
    static L1102: &[&str] = &[
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
    ];
    static L4798: &[&str] = &[
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetUserSid",
        "TargetUserName",
        "TargetDomainName",
        "CallerProcessId",
        "CallerProcessName",
    ];
    static L5379: &[&str] = &[
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetName",
        "Type",
        "CountOfCredentialsReturned",
        "ReadOperation",
        "ReturnCode",
        "ProcessCreationTime",
        "ClientProcessId",
    ];
    match (chan, ev_id) {
        (c, 4624) if c == sec => NAMES_4624_DATA_ORDER,
        (c, 4625) if c == sec => NAMES_4625_DATA_ORDER,
        (c, 4627) if c == sec => NAMES_4627_DATA_ORDER,
        (c, 4634) if c == sec => L4634,
        (c, 4647) if c == sec => L4647,
        (c, 4648) if c == sec => L4648,
        (c, 4672) if c == sec => NAMES_4672_DATA_ORDER,
        (c, 104) if c == sys => L104,
        (c, 1102) if c == sec => L1102,
        (c, 4798) if c == sec => L4798,
        (c, 5379) if c == sec => L5379,
        (c, 1100) if c == sec => EMPTY,
        (c, 21 | 22 | 23 | 24 | 25 | 40) if c == ts => NAMES_TS_SESSION,
        _ => EMPTY,
    }
}

fn is_known_data_layout_event(chan: &str, ev_id: Option<i64>) -> bool {
    let Some(ev_id) = ev_id else {
        return false;
    };
    let sec = channel_security();
    let ts = channel_ts_lsm();
    if chan == sec
        && matches!(
            ev_id,
            4624 | 4625 | 4627 | 4634 | 4647 | 4648 | 4672 | 1102 | 4798 | 5379
        )
    {
        return true;
    }
    chan == ts && matches!(ev_id, 21 | 22 | 23 | 24 | 25 | 40)
}

pub fn event_data(event: &Value) -> Map<String, Value> {
    let ed = match event_root(event).get("EventData") {
        Some(Value::Object(m)) => m,
        _ => return Map::new(),
    };
    if !ed.contains_key("Data") {
        return ed.clone();
    }
    let data_list = ed.get("Data");
    let siblings: Map<String, Value> = ed
        .iter()
        .filter(|(k, _)| *k != "Data")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    match data_list {
        Some(Value::String(s)) => {
            let mut out = siblings;
            out.insert("_data_blob".into(), Value::String(s.clone()));
            out.insert("_data_raw".into(), Value::String(s.clone()));
            out
        }
        Some(Value::Array(list)) => {
            let named = expand_named_data_list(list);
            if !named.is_empty() {
                let mut out = siblings;
                out.extend(named);
                out.insert("_data_raw".into(), Value::Array(list.clone()));
                return out;
            }
            let chan = channel(event);
            let ev_id = event_id(event);
            if is_known_data_layout_event(&chan, ev_id) {
                let order = data_list_name_order(&chan, ev_id.unwrap_or(0));
                let mut out = siblings;
                if !order.is_empty() {
                    for (i, name) in order.iter().enumerate() {
                        if i < list.len() && !list[i].is_null() {
                            out.insert((*name).to_string(), list[i].clone());
                        }
                    }
                }
                out.insert("_data_raw".into(), Value::Array(list.clone()));
                return out;
            }
            let mut out = siblings;
            out.insert("_data_raw".into(), Value::Array(list.clone()));
            if !list.is_empty() {
                if list.len() == 1 {
                    if let Value::String(s) = &list[0] {
                        out.insert("_data_blob".into(), Value::String(s.clone()));
                    }
                } else {
                    let blob = list
                        .iter()
                        .filter(|x| !x.is_null())
                        .map(value_as_str)
                        .collect::<Vec<_>>()
                        .join("\n");
                    out.insert("_data_blob".into(), Value::String(blob));
                }
            }
            out
        }
        _ => ed.clone(),
    }
}

pub fn tier1_preserve_data(event: &Value) -> Map<String, Value> {
    let mut data = event_data(event);
    let ud = event_root(event).get("UserData");
    if let Some(Value::Object(ud_map)) = ud {
        if !ud_map.is_empty() {
            if data.is_empty() {
                let mut out = Map::new();
                out.insert("UserData".into(), Value::Object(ud_map.clone()));
                return out;
            }
            data.insert("UserData".into(), Value::Object(ud_map.clone()));
        }
    }
    data
}

pub fn user_data_event_xml(event: &Value) -> Map<String, Value> {
    let ud = event_root(event).get("UserData");
    let Some(Value::Object(ud)) = ud else {
        return Map::new();
    };
    if let Some(Value::Object(xml)) = ud.get("EventXML").or_else(|| ud.get("eventxml")) {
        return xml.clone();
    }
    Map::new()
}

pub fn walk_evtx_event_data_dicts(evtx_event_data: &Map<String, Value>) -> Vec<Map<String, Value>> {
    let mut out = vec![evtx_event_data.clone()];
    if let Some(Value::Object(ud)) = evtx_event_data.get("UserData") {
        out.push(ud.clone());
        if let Some(Value::Object(lfc)) = ud
            .get("LogFileCleared")
            .or_else(|| ud.get("logfilecleared"))
        {
            out.push(lfc.clone());
        }
    }
    if let Some(Value::Object(lfc)) = evtx_event_data
        .get("LogFileCleared")
        .or_else(|| evtx_event_data.get("logfilecleared"))
    {
        out.push(lfc.clone());
    }
    out
}

pub fn first_field_from_event_data_blobs(
    blobs: &[Map<String, Value>],
    keys: &[&str],
) -> Option<String> {
    for blob in blobs {
        for key in keys {
            if let Some(v) = blob.get(*key) {
                if !v.is_null() {
                    let val = value_as_str(v).trim().to_string();
                    if !val.is_empty() && val != "-" {
                        return Some(val);
                    }
                }
            }
            for (k, v) in blob {
                if k.eq_ignore_ascii_case(key) && !v.is_null() {
                    let val = value_as_str(v).trim().to_string();
                    if !val.is_empty() && val != "-" {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

pub fn baseline_data_blobs(
    doc: &Map<String, Value>,
    event: Option<&Value>,
) -> Vec<Map<String, Value>> {
    let mut blobs = Vec::new();
    if let Some(event) = event {
        let data = event_data(event);
        if !data.is_empty() {
            blobs.push(data);
        }
        for d in walk_evtx_event_data_dicts(&tier1_preserve_data(event)) {
            blobs.push(d);
        }
    }
    if let Some(Value::Object(unmapped)) = doc.get("unmapped") {
        if let Some(Value::Object(ed)) = unmapped.get("evtx_event_data") {
            for d in walk_evtx_event_data_dicts(ed) {
                blobs.push(d);
            }
        }
    }
    if let Some(Value::Object(flat)) = doc.get("event_data") {
        if !flat.is_empty() {
            let mut synthetic: HashMap<String, Value> = HashMap::new();
            for (k, v) in flat {
                let leaf = k.rsplit('.').next().unwrap_or(k.as_str());
                synthetic
                    .entry(leaf.to_string())
                    .or_insert_with(|| v.clone());
            }
            blobs.push(synthetic.into_iter().collect());
        }
    }
    blobs
}

pub fn with_evtx_event_data(
    data: Option<&Map<String, Value>>,
    extra: Map<String, Value>,
) -> Map<String, Value> {
    let mut out: Map<String, Value> = extra;
    if let Some(data) = data {
        if !data.is_empty() {
            out.entry("evtx_event_data".to_string())
                .or_insert(Value::Object(data.clone()));
        }
    }
    out
}

pub fn session_fields_from_data(
    data: &Map<String, Value>,
    prefer_target_logon: bool,
) -> Map<String, Value> {
    let mut out = Map::new();
    let logon_id = if prefer_target_logon {
        event_data_get(data, &["TargetLogonId", "SubjectLogonId"])
    } else {
        event_data_get(data, &["SubjectLogonId", "TargetLogonId"])
    };
    if let Some(v) = logon_id {
        let lid = value_as_str(v).trim().to_string();
        if !lid.is_empty() && lid != "-" {
            out.insert("logon_id".into(), Value::String(lid));
        }
    }
    if let Some(v) = event_data_get(data, &["TargetLinkedLogonId"]) {
        let llid = value_as_str(v).trim().to_string();
        if !llid.is_empty() && !matches!(llid.as_str(), "-" | "0x0" | "0") {
            out.insert("linked_logon_id".into(), Value::String(llid));
        }
    }
    if let Some(v) = event_data_get(data, &["SessionID", "SessionId"]) {
        let sid = value_as_str(v).trim().to_string();
        if !sid.is_empty() && sid != "-" {
            out.insert("ts_session_id".into(), Value::String(sid));
        }
    }
    out
}

pub fn user_sid_from_data(data: &Map<String, Value>, prefer_target: bool) -> Option<String> {
    let keys: &[&str] = if prefer_target {
        &["TargetUserSid", "TargetSid", "SubjectUserSid", "UserSid"]
    } else {
        &["SubjectUserSid", "TargetUserSid", "TargetSid", "UserSid"]
    };
    for key in keys {
        if let Some(v) = event_data_get(data, &[*key]) {
            if let Some(sid) = super::util::normalize_trustworthy_sid(Some(v)) {
                return Some(sid);
            }
        }
    }
    None
}

pub fn attach_identity_session_fields(
    unmapped_extra: &mut Map<String, Value>,
    data: &Map<String, Value>,
    prefer_target_sid: bool,
    prefer_target_logon: bool,
) -> Option<String> {
    let session = session_fields_from_data(data, prefer_target_logon);
    unmapped_extra.extend(session);
    user_sid_from_data(data, prefer_target_sid)
}

pub fn get_event_data_index_names() -> Vec<&'static str> {
    NAMES_4624_DATA_ORDER.to_vec()
}
