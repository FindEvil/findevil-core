use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{event_data, event_data_get};
use super::super::system::evtx_time_to_unix_ms;
use super::super::util::{parse_kv_text, value_as_str};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

fn ps_blob_kv(data: &Map<String, Value>) -> HashMap<String, String> {
    if let Some(Value::String(blob)) = data.get("_data_blob") {
        if !blob.trim().is_empty() {
            return parse_kv_text(blob);
        }
    }
    HashMap::new()
}

fn ps_session_correlation(data: &Map<String, Value>) -> Map<String, Value> {
    let kv = ps_blob_kv(data);
    let host_id = event_data_get(data, &["HostId", "HostID", "host_id"])
        .map(|v| value_as_str(v).trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| kv.get("hostid").cloned());
    let runspace_id = event_data_get(data, &["RunspaceId", "RunspaceID", "runspace_id"])
        .map(|v| value_as_str(v).trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| kv.get("runspaceid").cloned());
    let mut out = Map::new();
    if let Some(ref h) = host_id {
        out.insert("ps_host_id".into(), Value::String(h.clone()));
    }
    if let Some(ref r) = runspace_id {
        out.insert("ps_runspace_id".into(), Value::String(r.clone()));
    }
    if let (Some(h), Some(r)) = (host_id, runspace_id) {
        let key = format!("{h}|{r}");
        let hash = Sha256::digest(key.as_bytes());
        let short: String = hash.iter().take(16).map(|b| format!("{b:02x}")).collect();
        out.insert("ps_session_key".into(), Value::String(short));
    }
    out
}

fn convert_powershell_engine(event: &Value, activity_id: i64, type_uid: i64) -> Map<String, Value> {
    let data = event_data(event);
    let kv = ps_blob_kv(&data);
    let host_app = kv
        .get("hostapplication")
        .cloned()
        .or_else(|| event_data_get(&data, &["HostApplication"]).map(value_as_str));
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("is_rdp".into(), Value::Bool(false));
    unmapped_extra.insert("evtx_event_data".into(), Value::Object(data.clone()));
    unmapped_extra.extend(ps_session_correlation(&data));
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        None,
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    );
    if let Some(app) = host_app {
        let mut proc = Map::new();
        proc.insert("command_line".into(), Value::String(app));
        doc.insert("process".into(), Value::Object(proc));
    }
    doc
}

pub fn convert_400(event: &Value) -> Map<String, Value> {
    convert_powershell_engine(event, OCSF_ACTIVITY_ID_LAUNCH, OCSF_TYPE_UID_PROCESS_LAUNCH)
}

pub fn convert_403(event: &Value) -> Map<String, Value> {
    convert_powershell_engine(
        event,
        OCSF_ACTIVITY_ID_TERMINATE,
        OCSF_TYPE_UID_PROCESS_TERMINATE,
    )
}

pub fn convert_600(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let kv = ps_blob_kv(&data);
    let provider = event_data_get(&data, &["ProviderName", "Provider Name"])
        .map(value_as_str)
        .or_else(|| kv.get("providername").cloned())
        .or_else(|| kv.get("newproviderstate").cloned());
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("is_rdp".into(), Value::Bool(false));
    unmapped_extra.insert("evtx_event_data".into(), Value::Object(data.clone()));
    unmapped_extra.extend(ps_session_correlation(&data));
    if let Some(p) = provider {
        unmapped_extra.insert("provider_name".into(), Value::String(p));
    }
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_SCRIPT_ACTIVITY,
        OCSF_TYPE_UID_SCRIPT_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_APPLICATION,
        None,
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    )
}

pub fn convert_4103(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let payload = event_data_get(&data, &["Payload"]);
    let context_info = event_data_get(&data, &["ContextInfo", "context_info"]);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("is_rdp".into(), Value::Bool(false));
    unmapped_extra.insert("evtx_event_data".into(), Value::Object(data.clone()));
    unmapped_extra.extend(ps_session_correlation(&data));
    if let Some(c) = context_info {
        unmapped_extra.insert("context_info".into(), c.clone());
    }
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_SCRIPT_ACTIVITY,
        OCSF_TYPE_UID_SCRIPT_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_APPLICATION,
        None,
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    );
    if let Some(p) = payload {
        let mut script = Map::new();
        script.insert("script_content".into(), p.clone());
        doc.insert("script".into(), Value::Object(script));
    }
    doc
}

pub fn convert_4104(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let script_text = event_data_get(&data, &["ScriptBlockText", "ScriptBlocktext"]);
    let script_id = event_data_get(&data, &["ScriptBlockId", "ScriptBlockID"]);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("is_rdp".into(), Value::Bool(false));
    unmapped_extra.insert("evtx_event_data".into(), Value::Object(data.clone()));
    unmapped_extra.extend(ps_session_correlation(&data));
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_SCRIPT_ACTIVITY,
        OCSF_TYPE_UID_SCRIPT_EXECUTE,
        OCSF_ACTIVITY_ID_LAUNCH,
        OCSF_CATEGORY_UID_APPLICATION,
        None,
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    );
    let mut script_obj = Map::new();
    if let Some(t) = script_text {
        script_obj.insert("script_content".into(), t.clone());
    }
    if let Some(id) = script_id {
        script_obj.insert("uid".into(), Value::String(value_as_str(id)));
    }
    if !script_obj.is_empty() {
        doc.insert("script".into(), Value::Object(script_obj));
    }
    doc
}
