//! ``_base_ocsf``, actor extraction, finalize.

use crate::ocsf::constants::*;
use crate::ocsf::event_data::{channel, event_data, event_id, user_data_event_xml};
use crate::ocsf::identity::normalize_username_canonical;
use crate::ocsf::sigma::merge_sigma_security_eventdata;
use crate::ocsf::system::{evtx_metadata_from_system, evtx_system_summary, evtx_time_status};
use crate::ocsf::util::{
    actor_name_validated, domain_user, is_placeholder_user, normalize_endpoint_ip,
    normalize_trustworthy_sid, parse_kv_text, strip_domain_for_sigma_user, value_as_str,
};
use crate::ocsf::util::{event_data_get, event_root};
use serde_json::{Map, Value};

pub fn extract_actor_name(event: &Value, data: Option<&Map<String, Value>>) -> Option<String> {
    let data_owned;
    let data = if let Some(d) = data {
        d
    } else {
        data_owned = event_data(event);
        &data_owned
    };

    if let Some(v) = event_data_get(data, &["UserId", "UserID", "user_id"]) {
        if !is_placeholder_user(Some(v)) {
            return Some(value_as_str(v).trim().to_string());
        }
    }

    if let Some(Value::String(s)) = event_data_get(data, &["ContextInfo", "context_info"]) {
        if !s.trim().is_empty() {
            let kv = parse_kv_text(s);
            if let Some(user_val) = kv.get("user") {
                if !is_placeholder_user(Some(&Value::String(user_val.clone()))) {
                    return Some(user_val.clone());
                }
            }
        }
    }

    if channel(event) == super::constants::channel_security() {
        for (domain_key, user_key) in [
            ("TargetDomainName", "TargetUserName"),
            ("SubjectDomainName", "SubjectUserName"),
        ] {
            if let Some(user) = event_data_get(data, &[user_key]) {
                if !is_placeholder_user(Some(user)) {
                    let domain = event_data_get(data, &[domain_key]);
                    let du = domain_user(domain, Some(user));
                    if !du.is_empty() {
                        return Some(du);
                    }
                }
            }
        }
    }

    if let Some(v) = event_data_get(data, &["User"]) {
        if !is_placeholder_user(Some(v)) {
            return Some(value_as_str(v).trim().to_string());
        }
    }

    if let Some(v) = event_data_get(data, &["AccountName", "account_name"]) {
        if !is_placeholder_user(Some(v)) {
            let acct = value_as_str(v).trim().to_string();
            if let Some(rest) = acct.strip_prefix(".\\") {
                return Some(rest.to_string());
            }
            return Some(acct);
        }
    }

    if let Some(Value::String(blob)) = data.get("_data_blob") {
        if !blob.trim().is_empty() {
            let kv = parse_kv_text(blob);
            if let Some(user_val) = kv.get("user") {
                if !is_placeholder_user(Some(&Value::String(user_val.clone()))) {
                    return Some(user_val.clone());
                }
            }
        }
    }

    let ud_xml = user_data_event_xml(event);
    if !ud_xml.is_empty() {
        let param1 = ud_xml.get("Param1").or_else(|| ud_xml.get("param1"));
        let param2 = ud_xml.get("Param2").or_else(|| ud_xml.get("param2"));
        if let Some(p1) = param1 {
            if !is_placeholder_user(Some(p1)) {
                return Some(domain_user(param2, Some(p1)));
            }
        }
    }

    if let Some(Value::Object(ud)) = event_root(event).get("UserData") {
        let lfc = ud
            .get("LogFileCleared")
            .or_else(|| ud.get("logfilecleared"))
            .and_then(|v| v.as_object());
        if let Some(lfc) = lfc {
            let un = lfc
                .get("SubjectUserName")
                .or_else(|| lfc.get("subjectusername"));
            let dn = lfc
                .get("SubjectDomainName")
                .or_else(|| lfc.get("subjectdomainname"));
            if let Some(un) = un {
                if !is_placeholder_user(Some(un)) {
                    return Some(domain_user(dn, Some(un)));
                }
            }
        }
    }

    None
}

pub fn finalize_canonical_fields(doc: &mut Map<String, Value>) {
    {
        let unmapped = doc
            .entry("unmapped".to_string())
            .or_insert(Value::Object(Map::<String, Value>::new()));
        if let Value::Object(unmapped) = unmapped {
            if let Some(lt) = unmapped.get("logon_type").cloned() {
                if doc.get("logon_type_id").is_none() {
                    if let Some(i) = lt.as_i64() {
                        doc.insert("logon_type_id".into(), Value::Number(i.into()));
                    } else if let Ok(i) = value_as_str(&lt).parse::<i64>() {
                        doc.insert("logon_type_id".into(), Value::Number(i.into()));
                    }
                }
            }
        }
    }

    crate::ocsf::baseline::apply_evtx_baseline_ocsf(doc, None);

    let actor_user_name = doc
        .get("actor")
        .and_then(|a| a.get("user"))
        .and_then(|u| u.get("name"))
        .and_then(|n| n.as_str())
        .map(|s| s.to_string());
    if let Some(actor_user) = actor_user_name.as_deref() {
        let user_obj = doc.get("user").and_then(|v| v.as_object());
        let needs_name = user_obj.map(|u| u.get("name").is_none()).unwrap_or(true);
        if needs_name {
            doc.entry("user".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(user) = doc.get_mut("user").unwrap() {
                user.insert(
                    "name".into(),
                    Value::String(strip_domain_for_sigma_user(actor_user)),
                );
            }
        }
    }

    if let Value::Object(meta) = doc
        .entry("metadata".to_string())
        .or_insert(Value::Object(Map::new()))
    {
        meta.entry("mapping_version".to_string())
            .or_insert_with(|| Value::String(EVTX_INDEX_MAPPING_VERSION.into()));
    }
}

#[allow(clippy::too_many_arguments)]
pub fn base_ocsf(
    event: &Value,
    time_ms: Option<i64>,
    class_uid: i64,
    type_uid: i64,
    activity_id: i64,
    category_uid: i64,
    actor_name: Option<String>,
    src_ip: Option<&str>,
    unmapped_extra: Option<Map<String, Value>>,
    disposition_id: Option<i64>,
    status_id: Option<i64>,
    actor_uid: Option<String>,
) -> Map<String, Value> {
    let computer = super::event_data::computer(event);
    let chan = channel(event);
    let ev_id = event_id(event);

    let display_channel = event_root(event)
        .get("System")
        .and_then(|s| s.get("Channel"))
        .and_then(|v| v.as_str())
        .unwrap_or(&chan);

    let mut unmapped = Map::new();
    unmapped.insert("channel".into(), Value::String(display_channel.to_string()));
    unmapped.insert(
        "event_id".into(),
        ev_id
            .map(|id| Value::Number(id.into()))
            .unwrap_or(Value::Null),
    );
    unmapped.insert(
        "time_status".into(),
        Value::String(evtx_time_status(event, time_ms).to_string()),
    );
    if let Some(extra) = unmapped_extra {
        for (k, v) in extra {
            unmapped.insert(k, v);
        }
    }
    let evtx_sys = evtx_system_summary(event);
    if !evtx_sys.is_empty() {
        unmapped.insert("evtx_system".into(), Value::Object(evtx_sys));
    }

    let mut metadata = Map::new();
    metadata.insert("version".into(), Value::String("1.7.0".into()));
    let mut product = Map::new();
    product.insert("name".into(), Value::String("FindEvil EVTX Parser".into()));
    product.insert("version".into(), Value::String("1.0".into()));
    metadata.insert("product".into(), Value::Object(product));
    metadata.insert(
        "profiles".into(),
        Value::Array(vec![Value::String("host".into())]),
    );
    metadata.insert(
        "mapping_version".into(),
        Value::String(EVTX_INDEX_MAPPING_VERSION.into()),
    );
    for (k, v) in evtx_metadata_from_system(event) {
        metadata.insert(k, v);
    }

    let mut doc = Map::new();
    doc.insert("class_uid".into(), Value::Number(class_uid.into()));
    doc.insert("type_uid".into(), Value::Number(type_uid.into()));
    doc.insert("activity_id".into(), Value::Number(activity_id.into()));
    doc.insert("category_uid".into(), Value::Number(category_uid.into()));
    doc.insert(
        "severity_id".into(),
        Value::Number(OCSF_SEVERITY_ID_INFORMATIONAL.into()),
    );
    let mut device = Map::new();
    device.insert("name".into(), Value::String(computer));
    device.insert("type_id".into(), Value::Number(0.into()));
    doc.insert("device".into(), Value::Object(device));
    doc.insert("unmapped".into(), Value::Object(unmapped));
    doc.insert("metadata".into(), Value::Object(metadata));

    if let Some(t) = time_ms {
        doc.insert("time".into(), Value::Number(t.into()));
    }

    let actor_name = actor_name_validated(actor_name.or_else(|| extract_actor_name(event, None)));

    let uid = actor_uid
        .as_deref()
        .and_then(|s| normalize_trustworthy_sid(Some(&Value::String(s.to_string()))));
    if actor_name.is_some() || uid.is_some() {
        let mut user = Map::new();
        if let Some(n) = actor_name {
            user.insert(
                "name".into(),
                Value::String(normalize_username_canonical(&n)),
            );
        }
        if let Some(u) = uid {
            user.insert("uid".into(), Value::String(u));
        }
        let mut actor = Map::new();
        actor.insert("user".into(), Value::Object(user));
        doc.insert("actor".into(), Value::Object(actor));
    }

    if let Some(ip) = normalize_endpoint_ip(src_ip) {
        let mut ep = Map::new();
        ep.insert("ip".into(), Value::String(ip));
        doc.insert("src_endpoint".into(), Value::Object(ep));
    }
    if let Some(d) = disposition_id {
        doc.insert("disposition_id".into(), Value::Number(d.into()));
    }
    if let Some(s) = status_id {
        doc.insert("status_id".into(), Value::Number(s.into()));
    }

    merge_sigma_security_eventdata(event, &mut doc);
    finalize_canonical_fields(&mut doc);
    doc
}
