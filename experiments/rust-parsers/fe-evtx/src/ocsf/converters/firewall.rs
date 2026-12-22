use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{
    attach_identity_session_fields, event_data, event_data_get, event_id, with_evtx_event_data,
};
use super::super::system::evtx_time_to_unix_ms;
use super::super::util::{domain_user, value_as_str};
use serde_json::{Map, Value};

pub fn convert_firewall_policy_change(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let ev_id = event_id(event).unwrap_or(0);
    let (activity_key, summary) = match ev_id {
        4946 => ("create", "Windows Firewall rule added"),
        4947 => ("update", "Windows Firewall rule modified"),
        4948 => ("delete", "Windows Firewall rule deleted"),
        4950 => ("other", "Windows Firewall setting changed"),
        4954 => ("other", "Windows Firewall Group Policy settings applied"),
        4956 => ("other", "Windows Firewall active profile changed"),
        4957 => ("other", "Windows Firewall did not apply a rule"),
        4958 => ("other", "Windows Firewall rule apply error"),
        _ => ("other", "Windows Firewall policy change"),
    };
    let actor_name = domain_user(
        event_data_get(&data, &["SubjectDomainName"]),
        event_data_get(&data, &["SubjectUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(
        Some(&data),
        Map::from_iter([("is_rdp".into(), Value::Bool(false))]),
    );
    unmapped_extra.insert(
        "firewall_change_activity".into(),
        Value::String(activity_key.to_string()),
    );
    for (key, out_key) in [
        ("RuleId", "firewall_rule_id"),
        ("RuleID", "firewall_rule_id"),
        ("RuleName", "firewall_rule_name"),
        ("ProfileChanged", "firewall_profile"),
        ("Profile", "firewall_profile"),
        ("SettingType", "firewall_setting_type"),
        ("SettingValueType", "firewall_setting_type"),
    ] {
        if let Some(v) = event_data_get(&data, &[key]) {
            let s = value_as_str(v);
            let t = s.trim();
            if !t.is_empty() && t != "-" && !unmapped_extra.contains_key(out_key) {
                unmapped_extra.insert(out_key.into(), Value::String(t.to_string()));
            }
        }
    }
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, false, false);
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_NETWORK_ACTIVITY,
        OCSF_TYPE_UID_NETWORK_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_NETWORK,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name)
        },
        None,
        Some(unmapped_extra),
        None,
        None,
        actor_uid,
    );
    let rule_name = event_data_get(&data, &["RuleName"]).map(value_as_str);
    let rule_id = event_data_get(&data, &["RuleId", "RuleID"]).map(value_as_str);
    let name_part = if let Some(rn) = rule_name {
        let s = rn.trim();
        if !s.is_empty() && s != "-" {
            format!(": {s}")
        } else if let Some(rid) = rule_id {
            let t = rid.trim();
            if !t.is_empty() && t != "-" {
                format!(": {t}")
            } else {
                String::new()
            }
        } else {
            String::new()
        }
    } else if let Some(rid) = rule_id {
        let t = rid.trim();
        if !t.is_empty() && t != "-" {
            format!(": {t}")
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    doc.insert(
        "message".into(),
        Value::String(format!("{summary}{name_part}")),
    );
    doc
}
