use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{
    attach_identity_session_fields, event_data, event_data_get, with_evtx_event_data,
};
use super::super::system::evtx_time_to_unix_ms;
use super::super::util::{domain_user, split_windows_multiline_list, value_as_str};
use serde_json::{Map, Value};

pub fn convert_4624(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let logon_type_raw = event_data_get(&data, &["LogonType"]);
    let logon_type =
        logon_type_raw.and_then(|v| v.as_i64().or_else(|| value_as_str(v).parse().ok()));
    let target_user = event_data_get(&data, &["TargetUserName"]);
    let target_domain = event_data_get(&data, &["TargetDomainName"]);
    let ip = event_data_get(&data, &["IpAddress"]).map(value_as_str);
    let actor_name = domain_user(target_domain, target_user);
    let time_ms = evtx_time_to_unix_ms(event);
    let is_rdp = matches!(
        logon_type,
        Some(LOGON_TYPE_RDP_NEW) | Some(LOGON_TYPE_RDP_RECONNECT)
    );
    let mut unmapped_extra = with_evtx_event_data(Some(&data), {
        let mut m = Map::new();
        if let Some(lt) = logon_type {
            m.insert("logon_type".into(), Value::Number(lt.into()));
        }
        m.insert("is_rdp".into(), Value::Bool(is_rdp));
        m
    });
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, true, true);
    if is_rdp {
        return base_ocsf(
            event,
            time_ms,
            OCSF_CLASS_UID_RDP_ACTIVITY,
            OCSF_TYPE_UID_RDP_CONNECT,
            1,
            OCSF_CATEGORY_UID_NETWORK,
            if actor_name.is_empty() {
                None
            } else {
                Some(actor_name)
            },
            ip.as_deref(),
            Some(unmapped_extra),
            Some(OCSF_DISPOSITION_ID_SUCCESS),
            None,
            actor_uid,
        );
    }
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_LOGON,
        OCSF_ACTIVITY_ID_LOGON,
        OCSF_CATEGORY_UID_IAM,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name)
        },
        ip.as_deref(),
        Some(unmapped_extra),
        Some(OCSF_DISPOSITION_ID_SUCCESS),
        None,
        actor_uid,
    )
}

pub fn convert_4625(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let target_user = event_data_get(&data, &["TargetUserName"]);
    let target_domain = event_data_get(&data, &["TargetDomainName"]);
    let ip = event_data_get(&data, &["IpAddress"]).map(value_as_str);
    let logon_type = event_data_get(&data, &["LogonType"])
        .and_then(|v| v.as_i64().or_else(|| value_as_str(v).parse().ok()));
    let actor_name = domain_user(target_domain, target_user);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(Some(&data), {
        let mut m = Map::new();
        if let Some(lt) = logon_type {
            m.insert("logon_type".into(), Value::Number(lt.into()));
        }
        m.insert("is_rdp".into(), Value::Bool(false));
        m
    });
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, true, true);
    if let Some(status) = event_data_get(&data, &["Status"]) {
        unmapped_extra.insert("status_code".into(), status.clone());
    }
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_LOGON,
        OCSF_ACTIVITY_ID_LOGON,
        OCSF_CATEGORY_UID_IAM,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name)
        },
        ip.as_deref(),
        Some(unmapped_extra),
        Some(OCSF_DISPOSITION_ID_FAILURE),
        None,
        actor_uid,
    )
}

pub fn convert_4627(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let actor_name = domain_user(
        event_data_get(&data, &["TargetDomainName"]),
        event_data_get(&data, &["TargetUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(Some(&data), {
        let mut m = Map::new();
        m.insert("is_rdp".into(), Value::Bool(false));
        m
    });
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, true, true);
    let membership =
        split_windows_multiline_list(event_data_get(&data, &["GroupMembership", "MemberName"]));
    let mut group_sids = Vec::new();
    let mut group_names = Vec::new();
    for item in membership {
        if let Some(sid) =
            super::super::util::normalize_trustworthy_sid(Some(&Value::String(item.clone())))
        {
            group_sids.push(sid);
        } else {
            group_names.push(item);
        }
    }
    if !group_sids.is_empty() {
        unmapped_extra.insert(
            "group_sids".into(),
            Value::Array(group_sids.into_iter().map(Value::String).collect()),
        );
    }
    if !group_names.is_empty() {
        unmapped_extra.insert(
            "group_names".into(),
            Value::Array(group_names.into_iter().map(Value::String).collect()),
        );
    }
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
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
    )
}

pub fn convert_4634(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let actor_name = domain_user(
        event_data_get(&data, &["TargetDomainName"]),
        event_data_get(&data, &["TargetUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(Some(&data), {
        let mut m = Map::new();
        m.insert("is_rdp".into(), Value::Bool(false));
        m
    });
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, true, true);
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_LOGOFF,
        OCSF_ACTIVITY_ID_LOGOFF,
        OCSF_CATEGORY_UID_IAM,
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
    )
}

pub fn convert_4647(event: &Value) -> Map<String, Value> {
    convert_4634(event)
}

pub fn convert_4648(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let actor_name = domain_user(
        event_data_get(&data, &["SubjectDomainName"]),
        event_data_get(&data, &["SubjectUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let target_user = domain_user(
        event_data_get(&data, &["TargetDomainName"]),
        event_data_get(&data, &["TargetUserName"]),
    );
    let mut extra = Map::new();
    extra.insert("is_rdp".into(), Value::Bool(false));
    if !target_user.is_empty() {
        extra.insert("target_user".into(), Value::String(target_user));
    }
    let mut unmapped_extra = with_evtx_event_data(Some(&data), extra);
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, false, false);
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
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
    )
}

pub fn convert_4672(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let actor_name = domain_user(
        event_data_get(&data, &["SubjectDomainName"]),
        event_data_get(&data, &["SubjectUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(Some(&data), {
        let mut m = Map::new();
        m.insert("is_rdp".into(), Value::Bool(false));
        m
    });
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, false, false);
    let privileges: Vec<String> =
        split_windows_multiline_list(event_data_get(&data, &["PrivilegeList"]))
            .into_iter()
            .filter(|p| p.starts_with("Se") || p.starts_with("se"))
            .collect();
    if !privileges.is_empty() {
        unmapped_extra.insert(
            "privilege_names".into(),
            Value::Array(privileges.into_iter().map(Value::String).collect()),
        );
    }
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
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
    )
}
