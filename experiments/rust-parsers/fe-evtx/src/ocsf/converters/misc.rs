use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{
    attach_identity_session_fields, event_data, event_data_get, with_evtx_event_data,
};
use super::super::identity::normalize_username_canonical;
use super::super::system::evtx_time_to_unix_ms;
use super::super::util::{
    domain_user, ensure_user_type, is_placeholder_user, normalize_trustworthy_sid,
    parse_optional_pid, process_fields_from_path, sam_only, split_user_name_domain, value_as_str,
};
use serde_json::{Map, Value};

pub fn convert_service_install(event: &Value, preserve_event_data: bool) -> Map<String, Value> {
    let data = event_data(event);
    let service_name = event_data_get(&data, &["ServiceName"]);
    let service_file = event_data_get(&data, &["ServiceFileName", "ImagePath"]);
    let actor_name = domain_user(
        event_data_get(&data, &["SubjectDomainName"]),
        event_data_get(&data, &["SubjectUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let unmapped_extra = if preserve_event_data {
        with_evtx_event_data(
            Some(&data),
            Map::from_iter([("is_rdp".into(), Value::Bool(false))]),
        )
    } else {
        Map::from_iter([("is_rdp".into(), Value::Bool(false))])
    };
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY,
        OCSF_TYPE_UID_WIN_SVC_CREATE,
        1,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name)
        },
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    );
    let mut win_svc = Map::new();
    if let Some(n) = service_name {
        win_svc.insert("name".into(), n.clone());
    }
    if let Some(f) = service_file {
        win_svc.insert("cmd_line".into(), f.clone());
    }
    if !win_svc.is_empty() {
        doc.insert("win_service".into(), Value::Object(win_svc));
    }
    doc
}

pub fn convert_4697(event: &Value) -> Map<String, Value> {
    convert_service_install(event, true)
}

pub fn convert_7045(event: &Value) -> Map<String, Value> {
    convert_service_install(event, true)
}

pub fn convert_4798(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let actor_name = domain_user(
        event_data_get(&data, &["SubjectDomainName"]),
        event_data_get(&data, &["SubjectUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(
        Some(&data),
        Map::from_iter([("is_rdp".into(), Value::Bool(false))]),
    );
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, false, false);
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name.clone())
        },
        None,
        Some(unmapped_extra),
        None,
        None,
        actor_uid,
    );
    let target_user = event_data_get(&data, &["TargetUserName"]);
    let target_domain = event_data_get(&data, &["TargetDomainName"]);
    let target_sid =
        normalize_trustworthy_sid(event_data_get(&data, &["TargetUserSid", "TargetSid"]));
    let mut user_obj = Map::new();
    if let Some(tu) = target_user {
        if !is_placeholder_user(Some(tu)) {
            user_obj.insert(
                "name".into(),
                Value::String(normalize_username_canonical(value_as_str(tu).trim())),
            );
            if let Some(td) = target_domain {
                let d = value_as_str(td);
                let dt = d.trim();
                if !dt.is_empty() && dt != "-" {
                    user_obj.insert("domain".into(), Value::String(dt.to_string()));
                }
            }
            split_user_name_domain(&mut user_obj);
        }
    }
    if let Some(sid) = target_sid {
        user_obj.insert("uid".into(), Value::String(sid));
    }
    if !user_obj.is_empty() {
        ensure_user_type(&mut user_obj);
        doc.insert("user".into(), Value::Object(user_obj));
    }
    let caller_path = event_data_get(&data, &["CallerProcessName"]);
    let caller_pid = parse_optional_pid(event_data_get(&data, &["CallerProcessId"]));
    let mut proc = Map::new();
    if let Some(p) = caller_path {
        let ps = value_as_str(p).trim().to_string();
        if !ps.is_empty() && ps != "-" {
            proc.extend(process_fields_from_path(&ps));
        }
    }
    if let Some(pid) = caller_pid {
        proc.insert("pid".into(), Value::Number(pid.into()));
    }
    if !proc.is_empty() {
        doc.insert("process".into(), Value::Object(proc.clone()));
        let mut actor = doc
            .get("actor")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        actor.insert("process".into(), Value::Object(proc));
        doc.insert("actor".into(), Value::Object(actor));
    }
    let subject_label = sam_only(Some(&actor_name));
    let target_label = sam_only(Some(&domain_user(target_domain, target_user)));
    let proc_leaf = caller_path.map(|p| {
        value_as_str(p)
            .replace('/', "\\")
            .trim_end_matches('\\')
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_string()
    });
    let proc_part = proc_leaf
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    let message = match (subject_label.as_deref(), target_label.as_deref()) {
        (Some(sub), Some(tgt)) if sub.eq_ignore_ascii_case(tgt) => {
            format!("{sub} enumerated their own local groups{proc_part}")
        }
        (Some(sub), Some(tgt)) => format!("{sub} enumerated {tgt}'s local groups{proc_part}"),
        (Some(sub), None) => format!("{sub} enumerated local group membership{proc_part}"),
        (None, Some(tgt)) => format!("{tgt}'s local groups enumerated{proc_part}"),
        _ => format!("Local group membership enumerated{proc_part}"),
    };
    doc.insert("message".into(), Value::String(message));
    doc
}

pub fn convert_5379(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let actor_name = domain_user(
        event_data_get(&data, &["SubjectDomainName"]),
        event_data_get(&data, &["SubjectUserName"]),
    );
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = with_evtx_event_data(
        Some(&data),
        Map::from_iter([("is_rdp".into(), Value::Bool(false))]),
    );
    let actor_uid = attach_identity_session_fields(&mut unmapped_extra, &data, false, false);
    let target_name_owned = event_data_get(&data, &["TargetName"]).map(value_as_str);
    let target_name = target_name_owned.as_ref();
    if let Some(tn) = target_name {
        let s = tn.trim();
        if !s.is_empty() && s != "-" {
            unmapped_extra.insert("credential_target".into(), Value::String(s.to_string()));
        }
    }
    if let Some(count_raw) = event_data_get(&data, &["CountOfCredentialsReturned"]) {
        if let Some(i) = count_raw.as_i64() {
            unmapped_extra.insert(
                "count_of_credentials_returned".into(),
                Value::Number(i.into()),
            );
        } else if let Ok(i) = value_as_str(count_raw).parse::<i64>() {
            unmapped_extra.insert(
                "count_of_credentials_returned".into(),
                Value::Number(i.into()),
            );
        } else {
            unmapped_extra.insert("count_of_credentials_returned".into(), count_raw.clone());
        }
    }
    if let Some(ret) = event_data_get(&data, &["ReturnCode"]) {
        unmapped_extra.insert("return_code".into(), ret.clone());
        let succeeded = ret
            .as_i64()
            .map(|i| i == 0)
            .unwrap_or_else(|| matches!(value_as_str(ret).trim(), "0" | "0x0" | "0x00"));
        unmapped_extra.insert("credential_read_succeeded".into(), Value::Bool(succeeded));
    }
    if let Some(op) = event_data_get(&data, &["ReadOperation"]) {
        unmapped_extra.insert("read_operation".into(), op.clone());
    }
    if let Some(ct) = event_data_get(&data, &["Type"]) {
        unmapped_extra.insert("credential_read_type".into(), ct.clone());
    }
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name.clone())
        },
        None,
        Some(unmapped_extra.clone()),
        None,
        None,
        actor_uid,
    );
    let who = sam_only(Some(&actor_name));
    let succeeded = unmapped_extra
        .get("credential_read_succeeded")
        .and_then(|v| v.as_bool());
    let verb = match succeeded {
        Some(true) => "successfully read",
        Some(false) => "failed to read",
        None => "read",
    };
    let count_part = match unmapped_extra.get("count_of_credentials_returned") {
        Some(Value::Number(n)) if n.as_i64() == Some(1) => "1 credential".to_string(),
        Some(Value::Number(n)) => format!("{n} credentials"),
        _ => "credentials".to_string(),
    };
    let mut target_short = None;
    if let Some(tn) = target_name {
        let raw_t = tn.trim();
        if !raw_t.is_empty() && raw_t != "-" {
            let mut m_target = None;
            for needle in ["target=", "Target="] {
                if let Some(pos) = raw_t.find(needle) {
                    m_target = Some(
                        raw_t[pos + needle.len()..]
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string(),
                    );
                    break;
                }
            }
            target_short = if let Some(mt) = m_target {
                Some(mt)
            } else if raw_t.to_lowercase().contains("name=") {
                let mut ts = raw_t
                    .split("name=")
                    .nth(1)
                    .unwrap_or("")
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let low = raw_t.to_lowercase();
                if low.contains("(token)") {
                    ts = format!("token {ts}");
                } else if low.contains("(cert)") {
                    ts = format!("cert {ts}");
                }
                Some(ts)
            } else {
                Some(
                    raw_t
                        .replace("WindowsLive:", "")
                        .replace("MicrosoftAccount:", "")
                        .replace("LegacyGeneric:", ""),
                )
            };
            if let Some(ref mut ts) = target_short {
                if ts.len() > 40 {
                    ts.truncate(39);
                    ts.push('…');
                }
            }
        }
    }
    let mut msg = if let Some(w) = who {
        format!("{w} {verb} {count_part} from Credential Manager")
    } else {
        format!("{verb} {count_part} from Credential Manager")
    };
    if let Some(ts) = target_short {
        msg = format!("{msg} ({ts})");
    }
    doc.insert("message".into(), Value::String(msg));
    if let Some(tn) = target_name {
        let s = tn.trim();
        if !s.is_empty() && s != "-" {
            let resource = Map::from_iter([
                ("name".into(), Value::String(s.to_string())),
                (
                    "type".into(),
                    Value::String("Credential Manager target".into()),
                ),
            ]);
            doc.insert(
                "resources".into(),
                Value::Array(vec![Value::Object(resource)]),
            );
        }
    }
    if let Some(pid) = parse_optional_pid(event_data_get(&data, &["ClientProcessId"])) {
        let mut proc = doc
            .get("process")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        proc.insert("pid".into(), Value::Number(pid.into()));
        doc.insert("process".into(), Value::Object(proc.clone()));
        let mut actor = doc
            .get("actor")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let mut actor_proc = actor
            .get("process")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        actor_proc.insert("pid".into(), Value::Number(pid.into()));
        actor.insert("process".into(), Value::Object(actor_proc));
        doc.insert("actor".into(), Value::Object(actor));
    }
    doc
}
