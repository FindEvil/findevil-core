use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{
    event_data, event_id, event_root, tier1_preserve_data, with_evtx_event_data,
};
use super::super::system::evtx_time_to_unix_ms;
use super::super::util::{
    domain_user, is_placeholder_user, normalize_trustworthy_sid, sam_only, value_as_str,
};
use serde_json::{Map, Value};

fn log_cleared_actor(event: &Value) -> Option<String> {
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
            if un.is_some() || dn.is_some() {
                let du = domain_user(dn, un);
                if !du.is_empty() {
                    return Some(du);
                }
            }
        }
    }
    let data = event_data(event);
    let un = data.get("SubjectUserName");
    let dn = data.get("SubjectDomainName");
    if un.is_some() || dn.is_some() {
        let du = domain_user(dn, un);
        if !du.is_empty() {
            return Some(du);
        }
    }
    None
}

fn log_cleared_identity(event: &Value) -> (Option<String>, Option<String>, Map<String, Value>) {
    let preserve = tier1_preserve_data(event);
    let mut unmapped_extra = with_evtx_event_data(Some(&preserve), {
        let mut m = Map::new();
        m.insert("is_rdp".into(), Value::Bool(false));
        m
    });
    let mut actor_uid = super::super::event_data::attach_identity_session_fields(
        &mut unmapped_extra,
        &preserve,
        false,
        false,
    );
    let mut lfc = Map::new();
    if let Some(Value::Object(ud)) = event_root(event).get("UserData") {
        if let Some(Value::Object(raw)) = ud
            .get("LogFileCleared")
            .or_else(|| ud.get("logfilecleared"))
        {
            lfc = raw.clone();
        }
    }
    if lfc.is_empty() {
        let data = event_data(event);
        if data.get("Channel").is_some()
            || data.get("SubjectUserSid").is_some()
            || data.get("SubjectUserName").is_some()
        {
            lfc = data;
        }
    }
    if !lfc.is_empty() {
        if actor_uid.is_none() {
            let sid = lfc
                .get("SubjectUserSid")
                .or_else(|| lfc.get("subjectusersid"));
            actor_uid = normalize_trustworthy_sid(sid);
        }
        if !unmapped_extra.contains_key("logon_id") {
            if let Some(lid) = lfc
                .get("SubjectLogonId")
                .or_else(|| lfc.get("subjectlogonid"))
            {
                let s = value_as_str(lid).trim().to_string();
                if !s.is_empty() && s != "-" {
                    unmapped_extra.insert("logon_id".into(), Value::String(s));
                }
            }
        }
        if let Some(cleared) = lfc.get("Channel").or_else(|| lfc.get("channel")) {
            let ch = value_as_str(cleared).trim().to_string();
            if !ch.is_empty() && ch != "-" {
                unmapped_extra.insert("cleared_log_channel".into(), Value::String(ch));
            }
        }
    }
    if event_id(event) == Some(1102) && !unmapped_extra.contains_key("cleared_log_channel") {
        unmapped_extra.insert(
            "cleared_log_channel".into(),
            Value::String("Security".into()),
        );
    }
    let actor_name = log_cleared_actor(event);
    (actor_name, actor_uid, unmapped_extra)
}

fn cleared_log_display_name(channel: Option<&str>, event_id: Option<i64>) -> String {
    let raw = channel.unwrap_or("").trim();
    if raw.is_empty() {
        return if event_id == Some(1102) {
            "Security".into()
        } else {
            "Event".into()
        };
    }
    let low = raw.to_lowercase();
    if low == "security" {
        return "Security".into();
    }
    if low == "system" {
        return "System".into();
    }
    if low == "application" {
        return "Application".into();
    }
    if low == "setup" {
        return "Setup".into();
    }
    if low == "windows powershell" || low.contains("powershell") {
        return "PowerShell".into();
    }
    if low == "forwardedevents" || low == "forwarded events" {
        return "ForwardedEvents".into();
    }
    if low.contains("directory service") {
        return "Directory Service".into();
    }
    if low.contains("dns server") {
        return "DNS Server".into();
    }
    let leaf = raw.rsplit('/').next().unwrap_or(raw);
    if leaf.eq_ignore_ascii_case("operational") && raw.contains('/') {
        let provider = raw.split('/').next().unwrap_or(raw);
        return provider.replace("Microsoft-Windows-", "")[..provider.len().min(28)].to_string();
    }
    let mut name = leaf.replace("Microsoft-Windows-", "");
    if name.len() > 28 {
        name.truncate(28);
    }
    if name.is_empty() {
        "Event".into()
    } else {
        name
    }
}

fn cleared_log_message(
    username: Option<&str>,
    channel: Option<&str>,
    event_id: Option<i64>,
) -> String {
    let log_name = cleared_log_display_name(channel, event_id);
    if let Some(sam) = sam_only(username) {
        format!("{sam} cleared the {log_name} Event Log")
    } else {
        format!("{log_name} Event Log cleared")
    }
}

struct LogClearedFields {
    user: Option<String>,
    domain: Option<String>,
    sid: Option<String>,
    logon_id: Option<String>,
    cleared_channel: Option<String>,
}

fn log_cleared_subject_fields(event: &Value) -> LogClearedFields {
    let mut out = LogClearedFields {
        user: None,
        domain: None,
        sid: None,
        logon_id: None,
        cleared_channel: None,
    };
    let mut lfc = Map::new();
    if let Some(Value::Object(ud)) = event_root(event).get("UserData") {
        if let Some(Value::Object(raw)) = ud
            .get("LogFileCleared")
            .or_else(|| ud.get("logfilecleared"))
        {
            lfc = raw.clone();
        }
    }
    if lfc.is_empty() {
        lfc = event_data(event);
    }
    if let Some(un) = lfc
        .get("SubjectUserName")
        .or_else(|| lfc.get("subjectusername"))
    {
        if !is_placeholder_user(Some(un)) {
            out.user = Some(value_as_str(un).trim().to_string());
        }
    }
    if let Some(dn) = lfc
        .get("SubjectDomainName")
        .or_else(|| lfc.get("subjectdomainname"))
    {
        let d = value_as_str(dn).trim().to_string();
        if !d.is_empty() && d != "-" {
            out.domain = Some(d);
        }
    }
    out.sid = normalize_trustworthy_sid(
        lfc.get("SubjectUserSid")
            .or_else(|| lfc.get("subjectusersid")),
    );
    if let Some(lid) = lfc
        .get("SubjectLogonId")
        .or_else(|| lfc.get("subjectlogonid"))
    {
        let s = value_as_str(lid).trim().to_string();
        if !s.is_empty() && s != "-" {
            out.logon_id = Some(s);
        }
    }
    if let Some(ch) = lfc.get("Channel").or_else(|| lfc.get("channel")) {
        let c = value_as_str(ch).trim().to_string();
        if !c.is_empty() && c != "-" {
            out.cleared_channel = Some(c);
        }
    }
    if event_id(event) == Some(1102) && out.cleared_channel.is_none() {
        out.cleared_channel = Some("Security".into());
    }
    out
}

fn apply_log_cleared_first_class_objects(doc: &mut Map<String, Value>, event: &Value) {
    let fields = log_cleared_subject_fields(event);
    let unmapped_val = doc
        .get("unmapped")
        .cloned()
        .unwrap_or(Value::Object(Map::new()));
    let mut unmapped = match unmapped_val {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let cleared = fields.cleared_channel.clone().or_else(|| {
        unmapped
            .get("cleared_log_channel")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    });
    let ev_id = event_id(event);
    if let Some(ref cleared) = cleared {
        unmapped.insert("cleared_log_channel".into(), Value::String(cleared.clone()));
        let msg = cleared_log_message(fields.user.as_deref(), Some(cleared), ev_id);
        let resource = Map::from_iter([
            ("name".into(), Value::String(cleared.clone())),
            ("uid".into(), Value::String(cleared.clone())),
            (
                "type".into(),
                Value::String("Windows Event Log Channel".into()),
            ),
            ("desc".into(), Value::String(msg.clone())),
        ]);
        doc.insert(
            "resources".into(),
            Value::Array(vec![Value::Object(resource)]),
        );
        doc.insert("message".into(), Value::String(msg));
    }
    let sam = fields.user.as_deref();
    let domain = fields.domain.as_deref();
    let sid = fields.sid.as_deref();
    let logon_id = fields
        .logon_id
        .as_deref()
        .or_else(|| unmapped.get("logon_id").and_then(|v| v.as_str()));
    if sam.is_some() || sid.is_some() {
        let mut actor_user = Map::new();
        actor_user.insert("type_id".into(), Value::Number(1.into()));
        actor_user.insert("type".into(), Value::String("User".into()));
        if let Some(s) = sam {
            actor_user.insert("name".into(), Value::String(s.to_string()));
        }
        if let Some(d) = domain {
            actor_user.insert("domain".into(), Value::String(d.to_string()));
        }
        if let Some(s) = sid {
            actor_user.insert("uid".into(), Value::String(s.to_string()));
        }
        let mut actor = Map::new();
        actor.insert("user".into(), Value::Object(actor_user.clone()));
        if let Some(lid) = logon_id {
            actor.insert(
                "session".into(),
                Value::Object(Map::from_iter([(
                    "uid".into(),
                    Value::String(lid.to_string()),
                )])),
            );
            unmapped.insert("logon_id".into(), Value::String(lid.to_string()));
        }
        doc.insert("actor".into(), Value::Object(actor));
        let mut user_obj = Map::new();
        user_obj.insert("type_id".into(), Value::Number(1.into()));
        user_obj.insert("type".into(), Value::String("User".into()));
        if let Some(s) = sam {
            user_obj.insert("name".into(), Value::String(s.to_string()));
        }
        if let Some(d) = domain {
            user_obj.insert("domain".into(), Value::String(d.to_string()));
        }
        if let Some(s) = sid {
            user_obj.insert("uid".into(), Value::String(s.to_string()));
        }
        doc.insert("user".into(), Value::Object(user_obj));
    }
    doc.insert("unmapped".into(), Value::Object(unmapped));
}

pub fn convert_log_cleared(event: &Value) -> Map<String, Value> {
    let (actor_name, actor_uid, unmapped_extra) = log_cleared_identity(event);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
        actor_name,
        None,
        Some(unmapped_extra),
        None,
        None,
        actor_uid,
    );
    doc.insert(
        "severity_id".into(),
        Value::Number(OCSF_SEVERITY_ID_MEDIUM.into()),
    );
    apply_log_cleared_first_class_objects(&mut doc, event);
    doc
}

pub fn convert_104(event: &Value) -> Map<String, Value> {
    convert_log_cleared(event)
}

pub fn convert_1102(event: &Value) -> Map<String, Value> {
    convert_log_cleared(event)
}

pub fn convert_1100(event: &Value) -> Map<String, Value> {
    let time_ms = evtx_time_to_unix_ms(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("is_rdp".into(), Value::Bool(false));
    unmapped_extra.insert("event_log_service_shutdown".into(), Value::Bool(true));
    unmapped_extra.insert(
        "evtx_event_data".into(),
        Value::Object(tier1_preserve_data(event)),
    );
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        None,
        None,
        Some(unmapped_extra),
        None,
        None,
        None,
    );
    doc.insert(
        "severity_id".into(),
        Value::Number(OCSF_SEVERITY_ID_MEDIUM.into()),
    );
    doc
}
