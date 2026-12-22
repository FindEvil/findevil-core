//! Universal Host-profile baseline fill (`_apply_evtx_baseline_ocsf`).

use crate::ocsf::constants::*;
use crate::ocsf::event_data::{baseline_data_blobs, computer, first_field_from_event_data_blobs};
use crate::ocsf::identity::normalize_username_canonical;
use crate::ocsf::util::event_root;
use crate::ocsf::util::{
    ensure_user_type, fill_endpoint, is_placeholder_user, merge_process_fields,
    normalize_endpoint_ip, normalize_trustworthy_sid, parse_optional_pid, parse_optional_port,
    process_fields_from_path, split_user_name_domain, strip_domain_for_sigma_user, value_as_str,
    windows_level_to_severity_id,
};
use serde_json::{Map, Number, Value};

pub fn apply_evtx_baseline_ocsf(doc: &mut Map<String, Value>, event: Option<&Value>) {
    let blobs = baseline_data_blobs(doc, event);
    let mut unmapped = match doc.get_mut("unmapped") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    let code = doc
        .get("metadata")
        .and_then(|m| m.get("event_code"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // device
    let mut device = match doc.get_mut("device") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    let mut host_name = device
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if (host_name.is_empty() || host_name == "unknown") && event.is_some() {
        host_name = computer(event.unwrap());
    }
    if host_name.is_empty() || host_name == "unknown" {
        if let Some(Value::Object(evtx_sys)) = unmapped.get("evtx_system") {
            host_name = evtx_sys
                .get("computer")
                .map(|v| value_as_str(v).trim().to_string())
                .unwrap_or_default();
        }
    }
    if !host_name.is_empty() && host_name != "unknown" {
        device
            .entry("name".to_string())
            .or_insert(Value::String(host_name.clone()));
        let short = host_name
            .split('.')
            .next()
            .unwrap_or(&host_name)
            .to_string();
        device
            .entry("hostname".to_string())
            .or_insert(Value::String(short));
        if host_name.contains('.') && !device.contains_key("domain") {
            if let Some((_h, dom)) = host_name.split_once('.') {
                device.insert("domain".into(), Value::String(dom.to_string()));
            }
        }
    }
    device.entry("type_id".to_string()).or_insert(json_num(0));
    device
        .entry("type".to_string())
        .or_insert(Value::String("Unknown".into()));
    let os = device.get("os").and_then(|v| v.as_object());
    if os.map(|o| o.get("type").is_none()).unwrap_or(true) {
        let mut os_map = Map::new();
        os_map.insert("type_id".into(), json_num(100));
        os_map.insert("type".into(), Value::String("Windows".into()));
        device.insert("os".into(), Value::Object(os_map));
    }
    if !device.is_empty() {
        if let Some(slot) = doc.get_mut("device") {
            *slot = Value::Object(device);
        } else {
            doc.insert("device".into(), Value::Object(device));
        }
    }

    // actor.user
    let mut actor = match doc.get_mut("actor") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    let mut actor_user = match actor.get_mut("user") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    split_user_name_domain(&mut actor_user);

    if actor_user.get("uid").is_none() {
        if let Some(s) = first_field_from_event_data_blobs(
            &blobs,
            &["SubjectUserSid", "TargetUserSid", "TargetSid", "UserSid"],
        ) {
            if let Some(sid) = normalize_trustworthy_sid(Some(&Value::String(s))) {
                actor_user.insert("uid".into(), Value::String(sid));
            }
        }
    }
    if actor_user.get("name").is_none() {
        if let Some(un) = first_field_from_event_data_blobs(
            &blobs,
            &[
                "SubjectUserName",
                "TargetUserName",
                "User",
                "UserId",
                "AccountName",
            ],
        ) {
            if !is_placeholder_user(Some(&Value::String(un.clone()))) {
                actor_user.insert(
                    "name".into(),
                    Value::String(normalize_username_canonical(un.trim())),
                );
                if let Some(dn) = first_field_from_event_data_blobs(
                    &blobs,
                    &["SubjectDomainName", "TargetDomainName"],
                ) {
                    if !dn.is_empty() && dn != "-" && !actor_user.contains_key("domain") {
                        actor_user.insert("domain".into(), Value::String(dn));
                    }
                }
                split_user_name_domain(&mut actor_user);
            }
        }
    }
    if actor_user.contains_key("name") || actor_user.contains_key("uid") {
        ensure_user_type(&mut actor_user);
        if let Some(slot) = actor.get_mut("user") {
            *slot = Value::Object(actor_user);
        } else {
            actor.insert("user".into(), Value::Object(actor_user));
        }
    }

    let mut session = match actor.get_mut("session") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    if session.get("uid").is_none() {
        let lid = unmapped
            .get("logon_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| {
                first_field_from_event_data_blobs(
                    &blobs,
                    &["SubjectLogonId", "TargetLogonId", "LogonId"],
                )
            });
        if let Some(lid) = lid {
            session.insert("uid".into(), Value::String(lid.clone()));
            unmapped.insert("logon_id".into(), Value::String(lid));
        }
    } else if !unmapped.contains_key("logon_id") {
        if let Some(uid) = session.get("uid") {
            unmapped.insert("logon_id".into(), uid.clone());
        }
    }
    if session.contains_key("uid") {
        if let Some(slot) = actor.get_mut("session") {
            *slot = Value::Object(session);
        } else {
            actor.insert("session".into(), Value::Object(session));
        }
    }
    if !actor.is_empty() {
        if let Some(slot) = doc.get_mut("actor") {
            *slot = Value::Object(actor);
        } else {
            doc.insert("actor".into(), Value::Object(actor));
        }
    }

    if !unmapped.contains_key("logon_id") {
        if let Some(lid) = first_field_from_event_data_blobs(
            &blobs,
            &["SubjectLogonId", "TargetLogonId", "LogonId"],
        ) {
            unmapped.insert("logon_id".into(), Value::String(lid));
        }
    }

    // top-level user
    let mut user_obj = match doc.get_mut("user") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    split_user_name_domain(&mut user_obj);
    if user_obj.get("uid").is_none() {
        if let Some(s) = first_field_from_event_data_blobs(
            &blobs,
            &["TargetUserSid", "TargetSid", "SubjectUserSid", "UserSid"],
        ) {
            if let Some(sid) = normalize_trustworthy_sid(Some(&Value::String(s))) {
                user_obj.insert("uid".into(), Value::String(sid));
            }
        }
    }
    if user_obj.get("name").is_none() {
        if let Some(un) = first_field_from_event_data_blobs(
            &blobs,
            &[
                "TargetUserName",
                "SubjectUserName",
                "User",
                "UserId",
                "AccountName",
            ],
        ) {
            if !is_placeholder_user(Some(&Value::String(un.clone()))) {
                user_obj.insert(
                    "name".into(),
                    Value::String(normalize_username_canonical(un.trim())),
                );
                if let Some(dn) = first_field_from_event_data_blobs(
                    &blobs,
                    &["TargetDomainName", "SubjectDomainName"],
                ) {
                    if !dn.is_empty() && dn != "-" && !user_obj.contains_key("domain") {
                        user_obj.insert("domain".into(), Value::String(dn));
                    }
                }
                split_user_name_domain(&mut user_obj);
            }
        }
    }
    if user_obj.get("name").is_none() {
        if let Some(actor_u) = doc
            .get("actor")
            .and_then(|a| a.get("user"))
            .and_then(|u| u.as_object())
        {
            if let Some(name) = actor_u.get("name").and_then(|v| v.as_str()) {
                user_obj.insert(
                    "name".into(),
                    Value::String(strip_domain_for_sigma_user(name)),
                );
                if let Some(d) = actor_u.get("domain") {
                    if !user_obj.contains_key("domain") {
                        user_obj.insert("domain".into(), d.clone());
                    }
                }
                if let Some(uid) = actor_u.get("uid") {
                    if !user_obj.contains_key("uid") {
                        user_obj.insert("uid".into(), uid.clone());
                    }
                }
            }
        }
    }
    if user_obj.contains_key("name") || user_obj.contains_key("uid") {
        ensure_user_type(&mut user_obj);
        if let Some(slot) = doc.get_mut("user") {
            *slot = Value::Object(user_obj);
        } else {
            doc.insert("user".into(), Value::Object(user_obj));
        }
    }

    if !unmapped.contains_key("cleared_log_channel") {
        if code.as_str() == "1102" {
            unmapped.insert(
                "cleared_log_channel".into(),
                Value::String("Security".into()),
            );
        } else if let Some(ch) = first_field_from_event_data_blobs(&blobs, &["Channel"]) {
            if code.as_str() == "104"
                || blobs.iter().any(|b| {
                    b.contains_key("LogFileCleared")
                        || b.contains_key("logfilecleared")
                        || b.keys().any(|k| k.eq_ignore_ascii_case("logfilecleared"))
                        || b.contains_key("SubjectLogonId")
                })
            {
                unmapped.insert("cleared_log_channel".into(), Value::String(ch));
            }
        }
    }

    let src_ip = normalize_endpoint_ip(
        first_field_from_event_data_blobs(
            &blobs,
            &[
                "IpAddress",
                "SourceAddress",
                "ClientAddress",
                "Source Network Address",
            ],
        )
        .as_deref(),
    );
    let src_name = first_field_from_event_data_blobs(
        &blobs,
        &["WorkstationName", "Workstation", "SourceHostname"],
    );
    let src_port = parse_optional_port(
        first_field_from_event_data_blobs(&blobs, &["IpPort", "SourcePort"])
            .map(Value::String)
            .as_ref(),
    );
    fill_endpoint(
        doc,
        "src_endpoint",
        src_ip.as_deref(),
        src_name.as_deref(),
        src_name.as_deref(),
        src_port,
    );

    let dst_ip = normalize_endpoint_ip(
        first_field_from_event_data_blobs(
            &blobs,
            &[
                "DestAddress",
                "DestinationIp",
                "DestinationAddress",
                "DestIp",
            ],
        )
        .as_deref(),
    );
    let dst_port = parse_optional_port(
        first_field_from_event_data_blobs(&blobs, &["DestPort", "DestinationPort"])
            .map(Value::String)
            .as_ref(),
    );
    fill_endpoint(doc, "dst_endpoint", dst_ip.as_deref(), None, None, dst_port);

    let mut proc_fields = Map::new();
    let pid_from_field = first_field_from_event_data_blobs(
        &blobs,
        &[
            "ProcessId",
            "ProcessID",
            "NewProcessId",
            "SubjectProcessId",
            "CallerProcessId",
            "ClientProcessId",
        ],
    )
    .map(Value::String);
    let pid = parse_optional_pid(pid_from_field.as_ref())
        .or_else(|| {
            event.and_then(|ev| {
                let system = event_root(ev).get("System")?.as_object()?;
                let exe = system.get("Execution")?.as_object()?;
                let ea = exe
                    .get("#attributes")
                    .or_else(|| exe.get("Attributes"))?
                    .as_object()?;
                {
                    let pid_val = ea
                        .get("ProcessID")
                        .or_else(|| ea.get("ProcessId"))
                        .map(|v| Value::String(value_as_str(v)));
                    parse_optional_pid(pid_val.as_ref())
                }
            })
        })
        .or_else(|| {
            if let Some(Value::Object(evtx_sys)) = unmapped.get("evtx_system") {
                parse_optional_pid(evtx_sys.get("execution_process_id"))
            } else {
                None
            }
        });
    if let Some(pid) = pid {
        proc_fields.insert("pid".into(), json_num(pid));
    }
    if let Some(image) = first_field_from_event_data_blobs(
        &blobs,
        &[
            "ProcessName",
            "Image",
            "NewProcessName",
            "CallerProcessName",
            "ClientProcessName",
        ],
    ) {
        proc_fields.extend(process_fields_from_path(&image));
    }
    if let Some(cmd) =
        first_field_from_event_data_blobs(&blobs, &["CommandLine", "ProcessCommandLine"])
    {
        proc_fields.insert("cmd_line".into(), Value::String(cmd));
    }

    let mut parent_fields = Map::new();
    let ppid_val =
        first_field_from_event_data_blobs(&blobs, &["ParentProcessId", "ParentProcessID"])
            .map(Value::String);
    if let Some(ppid) = parse_optional_pid(ppid_val.as_ref()) {
        parent_fields.insert("pid".into(), json_num(ppid));
    }
    if let Some(pi) =
        first_field_from_event_data_blobs(&blobs, &["ParentProcessName", "ParentImage"])
    {
        parent_fields.extend(process_fields_from_path(&pi));
    }
    if let Some(pc) = first_field_from_event_data_blobs(&blobs, &["ParentCommandLine"]) {
        parent_fields.insert("cmd_line".into(), Value::String(pc));
    }

    if !proc_fields.is_empty() || !parent_fields.is_empty() {
        let mut actor = match doc.get_mut("actor") {
            Some(Value::Object(m)) => std::mem::take(m),
            _ => Map::new(),
        };
        let empty = Map::new();
        let mut actor_proc = merge_process_fields(
            actor
                .get("process")
                .and_then(|v| v.as_object())
                .unwrap_or(&empty),
            &proc_fields,
        );
        if !parent_fields.is_empty() {
            let parent = merge_process_fields(
                actor_proc
                    .get("parent_process")
                    .and_then(|v| v.as_object())
                    .unwrap_or(&empty),
                &parent_fields,
            );
            actor_proc.insert("parent_process".into(), Value::Object(parent));
        }
        if !actor_proc.is_empty() {
            actor.insert("process".into(), Value::Object(actor_proc));
            if let Some(slot) = doc.get_mut("actor") {
                *slot = Value::Object(actor);
            } else {
                doc.insert("actor".into(), Value::Object(actor));
            }
        }

        let mut top_proc = merge_process_fields(
            doc.get("process")
                .and_then(|v| v.as_object())
                .unwrap_or(&empty),
            &proc_fields,
        );
        if !parent_fields.is_empty() {
            let parent = merge_process_fields(
                top_proc
                    .get("parent_process")
                    .and_then(|v| v.as_object())
                    .unwrap_or(&empty),
                &parent_fields,
            );
            top_proc.insert("parent_process".into(), Value::Object(parent));
        }
        if !top_proc.is_empty() {
            if let Some(slot) = doc.get_mut("process") {
                *slot = Value::Object(top_proc);
            } else {
                doc.insert("process".into(), Value::Object(top_proc));
            }
        }
    }

    if doc.get("logon_type_id").is_none() {
        let lt = first_field_from_event_data_blobs(&blobs, &["LogonType"])
            .or_else(|| unmapped.get("logon_type").map(value_as_str));
        if let Some(lt) = lt {
            if let Ok(i) = lt.parse::<i64>() {
                doc.insert("logon_type_id".into(), json_num(i));
            }
        }
    }

    if doc.get("status_code").is_none() {
        if let Some(status) =
            first_field_from_event_data_blobs(&blobs, &["Status", "SubStatus", "FailureCode"])
        {
            doc.insert("status_code".into(), Value::String(status.clone()));
            unmapped
                .entry("status_code".to_string())
                .or_insert_with(|| Value::String(status));
        }
    }

    let mut win_svc = match doc.get_mut("win_service") {
        Some(Value::Object(m)) => std::mem::take(m),
        _ => Map::new(),
    };
    if let Some(svc_name) = first_field_from_event_data_blobs(&blobs, &["ServiceName"]) {
        if win_svc.get("name").is_none() {
            win_svc.insert("name".into(), Value::String(svc_name));
        }
    }
    if let Some(svc_path) =
        first_field_from_event_data_blobs(&blobs, &["ServiceFileName", "ImagePath"])
    {
        if win_svc.get("cmd_line").is_none() {
            win_svc.insert("cmd_line".into(), Value::String(svc_path));
        }
    }
    if !win_svc.is_empty() {
        if let Some(slot) = doc.get_mut("win_service") {
            *slot = Value::Object(win_svc);
        } else {
            doc.insert("win_service".into(), Value::Object(win_svc));
        }
    }

    let sev = doc.get("severity_id").and_then(|v| v.as_i64());
    if sev.is_none() || sev == Some(OCSF_SEVERITY_ID_INFORMATIONAL) {
        let level = event.and_then(|ev| event_root(ev).get("System").and_then(|s| s.get("Level")));
        let level = level.or_else(|| unmapped.get("evtx_system").and_then(|v| v.get("level")));
        if let Some(mapped) = windows_level_to_severity_id(level) {
            doc.insert("severity_id".into(), json_num(mapped));
        }
    }

    let meta = doc
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(meta) = meta {
        if meta.get("sequence").is_none() {
            if let Some(Value::Object(evtx_sys)) = unmapped.get("evtx_system") {
                if let Some(erid) = evtx_sys.get("event_record_id") {
                    if let Some(i) = erid.as_i64() {
                        meta.insert("sequence".into(), json_num(i));
                    } else {
                        meta.insert("sequence".into(), erid.clone());
                    }
                }
            }
        }
        meta.entry("mapping_version".to_string())
            .or_insert_with(|| Value::String(EVTX_INDEX_MAPPING_VERSION.into()));
        meta.entry("profiles".to_string())
            .or_insert(Value::Array(vec![Value::String("host".into())]));
    }

    if let Some(slot) = doc.get_mut("unmapped") {
        *slot = Value::Object(unmapped);
    } else {
        doc.insert("unmapped".into(), Value::Object(unmapped));
    }
}

fn json_num(v: i64) -> Value {
    Value::Number(Number::from(v))
}
