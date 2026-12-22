use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{
    attach_identity_session_fields, event_data, event_data_get, tier1_preserve_data,
    user_data_event_xml, with_evtx_event_data,
};
use super::super::system::{evtx_time_to_unix_ms, system_security_userid};
use super::super::util::{domain_user, fill_endpoint, normalize_endpoint_ip, value_as_str};
use serde_json::{Map, Value};

fn host_label_for_message(computer: &str) -> String {
    let comp = computer.trim();
    if comp.is_empty() || comp == "unknown" {
        return String::new();
    }
    comp.split('.').next().unwrap_or(comp).to_string()
}

fn fill_src_endpoint_from_host(doc: &mut Map<String, Value>, computer: &str) {
    let comp = computer.trim();
    if comp.is_empty() || comp == "unknown" {
        return;
    }
    if let Some(ip) = normalize_endpoint_ip(Some(comp)) {
        fill_endpoint(doc, "src_endpoint", Some(&ip), Some(comp), Some(comp), None);
        return;
    }
    let host_short = comp.split('.').next().unwrap_or(comp);
    fill_endpoint(
        doc,
        "src_endpoint",
        None,
        Some(comp),
        Some(host_short),
        None,
    );
}

fn fill_dst_endpoint_from_server(doc: &mut Map<String, Value>, server: &str) {
    let target = server.trim();
    if target.is_empty() {
        return;
    }
    if let Some(ip) = normalize_endpoint_ip(Some(target)) {
        fill_endpoint(doc, "dst_endpoint", Some(&ip), Some(target), None, None);
        return;
    }
    let host_short = target.split('.').next().unwrap_or(target);
    fill_endpoint(
        doc,
        "dst_endpoint",
        None,
        Some(target),
        Some(host_short),
        None,
    );
}

fn rdp_client_server_target(data: &Map<String, Value>) -> Option<String> {
    let name = event_data_get(data, &["Name"]);
    let value = event_data_get(data, &["Value"]);
    if let Some(v) = value {
        let vs = value_as_str(v);
        let t = vs.trim();
        if !t.is_empty()
            && t != "-"
            && (name.is_none()
                || name
                    .map(|n| {
                        let s = value_as_str(n).trim().to_lowercase();
                        s.is_empty() || s == "server name" || s == "server"
                    })
                    .unwrap_or(true))
        {
            return Some(t.to_string());
        }
    }
    for key in ["ServerName", "Server", "Destination", "RemoteServer"] {
        if let Some(v) = event_data_get(data, &[key]) {
            let vs = value_as_str(v);
            let t = vs.trim();
            if !t.is_empty() && t != "-" {
                return Some(t.to_string());
            }
        }
    }
    None
}

pub fn convert_1149(event: &Value) -> Map<String, Value> {
    let ud = user_data_event_xml(event);
    let param1 = ud.get("Param1").or_else(|| ud.get("param1"));
    let param2 = ud.get("Param2").or_else(|| ud.get("param2"));
    let param3 = ud.get("Param3").or_else(|| ud.get("param3"));
    let actor_name = domain_user(param2, param1);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut preserve = tier1_preserve_data(event);
    if preserve.is_empty() && !ud.is_empty() {
        preserve = Map::from_iter([("EventXML".into(), Value::Object(ud.clone()))]);
    }
    let extra = with_evtx_event_data(
        if preserve.is_empty() {
            None
        } else {
            Some(&preserve)
        },
        {
            let mut m = Map::new();
            m.insert("is_rdp".into(), Value::Bool(true));
            m.insert("rdp_role".into(), Value::String("server".into()));
            m
        },
    );
    let ip = param3.map(value_as_str);
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_RDP_ACTIVITY,
        OCSF_TYPE_UID_RDP_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_NETWORK,
        if actor_name.is_empty() {
            None
        } else {
            Some(actor_name.clone())
        },
        ip.as_deref(),
        Some(extra),
        None,
        None,
        None,
    );
    let computer = super::super::event_data::computer(event);
    let host = host_label_for_message(&computer);
    if computer != "unknown" {
        fill_dst_endpoint_from_server(&mut doc, &computer);
    }
    let src_label = doc
        .get("src_endpoint")
        .and_then(|v| v.get("ip"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            param3
                .map(value_as_str)
                .filter(|s| !s.trim().is_empty() && s.trim() != "-")
        });
    let mut user_label = String::new();
    if let Some(Value::Object(actor)) = doc.get("actor") {
        if let Some(Value::Object(user)) = actor.get("user") {
            let un = user.get("name").and_then(|v| v.as_str());
            let dn = user.get("domain").and_then(|v| v.as_str());
            user_label = match (un, dn) {
                (Some(u), Some(d)) => format!("{d}\\{u}"),
                (Some(u), None) => u.to_string(),
                _ => String::new(),
            };
        }
    }
    if user_label.is_empty() && !actor_name.is_empty() {
        user_label = actor_name;
    }
    let message = match (src_label.as_deref(), host.as_str(), user_label.as_str()) {
        (Some(src), h, u) if !h.is_empty() && !u.is_empty() => {
            format!("RDP logon from {src} to {h} as {u}")
        }
        (Some(src), h, _) if !h.is_empty() => format!("RDP logon from {src} to {h}"),
        (Some(src), _, u) if !u.is_empty() => format!("RDP logon from {src} as {u}"),
        (_, h, u) if !h.is_empty() && !u.is_empty() => format!("RDP logon to {h} as {u}"),
        (Some(src), _, _) => format!("RDP logon from {src}"),
        _ => "RDP logon".into(),
    };
    doc.insert("message".into(), Value::String(message));
    doc
}

fn ts_user_and_ip(data: &Map<String, Value>) -> (Option<String>, Option<String>) {
    let user = event_data_get(data, &["User"]).map(|v| value_as_str(v).trim().to_string());
    let user = user.filter(|u| !u.is_empty());
    let ip = event_data_get(data, &["Source Network Address", "SourceAddress"])
        .map(|v| value_as_str(v).trim().to_string())
        .filter(|s| !s.is_empty());
    (user, ip)
}

fn convert_ts_session(
    event: &Value,
    type_uid: i64,
    activity_id: i64,
    rdp_disconnect_reason: Option<Value>,
) -> Map<String, Value> {
    let data = event_data(event);
    let (user, ip) = ts_user_and_ip(&data);
    let time_ms = evtx_time_to_unix_ms(event);
    let mut extra = with_evtx_event_data(
        Some(&data),
        Map::from_iter([("is_rdp".into(), Value::Bool(true))]),
    );
    attach_identity_session_fields(&mut extra, &data, true, true);
    if let Some(reason) = rdp_disconnect_reason {
        extra.insert("rdp_disconnect_reason".into(), reason);
    }
    base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_RDP_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_NETWORK,
        user,
        ip.as_deref(),
        Some(extra),
        None,
        None,
        None,
    )
}

pub fn convert_21(event: &Value) -> Map<String, Value> {
    convert_ts_session(event, OCSF_TYPE_UID_RDP_CONNECT, 1, None)
}

pub fn convert_22(event: &Value) -> Map<String, Value> {
    convert_ts_session(event, OCSF_TYPE_UID_RDP_OTHER, OCSF_ACTIVITY_ID_OTHER, None)
}

pub fn convert_23(event: &Value) -> Map<String, Value> {
    convert_ts_session(event, OCSF_TYPE_UID_RDP_OTHER, OCSF_ACTIVITY_ID_OTHER, None)
}

pub fn convert_24(event: &Value) -> Map<String, Value> {
    convert_ts_session(event, OCSF_TYPE_UID_RDP_OTHER, OCSF_ACTIVITY_ID_OTHER, None)
}

pub fn convert_25(event: &Value) -> Map<String, Value> {
    convert_ts_session(event, OCSF_TYPE_UID_RDP_OTHER, OCSF_ACTIVITY_ID_OTHER, None)
}

pub fn convert_40(event: &Value) -> Map<String, Value> {
    let data = event_data(event);
    let reason_raw = event_data_get(&data, &["Reason", "DisconnectReason", "ReasonCode"]);
    let reason_code = reason_raw.map(|v| {
        if let Some(i) = v.as_i64() {
            Value::Number(i.into())
        } else if let Ok(i) = value_as_str(v).parse::<i64>() {
            Value::Number(i.into())
        } else {
            v.clone()
        }
    });
    convert_ts_session(
        event,
        OCSF_TYPE_UID_RDP_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        reason_code,
    )
}

fn convert_rdp_client_connect(
    event: &Value,
    type_uid: i64,
    activity_id: i64,
    message_verb: &str,
    disposition_id: Option<i64>,
) -> Map<String, Value> {
    let data = event_data(event);
    let time_ms = evtx_time_to_unix_ms(event);
    let server = rdp_client_server_target(&data);
    let mut extra = with_evtx_event_data(Some(&data), {
        let mut m = Map::new();
        m.insert("is_rdp".into(), Value::Bool(true));
        m.insert("rdp_role".into(), Value::String("client".into()));
        m
    });
    if let Some(ref srv) = server {
        extra.insert("rdp_server".into(), Value::String(srv.clone()));
    }
    let actor_uid = system_security_userid(event);
    let mut doc = base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_RDP_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_NETWORK,
        None,
        None,
        Some(extra),
        disposition_id,
        None,
        actor_uid,
    );
    let computer = super::super::event_data::computer(event);
    fill_src_endpoint_from_host(&mut doc, &computer);
    let host = host_label_for_message(&computer);
    if let Some(ref srv) = server {
        fill_dst_endpoint_from_server(&mut doc, srv);
    }
    let message = match (host.as_str(), server.as_deref()) {
        (h, Some(srv)) if !h.is_empty() => format!("{message_verb} from {h} to {srv}"),
        (_, Some(srv)) => format!("{message_verb} to {srv}"),
        (h, None) if !h.is_empty() => format!("{message_verb} from {h}"),
        _ => message_verb.trim_end().to_string(),
    };
    doc.insert("message".into(), Value::String(message));
    doc
}

pub fn convert_rdp_client_1024(event: &Value) -> Map<String, Value> {
    convert_rdp_client_connect(
        event,
        OCSF_TYPE_UID_RDP_CONNECT,
        1,
        "RDP client connecting",
        None,
    )
}

pub fn convert_rdp_client_1025(event: &Value) -> Map<String, Value> {
    convert_rdp_client_connect(
        event,
        OCSF_TYPE_UID_RDP_CONNECT,
        1,
        "RDP client connected",
        Some(OCSF_DISPOSITION_ID_SUCCESS),
    )
}
