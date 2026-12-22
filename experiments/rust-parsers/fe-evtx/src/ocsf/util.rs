//! Shared JSON / EVTX helpers for OCSF mapping.

use crate::ocsf::constants::*;
use crate::ocsf::identity::{is_likely_username, normalize_username_canonical};
use regex::Regex;
use serde_json::{Map, Number, Value};
use std::net::IpAddr;
use std::sync::LazyLock;

static EVTX_SID_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^S-\d+(-\d+)+$").expect("evtx sid"));

const LOCALHOST_IP_VALUES: &[&str] = &["-", "", "N/A", "::1", "127.0.0.1", "localhost"];
const PLACEHOLDER_SIDS: &[&str] = &["s-1-0-0", "s-1-0-0-0", "s-1-1-0"];
const PLACEHOLDER_USER_VALUES: &[&str] = &["-", "", "N/A", "n/a", "NULL", "null", "S-1-0-0"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_windows_multiline_list_splits_string_values() {
        let v = Value::String("SeSecurityPrivilege\r\nSeDebugPrivilege\n".into());
        assert_eq!(
            split_windows_multiline_list(Some(&v)),
            vec!["SeSecurityPrivilege", "SeDebugPrivilege"]
        );
    }

    #[test]
    fn parse_optional_port_rejects_zero() {
        assert_eq!(parse_optional_port(Some(&Value::String("0".into()))), None);
        assert_eq!(
            parse_optional_port(Some(&Value::String("443".into()))),
            Some(443)
        );
    }

    #[test]
    fn normalize_endpoint_ip_matches_python_ipaddress() {
        assert_eq!(
            normalize_endpoint_ip(Some("10.0.0.5")).as_deref(),
            Some("10.0.0.5")
        );
        assert_eq!(
            normalize_endpoint_ip(Some("::ffff:172.16.66.1")).as_deref(),
            Some("::ffff:ac10:4201")
        );
        assert_eq!(
            normalize_endpoint_ip(Some("fe80::0001%12")).as_deref(),
            Some("fe80::1%12")
        );
        assert_eq!(
            normalize_endpoint_ip(Some("fe80::1%eth0")).as_deref(),
            Some("fe80::1%eth0")
        );
        assert_eq!(normalize_endpoint_ip(Some("not-an-ip")), None);
        assert_eq!(normalize_endpoint_ip(Some("localhost")), None);
        assert_eq!(normalize_endpoint_ip(Some("::1")), None);
        assert_eq!(normalize_endpoint_ip(Some("-")), None);
    }
}

pub fn event_root(event: &Value) -> &Value {
    event.get("Event").unwrap_or(event)
}

pub fn normalize_endpoint_ip(value: Option<&str>) -> Option<String> {
    let candidate = value?.trim();
    if candidate.is_empty() {
        return None;
    }
    if LOCALHOST_IP_VALUES
        .iter()
        .any(|v| v.eq_ignore_ascii_case(candidate) && *v != "N/A")
    {
        // Note: Python compares candidate.lower() against frozenset containing "N/A" (uppercase),
        // so only lowercase entries actually match.
        return None;
    }
    if let Some((addr_part, zone)) = candidate.split_once('%') {
        if !zone.is_empty() && !zone.contains('%') {
            if let Ok(v6) = addr_part.parse::<std::net::Ipv6Addr>() {
                return Some(format!("{}%{zone}", python_ip_address_str(IpAddr::V6(v6))));
            }
        }
        return None;
    }
    candidate.parse::<IpAddr>().ok().map(python_ip_address_str)
}

/// Match ``str(ipaddress.ip_address(...))`` (IPv4-mapped IPv6 uses lowercase hex pairs).
fn python_ip_address_str(ip: IpAddr) -> String {
    // Match ``str(ipaddress.ip_address(...))`` on CPython 3.12+ (IPv4-mapped uses hex shorts).
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let o = v4.octets();
                let hi = u16::from_be_bytes([o[0], o[1]]);
                let lo = u16::from_be_bytes([o[2], o[3]]);
                format!("::ffff:{hi:x}:{lo:x}")
            } else {
                v6.to_string()
            }
        }
    }
}

pub fn normalize_trustworthy_sid(value: Option<&Value>) -> Option<String> {
    let v = value?;
    let s = match v {
        Value::String(s) => s.trim().to_string(),
        other => other.to_string().trim().to_string(),
    };
    if s.is_empty() || s == "-" {
        return None;
    }
    if !EVTX_SID_PATTERN.is_match(&s) {
        return None;
    }
    if PLACEHOLDER_SIDS.contains(&s.to_lowercase().as_str()) {
        return None;
    }
    Some(s)
}

pub fn split_windows_multiline_list(raw: Option<&Value>) -> Vec<String> {
    let raw = match raw {
        None => return Vec::new(),
        Some(v) => v,
    };
    let parts: Vec<String> = match raw {
        Value::Array(items) => items
            .iter()
            .map(|x| value_as_str(x).trim().to_string())
            .collect(),
        other => value_as_str(other)
            .split(&['\r', '\n'][..])
            .map(|p| p.trim().to_string())
            .collect(),
    };
    let mut out = Vec::new();
    for p in parts {
        if p.is_empty() || p == "-" {
            continue;
        }
        if EVTX_SID_PATTERN.is_match(&p) {
            out.push(p);
            continue;
        }
        if p.contains(' ') {
            let tokens: Vec<&str> = p.split_whitespace().collect();
            if !tokens.is_empty() && tokens.iter().all(|t| EVTX_SID_PATTERN.is_match(t)) {
                out.extend(tokens.iter().map(|t| (*t).to_string()));
                continue;
            }
        }
        out.push(p);
    }
    out
}

pub fn event_data_get<'a>(data: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(v) = data.get(*k) {
            if !value_is_empty(v) {
                return Some(v);
            }
        }
        for (dk, dv) in data {
            if dk.eq_ignore_ascii_case(k) && !value_is_empty(dv) {
                return Some(dv);
            }
        }
    }
    None
}

pub fn value_is_empty(v: &Value) -> bool {
    matches!(v, Value::Null) || matches!(v, Value::String(s) if s.is_empty())
}

pub fn value_as_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => v.to_string(),
    }
}

pub fn is_placeholder_user(value: Option<&Value>) -> bool {
    let Some(v) = value else {
        return true;
    };
    let s = value_as_str(v).trim().to_string();
    PLACEHOLDER_USER_VALUES.contains(&s.as_str())
}

pub fn set_doc_path(doc: &mut Map<String, Value>, path: &str, value: Value) {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.is_empty() {
        return;
    }
    let mut cur = doc;
    for (i, p) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            cur.insert((*p).to_string(), value);
            return;
        }
        let next = cur
            .entry((*p).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(map) = next {
            cur = map;
        } else {
            return;
        }
    }
}

pub fn sigma_skip_value(val: &Value) -> bool {
    if matches!(val, Value::Null) {
        return true;
    }
    if let Value::String(s) = val {
        let t = s.trim();
        return t.is_empty() || t == "-" || t == "N/A";
    }
    false
}

pub fn parse_optional_port(value: Option<&Value>) -> Option<i64> {
    let s = value_as_str(value?).trim().to_string();
    if s.is_empty() || s == "-" {
        return None;
    }
    let port = parse_i64_auto_base(&s)?;
    if (1..65536).contains(&port) {
        Some(port)
    } else {
        None
    }
}

pub fn parse_optional_pid(value: Option<&Value>) -> Option<i64> {
    let s = value_as_str(value?).trim().to_string();
    if s.is_empty() || s == "-" || s == "0x0" || s == "0x00" {
        return None;
    }
    let pid = parse_i64_auto_base(&s)?;
    if pid > 0 {
        Some(pid)
    } else {
        None
    }
}

pub fn parse_i64_auto_base(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>()
            .ok()
            .or_else(|| i64::from_str_radix(t, 16).ok())
    }
}

pub fn domain_user(domain: Option<&Value>, user: Option<&Value>) -> String {
    if is_placeholder_user(user) {
        return String::new();
    }
    let d = domain
        .map(|v| value_as_str(v).trim().to_string())
        .unwrap_or_default();
    let u = user
        .map(|v| value_as_str(v).trim().to_string())
        .unwrap_or_default();
    if u.is_empty() {
        return String::new();
    }
    if !d.is_empty() {
        format!("{d}\\{u}")
    } else {
        u
    }
}

pub fn strip_domain_for_sigma_user(actor_name: &str) -> String {
    if let Some((_d, user)) = actor_name.split_once('\\') {
        user.to_string()
    } else {
        actor_name.to_string()
    }
}

pub fn split_user_name_domain(user: &mut Map<String, Value>) {
    let name = user
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !name.contains('\\') || user.contains_key("domain") {
        return;
    }
    let (domain, sam) = name.split_once('\\').unwrap_or(("", &name));
    let domain = domain.trim().to_string();
    let sam = sam.trim().to_string();
    if !domain.is_empty()
        && !sam.is_empty()
        && !is_placeholder_user(Some(&Value::String(sam.clone())))
    {
        user.insert("domain".into(), Value::String(domain));
        user.insert(
            "name".into(),
            Value::String(normalize_username_canonical(&sam)),
        );
    }
}

pub fn ensure_user_type(user: &mut Map<String, Value>) {
    user.entry("type_id".to_string())
        .or_insert_with(|| Value::Number(Number::from(1i64)));
    user.entry("type".to_string())
        .or_insert(Value::String("User".into()));
}

pub fn process_fields_from_path(path_or_name: &str) -> Map<String, Value> {
    let s = path_or_name.trim();
    let mut out = Map::new();
    if s.is_empty() || s == "-" {
        return out;
    }
    if s.contains('\\') || s.contains('/') {
        let mut file = Map::new();
        file.insert("path".into(), Value::String(s.to_string()));
        out.insert("file".into(), Value::Object(file));
        let name = s.replace('/', "\\");
        let name = name.rsplit('\\').next().unwrap_or(&name).to_string();
        out.insert("name".into(), Value::String(name));
    } else {
        out.insert("name".into(), Value::String(s.to_string()));
    }
    out
}

pub fn windows_level_to_severity_id(level: Option<&Value>) -> Option<i64> {
    let lvl = parse_i64_auto_base(&value_as_str(level?))?;
    match lvl {
        1 => Some(OCSF_SEVERITY_ID_CRITICAL),
        2 => Some(OCSF_SEVERITY_ID_HIGH),
        3 => Some(OCSF_SEVERITY_ID_MEDIUM),
        0 | 4 | 5 => Some(OCSF_SEVERITY_ID_INFORMATIONAL),
        _ => None,
    }
}

pub fn fill_endpoint(
    doc: &mut Map<String, Value>,
    key: &str,
    ip: Option<&str>,
    name: Option<&str>,
    hostname: Option<&str>,
    port: Option<i64>,
) {
    let ep_val = doc.get(key).cloned().unwrap_or(Value::Object(Map::new()));
    let mut ep = match ep_val {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let mut changed = false;
    if let Some(ip) = ip {
        if ep.get("ip").is_none() {
            ep.insert("ip".into(), Value::String(ip.to_string()));
            changed = true;
        }
    }
    if let Some(name) = name {
        if ep.get("name").is_none() {
            ep.insert("name".into(), Value::String(name.to_string()));
            changed = true;
        }
    }
    if let Some(hostname) = hostname {
        if ep.get("hostname").is_none() {
            ep.insert("hostname".into(), Value::String(hostname.to_string()));
            changed = true;
        }
    }
    if let Some(port) = port {
        if ep.get("port").is_none() {
            ep.insert("port".into(), Value::Number(Number::from(port)));
            changed = true;
        }
    }
    if changed {
        doc.insert(key.to_string(), Value::Object(ep));
    }
}

pub fn merge_process_fields(
    target: &Map<String, Value>,
    fields: &Map<String, Value>,
) -> Map<String, Value> {
    let mut out = target.clone();
    for (k, v) in fields {
        if k == "file" {
            if let Value::Object(file_new) = v {
                let mut file_obj = out
                    .get("file")
                    .and_then(|f| f.as_object())
                    .cloned()
                    .unwrap_or_default();
                if let Some(path) = file_new.get("path") {
                    if file_obj.get("path").is_none() {
                        file_obj.insert("path".into(), path.clone());
                    }
                }
                if !file_obj.is_empty() {
                    out.insert("file".into(), Value::Object(file_obj));
                }
            }
            continue;
        }
        if out.get(k).is_none() {
            out.insert(k.clone(), v.clone());
        }
    }
    if out.get("cmd_line").is_some() && out.get("command_line").is_none() {
        if let Some(v) = out.get("cmd_line") {
            out.insert("command_line".into(), v.clone());
        }
    }
    if out.get("command_line").is_some() && out.get("cmd_line").is_none() {
        if let Some(v) = out.get("command_line") {
            out.insert("cmd_line".into(), v.clone());
        }
    }
    out
}

pub fn parse_kv_text(blob: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for line in blob.replace("\r\n", "\n").split('\n') {
        let line = line.trim();
        if line.is_empty() || !line.contains('=') {
            continue;
        }
        let (key, val) = line.split_once('=').unwrap_or(("", ""));
        let norm_key = key.trim().to_lowercase().replace(' ', "_");
        let val = val.trim();
        if !norm_key.is_empty() && !val.is_empty() {
            out.insert(norm_key, val.to_string());
        }
    }
    out
}

pub fn json_i64(v: i64) -> Value {
    Value::Number(Number::from(v))
}

pub fn actor_name_validated(name: Option<String>) -> Option<String> {
    let n = name?.trim().to_string();
    if n.is_empty() {
        return None;
    }
    if !is_likely_username(&n) {
        return None;
    }
    Some(normalize_username_canonical(&n))
}

pub fn sam_only(name: Option<&str>) -> Option<String> {
    let name = name?;
    let mut s = name.trim().to_string();
    if s.is_empty() || s == "-" {
        return None;
    }
    if let Some((_d, sam)) = s.rsplit_once('\\') {
        s = sam.trim().to_string();
    }
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn basename_path(path: &str) -> String {
    let p = path.replace('/', std::path::MAIN_SEPARATOR_STR);
    std::path::Path::new(&p)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_string()
}
