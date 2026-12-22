//! ``evtx_to_ocsf`` dispatch and public exports.

use super::baseline::apply_evtx_baseline_ocsf;
use super::constants::*;
use super::converters::*;
use super::event_data::{channel, event_id};
use serde_json::{Map, Value};

type ConverterFn = fn(&Value) -> Map<String, Value>;

fn lookup_converter(chan: &str, ev_id: i64) -> Option<ConverterFn> {
    match (chan, ev_id) {
        (CHANNEL_SECURITY, 4624) => Some(convert_4624),
        (CHANNEL_SECURITY, 4625) => Some(convert_4625),
        (CHANNEL_SECURITY, 4627) => Some(convert_4627),
        (CHANNEL_SECURITY, 4634) => Some(convert_4634),
        (CHANNEL_SECURITY, 4647) => Some(convert_4647),
        (CHANNEL_SECURITY, 4648) => Some(convert_4648),
        (CHANNEL_SECURITY, 4672) => Some(convert_4672),
        (CHANNEL_SECURITY, 4798) => Some(convert_4798),
        (CHANNEL_SECURITY, 5379) => Some(convert_5379),
        (CHANNEL_SECURITY, 4697) => Some(convert_4697),
        (CHANNEL_SECURITY, 4946..=4948 | 4950 | 4954 | 4956..=4958) => {
            Some(convert_firewall_policy_change)
        }
        (CHANNEL_SECURITY, 1100) => Some(convert_1100),
        (CHANNEL_SECURITY, 1102) => Some(convert_1102),
        (CHANNEL_SYSTEM, 104) => Some(convert_104),
        (CHANNEL_SYSTEM, 7045) => Some(convert_7045),
        (CHANNEL_TS_LSM | CHANNEL_TS_RCM, 1149) => Some(convert_1149),
        (CHANNEL_TS_LSM, 21) => Some(convert_21),
        (CHANNEL_TS_LSM, 22) => Some(convert_22),
        (CHANNEL_TS_LSM, 23) => Some(convert_23),
        (CHANNEL_TS_LSM, 24) => Some(convert_24),
        (CHANNEL_TS_LSM, 25) => Some(convert_25),
        (CHANNEL_TS_LSM, 40) => Some(convert_40),
        (CHANNEL_TS_RDP_CLIENT, 1024) => Some(convert_rdp_client_1024),
        (CHANNEL_TS_RDP_CLIENT, 1025) => Some(convert_rdp_client_1025),
        (CHANNEL_PS_CLASSIC, 400) => Some(convert_400),
        (CHANNEL_PS_CLASSIC, 403) => Some(convert_403),
        (CHANNEL_PS_CLASSIC, 600) => Some(convert_600),
        (CHANNEL_PS_OP, 4103) => Some(convert_4103),
        (CHANNEL_PS_OP, 4104) => Some(convert_4104),
        (CHANNEL_DEFENDER, 1116) => Some(convert_1116),
        (CHANNEL_DEFENDER, 1117) => Some(convert_1117),
        _ => None,
    }
}

/// Convert one EVTX JSON event to OCSF (native Rust).
pub fn evtx_to_ocsf(event: &Value) -> Value {
    let chan = channel(event);
    let ev_id = event_id(event);
    let mut doc = match ev_id.and_then(|id| lookup_converter(chan.as_str(), id)) {
        Some(f) => f(event),
        None => generic_evtx_envelope(event),
    };
    apply_evtx_baseline_ocsf(&mut doc, Some(event));
    Value::Object(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocsf::get_event_data_index_names;
    use serde_json::json;

    #[test]
    fn tier1_4624_unmapped_key_order() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("repo root");
        let script = format!(
            r#"
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path({repo:?}) / "backend"))
from processor.parsers.evtx import tier1_fixtures as fx
print(json.dumps(fx.raw_4624_network()))
"#,
            repo = repo
        );
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        let raw: Value = serde_json::from_slice(&out.stdout).unwrap();
        let doc = evtx_to_ocsf(&raw);
        let keys: Vec<String> = doc
            .get("unmapped")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        eprintln!("unmapped keys: {keys:?}");
        let logon_pos = keys.iter().position(|k| k == "logon_id");
        let evtx_sys_pos = keys.iter().position(|k| k == "evtx_system");
        assert!(logon_pos.is_some() && evtx_sys_pos.is_some());
        assert!(
            logon_pos.unwrap() < evtx_sys_pos.unwrap(),
            "logon_id must precede evtx_system in unmapped (Python parity)"
        );
    }

    #[test]
    fn tier1_4624_class_uid() {
        let raw = json!({
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "HOST01.example.local",
                    "EventID": 4624,
                    "EventRecordID": 100,
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
                },
                "EventData": {
                    "TargetUserName": "jdoe",
                    "TargetDomainName": "EXAMPLE",
                    "TargetLogonId": "0x1a2b3c",
                    "LogonType": 3,
                    "IpAddress": "192.168.1.10",
                }
            }
        });
        let doc = evtx_to_ocsf(&raw);
        assert_eq!(doc.get("class_uid").and_then(|v| v.as_i64()), Some(3002));
        assert_eq!(
            doc.get("metadata")
                .and_then(|m| m.get("event_code"))
                .and_then(|v| v.as_str()),
            Some("4624")
        );
    }

    #[test]
    fn index_names_match_python_tuple() {
        let names = get_event_data_index_names();
        assert_eq!(names.len(), NAMES_4624_DATA_ORDER.len());
    }
}
