use super::super::base::base_ocsf;
use super::super::constants::*;
use super::super::event_data::{event_id, tier1_preserve_data};
use super::super::system::evtx_time_to_unix_ms;
use serde_json::{Map, Value};

pub fn generic_evtx_envelope(event: &Value) -> Map<String, Value> {
    let time_ms = evtx_time_to_unix_ms(event);
    let channel = event
        .get("Event")
        .and_then(|e| e.get("System"))
        .and_then(|s| s.get("Channel"))
        .cloned();
    let ev_id = event_id(event);
    let mut unmapped_extra = Map::new();
    unmapped_extra.insert("channel".into(), channel.unwrap_or(Value::Null));
    unmapped_extra.insert(
        "event_id".into(),
        ev_id
            .map(|id| Value::Number(id.into()))
            .unwrap_or(Value::Null),
    );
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
    doc.insert("evtx_raw".into(), event.clone());
    doc
}
