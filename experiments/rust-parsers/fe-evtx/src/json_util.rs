//! JSON serialization matching Python ``json.dumps`` quirks used by EVTX ingest.

use serde_json::Value;
use std::fmt::Write as _;

/// ``json.dumps(..., ensure_ascii=False, separators=(",", ":"))`` for search_blob.
pub fn dumps_compact(obj: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, obj, false);
    out
}

/// ``json.dumps(val, default=str)`` (default ``ensure_ascii=True``, ``", "`` / ``": "`` separators, order preserved).
pub fn dumps_python_default(obj: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, obj, true);
    out
}

/// ``json.dumps(ev, sort_keys=True, default=str)`` (default ensure_ascii=True, ``", "`` separators).
pub fn dumps_sorted_python_default_str(obj: &Value) -> String {
    let mut out = String::new();
    let sorted = sort_value(obj);
    write_value(&mut out, &sorted, true);
    out
}

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut new = serde_json::Map::new();
            for k in keys {
                new.insert(k.clone(), sort_value(&map[k]));
            }
            Value::Object(new)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

fn write_value(out: &mut String, value: &Value, spaced: bool) {
    let sep = if spaced { ", " } else { "," };
    let colon = if spaced { ": " } else { ":" };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => push_json_string(out, s, spaced),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(sep);
                }
                write_value(out, item, spaced);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(sep);
                }
                push_json_string(out, key, spaced);
                out.push_str(colon);
                write_value(out, val, spaced);
            }
            out.push('}');
        }
    }
}

fn push_json_string(out: &mut String, s: &str, ascii_only: bool) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if ascii_only && c as u32 > 0xffff => {
                let code = c as u32 - 0x1_0000;
                let hi = 0xd800 + (code >> 10);
                let lo = 0xdc00 + (code & 0x3ff);
                let _ = write!(out, "\\u{hi:04x}\\u{lo:04x}");
            }
            c if ascii_only && c as u32 > 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Escape like Python ``json.dumps(..., ensure_ascii=False)`` (UTF-8 kept raw).
pub fn push_json_string_fe(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let mut j = i;
        while j < bytes.len() {
            let b = bytes[j];
            if b < 0x20 || b == b'"' || b == b'\\' {
                break;
            }
            j += 1;
        }
        if j > i {
            out.push_str(&s[i..j]);
        }
        if j >= bytes.len() {
            break;
        }
        match bytes[j] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b => {
                let _ = write!(out, "\\u{:04x}", b as u32);
            }
        }
        i = j + 1;
    }
    out.push('"');
}

/// Write a JSON object compactly (UTF-8 kept raw), matching ``push_json_value_fe``.
pub fn push_json_object_fe(out: &mut String, map: &serde_json::Map<String, Value>) {
    out.push('{');
    for (i, (key, val)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_string_fe(out, key);
        out.push(':');
        push_json_value_fe(out, val);
    }
    out.push('}');
}

pub fn push_json_value_fe(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => push_json_string_fe(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_value_fe(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => push_json_object_fe(out, map),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compact_keeps_utf8() {
        assert_eq!(dumps_compact(&json!({"a": "café"})), r#"{"a":"café"}"#);
    }

    #[test]
    fn python_default_matches_spacing_and_ascii_escaping() {
        assert_eq!(
            dumps_python_default(&json!(["a", 1, {"k": "café", "e": "😀"}])),
            r#"["a", 1, {"k": "caf\u00e9", "e": "\ud83d\ude00"}]"#
        );
    }
}
