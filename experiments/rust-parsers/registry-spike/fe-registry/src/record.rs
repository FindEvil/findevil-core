//! JSONL record shape shared by the library API and CLI.

use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};

/// One registry value as emitted on the comparison JSONL line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueRecord {
    pub key_path: String,
    pub value_name: String,
    pub value_type: String,
    pub data_sha256: String,
    pub data_size: u64,
    pub last_write_time: String,
    pub is_deleted: bool,
    /// Empty for live values; `unallocated` or `slack` when recovered as deleted.
    pub deleted_kind: String,
    pub recovered_from_logs: bool,
}

impl ValueRecord {
    /// `data_size` is the on-disk declared size (may exceed resolved `data` when truncated).
    pub fn from_parts(
        key_path: String,
        value_name: String,
        value_type: String,
        data: &[u8],
        declared_data_size: u64,
        last_write_time: String,
    ) -> Self {
        Self {
            key_path,
            value_name,
            value_type,
            data_sha256: sha256_hex(data),
            data_size: declared_data_size,
            last_write_time,
            is_deleted: false,
            deleted_kind: String::new(),
            recovered_from_logs: false,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "key_path": self.key_path,
            "value_name": self.value_name,
            "type": self.value_type,
            "sha256": self.data_sha256,
            "data_size": self.data_size,
            "last_write_time": self.last_write_time,
            "is_deleted": self.is_deleted,
            "deleted_kind": self.deleted_kind,
            "recovered_from_logs": self.recovered_from_logs,
        })
    }

    pub fn to_jsonl_line(&self) -> String {
        self.to_json().to_string()
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
