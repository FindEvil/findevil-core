//! Comparison helpers for `fe-registry` and `notatin` (public API only).
//!
//! Emits the shared JSONL value-record shape used by the YARP baseline runner.
//! notatin key/value *versions* are counted and optionally written separately.

#![forbid(unsafe_code)]

use fe_registry::{parse_hive_with_logs, sha256_hex, HiveResult, ValueRecord};
use notatin::cell::CellState;
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::{CellKeyValue, CellKeyValueDataTypes};
use notatin::parser::{Parser, ParserIterator};
use notatin::parser_builder::ParserBuilder;
use serde_json::{json, Value as JsonValue};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Counts of notatin historical versions (reported separately from JSONL lines).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotatinVersionStats {
    pub keys_with_versions: u64,
    pub key_version_entries: u64,
    pub values_with_versions: u64,
    pub value_version_entries: u64,
}

/// Result of reading a hive with one of the Rust readers.
#[derive(Debug, Clone, Default)]
pub struct ReaderOutput {
    pub records: Vec<ValueRecord>,
    pub truncated: bool,
    pub recovered_from_logs: bool,
    pub old_format_log_skipped: bool,
    pub notatin_versions: NotatinVersionStats,
}

/// Parse with `fe-registry` (same JSONL shape as the CLI).
pub fn read_fe_registry(
    hive: &[u8],
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> Result<ReaderOutput, String> {
    let result: HiveResult = parse_hive_with_logs(hive, log1, log2).map_err(|e| e.to_string())?;
    Ok(ReaderOutput {
        records: result.records,
        truncated: result.truncated,
        recovered_from_logs: result.recovered_from_logs,
        old_format_log_skipped: result.old_format_log_skipped,
        notatin_versions: NotatinVersionStats::default(),
    })
}

/// Parse with notatin 1.0.1 via its public builder/iterator API.
///
/// Truncated / corrupt hives that fail `recover_deleted` are retried without
/// recovery so the harness still emits partial JSONL instead of aborting.
pub fn read_notatin(hive_path: &Path, log_paths: &[&Path]) -> Result<ReaderOutput, String> {
    match read_notatin_inner(hive_path, log_paths, true) {
        Ok(out) => Ok(out),
        Err(err) => {
            // Truncated hives often fail free-cell recovery; retry without it.
            let mut out = read_notatin_inner(hive_path, log_paths, false).map_err(|e2| {
                format!("notatin build (recover_deleted=true: {err}; false: {e2})")
            })?;
            out.truncated = true;
            Ok(out)
        }
    }
}

fn read_notatin_inner(
    hive_path: &Path,
    log_paths: &[&Path],
    recover_deleted: bool,
) -> Result<ReaderOutput, String> {
    let mut builder = ParserBuilder::from_path(hive_path.to_path_buf());
    for log in log_paths {
        builder.with_transaction_log(log.to_path_buf());
    }
    builder.recover_deleted(recover_deleted);
    builder.update_console(false);
    let parser = builder.build().map_err(|e| format!("notatin build: {e}"))?;

    let mut out = ReaderOutput::default();
    // Hive-level recovered_from_logs (same idea as YARP's open_hive_with_recovery
    // `recovered` flag / fe-registry's HvLE `replay.applied`): true only when
    // notatin actually applied transaction-log pages, not merely because log paths
    // were supplied. Detected via parse-log text ("Applied transaction log(s)") and
    // reinforced during the walk when cells carry Modified/DeletedTransactionLog.
    out.recovered_from_logs = notatin_applied_transaction_logs(&parser);

    let mut iter = ParserIterator::new(&parser);
    // Keep historical versions off the primary walk; report them separately.
    iter.get_modified_items(false);
    for key in iter.iter() {
        collect_notatin_key(&key, &mut out);
    }
    Ok(out)
}

/// True when notatin's parse logs report that transaction log(s) were applied.
fn notatin_applied_transaction_logs(parser: &Parser) -> bool {
    match parser.get_parse_logs().get() {
        Some(logs) => {
            notatin_applied_from_log_texts(logs.iter().map(|log| log.text.as_str()))
        }
        None => false,
    }
}

/// Pure check used for hive-level `recovered_from_logs` (notatin).
fn notatin_applied_from_log_texts<'a, I>(texts: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    texts.into_iter().any(|text| {
        text.contains("Applied transaction log(s)")
            || text.contains("Applying recovered base block")
    })
}

fn collect_notatin_key(key: &CellKeyNode, out: &mut ReaderOutput) {
    if !key.versions.is_empty() {
        out.notatin_versions.keys_with_versions += 1;
        out.notatin_versions.key_version_entries += key.versions.len() as u64;
    }
    let last_write = format_notatin_timestamp(key);
    let key_path = normalize_path(&key.path);
    for value in key.value_iter() {
        push_notatin_value(&key_path, &last_write, &value, out);
        if !value.versions.is_empty() {
            out.notatin_versions.values_with_versions += 1;
            out.notatin_versions.value_version_entries += value.versions.len() as u64;
        }
    }
    for deleted in &key.deleted_keys {
        collect_notatin_key(deleted, out);
    }
}

fn push_notatin_value(
    key_path: &str,
    last_write: &str,
    value: &CellKeyValue,
    out: &mut ReaderOutput,
) {
    let (is_deleted, deleted_kind) = deleted_kind_from_state(value.cell_state);
    let raw = value.detail.value_bytes().unwrap_or_default();
    let data_size_raw = value.detail.data_size_raw();
    let declared = u64::from(data_size_raw & 0x7fff_ffff);
    let mut rec = ValueRecord::from_parts(
        key_path.to_string(),
        value.get_pretty_name(),
        normalize_reg_type(value.data_type),
        &raw,
        declared,
        last_write.to_string(),
    );
    rec.is_deleted = is_deleted;
    rec.deleted_kind = deleted_kind;
    // Log recovery is hive-level for notatin; mark records touched by transaction-log cells.
    if matches!(
        value.cell_state,
        CellState::ModifiedTransactionLog | CellState::DeletedTransactionLog
    ) {
        rec.recovered_from_logs = true;
        out.recovered_from_logs = true;
    }
    out.records.push(rec);
    // Historical versions are counted in NotatinVersionStats only — not mixed into
    // the primary JSONL used for record-level comparison.
}

fn deleted_kind_from_state(state: CellState) -> (bool, String) {
    match state {
        CellState::Allocated | CellState::ModifiedTransactionLog => (false, String::new()),
        CellState::DeletedPrimaryFileSlack => (true, "slack".into()),
        CellState::DeletedPrimaryFile | CellState::DeletedTransactionLog => {
            (true, "unallocated".into())
        }
    }
}

fn normalize_reg_type(dt: CellKeyValueDataTypes) -> String {
    // Align notatin's REG_BIN label with fe-registry / YARP REG_BINARY.
    // Prefer Debug via write! into a buffer so a bad Display cannot panic the harness.
    use std::fmt::Write as _;
    let mut raw = String::new();
    let _ = write!(&mut raw, "{dt:?}");
    match raw.as_str() {
        "REG_BIN" => "REG_BINARY".into(),
        other => other.to_string(),
    }
}

fn format_notatin_timestamp(key: &CellKeyNode) -> String {
    // last_key_written_date_and_time returns a chrono DateTime<Utc>.
    // to_rfc3339() is Display-safe (custom `%.7f` format strings can make format! panic).
    key.last_key_written_date_and_time().to_rfc3339()
}

/// Normalize path separators for comparison keys.
pub fn normalize_path(path: &str) -> String {
    let p = path.replace('/', "\\");
    if p.is_empty() {
        "\\".into()
    } else if p.starts_with('\\') {
        p
    } else {
        format!("\\{p}")
    }
}

/// Comparison tuple fields used by the harness tables.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareKey {
    pub key_path: String,
    pub value_name: String,
    pub value_type: String,
    pub sha256: String,
    pub is_deleted: bool,
    pub deleted_kind: String,
}

impl CompareKey {
    pub fn from_record(rec: &ValueRecord) -> Self {
        Self {
            key_path: normalize_path(&rec.key_path),
            value_name: rec.value_name.clone(),
            value_type: rec.value_type.clone(),
            sha256: rec.data_sha256.clone(),
            is_deleted: rec.is_deleted,
            deleted_kind: rec.deleted_kind.clone(),
        }
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            key_path: normalize_path(v.get("key_path")?.as_str()?),
            value_name: v.get("value_name")?.as_str()?.to_string(),
            value_type: v.get("type")?.as_str()?.to_string(),
            sha256: v.get("sha256")?.as_str()?.to_string(),
            is_deleted: v.get("is_deleted")?.as_bool()?,
            deleted_kind: v
                .get("deleted_kind")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// Count active vs deleted (and deleted_kind breakdown) for a record set.
pub fn count_records(records: &[ValueRecord]) -> JsonValue {
    let mut active = 0u64;
    let mut deleted = 0u64;
    let mut unallocated = 0u64;
    let mut slack = 0u64;
    for r in records {
        if r.is_deleted {
            deleted += 1;
            match r.deleted_kind.as_str() {
                "unallocated" => unallocated += 1,
                "slack" => slack += 1,
                _ => {}
            }
        } else {
            active += 1;
        }
    }
    json!({
        "active": active,
        "deleted": deleted,
        "deleted_unallocated": unallocated,
        "deleted_slack": slack,
        "total": records.len() as u64,
    })
}

/// Write JSONL lines for a record set.
pub fn write_jsonl(path: &Path, records: &[ValueRecord]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::File::create(path)?;
    for rec in records {
        writeln!(f, "{}", rec.to_jsonl_line())?;
    }
    Ok(())
}

/// Active-count agreement within 1% (or exact when baseline is 0).
pub fn active_within_one_percent(a: u64, b: u64) -> bool {
    if a == b {
        return true;
    }
    let base = a.max(b) as f64;
    if base == 0.0 {
        return true;
    }
    ((a as f64 - b as f64).abs() / base) <= 0.01
}

/// SHA-256 helper re-export for tests.
pub fn hash_bytes(data: &[u8]) -> String {
    sha256_hex(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fe_registry::ValueRecord;

    #[test]
    fn normalize_path_slashes() {
        assert_eq!(normalize_path("ROOT/A"), "\\ROOT\\A");
        assert_eq!(normalize_path("\\ROOT\\A"), "\\ROOT\\A");
    }

    #[test]
    fn active_pct_threshold() {
        assert!(active_within_one_percent(100, 100));
        assert!(active_within_one_percent(100, 99));
        assert!(!active_within_one_percent(100, 97));
    }

    #[test]
    fn compare_key_roundtrip_json() {
        let rec = ValueRecord::from_parts(
            "\\ROOT".into(),
            "Answer".into(),
            "REG_DWORD".into(),
            &42u32.to_le_bytes(),
            4,
            "1601-01-01T00:00:00.0000000Z".into(),
        );
        let key = CompareKey::from_record(&rec);
        let v = rec.to_json();
        let key2 = CompareKey::from_json(&v).expect("json");
        assert_eq!(key, key2);
    }

    #[test]
    fn count_records_splits_deleted_kind() {
        let a = ValueRecord::from_parts(
            "\\A".into(),
            "v".into(),
            "REG_NONE".into(),
            &[],
            0,
            "1601-01-01T00:00:00.0000000Z".into(),
        );
        let mut b = a.clone();
        b.is_deleted = true;
        b.deleted_kind = "unallocated".into();
        let mut c = a.clone();
        c.is_deleted = true;
        c.deleted_kind = "slack".into();
        let counts = count_records(&[a, b, c]);
        assert_eq!(counts["active"], 1);
        assert_eq!(counts["deleted"], 2);
        assert_eq!(counts["deleted_unallocated"], 1);
        assert_eq!(counts["deleted_slack"], 1);
    }

    #[test]
    fn fe_registry_empty_buffer_no_panic() {
        let out = read_fe_registry(b"", None, None).expect("ok");
        assert!(out.truncated);
        assert!(out.records.is_empty());
    }

    #[test]
    fn fe_registry_truncated_prefix_no_panic() {
        let out = read_fe_registry(b"regf", None, None).expect("ok");
        assert!(out.truncated);
    }

    #[test]
    fn notatin_applied_log_text_detection() {
        assert!(!notatin_applied_from_log_texts([]));
        assert!(!notatin_applied_from_log_texts([
            "Skipping transaction logs because the primary file's primary_sequence_number matches the secondary_sequence_number"
        ]));
        assert!(notatin_applied_from_log_texts([
            "Applied transaction log(s). Sequence numbers have been updated to 2. New Checksum: 0x1"
        ]));
        assert!(notatin_applied_from_log_texts(["Applying recovered base block"]));
    }
}
