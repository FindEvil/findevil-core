//! Find Evil Core-compatible CSV rows for `fe-mft` (FlatMftEntryWithName headers).
//!
//! Column names and Debug-style flag formatting match the schema contract
//! Find Evil Core's Python OCSF mapper consumes. Layout follows the published NTFS
//! attribute fields already parsed into [`FileRec`].
//!
//! # Shared flat-row (#339 T2 / G4)
//!
//! [`FlatRow`] is the single typed value that the CSV writer serializes today
//! and that the bulk-source stream emitter (T3) will also consume. It carries
//! exactly the cells `backend/processor/parsers/mft/mft.py` reads via
//! `csv.DictReader` (plus the remaining CSV-only columns required for
//! byte-identical `fe-mft -o csv` output). Derive OCSF from [`FlatRow`],
//! never by a second walk of [`FileRec`].

use crate::motw::{is_zone_identifier_stream, parse_motw_from_bytes};
use crate::{FileRec, NameInfo, StreamInfo};
use crate::time_fmt::format_rfc3339_autosi_z_micros;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Cap semicolon-separated AdsNames on the parent row.
pub const MAX_ADS_NAMES: usize = 8;

/// Exact header order expected by Find Evil Core's fe-mft CSV consumer.
pub const CSV_HEADER: &str = "Signature,EntryId,Sequence,BaseEntryId,BaseEntrySequence,HardLinkCount,Flags,UsedEntrySize,TotalEntrySize,FileSize,IsADirectory,IsDeleted,HasAlternateDataStreams,AdsNames,IsAds,StreamName,StreamResident,ZoneId,HostUrl,ReferrerUrl,StandardInfoFlags,StandardInfoLastModified,StandardInfoLastAccess,StandardInfoCreated,FileNameFlags,FileNameLastModified,FileNameLastAccess,FileNameCreated,FullPath";

const ENTRY_FLAG_BITS: &[(u16, &str)] = &[
    (0x0001, "ALLOCATED"),
    (0x0002, "INDEX_PRESENT"),
    (0x0004, "IS_EXTENSION"),
    (0x0008, "SPECIAL_INDEX_PRESENT"),
];

const FILE_ATTR_BITS: &[(u32, &str)] = &[
    (0x0000_0001, "FILE_ATTRIBUTE_READONLY"),
    (0x0000_0002, "FILE_ATTRIBUTE_HIDDEN"),
    (0x0000_0004, "FILE_ATTRIBUTE_SYSTEM"),
    (0x0000_0010, "FILE_ATTRIBUTE_DIRECTORY"),
    (0x0000_0020, "FILE_ATTRIBUTE_ARCHIVE"),
    (0x0000_0040, "FILE_ATTRIBUTE_DEVICE"),
    (0x0000_0080, "FILE_ATTRIBUTE_NORMAL"),
    (0x0000_0100, "FILE_ATTRIBUTE_TEMPORARY"),
    (0x0000_0200, "FILE_ATTRIBUTE_SPARSE_FILE"),
    (0x0000_0400, "FILE_ATTRIBUTE_REPARSE_POINT"),
    (0x0000_0800, "FILE_ATTRIBUTE_COMPRESSED"),
    (0x0000_1000, "FILE_ATTRIBUTE_OFFLINE"),
    (0x0000_2000, "FILE_ATTRIBUTE_NOT_CONTENT_INDEXED"),
    (0x0000_4000, "FILE_ATTRIBUTE_ENCRYPTED"),
    (0x0000_8000, "FILE_ATTRIBUTE_INTEGRITY_STREAM"),
    (0x0002_0000, "FILE_ATTRIBUTE_NO_SCRUB_DATA"),
    (0x0004_0000, "FILE_ATTRIBUTE_HAS_EA"),
    (0x1000_0000, "FILE_ATTRIBUTE_IS_DIRECTORY"),
    (0x2000_0000, "FILE_ATTRIBUTE_INDEX_VIEW"),
];

/// One Find Evil Core-compatible flat MFT row (parent file or named ADS).
///
/// Field names mirror the CSV header / `mft.py` `DictReader` keys. Timestamp
/// and flag fields are already formatted as CSV cell text — the same strings
/// Python parses — so a later OCSF mapper can consume this value without a
/// second derivation from [`FileRec`].
///
/// Inputs `mft.py` reads today: `EntryId`, `Sequence`, `FullPath`, `IsAds`,
/// `StreamName`, `IsADirectory`, `FileSize`, `IsDeleted`, `StreamResident`,
/// `ZoneId`, `HostUrl`, `ReferrerUrl`, `HasAlternateDataStreams`, `AdsNames`,
/// and the six SI/FN timestamp columns. The remaining fields are CSV-only
/// (legacy dump columns) and stay on the type so [`FlatRow::to_csv_line`] is
/// self-contained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatRow {
    pub signature: String,
    pub entry_id: u64,
    pub sequence: u16,
    pub base_entry_id: u64,
    pub base_entry_sequence: u16,
    pub hard_link_count: u16,
    /// Debug-style entry flags (`ALLOCATED | …` or `(empty)`).
    pub flags: String,
    pub used_entry_size: u32,
    pub total_entry_size: u32,
    pub file_size: u64,
    pub is_a_directory: bool,
    pub is_deleted: bool,
    pub has_alternate_data_streams: bool,
    /// Semicolon-joined stream names (capped at [`MAX_ADS_NAMES`]).
    pub ads_names: String,
    pub is_ads: bool,
    pub stream_name: String,
    pub stream_resident: bool,
    pub zone_id: String,
    pub host_url: String,
    pub referrer_url: String,
    pub standard_info_flags: String,
    /// RFC3339 microsecond (AutoSi) or empty — what `mft.py` parses.
    pub standard_info_last_modified: String,
    pub standard_info_last_access: String,
    pub standard_info_created: String,
    pub file_name_flags: String,
    pub file_name_last_modified: String,
    pub file_name_last_access: String,
    pub file_name_created: String,
    /// Path with `\` → `/` (legacy Linux dump style). ADS rows use `path:stream`.
    pub full_path: String,
}

impl FlatRow {
    /// Serialize this row as one Find Evil Core-compatible CSV line (no trailing newline).
    pub fn to_csv_line(&self) -> String {
        let fields = [
            csv_escape(&self.signature),
            self.entry_id.to_string(),
            self.sequence.to_string(),
            self.base_entry_id.to_string(),
            self.base_entry_sequence.to_string(),
            self.hard_link_count.to_string(),
            csv_escape(&self.flags),
            self.used_entry_size.to_string(),
            self.total_entry_size.to_string(),
            self.file_size.to_string(),
            fmt_bool(self.is_a_directory).to_string(),
            fmt_bool(self.is_deleted).to_string(),
            fmt_bool(self.has_alternate_data_streams).to_string(),
            csv_escape(&self.ads_names),
            fmt_bool(self.is_ads).to_string(),
            csv_escape(&self.stream_name),
            fmt_bool(self.stream_resident).to_string(),
            csv_escape(&self.zone_id),
            csv_escape(&self.host_url),
            csv_escape(&self.referrer_url),
            csv_escape(&self.standard_info_flags),
            csv_escape(&self.standard_info_last_modified),
            csv_escape(&self.standard_info_last_access),
            csv_escape(&self.standard_info_created),
            csv_escape(&self.file_name_flags),
            csv_escape(&self.file_name_last_modified),
            csv_escape(&self.file_name_last_access),
            csv_escape(&self.file_name_created),
            csv_escape(&self.full_path),
        ];
        fields.join(",")
    }
}

/// Format entry flags like bitflags Debug: `ALLOCATED | INDEX_PRESENT` or `(empty)`.
pub fn format_entry_flags(flags: u16) -> String {
    format_bits_u16(flags, ENTRY_FLAG_BITS)
}

/// Format Win32/NTFS file attribute flags like bitflags Debug.
pub fn format_file_attr_flags(flags: u32) -> String {
    format_bits_u32(flags, FILE_ATTR_BITS)
}

fn format_bits_u16(flags: u16, bits: &[(u16, &str)]) -> String {
    let mut parts = Vec::new();
    for &(bit, name) in bits {
        if flags & bit != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        "(empty)".to_string()
    } else {
        parts.join(" | ")
    }
}

fn format_bits_u32(flags: u32, bits: &[(u32, &str)]) -> String {
    let mut parts = Vec::new();
    for &(bit, name) in bits {
        if flags & bit != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        "(empty)".to_string()
    } else {
        parts.join(" | ")
    }
}

fn fmt_time(ts: Option<DateTime<Utc>>) -> String {
    match ts {
        // Match the legacy dump: microsecond resolution, trailing zeros omitted.
        Some(ts) => format_rfc3339_autosi_z_micros(ts),
        None => String::new(),
    }
}

fn fmt_bool(v: bool) -> &'static str {
    if v {
        "true"
    } else {
        "false"
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r')
    {
        let mut out = String::with_capacity(field.len() + 2);
        out.push('"');
        for ch in field.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        field.to_string()
    }
}

/// `fe-mft` emits forward slashes in CSV paths. Find Evil Core's OCSF mapper accepts both.
fn dump_path(path: &str) -> String {
    path.replace('\\', "/")
}

fn pick_name(names: &[NameInfo]) -> Option<&NameInfo> {
    fn rank(ns: u8) -> u8 {
        match ns {
            1 | 3 => 0,
            0 => 1,
            2 => 2,
            _ => 3,
        }
    }
    names.iter().min_by_key(|n| (rank(n.namespace), n.name.len()))
}

fn ads_names_field(streams: &[StreamInfo]) -> String {
    streams
        .iter()
        .take(MAX_ADS_NAMES)
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join(";")
}

/// Build the shared flat-row values for one [`FileRec`] (parent, then each ADS).
pub fn flat_rows_for_record(rec: &FileRec) -> Vec<FlatRow> {
    let has_ads = !rec.streams.is_empty();
    let ads_names = if has_ads {
        ads_names_field(&rec.streams)
    } else {
        String::new()
    };
    let chosen = pick_name(&rec.names);
    let si = rec.standard.as_ref();
    let si_flags = si
        .map(|s| format_file_attr_flags(s.file_flags))
        .unwrap_or_default();
    let fn_flags = chosen
        .map(|n| format_file_attr_flags(n.flags))
        .unwrap_or_default();
    let si_modified = fmt_time(si.and_then(|s| s.modified));
    let si_accessed = fmt_time(si.and_then(|s| s.accessed));
    let si_created = fmt_time(si.and_then(|s| s.created));
    let fn_modified = fmt_time(chosen.and_then(|n| n.modified));
    let fn_accessed = fmt_time(chosen.and_then(|n| n.accessed));
    let fn_created = fmt_time(chosen.and_then(|n| n.created));
    let entry_flags = format_entry_flags(rec.flags);

    let parent = FlatRow {
        signature: rec.signature.clone(),
        entry_id: rec.entry,
        sequence: rec.sequence,
        base_entry_id: rec.base_entry,
        base_entry_sequence: rec.base_sequence,
        hard_link_count: rec.hard_link_count,
        flags: entry_flags.clone(),
        used_entry_size: rec.used_entry_size,
        total_entry_size: rec.total_entry_size,
        file_size: rec.size,
        is_a_directory: rec.is_directory,
        is_deleted: !rec.in_use,
        has_alternate_data_streams: has_ads,
        ads_names: ads_names.clone(),
        is_ads: false,
        stream_name: String::new(),
        stream_resident: false,
        zone_id: String::new(),
        host_url: String::new(),
        referrer_url: String::new(),
        standard_info_flags: si_flags.clone(),
        standard_info_last_modified: si_modified.clone(),
        standard_info_last_access: si_accessed.clone(),
        standard_info_created: si_created.clone(),
        file_name_flags: fn_flags.clone(),
        file_name_last_modified: fn_modified.clone(),
        file_name_last_access: fn_accessed.clone(),
        file_name_created: fn_created.clone(),
        full_path: dump_path(&rec.path),
    };

    let mut rows = vec![parent];
    for stream in &rec.streams {
        let mut zone_id = String::new();
        let mut host_url = String::new();
        let mut referrer_url = String::new();
        if stream.resident && is_zone_identifier_stream(&stream.name) {
            if let Some(data) = stream.data.as_deref() {
                let motw = parse_motw_from_bytes(data);
                zone_id = motw.zone_id;
                host_url = motw.host_url;
                referrer_url = motw.referrer_url;
            }
        }
        let full_path = if rec.path.is_empty() {
            format!(":{}", stream.name)
        } else {
            format!("{}:{}", rec.path, stream.name)
        };
        rows.push(FlatRow {
            signature: rec.signature.clone(),
            entry_id: rec.entry,
            sequence: rec.sequence,
            base_entry_id: rec.base_entry,
            base_entry_sequence: rec.base_sequence,
            hard_link_count: rec.hard_link_count,
            flags: entry_flags.clone(),
            used_entry_size: rec.used_entry_size,
            total_entry_size: rec.total_entry_size,
            file_size: stream.size,
            is_a_directory: false,
            is_deleted: !rec.in_use,
            has_alternate_data_streams: false,
            ads_names: String::new(),
            is_ads: true,
            stream_name: stream.name.clone(),
            stream_resident: stream.resident,
            zone_id,
            host_url,
            referrer_url,
            standard_info_flags: si_flags.clone(),
            standard_info_last_modified: si_modified.clone(),
            standard_info_last_access: si_accessed.clone(),
            standard_info_created: si_created.clone(),
            file_name_flags: fn_flags.clone(),
            file_name_last_modified: fn_modified.clone(),
            file_name_last_access: fn_accessed.clone(),
            file_name_created: fn_created.clone(),
            full_path: dump_path(&full_path),
        });
    }
    rows
}

/// Parent row then one ADS row per named stream, as CSV lines.
pub fn rows_for_record(rec: &FileRec) -> Vec<String> {
    flat_rows_for_record(rec)
        .into_iter()
        .map(|row| row.to_csv_line())
        .collect()
}

/// Replace characters illegal in a single path component.
pub fn sanitize_path_component(component: &str) -> String {
    let mut buf = String::with_capacity(component.len());
    for c in component.chars() {
        match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => buf.push('_'),
            c if c.is_control() => buf.push('_'),
            c => buf.push(c),
        }
    }
    buf
}

/// Relative path under the extract root, preserving directory structure.
pub fn safe_relative_path(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.split(['\\', '/']) {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        let cleaned = sanitize_path_component(part);
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            continue;
        }
        out.push(cleaned);
    }
    if out.as_os_str().is_empty() {
        out.push("unnamed");
    }
    out
}

/// Reusable per-worker state for resident-stream extraction.
///
/// Caches directories already created so repeated `create_dir_all` syscalls are
/// skipped across files in the same folder.
#[derive(Default)]
pub struct ResidentExtractState {
    created_dirs: HashSet<PathBuf>,
}

impl ResidentExtractState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Write every resident `$DATA` (named and unnamed) under `extract_dir`.
pub fn extract_resident_streams(rec: &FileRec, extract_dir: &Path) -> std::io::Result<()> {
    if rec.resident_data.is_empty() {
        return Ok(());
    }
    let mut state = ResidentExtractState::new();
    extract_resident_streams_with_state(rec, extract_dir, &mut state)
}

/// Same as [`extract_resident_streams`] but reuses `state` across records.
pub fn extract_resident_streams_with_state(
    rec: &FileRec,
    extract_dir: &Path,
    state: &mut ResidentExtractState,
) -> std::io::Result<()> {
    if rec.resident_data.is_empty() {
        return Ok(());
    }
    let safe_rel = safe_relative_path(&rec.path);
    let host_basename = safe_rel
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unnamed".to_string());
    let parent_dir = match safe_rel.parent() {
        Some(p) if !p.as_os_str().is_empty() => extract_dir.join(p),
        _ => extract_dir.to_path_buf(),
    };
    if !state.created_dirs.contains(&parent_dir) {
        fs::create_dir_all(&parent_dir)?;
        state.created_dirs.insert(parent_dir.clone());
    }
    for (stream_number, (stream_name, data)) in rec.resident_data.iter().enumerate() {
        let leaf = format!(
            "{host_basename}__{}-{}__0_{stream_number}_{stream_name}.dontrun",
            rec.entry, rec.sequence
        );
        let path = parent_dir.join(&leaf);
        let mut f = File::create(&path)?;
        if !data.is_empty() {
            f.write_all(data)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{filetime, StreamInfo, StdInfo};

    fn sample_zone_rec() -> FileRec {
        FileRec {
            entry: 100,
            sequence: 1,
            flags: 0x0001,
            in_use: true,
            is_directory: false,
            base_entry: 0,
            base_sequence: 0,
            hard_link_count: 1,
            used_entry_size: 512,
            total_entry_size: 1024,
            fixup_ok: true,
            signature: "FILE".into(),
            names: vec![],
            standard: Some(StdInfo {
                created: filetime(132_537_600_000_000_000),
                modified: filetime(132_537_600_000_000_000),
                changed: filetime(132_537_600_000_000_000),
                accessed: filetime(132_537_600_000_000_000),
                file_flags: 0x20,
            }),
            size: 0,
            data_resident: true,
            attribute_list: vec![],
            attribute_list_nonresident: false,
            streams: vec![StreamInfo {
                name: "Zone.Identifier".into(),
                size: 64,
                resident: true,
                data: Some(
                    b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://files.contoso.com/drop.zip\r\nReferrerUrl=https://mail.contoso.com/\r\n"
                        .to_vec(),
                ),
            }],
            resident_data: vec![],
            filename: "drop.zip".into(),
            parent: 5,
            path: r"Users\alice\Downloads\drop.zip".into(),
        }
    }

    #[test]
    fn entry_flags_debug_style() {
        assert_eq!(format_entry_flags(0), "(empty)");
        assert_eq!(format_entry_flags(0x0001), "ALLOCATED");
        assert_eq!(
            format_entry_flags(0x0003),
            "ALLOCATED | INDEX_PRESENT"
        );
    }

    #[test]
    fn file_attr_flags_debug_style() {
        assert_eq!(format_file_attr_flags(0), "(empty)");
        assert_eq!(format_file_attr_flags(0x20), "FILE_ATTRIBUTE_ARCHIVE");
    }

    #[test]
    fn csv_header_and_zone_identifier_row() {
        let rec = sample_zone_rec();
        let rows = rows_for_record(&rec);
        assert_eq!(CSV_HEADER.split(',').count(), 29);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].starts_with("FILE,100,1,"));
        assert!(rows[0].contains("Zone.Identifier"));
        assert!(rows[0].contains("true"));
        assert!(rows[1].contains("Zone.Identifier"));
        assert!(rows[1].contains("https://files.contoso.com/drop.zip"));
        assert!(rows[1].contains(":Zone.Identifier"));
        let header_cols = CSV_HEADER.split(',').collect::<Vec<_>>();
        assert_eq!(header_cols[0], "Signature");
        assert_eq!(header_cols[17], "ZoneId");
        assert_eq!(header_cols[28], "FullPath");
    }

    #[test]
    fn flat_row_feeds_csv_and_carries_mft_py_inputs() {
        let rec = sample_zone_rec();
        let flat = flat_rows_for_record(&rec);
        assert_eq!(flat.len(), 2);

        let parent = &flat[0];
        assert_eq!(parent.entry_id, 100);
        assert_eq!(parent.sequence, 1);
        assert!(!parent.is_ads);
        assert!(parent.has_alternate_data_streams);
        assert_eq!(parent.ads_names, "Zone.Identifier");
        assert_eq!(parent.full_path, "Users/alice/Downloads/drop.zip");
        assert!(!parent.is_deleted);
        assert!(!parent.is_a_directory);
        assert_eq!(parent.file_size, 0);
        assert!(!parent.standard_info_created.is_empty());

        let ads = &flat[1];
        assert!(ads.is_ads);
        assert_eq!(ads.stream_name, "Zone.Identifier");
        assert!(ads.stream_resident);
        assert_eq!(ads.zone_id, "3");
        assert_eq!(ads.host_url, "https://files.contoso.com/drop.zip");
        assert_eq!(ads.referrer_url, "https://mail.contoso.com/");
        assert_eq!(ads.full_path, "Users/alice/Downloads/drop.zip:Zone.Identifier");
        assert!(!ads.has_alternate_data_streams);
        assert!(ads.ads_names.is_empty());

        // CSV writer consumes only FlatRow.
        assert_eq!(parent.to_csv_line(), rows_for_record(&rec)[0]);
        assert_eq!(ads.to_csv_line(), rows_for_record(&rec)[1]);
        assert_eq!(CSV_HEADER.split(',').count(), parent.to_csv_line().split(',').count());
    }

    #[test]
    fn sanitize_replaces_illegal() {
        assert_eq!(sanitize_path_component("a/b:c*"), "a_b_c_");
        let rel = safe_relative_path(r"Windows\Temp\NG1.bat");
        assert_eq!(rel, PathBuf::from("Windows").join("Temp").join("NG1.bat"));
    }

}
