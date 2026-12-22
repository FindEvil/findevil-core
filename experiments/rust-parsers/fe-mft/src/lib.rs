//! NTFS Master File Table reader.
//!
//! Layout follows the published NTFS specification (MFT entry header,
//! update-sequence fix-ups, resident and non-resident attributes,
//! `$STANDARD_INFORMATION`, `$ATTRIBUTE_LIST`, `$FILE_NAME`, `$DATA`,
//! and runlists). Record size for a raw `$MFT` file is taken from the
//! first entry's allocated-size field when that value is a plausible
//! power of two; the volume boot sector is not part of a standalone `$MFT`.

#![forbid(unsafe_code)]

pub mod bulk_stream;
pub mod csv_rows;
pub mod motw;
pub mod time_fmt;

use chrono::{DateTime, Utc};
use time_fmt::{format_rfc3339_autosi_z, push_rfc3339_autosi_z};
use rayon::prelude::*;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use thiserror::Error;

const ENTRY_DEFAULT: usize = 1024;
const SECTOR: usize = 512;
const ROOT_INDEX: u64 = 5;

#[derive(Debug, Error)]
pub enum Error {
    #[error("file is too small to be an MFT")]
    TooSmall,
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone)]
pub struct NameInfo {
    pub parent: u64,
    pub parent_sequence: u16,
    pub namespace: u8,
    pub name: String,
    /// FILE_NAME flags at value offset 56 (Win32/NTFS file attributes).
    pub flags: u32,
    pub created: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub changed: Option<DateTime<Utc>>,
    pub accessed: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct StdInfo {
    pub created: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub changed: Option<DateTime<Utc>>,
    pub accessed: Option<DateTime<Utc>>,
    pub file_flags: u32,
}

#[derive(Debug, Clone)]
pub struct ListItem {
    pub attr_type: u32,
    pub record: u64,
    pub sequence: u16,
}

/// One MFT entry, after fix-ups and attribute walk.
#[derive(Debug, Clone)]
pub struct StreamInfo {
    pub name: String,
    pub size: u64,
    pub resident: bool,
    /// Resident stream bytes when the `$DATA` attribute is resident.
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct FileRec {
    pub entry: u64,
    pub sequence: u16,
    pub flags: u16,
    pub in_use: bool,
    pub is_directory: bool,
    pub base_entry: u64,
    pub base_sequence: u16,
    pub hard_link_count: u16,
    pub used_entry_size: u32,
    pub total_entry_size: u32,
    pub fixup_ok: bool,
    pub signature: String,
    pub names: Vec<NameInfo>,
    pub standard: Option<StdInfo>,
    pub size: u64,
    pub data_resident: bool,
    pub attribute_list: Vec<ListItem>,
    pub attribute_list_nonresident: bool,
    /// Named `$DATA` streams only (ADS).
    pub streams: Vec<StreamInfo>,
    /// All resident `$DATA` payloads in attribute order (named and unnamed).
    pub resident_data: Vec<(String, Vec<u8>)>,
    pub filename: String,
    pub parent: u64,
    pub path: String,
}

#[derive(Debug, Default, Clone)]
pub struct Summary {
    pub records: u64,
    pub skipped_empty: u64,
    pub bad_signature: u64,
    pub fixup_mismatches: u64,
}

pub fn parse_mft(bytes: &[u8], threads: usize) -> Result<(Vec<FileRec>, Summary), Error> {
    if bytes.len() < ENTRY_DEFAULT {
        return Err(Error::TooSmall);
    }
    let stride = detect_stride(bytes);
    let count = bytes.len() / stride;
    let mut summary = Summary::default();

    let slots: Vec<Option<FileRec>> = if threads <= 1 {
        (0..count)
            .map(|i| take_entry(bytes, stride, i, &mut summary))
            .collect()
    } else {
        // Each slot is independent. Path joins happen after this pass.
        let parts: Vec<(Option<FileRec>, Summary)> = (0..count)
            .into_par_iter()
            .map(|i| {
                let mut local = Summary::default();
                let rec = take_entry(bytes, stride, i, &mut local);
                (rec, local)
            })
            .collect();
        let mut out = Vec::with_capacity(parts.len());
        for (rec, local) in parts {
            summary.records += local.records;
            summary.skipped_empty += local.skipped_empty;
            summary.bad_signature += local.bad_signature;
            summary.fixup_mismatches += local.fixup_mismatches;
            out.push(rec);
        }
        out
    };

    let rows: Vec<Option<FileRec>> = slots;
    let paths = build_paths(&rows);
    let mut kept = Vec::new();
    for (row, path) in rows.into_iter().zip(paths) {
        if let Some(mut row) = row {
            row.path = path;
            kept.push(row);
        }
    }
    Ok((kept, summary))
}

fn take_entry(bytes: &[u8], stride: usize, index: usize, summary: &mut Summary) -> Option<FileRec> {
    let start = index * stride;
    let end = start + stride;
    if end > bytes.len() {
        return None;
    }
    let mut buf = bytes[start..end].to_vec();
    if buf.iter().all(|b| *b == 0) {
        summary.skipped_empty += 1;
        return None;
    }
    let sig = [buf[0], buf[1], buf[2], buf[3]];
    if &sig != b"FILE" && &sig != b"BAAD" {
        summary.bad_signature += 1;
        return None;
    }
    summary.records += 1;
    let fixup_ok = restore_fixups(&mut buf);
    if !fixup_ok {
        summary.fixup_mismatches += 1;
    }
    Some(read_record(index as u64, &buf, fixup_ok))
}

/// Bytes needed to learn and validate the MFT record stride from a standalone `$MFT`.
///
/// Record size comes from the first FILE/BAAD record's allocated-size field
/// (NTFS FILE record offset 28). We must see past that size to confirm the next
/// slot is FILE, BAAD, or empty — a 4096-byte probe is not enough for 4 KiB
/// records (the next signature sits exactly at offset 4096).
fn stride_probe_len(file_len: u64) -> usize {
    const MAX_RECORD: usize = 65536;
    let len = file_len as usize;
    if len <= ENTRY_DEFAULT {
        return len;
    }
    // Header through TotalEntrySize, then up to one full max-sized record + 4
    // signature bytes for the following slot.
    (MAX_RECORD + 4).min(len).max(ENTRY_DEFAULT)
}

/// MFT entry number for a slot: prefer the NTFS 3.1+ record-number field
/// (FILE header offset 0x2C), fall back to the file index when that field is
/// unset on a non-zero slot.
fn entry_number(index: u64, buf: &[u8]) -> u64 {
    if buf.len() >= 48 {
        let rec_no = u32_at(buf, 44) as u64;
        if rec_no != 0 || index == 0 {
            return rec_no;
        }
    }
    index
}

fn detect_stride(bytes: &[u8]) -> usize {
    if bytes.len() < 32 {
        return ENTRY_DEFAULT;
    }
    if &bytes[0..4] != b"FILE" && &bytes[0..4] != b"BAAD" {
        return ENTRY_DEFAULT;
    }
    let allocated = u32_at(bytes, 28) as usize;
    if !(512..=65536).contains(&allocated) || !allocated.is_power_of_two() {
        return ENTRY_DEFAULT;
    }
    // Single-record / short image: trust the header allocated size.
    if bytes.len() < allocated + 4 {
        return if allocated <= bytes.len() {
            allocated
        } else {
            ENTRY_DEFAULT
        };
    }
    let next = &bytes[allocated..allocated + 4];
    if next == b"FILE" || next == b"BAAD" || next == [0, 0, 0, 0] {
        return allocated;
    }
    ENTRY_DEFAULT
}

/// Put the per-sector original bytes back. The placeholder is the first
/// update-sequence word; each later word belongs to the next 512-byte sector.
fn restore_fixups(buf: &mut [u8]) -> bool {
    if buf.len() < 8 {
        return false;
    }
    let usa_off = u16_at(buf, 4) as usize;
    let usa_words = u16_at(buf, 6) as usize;
    if usa_words < 2 || usa_off + usa_words * 2 > buf.len() {
        return false;
    }
    let placeholder = [buf[usa_off], buf[usa_off + 1]];
    let mut ok = true;
    let sectors = usa_words - 1;
    for sector in 0..sectors {
        let boundary = (sector + 1) * SECTOR;
        if boundary > buf.len() {
            break;
        }
        let slot = usa_off + 2 + sector * 2;
        let found = [buf[boundary - 2], buf[boundary - 1]];
        if found != placeholder {
            ok = false;
        }
        buf[boundary - 2] = buf[slot];
        buf[boundary - 1] = buf[slot + 1];
    }
    ok
}

fn read_record(index: u64, buf: &[u8], fixup_ok: bool) -> FileRec {
    let sequence = u16_at(buf, 16);
    let hard_link_count = u16_at(buf, 18);
    let flags = u16_at(buf, 22);
    let used_entry_size = u32_at(buf, 24);
    let total_entry_size = u32_at(buf, 28);
    let used = used_entry_size as usize;
    let attr_off = u16_at(buf, 20) as usize;
    let (base_entry, base_sequence) = file_ref_at(buf, 32);
    let sig = String::from_utf8_lossy(&buf[0..4]).into_owned();
    let entry = entry_number(index, buf);

    let mut names = Vec::new();
    let mut standard = None;
    let mut size = 0u64;
    let mut data_resident = false;
    let mut saw_unnamed = false;
    let mut streams = Vec::new();
    let mut resident_data = Vec::new();
    let mut list = Vec::new();
    let mut list_nonresident = false;

    let limit = used.min(buf.len());
    let mut cursor = attr_off;
    if cursor < limit {
        while cursor + 8 <= limit {
            let kind = u32_at(buf, cursor);
            if kind == 0xffff_ffff || kind == 0 {
                break;
            }
            let len = u32_at(buf, cursor + 4) as usize;
            if len < 8 || cursor + len > buf.len() {
                break;
            }
            if let Some(attr) = slice_attr(buf, cursor, len) {
                match kind {
                    0x10 => {
                        if standard.is_none() {
                            standard = parse_standard(&attr.value);
                        }
                    }
                    0x20 => {
                        if attr.nonresident {
                            list_nonresident = true;
                        } else {
                            list.extend(parse_list(&attr.value));
                        }
                    }
                    0x30 => {
                        if let Some(name) = parse_filename(&attr.value) {
                            names.push(name);
                        }
                    }
                    0x80 => {
                        let stream_size = if attr.nonresident {
                            attr.file_size
                        } else {
                            attr.value.len() as u64
                        };
                        let resident = !attr.nonresident;
                        if resident {
                            resident_data.push((attr.name.clone(), attr.value.clone()));
                        }
                        if attr.name.is_empty() {
                            // Find Evil Core fork: prefer unnamed $DATA for FileRec.size.
                            if !saw_unnamed {
                                saw_unnamed = true;
                                size = stream_size;
                                data_resident = resident;
                            }
                        } else {
                            streams.push(StreamInfo {
                                name: attr.name.clone(),
                                size: stream_size,
                                resident,
                                data: if resident {
                                    Some(attr.value.clone())
                                } else {
                                    None
                                },
                            });
                        }
                    }
                    _ => {}
                }
            }
            cursor += len;
        }
    }

    let chosen = pick_name(&names);
    FileRec {
        entry,
        sequence,
        flags,
        in_use: flags & 0x0001 != 0,
        is_directory: flags & 0x0002 != 0,
        base_entry,
        base_sequence,
        hard_link_count,
        used_entry_size,
        total_entry_size,
        fixup_ok,
        signature: sig,
        filename: chosen.as_ref().map(|n| n.name.clone()).unwrap_or_default(),
        parent: chosen.as_ref().map(|n| n.parent).unwrap_or(0),
        names,
        standard,
        size,
        data_resident,
        attribute_list: list,
        attribute_list_nonresident: list_nonresident,
        streams,
        resident_data,
        path: String::new(),
    }
}

struct AttrBody {
    nonresident: bool,
    name: String,
    value: Vec<u8>,
    file_size: u64,
}

fn slice_attr(buf: &[u8], at: usize, len: usize) -> Option<AttrBody> {
    if at + 16 > buf.len() || at + len > buf.len() {
        return None;
    }
    let nonresident = buf[at + 8] == 1;
    let name_len = buf[at + 9] as usize;
    let name_off = u16_at(buf, at + 10) as usize;
    let name = if name_len > 0 && at + name_off + name_len * 2 <= at + len {
        utf16(&buf[at + name_off..at + name_off + name_len * 2])
    } else {
        String::new()
    };
    if nonresident {
        if at + 16 + 48 > at + len && at + 16 + 40 > buf.len() {
            return None;
        }
        let first_vcn = u64_at(buf, at + 16);
        let runs_off = u16_at(buf, at + 16 + 16) as usize;
        let file_size = if first_vcn == 0 && at + 16 + 40 <= buf.len() {
            u64_at(buf, at + 16 + 32)
        } else {
            0
        };
        let value = if at + runs_off < at + len {
            buf[at + runs_off..at + len].to_vec()
        } else {
            Vec::new()
        };
        Some(AttrBody {
            nonresident: true,
            name,
            value,
            file_size,
        })
    } else {
        if at + 24 > buf.len() {
            return None;
        }
        let vlen = u32_at(buf, at + 16) as usize;
        let voff = u16_at(buf, at + 20) as usize;
        if at + voff + vlen > buf.len() {
            return None;
        }
        Some(AttrBody {
            nonresident: false,
            name,
            value: buf[at + voff..at + voff + vlen].to_vec(),
            file_size: vlen as u64,
        })
    }
}

fn parse_standard(value: &[u8]) -> Option<StdInfo> {
    if value.len() < 48 {
        return None;
    }
    Some(StdInfo {
        created: filetime(u64_at(value, 0)),
        modified: filetime(u64_at(value, 8)),
        changed: filetime(u64_at(value, 16)),
        accessed: filetime(u64_at(value, 24)),
        file_flags: u32_at(value, 32),
    })
}

fn parse_filename(value: &[u8]) -> Option<NameInfo> {
    if value.len() < 66 {
        return None;
    }
    let (parent, parent_sequence) = file_ref_at(value, 0);
    let nchars = value[64] as usize;
    let namespace = value[65];
    let need = 66 + nchars * 2;
    if value.len() < need {
        return None;
    }
    Some(NameInfo {
        parent,
        parent_sequence,
        namespace,
        name: utf16(&value[66..need]),
        flags: u32_at(value, 56),
        created: filetime(u64_at(value, 8)),
        modified: filetime(u64_at(value, 16)),
        changed: filetime(u64_at(value, 24)),
        accessed: filetime(u64_at(value, 32)),
    })
}

fn parse_list(value: &[u8]) -> Vec<ListItem> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 26 <= value.len() {
        let kind = u32_at(value, at);
        let len = u16_at(value, at + 4) as usize;
        if len < 26 || at + len > value.len() {
            break;
        }
        let (record, sequence) = file_ref_at(value, at + 16);
        out.push(ListItem {
            attr_type: kind,
            record,
            sequence,
        });
        at += len;
    }
    out
}

/// Prefer the Win32 name. The NTFS spec notes that the parent directory
/// index normally stores the Win32 / Win32+DOS name rather than the short DOS name.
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

fn build_paths(rows: &[Option<FileRec>]) -> Vec<String> {
    let mut cache: Vec<Option<String>> = vec![None; rows.len()];
    let mut out = Vec::with_capacity(rows.len());
    for i in 0..rows.len() {
        out.push(path_of(i, rows, &mut cache, &mut HashSet::new()));
    }
    out
}

fn attr_list_name_from_rows(rec: &FileRec, rows: &[Option<FileRec>]) -> Option<(String, u64)> {
    if !rec.filename.is_empty() || rec.base_entry != 0 || rec.attribute_list.is_empty() {
        return None;
    }
    let mut seen: Vec<u64> = Vec::with_capacity(8);
    let mut names: Vec<NameInfo> = Vec::new();
    for item in &rec.attribute_list {
        if item.attr_type != 0x30 || item.record == rec.entry || seen.contains(&item.record) {
            continue;
        }
        if seen.len() >= 8 {
            break;
        }
        seen.push(item.record);
        let Some(ext) = rows.get(item.record as usize).and_then(|r| r.as_ref()) else {
            continue;
        };
        if ext.base_entry == rec.entry
            && (!rec.in_use || item.sequence == 0 || ext.sequence == item.sequence)
        {
            names.extend(ext.names.iter().cloned());
        }
    }
    pick_name(&names).map(|n| (n.name.clone(), n.parent))
}

fn attr_list_name_from_file(file: &File, stride: usize, rec: &FileRec) -> Option<(String, u64)> {
    if !rec.filename.is_empty() || rec.base_entry != 0 || rec.attribute_list.is_empty() {
        return None;
    }
    let mut seen: Vec<u64> = Vec::with_capacity(8);
    let mut names: Vec<NameInfo> = Vec::new();
    let mut ext_buf = vec![0u8; stride];
    for item in &rec.attribute_list {
        if item.attr_type != 0x30 || item.record == rec.entry || seen.contains(&item.record) {
            continue;
        }
        if seen.len() >= 8 {
            break;
        }
        seen.push(item.record);
        let Some(ext) = load_record(file, &mut ext_buf, stride, item.record, &mut Summary::default())
        else {
            continue;
        };
        if ext.base_entry == rec.entry
            && (!rec.in_use || item.sequence == 0 || ext.sequence == item.sequence)
        {
            names.extend(ext.names);
        }
    }
    pick_name(&names).map(|n| (n.name.clone(), n.parent))
}

fn resolve_name_and_parent_rows(
    entry: u64,
    name: &str,
    parent_id: u64,
    rows: &[Option<FileRec>],
    cache: &mut [Option<String>],
    stack: &mut HashSet<usize>,
) -> String {
    if entry == ROOT_INDEX || parent_id == ROOT_INDEX {
        return name.to_string();
    }
    let parent_is_dir = rows
        .get(parent_id as usize)
        .and_then(|r| r.as_ref())
        .map(|r| r.is_directory)
        .unwrap_or(false);
    if parent_id == entry || parent_id as usize >= rows.len() || !parent_is_dir {
        return format!("[Unknown]\\{name}");
    }
    let parent = path_of(parent_id as usize, rows, cache, stack);
    if parent.is_empty() || parent == "." {
        name.to_string()
    } else if parent == "[Unknown]" {
        format!("[Unknown]\\{name}")
    } else {
        format!("{parent}\\{name}")
    }
}

fn path_of(
    index: usize,
    rows: &[Option<FileRec>],
    cache: &mut [Option<String>],
    stack: &mut HashSet<usize>,
) -> String {
    if let Some(done) = &cache[index] {
        return done.clone();
    }
    let Some(row) = rows[index].as_ref() else {
        return String::new();
    };
    if !stack.insert(index) {
        let orphan = "[Unknown]".to_string();
        cache[index] = Some(orphan.clone());
        return orphan;
    }
    let path = if row.filename.is_empty() && row.entry != ROOT_INDEX {
        if row.base_entry != 0 && row.base_entry != row.entry {
            let base_idx = row.base_entry as usize;
            let resolved = if base_idx < rows.len() && rows[base_idx].is_some() {
                path_of(base_idx, rows, cache, stack)
            } else {
                String::new()
            };
            if !resolved.is_empty() {
                resolved
            } else {
                "[Unknown]".to_string()
            }
        } else if let Some((name, parent)) = attr_list_name_from_rows(row, rows) {
            resolve_name_and_parent_rows(row.entry, &name, parent, rows, cache, stack)
        } else if row.base_entry != 0 || row.is_directory {
            "[Unknown]".to_string()
        } else {
            String::new()
        }
    } else {
        resolve_name_and_parent_rows(
            row.entry,
            &row.filename,
            row.parent,
            rows,
            cache,
            stack,
        )
    };
    stack.remove(&index);
    cache[index] = Some(path.clone());
    path
}

/// Records per parallel work unit. Smaller than the historical 256 so that
/// in-flight `ocsf-bulk` JSON blocks (which dwarf CSV rows) stay within the
/// AC6 peak-RSS budget when a few batches are buffered for reorder.
const PARALLEL_BATCH_RECORDS: u64 = 32;

/// How many batches may be claimed ahead of the next expected emit index.
///
/// Workers block in [`ReorderWindow::claim`] once this many batches are in
/// flight (claimed but not yet drained by the ordered consumer). That bounds
/// the reorder `BTreeMap` independently of total file size (Grill Q5 / AC6).
///
/// Sized so every worker can hold one batch, with window back-pressure (not
/// spawn capping) providing the bound. Small [`PARALLEL_BATCH_RECORDS`] keeps
/// fat `ocsf-bulk` strings inside the AC6 RSS budget.
pub fn max_in_flight_batches(threads: usize) -> u64 {
    threads.max(2) as u64
}

struct WindowState {
    expect: u64,
    next: u64,
    /// When true, [`ReorderWindow::claim`] returns `None` so workers exit
    /// (consumer finished, cancelled, or panicked).
    cancelled: bool,
}

/// Sliding window that keeps parallel visitors from racing unboundedly ahead
/// of the ordered emit cursor.
struct ReorderWindow {
    state: Mutex<WindowState>,
    cv: Condvar,
    max_in_flight: u64,
    n_batches: u64,
}

impl ReorderWindow {
    fn new(n_batches: u64, max_in_flight: u64) -> Self {
        Self {
            state: Mutex::new(WindowState {
                expect: 0,
                next: 0,
                cancelled: false,
            }),
            cv: Condvar::new(),
            max_in_flight: max_in_flight.max(1),
            n_batches,
        }
    }

    /// Claim the next batch id, or `None` when every batch is assigned or the
    /// window was cancelled. Blocks while `next >= expect + max_in_flight`.
    fn claim(&self) -> Option<u64> {
        let mut guard = self.state.lock().expect("reorder window mutex");
        loop {
            if guard.cancelled || guard.next >= self.n_batches {
                return None;
            }
            if guard.next < guard.expect.saturating_add(self.max_in_flight) {
                let id = guard.next;
                guard.next += 1;
                return Some(id);
            }
            guard = self.cv.wait(guard).expect("reorder window condvar");
        }
    }

    /// Advance the emit cursor after ordered batches have been flushed.
    fn set_expect(&self, expect: u64) {
        let mut guard = self.state.lock().expect("reorder window mutex");
        guard.expect = expect;
        self.cv.notify_all();
    }

    /// Wake every claim waiter and make further claims return `None`.
    fn cancel(&self) {
        let mut guard = self.state.lock().expect("reorder window mutex");
        guard.cancelled = true;
        self.cv.notify_all();
    }

    #[cfg(test)]
    fn snapshot(&self) -> (u64, u64, bool) {
        let g = self.state.lock().expect("reorder window mutex");
        (g.expect, g.next, g.cancelled)
    }
}

/// Cancels the reorder window when the consumer leaves (normal exit or panic)
/// so workers blocked in [`ReorderWindow::claim`] cannot hang the scope join.
struct CancelWindowOnDrop(Arc<ReorderWindow>);

impl Drop for CancelWindowOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Ensures a claimed batch id is always delivered to the reorder consumer.
///
/// If the worker panics or returns after [`ReorderWindow::claim`] without
/// calling [`ClaimedBatch::send`], `Drop` publishes an empty placeholder so
/// `expect` can advance and peers do not deadlock in `claim`.
struct ClaimedBatch {
    id: u64,
    tx: SyncSender<(u64, String, Summary)>,
    armed: bool,
}

impl ClaimedBatch {
    fn new(id: u64, tx: SyncSender<(u64, String, Summary)>) -> Self {
        Self {
            id,
            tx,
            armed: true,
        }
    }

    fn send(mut self, block: String, part: Summary) {
        self.armed = false;
        let _ = self.tx.send((self.id, block, part));
    }
}

impl Drop for ClaimedBatch {
    fn drop(&mut self) {
        if self.armed {
            let _ = self
                .tx
                .send((self.id, String::new(), Summary::default()));
        }
    }
}

fn merge_summary(into: &mut Summary, part: Summary) {
    into.records += part.records;
    into.skipped_empty += part.skipped_empty;
    into.bad_signature += part.bad_signature;
    into.fixup_mismatches += part.fixup_mismatches;
}

/// Drain consecutive ready batches from `pending` starting at `*expect`.
fn drain_reorder_pending(
    pending: &mut BTreeMap<u64, (String, Summary)>,
    expect: &mut u64,
    summary: &mut Summary,
    window: &ReorderWindow,
    mut on_block: impl FnMut(&str),
) {
    while let Some((block, part)) = pending.remove(expect) {
        merge_summary(summary, part);
        on_block(&block);
        *expect += 1;
        window.set_expect(*expect);
    }
}

fn open_probe_mft(path: &Path) -> Result<(File, usize, u64), Error> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    let probe_len = stride_probe_len(len);
    if probe_len < ENTRY_DEFAULT {
        return Err(Error::TooSmall);
    }
    let mut probe = vec![0u8; probe_len];
    read_at(&file, &mut probe, 0)?;
    let stride = detect_stride(&probe);
    let count = len / stride as u64;
    Ok((file, stride, count))
}

/// Stream records from a file. Peak memory stays with the directory-path cache
/// and a few in-flight batches, not with the size of the table.
pub fn visit_file(path: &Path, threads: usize, mut on_json: impl FnMut(&str)) -> Result<Summary, Error> {
    let (file, stride, count) = open_probe_mft(path)?;
    let threads = if threads == 0 { 1 } else { threads };
    if threads <= 1 {
        return visit_sequential(&file, stride, count, &mut on_json);
    }
    visit_parallel(file, stride, count, threads, &mut on_json)
}

/// Stream Find Evil Core-compatible CSV lines (header first). Optionally extract resident `$DATA`.
pub fn visit_csv_file(
    path: &Path,
    threads: usize,
    extract_dir: Option<&Path>,
    mut on_row: impl FnMut(&str),
) -> Result<Summary, Error> {
    on_row(csv_rows::CSV_HEADER);
    let (file, stride, count) = open_probe_mft(path)?;
    let threads = if threads == 0 { 1 } else { threads };
    // Extract needs ordered, collision-safe writes; keep that path sequential.
    if extract_dir.is_some() || threads <= 1 {
        return visit_csv_sequential(&file, stride, count, extract_dir, &mut on_row);
    }
    visit_csv_parallel(file, stride, count, threads, &mut on_row)
}

/// Bytes read per chunk by [`visit_extract_resident_file`].
const EXTRACT_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Cheap pre-check: does this (fixed-up) record carry any resident `$DATA`?
///
/// Mirrors the attribute walk in `read_record` / `slice_attr` so it returns
/// `true` exactly when `read_record` would populate `resident_data`.
fn has_resident_data(buf: &[u8]) -> bool {
    if buf.len() < 32 {
        return false;
    }
    let used = u32_at(buf, 24) as usize;
    let limit = used.min(buf.len());
    let mut cursor = u16_at(buf, 20) as usize;
    if cursor >= limit {
        return false;
    }
    while cursor + 8 <= limit {
        let kind = u32_at(buf, cursor);
        if kind == 0xffff_ffff || kind == 0 {
            break;
        }
        let len = u32_at(buf, cursor + 4) as usize;
        if len < 8 || cursor + len > buf.len() {
            break;
        }
        if kind == 0x80 && cursor + 24 <= buf.len() && buf[cursor + 8] != 1 {
            let vlen = u32_at(buf, cursor + 16) as usize;
            let voff = u16_at(buf, cursor + 20) as usize;
            if cursor + voff + vlen <= buf.len() {
                return true;
            }
        }
        cursor += len;
    }
    false
}

struct ExtractWorker {
    chunk: Vec<u8>,
    rec_buf: Vec<u8>,
    path_buf: Vec<u8>,
    dirs: HashMap<u64, String>,
    state: csv_rows::ResidentExtractState,
    summary: Summary,
}

impl ExtractWorker {
    fn new(stride: usize, chunk_records: u64) -> Result<Self, Error> {
        Ok(Self {
            chunk: vec![0u8; stride * chunk_records as usize],
            rec_buf: vec![0u8; stride],
            path_buf: vec![0u8; stride],
            dirs: HashMap::new(),
            state: csv_rows::ResidentExtractState::new(),
            summary: Summary::default(),
        })
    }

    fn run_chunk(
        &mut self,
        file: &File,
        stride: usize,
        count: u64,
        chunk_records: u64,
        chunk_id: u64,
        extract_dir: &Path,
    ) {
        let start = chunk_id * chunk_records;
        let end = (start + chunk_records).min(count);
        if start >= end {
            return;
        }
        let want = (end - start) as usize * stride;
        let got = match read_at(file, &mut self.chunk[..want], start * stride as u64) {
            Ok(n) => n,
            Err(_) => return,
        };
        let full = got / stride;
        for i in 0..full {
            let index = start + i as u64;
            let slice = &self.chunk[i * stride..(i + 1) * stride];
            if slice.iter().all(|b| *b == 0) {
                self.summary.skipped_empty += 1;
                continue;
            }
            if &slice[..4] != b"FILE" && &slice[..4] != b"BAAD" {
                self.summary.bad_signature += 1;
                continue;
            }
            self.summary.records += 1;
            self.rec_buf.copy_from_slice(slice);
            let fixup_ok = restore_fixups(&mut self.rec_buf);
            if !fixup_ok {
                self.summary.fixup_mismatches += 1;
            }
            if !has_resident_data(&self.rec_buf) {
                continue;
            }
            let mut rec = read_record(index, &self.rec_buf, fixup_ok);
            rec.path = streamed_path(file, stride, &rec, &mut self.dirs, &mut self.path_buf);
            let _ = csv_rows::extract_resident_streams_with_state(&rec, extract_dir, &mut self.state);
        }
    }
}

/// Extract every resident `$DATA` stream under `extract_dir` without emitting
/// CSV/JSON. Reads the table in large chunks, skips records with no resident
/// data before full parsing, and fans out across `threads` workers. Produces
/// the same files (names differ only in the random suffix) and the same
/// [`Summary`] counters as `visit_csv_file(.., Some(extract_dir), ..)`.
pub fn visit_extract_resident_file(
    path: &Path,
    threads: usize,
    extract_dir: &Path,
) -> Result<Summary, Error> {
    let (file, stride, count) = open_probe_mft(path)?;
    let chunk_records = ((EXTRACT_CHUNK_BYTES / stride).max(1)) as u64;
    let n_chunks = count.div_ceil(chunk_records);
    let threads = threads.max(1).min(n_chunks.max(1) as usize);

    if threads <= 1 {
        let mut worker = ExtractWorker::new(stride, chunk_records)?;
        for chunk_id in 0..n_chunks {
            worker.run_chunk(&file, stride, count, chunk_records, chunk_id, extract_dir);
        }
        return Ok(worker.summary);
    }

    let next = std::sync::atomic::AtomicU64::new(0);
    let results: Vec<Result<Summary, Error>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let file = &file;
                let next = &next;
                scope.spawn(move || -> Result<Summary, Error> {
                    let mut worker = ExtractWorker::new(stride, chunk_records)?;
                    loop {
                        let chunk_id = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if chunk_id >= n_chunks {
                            break;
                        }
                        worker.run_chunk(file, stride, count, chunk_records, chunk_id, extract_dir);
                    }
                    Ok(worker.summary)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(Err(Error::TooSmall)))
            .collect()
    });
    let mut summary = Summary::default();
    for part in results {
        merge_summary(&mut summary, part?);
    }
    Ok(summary)
}

/// Stream bulk-source lines (`_id JSON` + tab + `_source JSON`) from FlatRow mapping.
///
/// Both this path and CSV consume [`csv_rows::FlatRow`] (G4). Record order matches
/// the CSV visitor (including the parallel reorder buffer), so `--threads 1` and
/// `--threads 4` are byte-identical for the same options.
pub fn visit_bulk_stream_file(
    path: &Path,
    threads: usize,
    opts: &bulk_stream::BulkStreamOptions,
    mut on_line: impl FnMut(&str),
) -> Result<Summary, Error> {
    let (file, stride, count) = open_probe_mft(path)?;
    let threads = if threads == 0 { 1 } else { threads };
    if threads <= 1 {
        return visit_bulk_sequential(&file, stride, count, opts, &mut on_line);
    }
    visit_bulk_parallel(file, stride, count, threads, opts, &mut on_line)
}

fn visit_bulk_sequential(
    file: &File,
    stride: usize,
    count: u64,
    opts: &bulk_stream::BulkStreamOptions,
    on_line: &mut impl FnMut(&str),
) -> Result<Summary, Error> {
    let mut summary = Summary::default();
    let mut buf = vec![0u8; stride];
    let mut dirs: HashMap<u64, String> = HashMap::new();
    let mut scratch = bulk_stream::BulkLineScratch::new();
    let mut lines = String::new();
    for index in 0..count {
        if let Some(mut rec) = load_record(file, &mut buf, stride, index, &mut summary) {
            rec.path = streamed_path(file, stride, &rec, &mut dirs, &mut buf);
            for flat in csv_rows::flat_rows_for_record(&rec) {
                lines.clear();
                bulk_stream::append_stream_lines_for_flat_row(&flat, opts, &mut scratch, &mut lines);
                for line in lines.lines() {
                    if !line.is_empty() {
                        on_line(line);
                    }
                }
            }
        }
    }
    Ok(summary)
}

fn visit_bulk_parallel(
    file: File,
    stride: usize,
    count: u64,
    threads: usize,
    opts: &bulk_stream::BulkStreamOptions,
    on_line: &mut impl FnMut(&str),
) -> Result<Summary, Error> {
    let batch = PARALLEL_BATCH_RECORDS;
    let n_batches = count.div_ceil(batch);
    let max_in_flight = max_in_flight_batches(threads);
    let window = Arc::new(ReorderWindow::new(n_batches, max_in_flight));
    let (tx, rx) = sync_channel::<(u64, String, Summary)>(max_in_flight as usize);
    let file = Arc::new(file);
    let opts = Arc::new(opts.clone());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let window = Arc::clone(&window);
            let file = Arc::clone(&file);
            let opts = Arc::clone(&opts);
            scope.spawn(move || {
                let mut buf = vec![0u8; stride];
                let mut dirs: HashMap<u64, String> = HashMap::new();
                let mut block = String::new();
                let mut scratch = bulk_stream::BulkLineScratch::new();
                while let Some(id) = window.claim() {
                    let claimed = ClaimedBatch::new(id, tx.clone());
                    let start = id * batch;
                    let end = (start + batch).min(count);
                    block.clear();
                    let mut summary = Summary::default();
                    for index in start..end {
                        if let Some(mut rec) =
                            load_record(&file, &mut buf, stride, index, &mut summary)
                        {
                            rec.path = streamed_path(&file, stride, &rec, &mut dirs, &mut buf);
                            for flat in csv_rows::flat_rows_for_record(&rec) {
                                bulk_stream::append_stream_lines_for_flat_row(
                                    &flat, &opts, &mut scratch, &mut block,
                                );
                            }
                        }
                    }
                    claimed.send(std::mem::take(&mut block), summary);
                }
            });
        }
        drop(tx);
        let _cancel = CancelWindowOnDrop(Arc::clone(&window));
        let mut pending: BTreeMap<u64, (String, Summary)> = BTreeMap::new();
        let mut expect = 0u64;
        let mut summary = Summary::default();
        for (id, block, part) in rx {
            debug_assert!(
                pending.len() < max_in_flight as usize,
                "reorder pending exceeded max_in_flight={max_in_flight}"
            );
            pending.insert(id, (block, part));
            drain_reorder_pending(&mut pending, &mut expect, &mut summary, &window, |block| {
                for line in block.lines() {
                    if !line.is_empty() {
                        on_line(line);
                    }
                }
            });
        }
        Ok(summary)
    })
}

fn visit_csv_sequential(
    file: &File,
    stride: usize,
    count: u64,
    extract_dir: Option<&Path>,
    on_row: &mut impl FnMut(&str),
) -> Result<Summary, Error> {
    let mut summary = Summary::default();
    let mut buf = vec![0u8; stride];
    let mut dirs: HashMap<u64, String> = HashMap::new();
    let mut extract_state = extract_dir.map(|_| csv_rows::ResidentExtractState::new());
    for index in 0..count {
        if let Some(mut rec) = load_record(file, &mut buf, stride, index, &mut summary) {
            rec.path = streamed_path(file, stride, &rec, &mut dirs, &mut buf);
            if let (Some(dir), Some(state)) = (extract_dir, extract_state.as_mut()) {
                let _ = csv_rows::extract_resident_streams_with_state(&rec, dir, state);
            }
            for row in csv_rows::rows_for_record(&rec) {
                on_row(&row);
            }
        }
    }
    Ok(summary)
}

fn visit_csv_parallel(
    file: File,
    stride: usize,
    count: u64,
    threads: usize,
    on_row: &mut impl FnMut(&str),
) -> Result<Summary, Error> {
    let batch = PARALLEL_BATCH_RECORDS;
    let n_batches = count.div_ceil(batch);
    let max_in_flight = max_in_flight_batches(threads);
    let window = Arc::new(ReorderWindow::new(n_batches, max_in_flight));
    let (tx, rx) = sync_channel::<(u64, String, Summary)>(max_in_flight as usize);
    let file = Arc::new(file);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let window = Arc::clone(&window);
            let file = Arc::clone(&file);
            scope.spawn(move || {
                let mut buf = vec![0u8; stride];
                let mut dirs: HashMap<u64, String> = HashMap::new();
                let mut block = String::new();
                while let Some(id) = window.claim() {
                    let claimed = ClaimedBatch::new(id, tx.clone());
                    let start = id * batch;
                    let end = (start + batch).min(count);
                    block.clear();
                    let mut summary = Summary::default();
                    for index in start..end {
                        if let Some(mut rec) =
                            load_record(&file, &mut buf, stride, index, &mut summary)
                        {
                            rec.path = streamed_path(&file, stride, &rec, &mut dirs, &mut buf);
                            for row in csv_rows::rows_for_record(&rec) {
                                block.push_str(&row);
                                block.push('\n');
                            }
                        }
                    }
                    claimed.send(std::mem::take(&mut block), summary);
                }
            });
        }
        drop(tx);
        let _cancel = CancelWindowOnDrop(Arc::clone(&window));
        let mut pending: BTreeMap<u64, (String, Summary)> = BTreeMap::new();
        let mut expect = 0u64;
        let mut summary = Summary::default();
        for (id, block, part) in rx {
            debug_assert!(
                pending.len() < max_in_flight as usize,
                "reorder pending exceeded max_in_flight={max_in_flight}"
            );
            pending.insert(id, (block, part));
            drain_reorder_pending(&mut pending, &mut expect, &mut summary, &window, |block| {
                for line in block.lines() {
                    if !line.is_empty() {
                        on_row(line);
                    }
                }
            });
        }
        Ok(summary)
    })
}

fn visit_sequential(file: &File, stride: usize, count: u64, on_json: &mut impl FnMut(&str)) -> Result<Summary, Error> {
    let mut summary = Summary::default();
    let mut buf = vec![0u8; stride];
    let mut dirs: HashMap<u64, String> = HashMap::new();
    let mut line = String::with_capacity(512);
    for index in 0..count {
        if let Some(mut rec) = load_record(file, &mut buf, stride, index, &mut summary) {
            rec.path = streamed_path(file, stride, &rec, &mut dirs, &mut buf);
            line.clear();
            push_json(&mut line, &rec);
            on_json(&line);
        }
    }
    Ok(summary)
}

fn visit_parallel(
    file: File,
    stride: usize,
    count: u64,
    threads: usize,
    on_json: &mut impl FnMut(&str),
) -> Result<Summary, Error> {
    let batch = PARALLEL_BATCH_RECORDS;
    let n_batches = count.div_ceil(batch);
    let max_in_flight = max_in_flight_batches(threads);
    let window = Arc::new(ReorderWindow::new(n_batches, max_in_flight));
    let (tx, rx) = sync_channel::<(u64, String, Summary)>(max_in_flight as usize);
    let file = Arc::new(file);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let window = Arc::clone(&window);
            let file = Arc::clone(&file);
            scope.spawn(move || {
                let mut buf = vec![0u8; stride];
                let mut dirs: HashMap<u64, String> = HashMap::new();
                let mut block = String::new();
                while let Some(id) = window.claim() {
                    let claimed = ClaimedBatch::new(id, tx.clone());
                    let start = id * batch;
                    let end = (start + batch).min(count);
                    block.clear();
                    let mut summary = Summary::default();
                    for index in start..end {
                        if let Some(mut rec) =
                            load_record(&file, &mut buf, stride, index, &mut summary)
                        {
                            rec.path = streamed_path(&file, stride, &rec, &mut dirs, &mut buf);
                            push_json(&mut block, &rec);
                            block.push('\n');
                        }
                    }
                    claimed.send(std::mem::take(&mut block), summary);
                }
            });
        }
        drop(tx);
        let _cancel = CancelWindowOnDrop(Arc::clone(&window));
        let mut summary = Summary::default();
        let mut pending: BTreeMap<u64, (String, Summary)> = BTreeMap::new();
        let mut expect = 0u64;
        for (id, text, part) in rx {
            debug_assert!(
                pending.len() < max_in_flight as usize,
                "reorder pending exceeded max_in_flight={max_in_flight}"
            );
            pending.insert(id, (text, part));
            drain_reorder_pending(&mut pending, &mut expect, &mut summary, &window, |text| {
                for line in text.lines() {
                    on_json(line);
                }
            });
        }
        Ok(summary)
    })
}

fn load_record(file: &File, buf: &mut [u8], stride: usize, index: u64, summary: &mut Summary) -> Option<FileRec> {
    if read_at(file, buf, index * stride as u64).ok()? < stride {
        return None;
    }
    if buf.iter().all(|b| *b == 0) {
        summary.skipped_empty += 1;
        return None;
    }
    if &buf[..4] != b"FILE" && &buf[..4] != b"BAAD" {
        summary.bad_signature += 1;
        return None;
    }
    summary.records += 1;
    let fixup_ok = restore_fixups(buf);
    if !fixup_ok {
        summary.fixup_mismatches += 1;
    }
    Some(read_record(index, buf, fixup_ok))
}

fn streamed_path(
    file: &File,
    stride: usize,
    rec: &FileRec,
    dirs: &mut HashMap<u64, String>,
    buf: &mut [u8],
) -> String {
    streamed_path_depth(file, stride, rec, dirs, buf, 0)
}

fn resolve_streamed_name_and_parent(
    file: &File,
    stride: usize,
    entry: u64,
    name: &str,
    parent_id: u64,
    dirs: &mut HashMap<u64, String>,
    buf: &mut [u8],
) -> String {
    if entry == ROOT_INDEX || parent_id == ROOT_INDEX {
        return name.to_string();
    }
    if parent_id == entry || !is_directory_record(file, stride, parent_id) {
        return format!("[Unknown]\\{name}");
    }
    let parent = directory_path(file, stride, parent_id, dirs, buf, &mut Vec::new());
    if parent.is_empty() || parent == "." {
        name.to_string()
    } else {
        format!("{parent}\\{name}")
    }
}

fn streamed_path_depth(
    file: &File,
    stride: usize,
    rec: &FileRec,
    dirs: &mut HashMap<u64, String>,
    buf: &mut [u8],
    depth: u8,
) -> String {
    if rec.filename.is_empty() && rec.entry != ROOT_INDEX {
        if rec.base_entry != 0 && rec.base_entry != rec.entry && depth < 4 {
            let mut base_buf = vec![0u8; stride];
            if let Some(base_rec) =
                load_record(file, &mut base_buf, stride, rec.base_entry, &mut Summary::default())
            {
                let base_path = streamed_path_depth(file, stride, &base_rec, dirs, buf, depth + 1);
                if !base_path.is_empty() {
                    return base_path;
                }
            }
            return "[Unknown]".to_string();
        }
        if rec.base_entry == 0 {
            if let Some((name, parent_id)) = attr_list_name_from_file(file, stride, rec) {
                return resolve_streamed_name_and_parent(
                    file, stride, rec.entry, &name, parent_id, dirs, buf,
                );
            }
        }
        return if rec.base_entry != 0 {
            "[Unknown]".to_string()
        } else {
            String::new()
        };
    }
    resolve_streamed_name_and_parent(
        file,
        stride,
        rec.entry,
        &rec.filename,
        rec.parent,
        dirs,
        buf,
    )
}

fn is_directory_record(file: &File, stride: usize, index: u64) -> bool {
    if index == ROOT_INDEX {
        return true;
    }
    let mut flags = [0u8; 2];
    let off = index * stride as u64 + 22;
    if read_at(file, &mut flags, off).ok().filter(|n| *n == 2).is_none() {
        return false;
    }
    u16::from_le_bytes(flags) & 0x0002 != 0
}

fn directory_path(
    file: &File,
    stride: usize,
    index: u64,
    dirs: &mut HashMap<u64, String>,
    buf: &mut [u8],
    stack: &mut Vec<u64>,
) -> String {
    if index == ROOT_INDEX {
        return String::new();
    }
    if let Some(cached) = dirs.get(&index) {
        return cached.clone();
    }
    if stack.contains(&index) {
        return "[Unknown]".to_string();
    }
    let Some(rec) = load_record(file, buf, stride, index, &mut Summary::default()) else {
        return "[Unknown]".to_string();
    };
    if !rec.is_directory {
        return "[Unknown]".to_string();
    }
    let (name, parent_id) = if !rec.filename.is_empty() {
        (rec.filename.clone(), rec.parent)
    } else if let Some(resolved) = attr_list_name_from_file(file, stride, &rec) {
        resolved
    } else {
        return "[Unknown]".to_string();
    };
    stack.push(index);
    let path = if rec.entry == ROOT_INDEX || parent_id == ROOT_INDEX {
        name
    } else if parent_id == rec.entry || !is_directory_record(file, stride, parent_id) {
        format!("[Unknown]\\{name}")
    } else {
        let parent = directory_path(file, stride, parent_id, dirs, buf, stack);
        if parent.is_empty() {
            name
        } else {
            format!("{parent}\\{name}")
        }
    };
    stack.pop();
    dirs.insert(index, path.clone());
    path
}

fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match file.read_at(&mut buf[got..], offset + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(got)
}

fn push_json(out: &mut String, rec: &FileRec) {
    use std::fmt::Write as _;
    let _ = write!(
        out,
        "{{\"entry\":{},\"sequence\":{},\"flags\":{},\"in_use\":{},\"deleted\":{},\"is_directory\":{},\"base_entry\":{},\"signature\":\"{}\",\"filename\":",
        rec.entry,
        rec.sequence,
        rec.flags,
        rec.in_use,
        !rec.in_use,
        rec.is_directory,
        rec.base_entry,
        rec.signature,
    );
    push_str(out, &rec.filename);
    let _ = write!(out, ",\"parent\":{},\"path\":", rec.parent);
    push_str(out, &rec.path);
    let _ = write!(
        out,
        ",\"size\":{},\"data_resident\":{},\"fixup_ok\":{},\"has_attribute_list\":{},\"streams\":[",
        rec.size,
        rec.data_resident,
        rec.fixup_ok,
        !rec.attribute_list.is_empty() || rec.attribute_list_nonresident
    );
    for (i, stream) in rec.streams.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_str(out, &stream.name);
        let _ = write!(out, ",\"size\":{},\"resident\":{}}}", stream.size, stream.resident);
    }
    out.push_str("],");
    push_time(out, "si_created", rec.standard.as_ref().and_then(|s| s.created));
    out.push(',');
    push_time(out, "si_modified", rec.standard.as_ref().and_then(|s| s.modified));
    out.push(',');
    push_time(out, "si_changed", rec.standard.as_ref().and_then(|s| s.changed));
    out.push(',');
    push_time(out, "si_accessed", rec.standard.as_ref().and_then(|s| s.accessed));
    let chosen = pick_name(&rec.names);
    out.push(',');
    push_time(out, "fn_created", chosen.and_then(|n| n.created));
    out.push(',');
    push_time(out, "fn_modified", chosen.and_then(|n| n.modified));
    out.push(',');
    push_time(out, "fn_changed", chosen.and_then(|n| n.changed));
    out.push(',');
    push_time(out, "fn_accessed", chosen.and_then(|n| n.accessed));
    out.push('}');
}

fn push_time(out: &mut String, key: &str, ts: Option<DateTime<Utc>>) {
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    match ts {
        Some(ts) => {
            out.push('"');
            push_rfc3339_autosi_z(out, ts);
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

fn push_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn file_ref_at(buf: &[u8], at: usize) -> (u64, u16) {
    if at + 8 > buf.len() {
        return (0, 0);
    }
    let entry = u64_at(buf, at) & 0x0000_ffff_ffff_ffff;
    let seq = u16_at(buf, at + 6);
    (entry, seq)
}

pub fn filetime(ticks: u64) -> Option<DateTime<Utc>> {
    const EPOCH_TICKS: i128 = 116_444_736_000_000_000;
    let delta = ticks as i128 - EPOCH_TICKS;
    let secs = delta.div_euclid(10_000_000);
    let nanos = (delta.rem_euclid(10_000_000) * 100) as u32;
    if secs < i64::MIN as i128 || secs > i64::MAX as i128 {
        return None;
    }
    DateTime::from_timestamp(secs as i64, nanos)
}

pub fn fmt_time(ts: Option<DateTime<Utc>>) -> Value {
    match ts {
        Some(ts) => Value::String(format_rfc3339_autosi_z(ts)),
        None => Value::Null,
    }
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn u16_at(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}
fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}
fn u64_at(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(b)
}

impl FileRec {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("entry".into(), Value::from(self.entry));
        map.insert("sequence".into(), Value::from(self.sequence));
        map.insert("flags".into(), Value::from(self.flags));
        map.insert("in_use".into(), Value::from(self.in_use));
        map.insert("deleted".into(), Value::from(!self.in_use));
        map.insert("is_directory".into(), Value::from(self.is_directory));
        map.insert("base_entry".into(), Value::from(self.base_entry));
        map.insert("signature".into(), Value::String(self.signature.clone()));
        map.insert("filename".into(), Value::String(self.filename.clone()));
        map.insert("parent".into(), Value::from(self.parent));
        map.insert("path".into(), Value::String(self.path.clone()));
        map.insert("size".into(), Value::from(self.size));
        map.insert("data_resident".into(), Value::from(self.data_resident));
        map.insert("fixup_ok".into(), Value::from(self.fixup_ok));
        map.insert(
            "has_attribute_list".into(),
            Value::from(!self.attribute_list.is_empty() || self.attribute_list_nonresident),
        );
        let (si_c, si_m, si_ch, si_a) = match &self.standard {
            Some(s) => (s.created, s.modified, s.changed, s.accessed),
            None => (None, None, None, None),
        };
        map.insert("si_created".into(), fmt_time(si_c));
        map.insert("si_modified".into(), fmt_time(si_m));
        map.insert("si_changed".into(), fmt_time(si_ch));
        map.insert("si_accessed".into(), fmt_time(si_a));
        let chosen = pick_name(&self.names);
        map.insert(
            "fn_created".into(),
            fmt_time(chosen.and_then(|n| n.created)),
        );
        map.insert(
            "fn_modified".into(),
            fmt_time(chosen.and_then(|n| n.modified)),
        );
        map.insert(
            "fn_changed".into(),
            fmt_time(chosen.and_then(|n| n.changed)),
        );
        map.insert(
            "fn_accessed".into(),
            fmt_time(chosen.and_then(|n| n.accessed)),
        );
        Value::Object(map)
    }
}

/// Build a standalone `$MFT` image. Used for tests and for the large-file benchmark.
pub fn generate(entry_count: u64) -> Vec<u8> {
    let count = entry_count.max(64) as usize;
    let mut image = vec![0u8; count * ENTRY_DEFAULT];
    for i in 0..count {
        let spec = spec_for(i, count);
        write_entry(&mut image[i * ENTRY_DEFAULT..(i + 1) * ENTRY_DEFAULT], i as u32, &spec);
    }
    image
}

struct Spec {
    name: String,
    parent: u64,
    flags: u16,
    sequence: u16,
    base: u64,
    times: u64,
    fn_times: u64,
    resident: Option<Vec<u8>>,
    nonresident_size: Option<u64>,
    list_target: Option<u64>,
}

fn spec_for(index: usize, count: usize) -> Spec {
    let base_time = 132_537_600_000_000_000u64; // around 2021, arbitrary nonzero FILETIME
    if index == 5 {
        return Spec {
            name: ".".into(),
            parent: 5,
            flags: 0x0003,
            sequence: 1,
            base: 0,
            times: base_time,
            fn_times: base_time + 10,
            resident: None,
            nonresident_size: None,
            list_target: None,
        };
    }
    if index == 0 {
        return Spec {
            name: "$MFT".into(),
            parent: 5,
            flags: 0x0001,
            sequence: 1,
            base: 0,
            times: base_time + 1,
            fn_times: base_time + 2,
            resident: None,
            nonresident_size: Some((count * ENTRY_DEFAULT) as u64),
            list_target: None,
        };
    }
    if index == 40 {
        return Spec {
            name: "Windows".into(),
            parent: 5,
            flags: 0x0003,
            sequence: 1,
            base: 0,
            times: base_time + 40,
            fn_times: base_time + 41,
            resident: None,
            nonresident_size: None,
            list_target: None,
        };
    }
    if index == 41 {
        return Spec {
            name: "System32".into(),
            parent: 40,
            flags: 0x0003,
            sequence: 1,
            base: 0,
            times: base_time + 50,
            fn_times: base_time + 51,
            resident: None,
            nonresident_size: None,
            list_target: None,
        };
    }
    if index == 42 {
        return Spec {
            name: "notepad.exe".into(),
            parent: 41,
            flags: 0x0001,
            sequence: 1,
            base: 0,
            times: base_time + 60,
            fn_times: base_time + 61,
            resident: None,
            nonresident_size: Some(12_345),
            list_target: None,
        };
    }
    if index == 43 {
        return Spec {
            name: "old.txt".into(),
            parent: 5,
            flags: 0x0000,
            sequence: 3,
            base: 0,
            times: base_time + 70,
            fn_times: base_time + 71,
            resident: Some(b"gone".to_vec()),
            nonresident_size: None,
            list_target: None,
        };
    }
    if index == 50 {
        return Spec {
            name: String::new(),
            parent: 0,
            flags: 0x0001,
            sequence: 1,
            base: 0,
            times: base_time + 80,
            fn_times: 0,
            resident: None,
            nonresident_size: Some(99),
            list_target: Some(51),
        };
    }
    if index == 51 {
        return Spec {
            name: "from-list.txt".into(),
            parent: 5,
            flags: 0x0001,
            sequence: 1,
            base: 50,
            times: base_time + 81,
            fn_times: base_time + 82,
            resident: None,
            nonresident_size: None,
            list_target: None,
        };
    }
    Spec {
        name: format!("f{index}.bin"),
        parent: 5,
        flags: if index % 17 == 0 { 0x0000 } else { 0x0001 },
        sequence: if index % 17 == 0 { 4 } else { 1 },
        base: 0,
        times: base_time + index as u64,
        fn_times: base_time + 1000 + index as u64,
        resident: None,
        nonresident_size: Some((index as u64) * 100),
        list_target: None,
    }
}

fn write_entry(rec: &mut [u8], index: u32, spec: &Spec) {
    rec[..4].copy_from_slice(b"FILE");
    put_u16(rec, 4, 0x30);
    put_u16(rec, 6, 3);
    put_u16(rec, 16, spec.sequence);
    put_u16(rec, 18, if spec.name.is_empty() { 0 } else { 1 });
    put_u16(rec, 20, 0x38);
    put_u16(rec, 22, spec.flags);
    put_u32(rec, 28, ENTRY_DEFAULT as u32);
    put_u64(rec, 32, spec.base & 0x0000_ffff_ffff_ffff);
    put_u16(rec, 38, spec.sequence);
    put_u16(rec, 40, 8);
    put_u32(rec, 44, index);

    let mut at = 0x38usize;
    at = write_standard(rec, at, spec.times);
    if !spec.name.is_empty() {
        at = write_filename(rec, at, spec);
    }
    if let Some(target) = spec.list_target {
        at = write_attr_list(rec, at, target);
    }
    if let Some(payload) = &spec.resident {
        at = write_resident_data(rec, at, payload);
    } else if let Some(size) = spec.nonresident_size {
        at = write_nonresident_data(rec, at, size);
    }
    if at + 4 <= rec.len() {
        put_u32(rec, at, 0xffff_ffff);
        at += 8;
    }
    put_u32(rec, 24, at.min(ENTRY_DEFAULT) as u32);
    stamp_fixups(rec);
}

fn write_standard(rec: &mut [u8], at: usize, ticks: u64) -> usize {
    let total = align8(16 + 8 + 72);
    if at + total > rec.len() {
        return at;
    }
    put_u32(rec, at, 0x10);
    put_u32(rec, at + 4, total as u32);
    put_u16(rec, at + 20, 24);
    put_u32(rec, at + 16, 72);
    for i in 0..4 {
        put_u64(rec, at + 24 + i * 8, ticks);
    }
    put_u32(rec, at + 24 + 32, 0x20);
    at + total
}

fn write_filename(rec: &mut [u8], at: usize, spec: &Spec) -> usize {
    let units: Vec<u16> = spec.name.encode_utf16().collect();
    let data_len = 66 + units.len() * 2;
    let total = align8(24 + data_len);
    if at + total > rec.len() {
        return at;
    }
    put_u32(rec, at, 0x30);
    put_u32(rec, at + 4, total as u32);
    put_u32(rec, at + 16, data_len as u32);
    put_u16(rec, at + 20, 24);
    put_u64(rec, at + 24, spec.parent & 0x0000_ffff_ffff_ffff);
    put_u16(rec, at + 24 + 6, 1);
    for i in 0..4 {
        put_u64(rec, at + 24 + 8 + i * 8, spec.fn_times);
    }
    rec[at + 24 + 64] = units.len() as u8;
    rec[at + 24 + 65] = 3;
    for (i, unit) in units.iter().enumerate() {
        put_u16(rec, at + 24 + 66 + i * 2, *unit);
    }
    at + total
}

fn write_attr_list(rec: &mut [u8], at: usize, target: u64) -> usize {
    // One list entry: $FILE_NAME lives on `target`.
    let entry_len = 32usize; // 26 header, padded to 8
    let data_len = entry_len;
    let total = align8(24 + data_len);
    if at + total > rec.len() {
        return at;
    }
    put_u32(rec, at, 0x20);
    put_u32(rec, at + 4, total as u32);
    put_u32(rec, at + 16, data_len as u32);
    put_u16(rec, at + 20, 24);
    let e = at + 24;
    put_u32(rec, e, 0x30);
    put_u16(rec, e + 4, entry_len as u16);
    put_u64(rec, e + 16, target & 0x0000_ffff_ffff_ffff);
    put_u16(rec, e + 22, 1);
    at + total
}

fn write_resident_data(rec: &mut [u8], at: usize, payload: &[u8]) -> usize {
    write_resident_data_named(rec, at, "", payload)
}

fn write_resident_data_named(rec: &mut [u8], at: usize, name: &str, payload: &[u8]) -> usize {
    let name_units: Vec<u16> = name.encode_utf16().collect();
    let name_bytes = name_units.len() * 2;
    let header = 24usize;
    let name_off = header;
    let value_off = align8(header + name_bytes);
    let total = align8(value_off + payload.len());
    if at + total > rec.len() {
        return at;
    }
    put_u32(rec, at, 0x80);
    put_u32(rec, at + 4, total as u32);
    rec[at + 8] = 0; // resident
    rec[at + 9] = name_units.len() as u8;
    put_u16(rec, at + 10, name_off as u16);
    put_u32(rec, at + 16, payload.len() as u32);
    put_u16(rec, at + 20, value_off as u16);
    for (i, unit) in name_units.iter().enumerate() {
        put_u16(rec, at + name_off + i * 2, *unit);
    }
    rec[at + value_off..at + value_off + payload.len()].copy_from_slice(payload);
    at + total
}

fn write_nonresident_data(rec: &mut [u8], at: usize, file_size: u64) -> usize {
    // 16-byte common header + 48-byte non-resident header + 4-byte runlist.
    let total = align8(16 + 48 + 4);
    if at + total > rec.len() {
        return at;
    }
    put_u32(rec, at, 0x80);
    put_u32(rec, at + 4, total as u32);
    rec[at + 8] = 1;
    put_u16(rec, at + 16 + 16, (16 + 48) as u16); // runlist offset
    put_u64(rec, at + 16 + 32, file_size);
    put_u64(rec, at + 16 + 40, file_size);
    let run = at + 16 + 48;
    rec[run] = 0x11;
    rec[run + 1] = 0x08;
    rec[run + 2] = 0x64;
    rec[run + 3] = 0x00;
    at + total
}

fn stamp_fixups(rec: &mut [u8]) {
    let mark = [0x2au8, 0x00];
    rec[0x30] = mark[0];
    rec[0x31] = mark[1];
    for sector in 0..2 {
        let end = (sector + 1) * SECTOR;
        rec[0x32 + sector * 2] = rec[end - 2];
        rec[0x33 + sector * 2] = rec[end - 1];
        rec[end - 2] = mark[0];
        rec[end - 1] = mark[1];
    }
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}
fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Decode a runlist. Low nibble is the length width, high nibble is the
/// offset width (NTFS spec). A zero offset width is a sparse run.
pub fn decode_runs(bytes: &[u8]) -> Vec<(u64, i64)> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut lcn: i64 = 0;
    let mut first = true;
    while i < bytes.len() {
        let head = bytes[i];
        i += 1;
        if head == 0 {
            break;
        }
        let len_w = (head & 0x0f) as usize;
        let off_w = (head >> 4) as usize;
        if len_w == 0 || len_w > 8 || off_w > 8 || i + len_w + off_w > bytes.len() {
            break;
        }
        let clusters = read_le_uint(&bytes[i..i + len_w]);
        i += len_w;
        let offset = if off_w == 0 {
            0
        } else {
            sign_extend(&bytes[i..i + off_w])
        };
        i += off_w;
        if off_w != 0 {
            if first {
                lcn = offset;
                first = false;
            } else {
                lcn = lcn.wrapping_add(offset);
            }
        }
        out.push((clusters, if off_w == 0 { 0 } else { lcn }));
    }
    out
}

fn read_le_uint(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        acc |= (*b as u64) << (8 * i);
    }
    acc
}

fn sign_extend(bytes: &[u8]) -> i64 {
    let unsigned = read_le_uint(bytes);
    let bits = bytes.len() * 8;
    if bits == 0 || bits >= 64 {
        return unsigned as i64;
    }
    let sign = 1u64 << (bits - 1);
    if unsigned & sign != 0 {
        (unsigned | (!0u64 << bits)) as i64
    } else {
        unsigned as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_epoch_and_known_tick() {
        let epoch = filetime(0).unwrap();
        assert_eq!(epoch.format("%Y-%m-%d").to_string(), "1601-01-01");
        // 100ns ticks for 2020-01-01T00:00:00Z = unix 1577836800s + epoch offset.
        let ticks = (11_644_473_600i128 + 1_577_836_800) * 10_000_000;
        let dt = filetime(ticks as u64).unwrap();
        assert_eq!(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "2020-01-01T00:00:00Z");
    }

    #[test]
    fn synthetic_tree_paths_and_flags() {
        let image = generate(80);
        let (rows, summary) = parse_mft(&image, 1).unwrap();
        assert!(summary.fixup_mismatches == 0);
        let by = |n: u64| rows.iter().find(|r| r.entry == n).unwrap();
        assert_eq!(by(5).filename, ".");
        assert!(by(5).is_directory && by(5).in_use);
        assert_eq!(by(0).filename, "$MFT");
        assert_eq!(by(0).path, "$MFT");
        assert!(!by(0).data_resident);
        assert_eq!(by(0).size, 80 * 1024);
        assert_eq!(by(42).path, "Windows\\System32\\notepad.exe");
        assert_eq!(by(42).parent, 41);
        assert_eq!(by(42).size, 12_345);
        assert!(!by(43).in_use);
        assert!(by(43).data_resident);
        assert_eq!(by(43).size, 4);
        // The name lives on the extension record. The base record only lists it.
        assert!(by(50).filename.is_empty() || by(50).path == "[Unknown]");
        assert!(by(50).attribute_list.iter().any(|i| i.record == 51));
        assert_eq!(by(51).filename, "from-list.txt");
        assert_eq!(by(51).base_entry, 50);
        let runs = decode_runs(&[0x11, 0x08, 0x64, 0x00]);
        assert_eq!(runs, vec![(8, 0x64)]);
    }

    #[test]
    fn broken_fixup_still_yields_the_name() {
        let mut image = generate(64);
        // Corrupt the placeholder check on entry 42 but leave the saved bytes.
        let start = 42 * 1024;
        image[start + 510] ^= 0xff;
        let (rows, summary) = parse_mft(&image, 1).unwrap();
        assert!(summary.fixup_mismatches >= 1);
        let row = rows.iter().find(|r| r.entry == 42).unwrap();
        assert_eq!(row.filename, "notepad.exe");
        assert!(!row.fixup_ok);
    }

    #[test]
    fn stride_detects_4096_byte_records() {
        // Two FILE records with TotalEntrySize=4096. Probe-sized buffers used to
        // stop at 4096 bytes and miss the next signature; stride_probe_len must
        // cover allocated+4 so detect_stride returns 4096.
        const REC: usize = 4096;
        let mut image = vec![0u8; REC * 2];
        for (i, chunk) in image.chunks_mut(REC).enumerate() {
            chunk[..4].copy_from_slice(b"FILE");
            put_u16(chunk, 4, 0x30);
            put_u16(chunk, 6, (REC / SECTOR + 1) as u16);
            put_u16(chunk, 16, 1);
            put_u16(chunk, 18, 1);
            let usa_bytes = (REC / SECTOR + 1) * 2;
            let attr_off = align8(0x30 + usa_bytes);
            put_u16(chunk, 20, attr_off as u16);
            put_u16(chunk, 22, if i == 0 { 0x0001 } else { 0x0000 }); // second deleted
            put_u32(chunk, 28, REC as u32);
            put_u32(chunk, 44, i as u32);
            let mut at = attr_off;
            at = write_standard(chunk, at, 132_537_600_000_000_000 + i as u64);
            let spec = Spec {
                name: if i == 0 {
                    "$MFT".into()
                } else {
                    "alice-deleted.txt".into()
                },
                parent: 5,
                flags: if i == 0 { 0x0001 } else { 0x0000 },
                sequence: 1,
                base: 0,
                times: 132_537_600_000_000_000,
                fn_times: 132_537_600_000_000_000,
                resident: Some(b"x".to_vec()),
                nonresident_size: None,
                list_target: None,
            };
            at = write_filename(chunk, at, &spec);
            at = write_resident_data(chunk, at, b"x");
            if at + 4 <= chunk.len() {
                put_u32(chunk, at, 0xffff_ffff);
                at += 8;
            }
            put_u32(chunk, 24, at.min(REC) as u32);
            // USA for 8 sectors.
            let mark = [0x2au8, 0x00];
            chunk[0x30] = mark[0];
            chunk[0x31] = mark[1];
            for sector in 0..(REC / SECTOR) {
                let end = (sector + 1) * SECTOR;
                chunk[0x32 + sector * 2] = chunk[end - 2];
                chunk[0x33 + sector * 2] = chunk[end - 1];
                chunk[end - 2] = mark[0];
                chunk[end - 1] = mark[1];
            }
        }
        assert_eq!(detect_stride(&image), REC);
        assert_eq!(detect_stride(&image[..REC + 4]), REC);
        // A probe that ends exactly at the first record must still trust allocated.
        assert_eq!(detect_stride(&image[..REC]), REC);
        assert_eq!(stride_probe_len(image.len() as u64), (65536 + 4).min(image.len()));

        let (rows, summary) = parse_mft(&image, 1).unwrap();
        assert_eq!(summary.bad_signature, 0);
        assert_eq!(summary.skipped_empty, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].entry, 0);
        assert_eq!(rows[0].filename, "$MFT");
        assert!(rows[0].in_use);
        assert_eq!(rows[1].entry, 1);
        assert_eq!(rows[1].filename, "alice-deleted.txt");
        assert!(!rows[1].in_use); // deleted / recoverable — emitted, not dropped
    }

    #[test]
    fn huge_attribute_length_does_not_panic() {
        let mut image = generate(64);
        // First attribute length of entry 1 set to 0xffffffff.
        let start = 1024;
        image[start + 0x38 + 4..start + 0x38 + 8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        let _ = parse_mft(&image, 1).unwrap();
    }

    #[test]
    fn prefers_unnamed_data_size_not_first_named() {
        let mut image = generate(64);
        let start = 44 * ENTRY_DEFAULT;
        let rec = &mut image[start..start + ENTRY_DEFAULT];
        rec.fill(0);
        let spec = Spec {
            name: "drop.zip".into(),
            parent: 5,
            flags: 0x0001,
            sequence: 1,
            base: 0,
            times: 132_537_600_000_000_000,
            fn_times: 132_537_600_000_000_000,
            resident: None,
            nonresident_size: None,
            list_target: None,
        };
        write_entry(rec, 44, &spec);
        // Rebuild attributes: SI, FN, named Zone.Identifier, then unnamed $DATA.
        rec[0x38..].fill(0);
        let mut at = 0x38usize;
        at = write_standard(rec, at, spec.times);
        at = write_filename(rec, at, &spec);
        let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        at = write_resident_data_named(rec, at, "Zone.Identifier", zone);
        at = write_resident_data_named(rec, at, "", b"payload-bytes");
        if at + 4 <= rec.len() {
            put_u32(rec, at, 0xffff_ffff);
            at += 8;
        }
        put_u32(rec, 24, at.min(ENTRY_DEFAULT) as u32);
        stamp_fixups(rec);

        let (rows, _) = parse_mft(&image, 1).unwrap();
        let row = rows.iter().find(|r| r.entry == 44).unwrap();
        assert_eq!(row.size, b"payload-bytes".len() as u64);
        assert!(row.data_resident);
        assert_eq!(row.streams.len(), 1);
        assert_eq!(row.streams[0].name, "Zone.Identifier");
        assert_eq!(row.streams[0].size, zone.len() as u64);
        assert_eq!(row.resident_data.len(), 2);
        assert_eq!(row.resident_data[0].0, "Zone.Identifier");
        assert_eq!(row.resident_data[1].0, "");
        assert_eq!(row.hard_link_count, 1);
        assert!(row.used_entry_size > 0);
        assert_eq!(row.total_entry_size, ENTRY_DEFAULT as u32);
        assert_eq!(row.names[0].flags, 0);
    }

    #[test]
    fn named_only_data_yields_size_zero() {
        let mut image = generate(64);
        let start = 45 * ENTRY_DEFAULT;
        let rec = &mut image[start..start + ENTRY_DEFAULT];
        rec.fill(0);
        let spec = Spec {
            name: "only-ads.txt".into(),
            parent: 5,
            flags: 0x0001,
            sequence: 2,
            base: 0,
            times: 132_537_600_000_000_000,
            fn_times: 132_537_600_000_000_000,
            resident: None,
            nonresident_size: None,
            list_target: None,
        };
        write_entry(rec, 45, &spec);
        rec[0x38..].fill(0);
        let mut at = 0x38usize;
        at = write_standard(rec, at, spec.times);
        at = write_filename(rec, at, &spec);
        at = write_resident_data_named(rec, at, "Zone.Identifier", b"ZoneId=3\n");
        if at + 4 <= rec.len() {
            put_u32(rec, at, 0xffff_ffff);
            at += 8;
        }
        put_u32(rec, 24, at.min(ENTRY_DEFAULT) as u32);
        stamp_fixups(rec);

        let (rows, _) = parse_mft(&image, 1).unwrap();
        let row = rows.iter().find(|r| r.entry == 45).unwrap();
        assert_eq!(row.size, 0);
        assert!(!row.data_resident);
        assert_eq!(row.streams.len(), 1);
    }

    proptest::proptest! {
        #[test]
        fn random_buffers_do_not_panic(blob in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            let _ = parse_mft(&blob, 1);
        }
    }

    #[test]
    fn max_in_flight_batches_scales_with_threads() {
        assert_eq!(max_in_flight_batches(0), 2);
        assert_eq!(max_in_flight_batches(1), 2);
        assert_eq!(max_in_flight_batches(4), 4);
        assert_eq!(max_in_flight_batches(16), 16);
    }

    #[test]
    fn reorder_window_caps_in_flight_and_unblocks() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let window = Arc::new(ReorderWindow::new(100, 4));
        for id in 0..4 {
            assert_eq!(window.claim(), Some(id));
        }
        assert_eq!(window.snapshot(), (0, 4, false));

        let advanced = Arc::new(AtomicBool::new(false));
        let waiter = {
            let window = Arc::clone(&window);
            let advanced = Arc::clone(&advanced);
            std::thread::spawn(move || {
                assert_eq!(window.claim(), Some(4));
                advanced.store(true, Ordering::SeqCst);
            })
        };

        std::thread::sleep(Duration::from_millis(80));
        assert!(
            !advanced.load(Ordering::SeqCst),
            "claim must block while the window is full"
        );

        window.set_expect(1);
        waiter.join().expect("waiter");
        assert!(advanced.load(Ordering::SeqCst));
        assert_eq!(window.snapshot(), (1, 5, false));
    }

    #[test]
    fn reorder_window_returns_none_when_exhausted() {
        let window = ReorderWindow::new(3, 8);
        assert_eq!(window.claim(), Some(0));
        assert_eq!(window.claim(), Some(1));
        assert_eq!(window.claim(), Some(2));
        assert_eq!(window.claim(), None);
    }

    #[test]
    fn reorder_window_cancel_unblocks_claim_waiters() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let window = Arc::new(ReorderWindow::new(100, 1));
        assert_eq!(window.claim(), Some(0));

        let finished = Arc::new(AtomicBool::new(false));
        let waiter = {
            let window = Arc::clone(&window);
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                assert_eq!(window.claim(), None);
                finished.store(true, Ordering::SeqCst);
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!finished.load(Ordering::SeqCst));
        window.cancel();
        waiter.join().expect("waiter");
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(window.snapshot().2, true);
        assert_eq!(window.claim(), None);
    }

    #[test]
    fn claimed_batch_drop_sends_empty_placeholder() {
        let (tx, rx) = sync_channel(2);
        {
            let _claimed = ClaimedBatch::new(7, tx.clone());
            // Drop without send — must publish an empty slot for id 7.
        }
        let (id, block, part) = rx.recv().expect("placeholder");
        assert_eq!(id, 7);
        assert!(block.is_empty());
        assert_eq!(part.records, 0);
    }

    #[test]
    fn claimed_batch_send_disarms_drop() {
        let (tx, rx) = sync_channel(2);
        {
            let claimed = ClaimedBatch::new(3, tx.clone());
            claimed.send("hello\n".into(), Summary { records: 1, ..Summary::default() });
        }
        let (id, block, part) = rx.recv().expect("payload");
        assert_eq!(id, 3);
        assert_eq!(block, "hello\n");
        assert_eq!(part.records, 1);
        assert!(rx.try_recv().is_err(), "Drop must not send a second placeholder");
    }

    #[test]
    fn abandoned_claim_does_not_deadlock_reorder() {
        use std::panic::AssertUnwindSafe;
        use std::time::Duration;

        // Simulate the visitor pattern: one worker panics after claim, peers
        // keep going; consumer must drain the placeholder and finish.
        let n_batches = 4u64;
        let window = Arc::new(ReorderWindow::new(n_batches, 2));
        let (tx, rx) = sync_channel::<(u64, String, Summary)>(2);

        std::thread::scope(|scope| {
            for _ in 0..3usize {
                let tx = tx.clone();
                let window = Arc::clone(&window);
                scope.spawn(move || {
                    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        while let Some(id) = window.claim() {
                            let claimed = ClaimedBatch::new(id, tx.clone());
                            if id == 0 {
                                // Panic after claim, before send — Drop fills the hole.
                                panic!("injected worker failure after claim");
                            }
                            claimed.send(format!("batch-{id}\n"), Summary::default());
                        }
                    }));
                });
            }
            drop(tx);
            let _cancel = CancelWindowOnDrop(Arc::clone(&window));

            let consumer = scope.spawn(|| {
                let mut pending: BTreeMap<u64, (String, Summary)> = BTreeMap::new();
                let mut expect = 0u64;
                let mut got = Vec::new();
                for (id, block, part) in rx {
                    pending.insert(id, (block, part));
                    drain_reorder_pending(
                        &mut pending,
                        &mut expect,
                        &mut Summary::default(),
                        &window,
                        |block| {
                            if !block.is_empty() {
                                got.push(block.to_string());
                            }
                        },
                    );
                }
                (expect, got)
            });

            // Must finish promptly (no hang on claim / join).
            let start = std::time::Instant::now();
            let (expect, got) = consumer.join().expect("consumer");
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "reorder hung after worker panic"
            );
            assert_eq!(expect, n_batches);
            // Batch 0 was abandoned (empty); others delivered.
            assert!(got.iter().all(|b| b != "batch-0\n"));
            assert!(got.contains(&"batch-1\n".to_string()));
        });
    }

    #[test]
    fn consumer_drop_cancels_window_without_hang() {
        use std::time::Duration;

        let n_batches = 64u64;
        let window = Arc::new(ReorderWindow::new(n_batches, 2));
        let (tx, rx) = sync_channel::<(u64, String, Summary)>(2);

        std::thread::scope(|scope| {
            for _ in 0..4usize {
                let tx = tx.clone();
                let window = Arc::clone(&window);
                scope.spawn(move || {
                    while let Some(id) = window.claim() {
                        let claimed = ClaimedBatch::new(id, tx.clone());
                        // Slow work so some workers are blocked in claim when
                        // the consumer exits early.
                        std::thread::sleep(Duration::from_millis(5));
                        claimed.send(format!("{id}\n"), Summary::default());
                    }
                });
            }
            drop(tx);
            {
                let _cancel = CancelWindowOnDrop(Arc::clone(&window));
                // Early end: take one item then drop the receiver (and cancel).
                let _ = rx.recv();
            }
        });
        assert_eq!(window.snapshot().2, true);
    }

    fn write_temp_mft(image: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "fe-mft-reorder-{}-{}.mft",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&path, image).expect("write temp mft");
        path
    }

    #[test]
    fn parallel_visitors_match_threads_1_with_bounded_reorder() {
        let image = generate(2_048); // enough batches for 4-way reorder overlap
        let path = write_temp_mft(&image);

        let mut json_1 = Vec::new();
        visit_file(&path, 1, |line| json_1.push(line.to_string())).unwrap();
        let mut json_4 = Vec::new();
        visit_file(&path, 4, |line| json_4.push(line.to_string())).unwrap();
        assert_eq!(json_1, json_4, "JSONL visitor must be byte-identical at 1 vs 4 threads");

        let mut csv_1 = Vec::new();
        visit_csv_file(&path, 1, None, |row| csv_1.push(row.to_string())).unwrap();
        let mut csv_4 = Vec::new();
        visit_csv_file(&path, 4, None, |row| csv_4.push(row.to_string())).unwrap();
        assert_eq!(csv_1, csv_4, "CSV visitor must be byte-identical at 1 vs 4 threads");

        let opts = bulk_stream::BulkStreamOptions {
            case_name: "contoso".into(),
            system_name: "WS-01".into(),
            drive_letter: "C:/".into(),
            search_blob_max_bytes: bulk_stream::DEFAULT_SEARCH_BLOB_MAX_BYTES,
        };
        let mut bulk_1 = Vec::new();
        visit_bulk_stream_file(&path, 1, &opts, |line| bulk_1.push(line.to_string())).unwrap();
        let mut bulk_4 = Vec::new();
        visit_bulk_stream_file(&path, 4, &opts, |line| bulk_4.push(line.to_string())).unwrap();
        assert_eq!(
            bulk_1, bulk_4,
            "ocsf-bulk visitor must be byte-identical at 1 vs 4 threads"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parallel_visit_survives_consumer_panic_without_hang() {
        let image = generate(512);
        let path = write_temp_mft(&image);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut n = 0usize;
            visit_file(&path, 4, |_| {
                n += 1;
                if n == 3 {
                    panic!("injected consumer failure");
                }
            })
            .unwrap();
        }));
        assert!(result.is_err());
        // A second visit must still complete (no poisoned global state / hang).
        let mut lines = 0usize;
        visit_file(&path, 4, |_| lines += 1).unwrap();
        assert!(lines > 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn path_resolution_preserves_unknown_subtrees_and_resolves_base_entry() {
        let mut image = generate(70);
        let base_time = 132_537_600_000_000_000u64;

        // 1) Multi-level surviving subtree under an unresolvable (non-dir) parent:
        //    entry 52 (non-dir) -> entry 53 (dir "DirA") -> entry 54 (dir "DirB") -> entry 55 (file "leaf.txt")
        //    Expected path for 55: [Unknown]\DirA\DirB\leaf.txt
        let write_slot = |img: &mut [u8], idx: u32, spec: &Spec| {
            let start = idx as usize * ENTRY_DEFAULT;
            let rec = &mut img[start..start + ENTRY_DEFAULT];
            rec.fill(0);
            write_entry(rec, idx, spec);
        };
        write_slot(
            &mut image,
            52,
            &Spec {
                name: "not-a-dir.bin".into(),
                parent: 5,
                flags: 0x0001, // NOT a directory
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            53,
            &Spec {
                name: "DirA".into(),
                parent: 52,
                flags: 0x0003,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            54,
            &Spec {
                name: "DirB".into(),
                parent: 53,
                flags: 0x0003,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            55,
            &Spec {
                name: "leaf.txt".into(),
                parent: 54,
                flags: 0x0001,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );

        // 2) Directory with empty filename (e.g. wiped $FILE_NAME) -> child gets [Unknown]\child.txt (no double slash)
        write_slot(
            &mut image,
            56,
            &Spec {
                name: String::new(),
                parent: 5,
                flags: 0x0003,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: 0,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            57,
            &Spec {
                name: "child.txt".into(),
                parent: 56,
                flags: 0x0001,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );

        // 3) Extension record (entry 59, base_entry=58) with no $FILE_NAME and a named ADS
        //    must resolve its base entry's path (Windows\System32\base.txt and :stream).
        write_slot(
            &mut image,
            58,
            &Spec {
                name: "base.txt".into(),
                parent: 41, // Windows\System32
                flags: 0x0001,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: Some(59),
            },
        );
        {
            let start = 59 * ENTRY_DEFAULT;
            let rec = &mut image[start..start + ENTRY_DEFAULT];
            rec.fill(0);
            let spec = Spec {
                name: String::new(),
                parent: 0,
                flags: 0x0001,
                sequence: 1,
                base: 58,
                times: base_time,
                fn_times: 0,
                resident: None,
                nonresident_size: None,
                list_target: None,
            };
            write_entry(rec, 59, &spec);
            rec[0x38..].fill(0);
            let mut at = 0x38usize;
            at = write_resident_data_named(rec, at, "extstream", b"hello");
            if at + 4 <= rec.len() {
                put_u32(rec, at, 0xffff_ffff);
                at += 8;
            }
            put_u32(rec, 24, at.min(ENTRY_DEFAULT) as u32);
            stamp_fixups(rec);
        }

        // Verify in-memory parse_mft
        let (rows, _) = parse_mft(&image, 1).unwrap();
        let by = |n: u64| rows.iter().find(|r| r.entry == n).unwrap();
        assert_eq!(by(55).path, "[Unknown]\\DirA\\DirB\\leaf.txt");
        assert_eq!(by(57).path, "[Unknown]\\child.txt");
        assert_eq!(by(59).path, "Windows\\System32\\base.txt");

        // Verify streaming CSV visitor (1 and 4 threads)
        let path = write_temp_mft(&image);
        for threads in [1usize, 4usize] {
            let mut csv_rows = Vec::new();
            visit_csv_file(&path, threads, None, |r| csv_rows.push(r.to_string())).unwrap();
            let find_path = |entry_id: &str, is_ads: &str| -> String {
                csv_rows
                    .iter()
                    .skip(1)
                    .find_map(|line| {
                        let cols: Vec<&str> = line.split(',').collect();
                        if cols.get(1) == Some(&entry_id) && cols.get(14) == Some(&is_ads) {
                            cols.last().map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap()
            };
            assert_eq!(find_path("55", "false"), "[Unknown]/DirA/DirB/leaf.txt");
            assert_eq!(find_path("57", "false"), "[Unknown]/child.txt");
            assert_eq!(find_path("59", "false"), "Windows/System32/base.txt");
            assert_eq!(find_path("59", "true"), "Windows/System32/base.txt:extstream");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn attr_list_spilled_filename_and_self_ref_dir_resolve_paths() {
        let base_time = 132_537_600_000_000_000u64;
        let mut image = generate(80);
        let write_slot = |img: &mut [u8], idx: u32, spec: &Spec| {
            let start = idx as usize * ENTRY_DEFAULT;
            let rec = &mut img[start..start + ENTRY_DEFAULT];
            rec.fill(0);
            write_entry(rec, idx, spec);
        };

        // 1) Directory 60 whose $FILE_NAME spilled to extension 61 via resident $ATTRIBUTE_LIST,
        //    with child directory 62 and child file 63 underneath.
        write_slot(
            &mut image,
            60,
            &Spec {
                name: String::new(),
                parent: 0,
                flags: 0x0003,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: 0,
                resident: None,
                nonresident_size: None,
                list_target: Some(61),
            },
        );
        write_slot(
            &mut image,
            61,
            &Spec {
                name: "SpilledDir".into(),
                parent: 41, // Windows\System32
                flags: 0x0003,
                sequence: 1,
                base: 60,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            62,
            &Spec {
                name: "NestedSub".into(),
                parent: 60,
                flags: 0x0003,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            63,
            &Spec {
                name: "inside.dll".into(),
                parent: 62,
                flags: 0x0001,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );

        // 2) Base file 64 whose $FILE_NAME is in extension 65, plus a second extension 66
        //    (e.g. spilled $DATA/ADS) with no $FILE_NAME pointing back to base_entry=64.
        write_slot(
            &mut image,
            64,
            &Spec {
                name: String::new(),
                parent: 0,
                flags: 0x0001,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: 0,
                resident: None,
                nonresident_size: None,
                list_target: Some(65),
            },
        );
        write_slot(
            &mut image,
            65,
            &Spec {
                name: "spilled-file.bin".into(),
                parent: 41, // Windows\System32
                flags: 0x0001,
                sequence: 1,
                base: 64,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            66,
            &Spec {
                name: String::new(),
                parent: 0,
                flags: 0x0001,
                sequence: 1,
                base: 64,
                times: base_time,
                fn_times: 0,
                resident: Some(b"data".to_vec()),
                nonresident_size: None,
                list_target: None,
            },
        );

        // 3) Self-referential non-root directory 67 (parent=67) and child file 68 -> [Unknown]\SelfDir\child.txt.
        write_slot(
            &mut image,
            67,
            &Spec {
                name: "SelfDir".into(),
                parent: 67,
                flags: 0x0003,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );
        write_slot(
            &mut image,
            68,
            &Spec {
                name: "child.txt".into(),
                parent: 67,
                flags: 0x0001,
                sequence: 1,
                base: 0,
                times: base_time,
                fn_times: base_time,
                resident: None,
                nonresident_size: None,
                list_target: None,
            },
        );

        let (rows, _) = parse_mft(&image, 1).unwrap();
        let by = |n: u64| rows.iter().find(|r| r.entry == n).unwrap();
        assert_eq!(by(60).path, "Windows\\System32\\SpilledDir");
        assert!(by(60).filename.is_empty());
        assert_eq!(by(61).path, "Windows\\System32\\SpilledDir");
        assert_eq!(by(63).path, "Windows\\System32\\SpilledDir\\NestedSub\\inside.dll");
        assert_eq!(by(64).path, "Windows\\System32\\spilled-file.bin");
        assert!(by(64).filename.is_empty());
        assert_eq!(by(65).path, "Windows\\System32\\spilled-file.bin");
        assert_eq!(by(66).path, "Windows\\System32\\spilled-file.bin");
        assert_eq!(by(67).path, "[Unknown]\\SelfDir");
        assert_eq!(by(68).path, "[Unknown]\\SelfDir\\child.txt");

        let path = write_temp_mft(&image);
        for threads in [1usize, 4usize] {
            let mut csv_rows = Vec::new();
            visit_csv_file(&path, threads, None, |r| csv_rows.push(r.to_string())).unwrap();
            let find_path = |entry_id: &str| -> String {
                csv_rows
                    .iter()
                    .skip(1)
                    .find_map(|line| {
                        let cols: Vec<&str> = line.split(',').collect();
                        if cols.get(1) == Some(&entry_id) {
                            cols.last().map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap()
            };
            assert_eq!(find_path("60"), "Windows/System32/SpilledDir");
            assert_eq!(find_path("61"), "Windows/System32/SpilledDir");
            assert_eq!(find_path("63"), "Windows/System32/SpilledDir/NestedSub/inside.dll");
            assert_eq!(find_path("64"), "Windows/System32/spilled-file.bin");
            assert_eq!(find_path("65"), "Windows/System32/spilled-file.bin");
            assert_eq!(find_path("66"), "Windows/System32/spilled-file.bin");
            assert_eq!(find_path("67"), "[Unknown]/SelfDir");
            assert_eq!(find_path("68"), "[Unknown]/SelfDir/child.txt");
        }
        let _ = std::fs::remove_file(&path);
    }

    /// Relative path and file bytes for extracted resident streams.
    fn extracted_tree(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
        fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    walk(&p, root, out);
                    continue;
                }
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.push((rel, std::fs::read(&p).unwrap()));
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    #[test]
    fn fast_resident_extract_matches_csv_extract() {
        let base_time = 132_537_600_000_000_000u64;
        let mut image = generate(400);
        for idx in 100u32..140 {
            let start = idx as usize * ENTRY_DEFAULT;
            let rec = &mut image[start..start + ENTRY_DEFAULT];
            rec.fill(0);
            write_entry(
                rec,
                idx,
                &Spec {
                    name: format!("res{idx}.txt"),
                    parent: if idx % 2 == 0 { 41 } else { 5 },
                    flags: if idx % 5 == 0 { 0x0000 } else { 0x0001 },
                    sequence: 1,
                    base: 0,
                    times: base_time,
                    fn_times: base_time,
                    resident: Some(format!("payload-{idx}").into_bytes()),
                    nonresident_size: None,
                    list_target: None,
                },
            );
        }
        let mft = write_temp_mft(&image);
        let tmp = std::env::temp_dir().join(format!("fe-mft-extract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let csv_dir = tmp.join("csv");
        std::fs::create_dir_all(&csv_dir).unwrap();
        let csv_summary = visit_csv_file(&mft, 1, Some(&csv_dir), |_| {}).unwrap();
        let expected = extracted_tree(&csv_dir);
        assert!(expected.len() >= 40, "expected resident files, got {}", expected.len());

        for threads in [1usize, 4usize] {
            let dir = tmp.join(format!("fast{threads}"));
            std::fs::create_dir_all(&dir).unwrap();
            let summary = visit_extract_resident_file(&mft, threads, &dir).unwrap();
            assert_eq!(extracted_tree(&dir), expected, "threads={threads}");
            assert_eq!(summary.records, csv_summary.records);
            assert_eq!(summary.skipped_empty, csv_summary.skipped_empty);
            assert_eq!(summary.bad_signature, csv_summary.bad_signature);
            assert_eq!(summary.fixup_mismatches, csv_summary.fixup_mismatches);
        }
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_file(&mft);
    }

    #[test]
    fn has_resident_data_matches_read_record() {
        let image = generate(200);
        for idx in 0..200usize {
            let mut buf = image[idx * ENTRY_DEFAULT..(idx + 1) * ENTRY_DEFAULT].to_vec();
            if buf.iter().all(|b| *b == 0) {
                continue;
            }
            let ok = restore_fixups(&mut buf);
            let rec = read_record(idx as u64, &buf, ok);
            assert_eq!(has_resident_data(&buf), !rec.resident_data.is_empty(), "entry {idx}");
        }
    }

    #[test]
    fn missing_file_reports_io_error_not_too_small() {
        let missing = std::env::temp_dir().join(format!("fe-mft-missing-{}", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let extract_dir = std::env::temp_dir();
        let opts = bulk_stream::BulkStreamOptions::default();

        for res in [
            visit_file(&missing, 1, |_| {}),
            visit_csv_file(&missing, 1, None, |_| {}),
            visit_extract_resident_file(&missing, 1, &extract_dir),
            visit_bulk_stream_file(&missing, 1, &opts, |_| {}),
        ] {
            match res {
                Err(Error::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
                other => panic!("expected Error::Io(NotFound), got {other:?}"),
            }
        }

        let tiny = write_temp_mft(&[0u8; 10]);
        for res in [
            visit_file(&tiny, 1, |_| {}),
            visit_csv_file(&tiny, 1, None, |_| {}),
            visit_extract_resident_file(&tiny, 1, &extract_dir),
            visit_bulk_stream_file(&tiny, 1, &opts, |_| {}),
        ] {
            assert!(matches!(res, Err(Error::TooSmall)), "got {res:?}");
        }
        let _ = std::fs::remove_file(&tiny);
    }
}
