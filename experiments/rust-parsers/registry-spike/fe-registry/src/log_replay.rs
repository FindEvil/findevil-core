//! New-format (HvLE) `.LOG1` / `.LOG2` transaction-log replay.
//!
//! Layout and recovery rules follow published REGF transaction-log documentation
//! (Metz / fileformats.org new-format section). Old-format (`DIRT`) replay is
//! intentionally out of scope for this ticket (capped stretch).

use crate::bounds::MAX_HIVE_BYTES;
use crate::header::{xor32_checksum, BaseBlock, BASE_BLOCK_SIZE};
use crate::marvin::hvle_marvin32;
use crate::util::{read_u32, slice_at};

const SECTOR: usize = 512;
const HVLE_SIG: &[u8; 4] = b"HvLE";
/// New-format transaction log file type (Windows 8.1+).
const FILE_TYPE_HVLE_LOG: u32 = 6;
const MAX_HVLE_ENTRIES: usize = 100_000;
const MAX_DIRTY_PAGES: usize = 100_000;

/// One validated Hvle log entry ready to apply.
#[derive(Debug, Clone)]
struct HvleEntry {
    sequence: u32,
    hive_bins_data_size: u32,
    flags: u32,
    /// Dirty pages: (hive-bin-relative offset, page bytes).
    pages: Vec<(u32, Vec<u8>)>,
}

/// Parsed HvLE log: header + validated entries.
#[derive(Debug, Clone)]
struct HvleLog {
    header: BaseBlock,
    entries: Vec<HvleEntry>,
}

/// Result of attempting HvLE replay against a primary hive buffer.
#[derive(Debug, Clone, Default)]
pub struct ReplayOutcome {
    /// Hive bytes after applying dirty pages (and header fix-up). Same as input
    /// when no entries were applied.
    pub hive: Vec<u8>,
    /// True when at least one HvLE entry's dirty pages were written.
    pub applied: bool,
    /// Number of HvLE entries successfully applied.
    pub entries_applied: u32,
    /// Truncation / soft failure while reading logs (never a panic).
    pub truncated: bool,
    /// Log looked like old-format (`DIRT`) — not replayed in this spike.
    pub old_format_skipped: bool,
}

/// Replay new-format logs onto a copy of `primary`. Never panics.
///
/// `log1` / `log2` may be omitted. Old-format logs are detected and skipped
/// (`old_format_skipped`).
pub fn replay_hvle_logs(
    primary: &[u8],
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> ReplayOutcome {
    let mut out = ReplayOutcome {
        hive: primary.to_vec(),
        ..ReplayOutcome::default()
    };

    if primary.len() < 512 {
        out.truncated = true;
        return out;
    }

    let primary_hdr = match BaseBlock::parse(primary) {
        Ok(h) => h,
        Err(_) => {
            out.truncated = true;
            return out;
        }
    };

    let primary_valid_csum = primary.len() >= 512 && primary_hdr.checksum_ok;
    let primary_dirty = !primary_valid_csum || primary_hdr.is_dirty();

    let parsed1 = log1.map(|b| parse_log_file(b, &mut out));
    let parsed2 = log2.map(|b| parse_log_file(b, &mut out));

    if matches!(parsed1.as_ref(), Some(LogParse::OldFormat))
        || matches!(parsed2.as_ref(), Some(LogParse::OldFormat))
    {
        out.old_format_skipped = true;
    }

    let log_a = match parsed1 {
        Some(LogParse::Hvle(l)) => Some(l),
        _ => None,
    };
    let log_b = match parsed2 {
        Some(LogParse::Hvle(l)) => Some(l),
        _ => None,
    };

    if log_a.as_ref().map(|l| l.entries.is_empty()).unwrap_or(true)
        && log_b.as_ref().map(|l| l.entries.is_empty()).unwrap_or(true)
    {
        return out;
    }

    // Clean primary with valid checksum: ignore subsequent log entries.
    if !primary_dirty && primary_valid_csum {
        return out;
    }

    // Recover header from the first usable log when primary checksum is wrong.
    if !primary_valid_csum {
        if let Some(log_bytes) = first_hvle_log_bytes(log1, log2, log_a.as_ref(), log_b.as_ref()) {
            recover_header_from_log(&mut out.hive, log_bytes, &mut out.truncated);
        }
    }

    let sequence = if primary_valid_csum {
        merge_dual_log_entries(log_a.as_ref(), log_b.as_ref(), &primary_hdr, &mut out.truncated)
    } else {
        // Invalid primary header: use only the log whose latest entry is newest.
        let latest = |l: Option<&HvleLog>| l.and_then(|x| x.entries.iter().map(|e| e.sequence).max());
        match (latest(log_a.as_ref()), latest(log_b.as_ref())) {
            (Some(a), Some(b)) if a >= b => log_a.map(|l| l.entries).unwrap_or_default(),
            (Some(_), Some(_)) => log_b.map(|l| l.entries).unwrap_or_default(),
            (Some(_), None) => log_a.map(|l| l.entries).unwrap_or_default(),
            (None, Some(_)) => log_b.map(|l| l.entries).unwrap_or_default(),
            (None, None) => Vec::new(),
        }
    };

    if sequence.is_empty() {
        return out;
    }

    let mut last_seq: Option<u32> = None;
    let mut last_bins_size: Option<u32> = None;
    let mut last_flags = 0u32;

    for entry in sequence {
        if let Some(prev) = last_seq {
            if entry.sequence != prev.wrapping_add(1) {
                break;
            }
        }
        if !apply_entry(&mut out.hive, &entry, &mut out.truncated) {
            break;
        }
        last_seq = Some(entry.sequence);
        last_bins_size = Some(entry.hive_bins_data_size);
        last_flags = entry.flags;
        out.entries_applied += 1;
        out.applied = true;
    }

    if out.applied {
        finalize_recovered_header(
            &mut out.hive,
            last_seq.unwrap_or(0),
            last_bins_size.unwrap_or(primary_hdr.hive_bins_data_size),
            last_flags,
        );
    }

    out
}

enum LogParse {
    Hvle(HvleLog),
    OldFormat,
    Invalid,
}

fn parse_log_file(data: &[u8], out: &mut ReplayOutcome) -> LogParse {
    if data.len() < 4 {
        out.truncated = true;
        return LogParse::Invalid;
    }
    if &data[0..4] != b"regf" {
        out.truncated = true;
        return LogParse::Invalid;
    }
    if data.len() < SECTOR {
        out.truncated = true;
        return LogParse::Invalid;
    }

    let header = match BaseBlock::parse(data) {
        Ok(h) => h,
        Err(_) => {
            out.truncated = true;
            return LogParse::Invalid;
        }
    };

    if data.len() >= SECTOR + 4 && &data[SECTOR..SECTOR + 4] == b"DIRT" {
        return LogParse::OldFormat;
    }

    if header.file_type != FILE_TYPE_HVLE_LOG {
        if data.len() > SECTOR && &data[SECTOR..SECTOR + 4.min(data.len() - SECTOR)] != b"HvLE" {
            return LogParse::Invalid;
        }
    }

    let entries = parse_hvle_entries(data, out);
    LogParse::Hvle(HvleLog { header, entries })
}

fn parse_hvle_entries(data: &[u8], out: &mut ReplayOutcome) -> Vec<HvleEntry> {
    let mut entries = Vec::new();
    let mut off = SECTOR;
    while off + 40 <= data.len() && entries.len() < MAX_HVLE_ENTRIES {
        if &data[off..off + 4] != HVLE_SIG {
            break;
        }
        let size = match read_u32(data, off + 4) {
            Some(s) if s >= 40 && (s as usize) % SECTOR == 0 => s as usize,
            Some(_) | None => {
                out.truncated = true;
                break;
            }
        };
        if off + size > data.len() {
            out.truncated = true;
            break;
        }
        let entry_bytes = &data[off..off + size];
        match parse_one_hvle(entry_bytes) {
            Some(e) => entries.push(e),
            None => break,
        }
        off += size;
    }
    entries
}

fn parse_one_hvle(entry: &[u8]) -> Option<HvleEntry> {
    if entry.len() < 40 || &entry[0..4] != HVLE_SIG {
        return None;
    }
    let size = read_u32(entry, 4)? as usize;
    if size != entry.len() || size % SECTOR != 0 {
        return None;
    }
    let flags = read_u32(entry, 8)?;
    let sequence = read_u32(entry, 12)?;
    let hive_bins_data_size = read_u32(entry, 16)?;
    if hive_bins_data_size % 4096 != 0 {
        return None;
    }
    // Refuse entries that would force unbounded hive growth before hashing pages.
    let need = (BASE_BLOCK_SIZE as u64).saturating_add(u64::from(hive_bins_data_size));
    if need > MAX_HIVE_BYTES as u64 {
        return None;
    }
    let dirty_pages_count = read_u32(entry, 20)? as usize;
    if dirty_pages_count > MAX_DIRTY_PAGES {
        return None;
    }

    let hash1 = slice_at(entry, 24, 8)?;
    let hash2 = slice_at(entry, 32, 8)?;

    if size < 40 {
        return None;
    }
    let h1_data = &entry[40..size];
    if hvle_marvin32(h1_data) != hash1.as_ref() {
        return None;
    }
    let h2_data = &entry[0..32];
    if hvle_marvin32(h2_data) != hash2.as_ref() {
        return None;
    }

    let refs_len = dirty_pages_count.checked_mul(8)?;
    if 40 + refs_len > entry.len() {
        return None;
    }
    let mut page_off = 40 + refs_len;
    let mut pages = Vec::with_capacity(dirty_pages_count);
    for i in 0..dirty_pages_count {
        let ref_base = 40 + i * 8;
        let page_rel = read_u32(entry, ref_base)?;
        let page_size = read_u32(entry, ref_base + 4)? as usize;
        if page_size == 0 || page_off + page_size > entry.len() {
            return None;
        }
        let abs_end = (BASE_BLOCK_SIZE as u64)
            .saturating_add(u64::from(page_rel))
            .saturating_add(page_size as u64);
        if abs_end > MAX_HIVE_BYTES as u64 {
            return None;
        }
        let bytes = entry[page_off..page_off + page_size].to_vec();
        page_off += page_size;
        pages.push((page_rel, bytes));
    }

    Some(HvleEntry {
        sequence,
        hive_bins_data_size,
        flags,
        pages,
    })
}

/// Entries from one log that are still subsequent (not already applied).
///
/// Skips retained already-applied entries (sequence &lt; log primary, and never
/// below the primary hive secondary). The first subsequent entry must equal
/// `max(log.primary, primary.secondary)` or this log contributes nothing.
fn subsequent_entries(log: &HvleLog, primary: &BaseBlock, truncated: &mut bool) -> Vec<HvleEntry> {
    let start = log.header.primary_sequence.max(primary.secondary_sequence);
    let mut out = Vec::new();
    let mut expected: Option<u32> = None;
    for entry in &log.entries {
        if entry.sequence < start {
            continue;
        }
        if expected.is_none() {
            if entry.sequence != start {
                *truncated = true;
                return Vec::new();
            }
            expected = Some(entry.sequence);
        }
        if Some(entry.sequence) != expected {
            break;
        }
        out.push(entry.clone());
        expected = Some(entry.sequence.wrapping_add(1));
    }
    out
}

/// Select subsequent HvLE entries from one or two logs (earlier chain first).
fn merge_dual_log_entries(
    a: Option<&HvleLog>,
    b: Option<&HvleLog>,
    primary: &BaseBlock,
    truncated: &mut bool,
) -> Vec<HvleEntry> {
    let chain_a = a
        .map(|l| subsequent_entries(l, primary, truncated))
        .unwrap_or_default();
    let chain_b = b
        .map(|l| subsequent_entries(l, primary, truncated))
        .unwrap_or_default();

    let first_a = chain_a.first().map(|e| e.sequence);
    let first_b = chain_b.first().map(|e| e.sequence);

    let (earlier, later) = match (first_a, first_b) {
        (Some(sa), Some(sb)) if sa <= sb => (chain_a, chain_b),
        (Some(_), Some(_)) => (chain_b, chain_a),
        (Some(_), None) => return chain_a,
        (None, Some(_)) => return chain_b,
        (None, None) => return Vec::new(),
    };

    let mut applied = earlier;
    for entry in later {
        match applied.last() {
            Some(prev) if entry.sequence == prev.sequence.wrapping_add(1) => {
                applied.push(entry);
            }
            Some(_) => break,
            None => applied.push(entry),
        }
    }
    applied
}

fn first_hvle_log_bytes<'a>(
    log1: Option<&'a [u8]>,
    log2: Option<&'a [u8]>,
    a: Option<&HvleLog>,
    b: Option<&HvleLog>,
) -> Option<&'a [u8]> {
    let latest = |l: Option<&HvleLog>| l.and_then(|x| x.entries.iter().map(|e| e.sequence).max());
    match (latest(a), latest(b), log1, log2) {
        (Some(x), Some(y), Some(l1), Some(_)) if x >= y => Some(l1),
        (Some(_), Some(_), Some(_), Some(l2)) => Some(l2),
        (Some(_), None, Some(l1), _) => Some(l1),
        (None, Some(_), _, Some(l2)) => Some(l2),
        _ => log1.or(log2),
    }
}

fn recover_header_from_log(hive: &mut Vec<u8>, log: &[u8], truncated: &mut bool) {
    if log.len() < SECTOR || hive.len() < SECTOR {
        *truncated = true;
        return;
    }
    hive[..SECTOR].copy_from_slice(&log[..SECTOR]);
    if hive.len() >= 32 {
        hive[28..32].copy_from_slice(&0u32.to_le_bytes());
    }
    if hive.len() >= 512 {
        let csum = xor32_checksum(&hive[..508]);
        hive[508..512].copy_from_slice(&csum.to_le_bytes());
    }
}

fn apply_entry(hive: &mut Vec<u8>, entry: &HvleEntry, truncated: &mut bool) -> bool {
    let need = BASE_BLOCK_SIZE.saturating_add(entry.hive_bins_data_size as usize);
    if need > MAX_HIVE_BYTES {
        *truncated = true;
        return false;
    }
    if hive.len() < need {
        hive.resize(need, 0);
    }

    for (page_rel, bytes) in &entry.pages {
        let abs = BASE_BLOCK_SIZE.saturating_add(*page_rel as usize);
        let end = abs.saturating_add(bytes.len());
        if end > MAX_HIVE_BYTES {
            *truncated = true;
            return false;
        }
        if end > hive.len() {
            hive.resize(end, 0);
        }
        if abs >= hive.len() {
            *truncated = true;
            return false;
        }
        hive[abs..abs + bytes.len()].copy_from_slice(bytes);
    }
    true
}

fn finalize_recovered_header(
    hive: &mut [u8],
    last_entry_seq: u32,
    hive_bins_data_size: u32,
    entry_flags: u32,
) {
    if hive.len() < 512 {
        return;
    }
    // Published HvLE field: entry sequence number is the primary/secondary value
    // after that entry is applied (not +1).
    let seq = last_entry_seq;
    hive[4..8].copy_from_slice(&seq.to_le_bytes());
    hive[8..12].copy_from_slice(&seq.to_le_bytes());
    hive[28..32].copy_from_slice(&0u32.to_le_bytes());
    hive[40..44].copy_from_slice(&hive_bins_data_size.to_le_bytes());
    if hive.len() >= 52 {
        let mut flags = read_u32(hive, 48).unwrap_or(0);
        flags = (flags & !1) | (entry_flags & 1);
        hive[48..52].copy_from_slice(&flags.to_le_bytes());
    }
    let csum = xor32_checksum(&hive[..508]);
    hive[508..512].copy_from_slice(&csum.to_le_bytes());
}
