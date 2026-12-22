//! Top-level hive walk: base block → optional HvLE log replay → hbins →
//! live keys/values → deleted recovery → JSONL records.

use crate::cells::{
    join_key_path, parse_named_key, parse_security_key, parse_value_key, read_cell, reg_type_name,
    NamedKey, NONE_OFFSET,
};
use crate::error::Error;
use crate::header::{BaseBlock, BASE_BLOCK_SIZE};
use crate::lists::{read_value_list_offsets, resolve_subkey_offsets};
use crate::log_replay::replay_hvle_logs;
use crate::record::ValueRecord;
use crate::recovery::{index_live_tree, recover_deleted};
use crate::util::read_u32;
use crate::values::resolve_value_data;
use std::collections::HashSet;

/// Result of parsing a hive buffer (optionally after log replay).
#[derive(Debug, Clone, Default)]
pub struct HiveResult {
    pub records: Vec<ValueRecord>,
    /// True when the buffer was short or a required cell/list could not be fully read.
    pub truncated: bool,
    pub base_block: Option<BaseBlock>,
    /// Number of `sk` cells successfully parsed while walking (for unit tests).
    pub security_keys_seen: u64,
    /// True when at least one HvLE log entry was applied before the walk.
    pub recovered_from_logs: bool,
    /// Old-format (`DIRT`) logs were present but not replayed (stretch skipped).
    pub old_format_log_skipped: bool,
}

/// Parse a primary hive from bytes. Never panics on truncated or corrupt input.
pub fn parse_hive(data: &[u8]) -> Result<HiveResult, Error> {
    parse_hive_with_logs(data, None, None)
}

/// Parse a primary hive, optionally replaying new-format `.LOG1` / `.LOG2`.
///
/// Never panics. Old-format logs are detected and skipped (see
/// [`HiveResult::old_format_log_skipped`]).
pub fn parse_hive_with_logs(
    primary: &[u8],
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> Result<HiveResult, Error> {
    let mut result = HiveResult::default();

    if primary.len() < 4 {
        result.truncated = true;
        return Ok(result);
    }

    // Validate primary magic early (same error as before logs).
    let _ = BaseBlock::parse(primary)?;

    let replay = if log1.is_some() || log2.is_some() {
        replay_hvle_logs(primary, log1, log2)
    } else {
        crate::log_replay::ReplayOutcome {
            hive: primary.to_vec(),
            ..Default::default()
        }
    };
    result.recovered_from_logs = replay.applied;
    result.old_format_log_skipped = replay.old_format_skipped;
    if replay.truncated {
        result.truncated = true;
    }

    let data = replay.hive;
    parse_hive_buffer(&data, &mut result)?;
    Ok(result)
}

fn parse_hive_buffer(data: &[u8], result: &mut HiveResult) -> Result<(), Error> {
    if data.len() < 4 {
        result.truncated = true;
        return Ok(());
    }

    let header = BaseBlock::parse(data)?;
    if data.len() < BASE_BLOCK_SIZE {
        result.truncated = true;
    }
    result.base_block = Some(header.clone());

    let hive_bins = if data.len() > BASE_BLOCK_SIZE {
        &data[BASE_BLOCK_SIZE..]
    } else {
        result.truncated = true;
        &[][..]
    };

    if header.hive_bins_data_size as usize > hive_bins.len() {
        result.truncated = true;
    }

    if !hive_bins.is_empty() {
        scan_hbin_headers(hive_bins, &mut result.truncated);
    }

    if hive_bins.is_empty() || header.root_cell_offset == NONE_OFFSET {
        result.truncated = true;
        return Ok(());
    }

    let (live_paths, live_vks) =
        index_live_tree(hive_bins, header.root_cell_offset, &mut result.truncated);

    walk_tree(hive_bins, header.root_cell_offset, result);

    let deleted = recover_deleted(hive_bins, &live_vks, &live_paths, &mut result.truncated);
    result.records.extend(deleted);

    if result.recovered_from_logs {
        for rec in &mut result.records {
            rec.recovered_from_logs = true;
        }
    }

    Ok(())
}

/// Walk hive-bin headers (`hbin`) and flag truncation/corruption without panicking.
fn scan_hbin_headers(hive_bins: &[u8], truncated: &mut bool) {
    let mut off = 0usize;
    let mut saw_any = false;
    while off + 32 <= hive_bins.len() {
        if &hive_bins[off..off + 4] != b"hbin" {
            if !saw_any {
                *truncated = true;
            }
            break;
        }
        saw_any = true;
        let size = match read_u32(hive_bins, off + 8) {
            Some(s) if s >= 32 && (s as usize) % 4096 == 0 => s as usize,
            Some(_) | None => {
                *truncated = true;
                break;
            }
        };
        if off.saturating_add(size) > hive_bins.len() {
            *truncated = true;
            break;
        }
        off += size;
    }
    if !saw_any {
        *truncated = true;
    }
}

fn walk_tree(hive_bins: &[u8], root_offset: u32, result: &mut HiveResult) {
    let mut stack: Vec<(u32, String)> = vec![(root_offset, String::new())];
    let mut visited_keys = HashSet::new();
    let mut steps = 0usize;
    const MAX_KEYS: usize = 500_000;

    while let Some((key_off, parent_path)) = stack.pop() {
        steps += 1;
        if steps > MAX_KEYS {
            result.truncated = true;
            break;
        }
        if key_off == NONE_OFFSET || !visited_keys.insert(key_off) {
            continue;
        }

        let cell = match read_cell(hive_bins, key_off, &mut result.truncated) {
            Some(c) => c,
            None => continue,
        };
        if !cell.allocated {
            continue;
        }
        let nk = match parse_named_key(cell.data, &mut result.truncated) {
            Some(k) => k,
            None => continue,
        };

        if nk.security_offset != NONE_OFFSET {
            if let Some(sk_cell) = read_cell(hive_bins, nk.security_offset, &mut result.truncated) {
                if parse_security_key(sk_cell.data, &mut result.truncated).is_some() {
                    result.security_keys_seen += 1;
                }
            }
        }

        let key_path = join_key_path(&parent_path, &nk);

        emit_values(hive_bins, &nk, &key_path, result);

        if nk.subkey_count > 0 && nk.subkey_list_offset != NONE_OFFSET {
            let children =
                resolve_subkey_offsets(hive_bins, nk.subkey_list_offset, &mut result.truncated);
            for child in children.into_iter().rev() {
                stack.push((child, key_path.clone()));
            }
        }
    }
}

fn emit_values(hive_bins: &[u8], nk: &NamedKey, key_path: &str, result: &mut HiveResult) {
    if nk.value_count == 0 || nk.value_list_offset == NONE_OFFSET {
        return;
    }
    let offsets = read_value_list_offsets(
        hive_bins,
        nk.value_list_offset,
        nk.value_count,
        &mut result.truncated,
    );
    let last_write = nk.last_written_iso8601();
    for vk_off in offsets {
        let cell = match read_cell(hive_bins, vk_off, &mut result.truncated) {
            Some(c) => c,
            None => continue,
        };
        let vk = match parse_value_key(cell.data, &mut result.truncated) {
            Some(v) => v,
            None => continue,
        };
        let data = resolve_value_data(hive_bins, &vk, &mut result.truncated);
        let value_name = if vk.name.is_empty() {
            "(default)".to_string()
        } else {
            vk.name.clone()
        };
        let mut rec = ValueRecord::from_parts(
            key_path.to_string(),
            value_name,
            reg_type_name(vk.data_type).to_string(),
            &data,
            vk.data_size() as u64,
            last_write.clone(),
        );
        // A free (unallocated) vk still reachable from a live value list is
        // deleted recovery, not a live record.
        if !cell.allocated {
            rec.is_deleted = true;
            rec.deleted_kind = "unallocated".to_string();
        }
        result.records.push(rec);
    }
}
