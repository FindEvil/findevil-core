//! Deleted key/value recovery from unallocated cells and allocated-cell slack.
//!
//! Free cells have a positive size word (published REGF cell rules). Remnant
//! `nk` / `vk` signatures inside those cells are carved and reported with
//! `deleted_kind = "unallocated"`. Remnants in the unused padding of allocated
//! cells use `deleted_kind = "slack"`.

use crate::cells::{
    join_key_path, parse_named_key, parse_value_key, read_cell, reg_type_name, NamedKey, ValueKey,
    NONE_OFFSET,
};
use crate::lists::read_value_list_offsets;
use crate::record::ValueRecord;
use crate::util::{read_i32, read_u32};
use crate::values::resolve_value_data;
use std::collections::{HashMap, HashSet};

const MAX_CARVE_HITS: usize = 50_000;
const MAX_SCAN_CELLS: usize = 500_000;

/// Recover deleted values from unallocated cells and slack padding.
///
/// `live_offsets` are hive-bin-relative offsets of cells already emitted as live
/// tree values (vk offsets) so we do not duplicate them. `live_key_paths` maps
/// nk offsets → path for parent reconstruction.
pub fn recover_deleted(
    hive_bins: &[u8],
    live_vk_offsets: &HashSet<u32>,
    live_key_paths: &HashMap<u32, String>,
    truncated: &mut bool,
) -> Vec<ValueRecord> {
    let mut records = Vec::new();
    let mut seen_vk = live_vk_offsets.clone();
    let mut carved = 0usize;

    let mut off = 0usize;
    let mut cells_seen = 0usize;
    while off + 4 <= hive_bins.len() && cells_seen < MAX_SCAN_CELLS {
        // Skip only the 32-byte hbin header, then walk cells inside the bin.
        if off + 32 <= hive_bins.len() && &hive_bins[off..off + 4] == b"hbin" {
            let bin_size = match read_u32(hive_bins, off + 8) {
                Some(s) if s >= 32 => s as usize,
                _ => {
                    *truncated = true;
                    break;
                }
            };
            let bin_end = off
                .saturating_add(bin_size)
                .min(hive_bins.len());
            let mut cell_off = off + 32;
            while cell_off + 4 <= bin_end && cells_seen < MAX_SCAN_CELLS {
                let size_word = match read_i32(hive_bins, cell_off) {
                    Some(0) => {
                        // Trailing zero padding to the end of the hbin is normal.
                        break;
                    }
                    Some(v) => v,
                    None => {
                        *truncated = true;
                        break;
                    }
                };
                let size = size_word.unsigned_abs() as usize;
                if size < 8 || size % 8 != 0 || cell_off + size > bin_end {
                    *truncated = true;
                    break;
                }
                cells_seen += 1;
                let allocated = size_word < 0;
                let payload = &hive_bins[cell_off + 4..cell_off + size];
                let cell_rel = cell_off as u32;

                if !allocated {
                    carve_payload(
                        hive_bins,
                        payload,
                        cell_rel,
                        "unallocated",
                        live_key_paths,
                        &mut seen_vk,
                        &mut records,
                        &mut carved,
                        truncated,
                    );
                } else if let Some(pad) = allocated_slack_region(payload) {
                    if !pad.is_empty() {
                        carve_payload(
                            hive_bins,
                            pad,
                            cell_rel,
                            "slack",
                            live_key_paths,
                            &mut seen_vk,
                            &mut records,
                            &mut carved,
                            truncated,
                        );
                    }
                }

                cell_off += size;
                if carved >= MAX_CARVE_HITS {
                    *truncated = true;
                    break;
                }
            }
            off = bin_end;
            continue;
        }

        // Not on an hbin boundary — advance cautiously.
        off = off.saturating_add(8);
        *truncated = true;
    }

    records
}

/// Bytes after a well-formed nk/vk header inside an allocated cell (alignment slack).
fn allocated_slack_region(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < 2 {
        return None;
    }
    match &payload[0..2] {
        b"nk" => {
            if payload.len() < 76 {
                return None;
            }
            let mut t = false;
            let _nk = parse_named_key(payload, &mut t)?;
            let name_len = crate::util::read_u16(payload, 72).unwrap_or(0) as usize;
            let logical = 76 + name_len;
            if logical >= payload.len() {
                return Some(&[]);
            }
            Some(&payload[logical..])
        }
        b"vk" => {
            if payload.len() < 20 {
                return None;
            }
            let name_len = crate::util::read_u16(payload, 2).unwrap_or(0) as usize;
            let logical = 20 + name_len;
            if logical >= payload.len() {
                return Some(&[]);
            }
            Some(&payload[logical..])
        }
        _ => {
            // Data / list cells: treat trailing unused bytes as potential slack
            // only when a remnant signature appears — scan whole payload as slack
            // candidate is too noisy. Skip non nk/vk allocated cells here.
            None
        }
    }
}

fn carve_payload(
    hive_bins: &[u8],
    region: &[u8],
    _cell_rel: u32,
    deleted_kind: &str,
    live_key_paths: &HashMap<u32, String>,
    seen_vk: &mut HashSet<u32>,
    records: &mut Vec<ValueRecord>,
    carved: &mut usize,
    truncated: &mut bool,
) {
    let mut i = 0usize;
    while i + 2 <= region.len() && *carved < MAX_CARVE_HITS {
        if &region[i..i + 2] == b"nk" {
            let mut t = false;
            if let Some(nk) = parse_named_key(&region[i..], &mut t) {
                emit_deleted_key_values(
                    hive_bins,
                    &nk,
                    deleted_kind,
                    live_key_paths,
                    seen_vk,
                    records,
                    carved,
                    truncated,
                );
                i += 2;
                continue;
            }
        }
        if &region[i..i + 2] == b"vk" {
            let mut t = false;
            if let Some(vk) = parse_value_key(&region[i..], &mut t) {
                // Orphan value (no enclosing deleted key path).
                let path = format!("\\[{deleted_kind}]");
                push_deleted_vk(
                    hive_bins,
                    &vk,
                    &path,
                    deleted_kind,
                    NONE_OFFSET, // unknown on-disk offset; dedupe by content below
                    seen_vk,
                    records,
                    carved,
                    truncated,
                    /*use_offset_dedupe=*/ false,
                );
                i += 2;
                continue;
            }
        }
        i += 1;
    }
}

fn emit_deleted_key_values(
    hive_bins: &[u8],
    nk: &NamedKey,
    deleted_kind: &str,
    live_key_paths: &HashMap<u32, String>,
    seen_vk: &mut HashSet<u32>,
    records: &mut Vec<ValueRecord>,
    carved: &mut usize,
    truncated: &mut bool,
) {
    let parent_path = live_key_paths
        .get(&nk.parent_offset)
        .cloned()
        .unwrap_or_else(|| format!("\\[{deleted_kind}]"));
    let key_path = if nk.name.is_empty() {
        parent_path
    } else {
        join_key_path(&parent_path, nk)
    };

    if nk.value_count == 0 || nk.value_list_offset == NONE_OFFSET {
        // Key with no values: synthesize a marker record so recovery is visible.
        if *carved >= MAX_CARVE_HITS {
            return;
        }
        let mut rec = ValueRecord::from_parts(
            key_path,
            "(key)".to_string(),
            "REG_NONE".to_string(),
            &[],
            0,
            nk.last_written_iso8601(),
        );
        rec.is_deleted = true;
        rec.deleted_kind = deleted_kind.to_string();
        records.push(rec);
        *carved += 1;
        return;
    }

    let offsets =
        read_value_list_offsets(hive_bins, nk.value_list_offset, nk.value_count, truncated);
    let last_write = nk.last_written_iso8601();
    for vk_off in offsets {
        if !seen_vk.insert(vk_off) {
            continue;
        }
        let cell = match read_cell(hive_bins, vk_off, truncated) {
            Some(c) => c,
            None => continue,
        };
        let vk = match parse_value_key(cell.data, truncated) {
            Some(v) => v,
            None => continue,
        };
        push_deleted_vk(
            hive_bins,
            &vk,
            &key_path,
            deleted_kind,
            vk_off,
            seen_vk,
            records,
            carved,
            truncated,
            true,
        );
        // last_write from the deleted key
        if let Some(last) = records.last_mut() {
            last.last_write_time = last_write.clone();
        }
    }
}

fn push_deleted_vk(
    hive_bins: &[u8],
    vk: &ValueKey,
    key_path: &str,
    deleted_kind: &str,
    vk_off: u32,
    seen_vk: &mut HashSet<u32>,
    records: &mut Vec<ValueRecord>,
    carved: &mut usize,
    truncated: &mut bool,
    use_offset_dedupe: bool,
) {
    if *carved >= MAX_CARVE_HITS {
        *truncated = true;
        return;
    }
    if use_offset_dedupe && vk_off != NONE_OFFSET && !seen_vk.contains(&vk_off) {
        seen_vk.insert(vk_off);
    }
    let data = resolve_value_data(hive_bins, vk, truncated);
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
        "1601-01-01T00:00:00.0000000Z".to_string(),
    );
    rec.is_deleted = true;
    rec.deleted_kind = deleted_kind.to_string();
    // Dedupe identical orphan carves.
    if records.iter().any(|r| {
        r.is_deleted
            && r.key_path == rec.key_path
            && r.value_name == rec.value_name
            && r.data_sha256 == rec.data_sha256
            && r.deleted_kind == rec.deleted_kind
    }) {
        return;
    }
    records.push(rec);
    *carved += 1;
}

/// Walk hive-bin area and collect live nk offset → path and live vk offsets.
pub fn index_live_tree(
    hive_bins: &[u8],
    root_offset: u32,
    truncated: &mut bool,
) -> (HashMap<u32, String>, HashSet<u32>) {
    use crate::lists::resolve_subkey_offsets;

    let mut paths = HashMap::new();
    let mut vks = HashSet::new();
    let mut stack: Vec<(u32, String)> = vec![(root_offset, String::new())];
    let mut visited = HashSet::new();
    let mut steps = 0usize;

    while let Some((key_off, parent_path)) = stack.pop() {
        steps += 1;
        if steps > 500_000 {
            *truncated = true;
            break;
        }
        if key_off == NONE_OFFSET || !visited.insert(key_off) {
            continue;
        }
        let cell = match read_cell(hive_bins, key_off, truncated) {
            Some(c) => c,
            None => continue,
        };
        // Live tree only walks allocated cells.
        if !cell.allocated {
            continue;
        }
        let nk = match parse_named_key(cell.data, truncated) {
            Some(k) => k,
            None => continue,
        };
        let key_path = join_key_path(&parent_path, &nk);
        paths.insert(key_off, key_path.clone());

        if nk.value_count > 0 && nk.value_list_offset != NONE_OFFSET {
            for vk in read_value_list_offsets(
                hive_bins,
                nk.value_list_offset,
                nk.value_count,
                truncated,
            ) {
                vks.insert(vk);
            }
        }
        if nk.subkey_count > 0 && nk.subkey_list_offset != NONE_OFFSET {
            for child in resolve_subkey_offsets(hive_bins, nk.subkey_list_offset, truncated)
                .into_iter()
                .rev()
            {
                stack.push((child, key_path.clone()));
            }
        }
    }
    (paths, vks)
}
