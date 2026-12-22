//! Value data resolution, including resident data and `db` big-data blocks.

use crate::bounds::{clamp_count, MAX_DB_SEGMENTS};
use crate::cells::{read_cell, ValueKey, NONE_OFFSET};
use crate::util::{read_u16, read_u32};

/// Resolve raw bytes for a value key.
pub fn resolve_value_data(
    hive_bins: &[u8],
    vk: &ValueKey,
    truncated: &mut bool,
) -> Vec<u8> {
    let size = vk.data_size() as usize;
    if size == 0 {
        return Vec::new();
    }

    if vk.is_resident() {
        // Data lives in the data_offset field (little-endian bytes).
        let raw = vk.data_offset.to_le_bytes();
        let n = size.min(4);
        return raw[..n].to_vec();
    }

    if vk.data_offset == NONE_OFFSET {
        *truncated = true;
        return Vec::new();
    }

    let cell = match read_cell(hive_bins, vk.data_offset, truncated) {
        Some(c) => c,
        None => return Vec::new(),
    };

    // Big-data: cell payload starts with "db".
    if cell.data.len() >= 8 && &cell.data[0..2] == b"db" {
        return resolve_big_data(hive_bins, cell.data, size, truncated);
    }

    let take = size.min(cell.data.len());
    if take < size {
        *truncated = true;
    }
    cell.data[..take].to_vec()
}

fn resolve_big_data(
    hive_bins: &[u8],
    db_payload: &[u8],
    expected_size: usize,
    truncated: &mut bool,
) -> Vec<u8> {
    let declared_segments = match read_u16(db_payload, 2) {
        Some(c) => c as usize,
        None => {
            *truncated = true;
            return Vec::new();
        }
    };
    let list_offset = match read_u32(db_payload, 4) {
        Some(o) => o,
        None => {
            *truncated = true;
            return Vec::new();
        }
    };
    if list_offset == NONE_OFFSET {
        *truncated = true;
        return Vec::new();
    }
    let list_cell = match read_cell(hive_bins, list_offset, truncated) {
        Some(c) => c,
        None => return Vec::new(),
    };

    // Clamp segment count by the segment-list cell bytes and a hard max.
    let segment_count = clamp_count(
        declared_segments,
        list_cell.data.len(),
        4,
        MAX_DB_SEGMENTS,
        truncated,
    );

    // Grow only as segments are read; never pre-allocate from declared size.
    let size_cap = expected_size.min(hive_bins.len());
    if expected_size > hive_bins.len() {
        *truncated = true;
    }
    let mut out = Vec::new();
    for i in 0..segment_count {
        let seg_off = match read_u32(list_cell.data, i * 4) {
            Some(o) if o != NONE_OFFSET => o,
            Some(_) => continue,
            None => {
                *truncated = true;
                break;
            }
        };
        let seg = match read_cell(hive_bins, seg_off, truncated) {
            Some(c) => c,
            None => continue,
        };
        let remaining = size_cap.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(seg.data.len());
        out.extend_from_slice(&seg.data[..take]);
        if out.len() >= size_cap {
            break;
        }
    }
    if out.len() < expected_size {
        *truncated = true;
    }
    out
}
