//! Subkey lists (`lf` / `lh` / `li` / `ri`) and value-list offset arrays.

use crate::bounds::{clamp_count, MAX_LIST_STEPS, MAX_SUBKEYS, MAX_VALUE_LIST};
use crate::cells::{read_cell, NONE_OFFSET};
use crate::util::{read_u16, read_u32};
use std::collections::HashSet;

/// Resolve a subkey-list cell into named-key offsets (hive-bin relative).
///
/// `ri` lists are expanded recursively with a visit set to avoid cycles.
pub fn resolve_subkey_offsets(
    hive_bins: &[u8],
    list_offset: u32,
    truncated: &mut bool,
) -> Vec<u32> {
    let mut out = Vec::new();
    let mut stack = vec![list_offset];
    let mut visited = HashSet::new();
    let mut steps = 0usize;

    while let Some(off) = stack.pop() {
        steps += 1;
        if steps > MAX_LIST_STEPS || off == NONE_OFFSET {
            if steps > MAX_LIST_STEPS {
                *truncated = true;
            }
            continue;
        }
        if out.len() >= MAX_SUBKEYS {
            *truncated = true;
            break;
        }
        if !visited.insert(off) {
            continue;
        }
        let cell = match read_cell(hive_bins, off, truncated) {
            Some(c) => c,
            None => continue,
        };
        if cell.data.len() < 4 {
            *truncated = true;
            continue;
        }
        let sig = &cell.data[0..2];
        let declared = match read_u16(cell.data, 2) {
            Some(c) => c as usize,
            None => {
                *truncated = true;
                continue;
            }
        };
        let avail = cell.data.len().saturating_sub(4);

        match sig {
            b"lf" | b"lh" => {
                let count = clamp_count(declared, avail, 8, MAX_SUBKEYS, truncated);
                for i in 0..count {
                    if out.len() >= MAX_SUBKEYS {
                        *truncated = true;
                        break;
                    }
                    match read_u32(cell.data, 4 + i * 8) {
                        Some(nk) if nk != NONE_OFFSET => out.push(nk),
                        Some(_) => {}
                        None => {
                            *truncated = true;
                            break;
                        }
                    }
                }
            }
            b"li" => {
                let count = clamp_count(declared, avail, 4, MAX_SUBKEYS, truncated);
                for i in 0..count {
                    if out.len() >= MAX_SUBKEYS {
                        *truncated = true;
                        break;
                    }
                    match read_u32(cell.data, 4 + i * 4) {
                        Some(nk) if nk != NONE_OFFSET => out.push(nk),
                        Some(_) => {}
                        None => {
                            *truncated = true;
                            break;
                        }
                    }
                }
            }
            b"ri" => {
                let count = clamp_count(declared, avail, 4, MAX_SUBKEYS, truncated);
                for i in 0..count {
                    match read_u32(cell.data, 4 + i * 4) {
                        Some(child) if child != NONE_OFFSET => stack.push(child),
                        Some(_) => {}
                        None => {
                            *truncated = true;
                            break;
                        }
                    }
                }
            }
            _ => {
                // Unknown list signature — skip without panicking.
            }
        }
    }
    out
}

/// Read `count` little-endian u32 offsets from a values-list cell.
///
/// Never pre-allocates from the raw on-disk count: capacity grows only as
/// offsets are pushed, and the iteration count is clamped by cell bytes and
/// [`MAX_VALUE_LIST`].
pub fn read_value_list_offsets(
    hive_bins: &[u8],
    list_offset: u32,
    count: u32,
    truncated: &mut bool,
) -> Vec<u32> {
    if list_offset == NONE_OFFSET || count == 0 {
        return Vec::new();
    }
    let cell = match read_cell(hive_bins, list_offset, truncated) {
        Some(c) => c,
        None => return Vec::new(),
    };
    let n = clamp_count(count as usize, cell.data.len(), 4, MAX_VALUE_LIST, truncated);
    let mut out = Vec::new();
    for i in 0..n {
        match read_u32(cell.data, i * 4) {
            Some(off) if off != NONE_OFFSET => out.push(off),
            Some(_) => {}
            None => {
                *truncated = true;
                break;
            }
        }
    }
    out
}
