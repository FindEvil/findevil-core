//! Hive-bin cells and nk / vk / sk record layouts (Metz REGF).

use crate::header::filetime_to_iso8601;
use crate::util::{decode_name, read_i32, read_u16, read_u32, read_u64, slice_at};

/// Offset that means "no cell" in REGF pointers.
pub const NONE_OFFSET: u32 = 0xffff_ffff;

/// A raw cell: size word plus payload bytes (still relative to hive-bin area).
#[derive(Debug, Clone)]
pub struct Cell<'a> {
    /// Absolute file offset of the size word (hive-bin relative).
    #[allow(dead_code)]
    pub file_offset: usize,
    /// Cell size including the size word (always positive here).
    #[allow(dead_code)]
    pub size: usize,
    /// Negative size word on disk ⇒ allocated.
    #[allow(dead_code)]
    pub allocated: bool,
    pub data: &'a [u8],
}

/// Named key (`nk`) fields needed to walk the live tree.
#[derive(Debug, Clone)]
pub struct NamedKey {
    pub flags: u16,
    pub last_written_filetime: u64,
    #[allow(dead_code)]
    pub parent_offset: u32,
    pub subkey_count: u32,
    pub subkey_list_offset: u32,
    pub value_count: u32,
    pub value_list_offset: u32,
    pub security_offset: u32,
    pub name: String,
}

impl NamedKey {
    pub fn last_written_iso8601(&self) -> String {
        filetime_to_iso8601(self.last_written_filetime)
    }

    pub fn is_root(&self) -> bool {
        self.flags & 0x0004 != 0
    }
}

/// Join a parent key path with a named-key segment (shared by live walk + recovery).
///
/// Orphan recovery parents (`\[unallocated]`, `\[slack]`) use the same
/// `parent\name` form as normal nested keys.
pub fn join_key_path(parent: &str, nk: &NamedKey) -> String {
    if nk.name.is_empty() {
        if nk.is_root() || parent.is_empty() {
            return "\\".to_string();
        }
        return parent.to_string();
    }
    if nk.is_root() || parent.is_empty() || parent == "\\" {
        return format!("\\{}", nk.name);
    }
    format!("{}\\{}", parent, nk.name)
}

/// Value key (`vk`) fields.
#[derive(Debug, Clone)]
pub struct ValueKey {
    pub name: String,
    pub data_size_raw: u32,
    pub data_offset: u32,
    pub data_type: u32,
    #[allow(dead_code)]
    pub flags: u16,
}

impl ValueKey {
    pub fn data_size(&self) -> u32 {
        self.data_size_raw & 0x7fff_ffff
    }

    pub fn is_resident(&self) -> bool {
        self.data_size_raw & 0x8000_0000 != 0
    }
}

/// Security key (`sk`) summary — descriptor bytes are not interpreted yet.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct SecurityKey {
    pub previous_offset: u32,
    pub next_offset: u32,
    pub reference_count: u32,
    pub descriptor_size: u32,
}

/// Read a cell at `hive_rel` (offset relative to hive-bin data start = file+4096).
pub fn read_cell<'a>(
    hive_bins: &'a [u8],
    hive_rel: u32,
    truncated: &mut bool,
) -> Option<Cell<'a>> {
    let start = hive_rel as usize;
    let size_word = match read_i32(hive_bins, start) {
        Some(v) => v,
        None => {
            *truncated = true;
            return None;
        }
    };
    if size_word == 0 {
        *truncated = true;
        return None;
    }
    let allocated = size_word < 0;
    let size = size_word.unsigned_abs() as usize;
    if size < 4 {
        *truncated = true;
        return None;
    }
    let data_len = size - 4;
    let data = match slice_at(hive_bins, start + 4, data_len) {
        Some(d) => d,
        None => {
            *truncated = true;
            return None;
        }
    };
    Some(Cell {
        file_offset: start,
        size,
        allocated,
        data,
    })
}

pub fn parse_named_key(payload: &[u8], truncated: &mut bool) -> Option<NamedKey> {
    if payload.len() < 76 {
        *truncated = true;
        return None;
    }
    if &payload[0..2] != b"nk" {
        return None;
    }
    let flags = read_u16(payload, 2)?;
    let last_written_filetime = read_u64(payload, 4)?;
    let parent_offset = read_u32(payload, 16)?;
    let subkey_count = read_u32(payload, 20)?;
    let subkey_list_offset = read_u32(payload, 28)?;
    let value_count = read_u32(payload, 36)?;
    let value_list_offset = read_u32(payload, 40)?;
    let security_offset = read_u32(payload, 44)?;
    let name_len = read_u16(payload, 72)? as usize;
    if payload.len() < 76 + name_len {
        *truncated = true;
        return None;
    }
    let name_bytes = &payload[76..76 + name_len];
    let name = decode_name(name_bytes, flags & 0x0020 != 0);
    Some(NamedKey {
        flags,
        last_written_filetime,
        parent_offset,
        subkey_count,
        subkey_list_offset,
        value_count,
        value_list_offset,
        security_offset,
        name,
    })
}

pub fn parse_value_key(payload: &[u8], truncated: &mut bool) -> Option<ValueKey> {
    if payload.len() < 20 {
        *truncated = true;
        return None;
    }
    if &payload[0..2] != b"vk" {
        return None;
    }
    let name_len = read_u16(payload, 2)? as usize;
    let data_size_raw = read_u32(payload, 4)?;
    let data_offset = read_u32(payload, 8)?;
    let data_type = read_u32(payload, 12)?;
    let flags = read_u16(payload, 16)?;
    if payload.len() < 20 + name_len {
        *truncated = true;
        return None;
    }
    let name = if name_len == 0 {
        String::new()
    } else {
        decode_name(&payload[20..20 + name_len], flags & 0x0001 != 0)
    };
    Some(ValueKey {
        name,
        data_size_raw,
        data_offset,
        data_type,
        flags,
    })
}

pub fn parse_security_key(payload: &[u8], truncated: &mut bool) -> Option<SecurityKey> {
    if payload.len() < 20 {
        *truncated = true;
        return None;
    }
    if &payload[0..2] != b"sk" {
        return None;
    }
    Some(SecurityKey {
        previous_offset: read_u32(payload, 4)?,
        next_offset: read_u32(payload, 8)?,
        reference_count: read_u32(payload, 12)?,
        descriptor_size: read_u32(payload, 16)?,
    })
}

/// Map REG_* type id to a stable string label for JSONL.
pub fn reg_type_name(type_id: u32) -> &'static str {
    match type_id {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}
