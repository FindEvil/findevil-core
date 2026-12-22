//! Small binary helpers used across the hive reader.

/// Seconds between 1601-01-01 and 1970-01-01 UTC.
pub const FILETIME_EPOCH_OFFSET_SECS: i64 = 11_644_473_600;

pub fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

pub fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn read_i32(data: &[u8], offset: usize) -> Option<i32> {
    data.get(offset..offset + 4)
        .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    data.get(offset..offset + 8).map(|b| {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

pub fn slice_at<'a>(data: &'a [u8], offset: usize, len: usize) -> Option<&'a [u8]> {
    data.get(offset..offset.checked_add(len)?)
}

/// Decode a registry key/value name: ASCII when `comp_name`, else UTF-16LE.
pub fn decode_name(bytes: &[u8], comp_name: bool) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if comp_name {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        let mut units = Vec::with_capacity(bytes.len() / 2);
        let mut i = 0;
        while i + 1 < bytes.len() {
            units.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        String::from_utf16_lossy(&units)
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn align8(n: usize) -> usize {
    (n + 7) & !7
}
