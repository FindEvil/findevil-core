//! REGF base block (file header) per Metz Windows NT Registry File format.

use crate::error::Error;
use crate::util::{read_u32, read_u64, FILETIME_EPOCH_OFFSET_SECS};

/// Size of the on-disk base block that precedes hive bins in a primary hive.
pub const BASE_BLOCK_SIZE: usize = 4096;

/// Parsed fields from the first 512 bytes of the base block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseBlock {
    pub primary_sequence: u32,
    pub secondary_sequence: u32,
    pub last_written_filetime: u64,
    pub major_version: u32,
    pub minor_version: u32,
    pub file_type: u32,
    pub file_format: u32,
    /// Root key cell offset relative to the start of the hive-bin data area.
    pub root_cell_offset: u32,
    pub hive_bins_data_size: u32,
    pub clustering_factor: u32,
    pub checksum: u32,
    pub checksum_ok: bool,
}

impl BaseBlock {
    /// Parse a REGF base block from the start of `data`.
    ///
    /// Requires at least 512 bytes with a `regf` signature. Shorter buffers are
    /// reported by the caller as truncated rather than hard-failing here when
    /// possible; this function returns [`Error::TooShort`] under 4 bytes and
    /// [`Error::BadSignature`] when the magic is wrong.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        if data.len() < 4 {
            return Err(Error::TooShort);
        }
        if &data[0..4] != b"regf" {
            let mut found = [0u8; 4];
            found.copy_from_slice(&data[..4.min(data.len())]);
            return Err(Error::BadSignature {
                offset: 0,
                expected: "regf",
                found,
            });
        }
        if data.len() < 512 {
            // Signature present but truncated header — still return what we can
            // with zeros for unread fields; caller sets truncated.
            return Ok(Self {
                primary_sequence: read_u32(data, 4).unwrap_or(0),
                secondary_sequence: read_u32(data, 8).unwrap_or(0),
                last_written_filetime: read_u64(data, 12).unwrap_or(0),
                major_version: read_u32(data, 20).unwrap_or(0),
                minor_version: read_u32(data, 24).unwrap_or(0),
                file_type: read_u32(data, 28).unwrap_or(0),
                file_format: read_u32(data, 32).unwrap_or(0),
                root_cell_offset: read_u32(data, 36).unwrap_or(0),
                hive_bins_data_size: read_u32(data, 40).unwrap_or(0),
                clustering_factor: read_u32(data, 44).unwrap_or(0),
                checksum: 0,
                checksum_ok: false,
            });
        }

        let checksum = read_u32(data, 508).unwrap_or(0);
        let checksum_ok = xor32_checksum(&data[..508]) == checksum;

        Ok(Self {
            primary_sequence: read_u32(data, 4).unwrap_or(0),
            secondary_sequence: read_u32(data, 8).unwrap_or(0),
            last_written_filetime: read_u64(data, 12).unwrap_or(0),
            major_version: read_u32(data, 20).unwrap_or(0),
            minor_version: read_u32(data, 24).unwrap_or(0),
            file_type: read_u32(data, 28).unwrap_or(0),
            file_format: read_u32(data, 32).unwrap_or(0),
            root_cell_offset: read_u32(data, 36).unwrap_or(0),
            hive_bins_data_size: read_u32(data, 40).unwrap_or(0),
            clustering_factor: read_u32(data, 44).unwrap_or(0),
            checksum,
            checksum_ok,
        })
    }

    pub fn is_dirty(&self) -> bool {
        self.primary_sequence != self.secondary_sequence
    }

    pub fn last_written_iso8601(&self) -> String {
        filetime_to_iso8601(self.last_written_filetime)
    }
}

/// XOR-32 of successive little-endian u32 words (Metz REGF checksum).
pub fn xor32_checksum(bytes: &[u8]) -> u32 {
    let mut acc = 0u32;
    let mut i = 0;
    while i + 4 <= bytes.len() {
        acc ^= u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        i += 4;
    }
    acc
}

/// Convert a Windows FILETIME (100ns since 1601-01-01 UTC) to RFC3339 UTC.
pub fn filetime_to_iso8601(filetime: u64) -> String {
    if filetime == 0 {
        return "1601-01-01T00:00:00.0000000Z".to_string();
    }
    let total_secs = (filetime / 10_000_000) as i64;
    let frac_100ns = filetime % 10_000_000;
    let unix = total_secs - FILETIME_EPOCH_OFFSET_SECS;
    let (year, month, day, hour, min, sec) = civil_from_days(unix);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{:07}Z",
        frac_100ns
    )
}

fn civil_from_days(unix_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let day_secs = ((unix_secs % 86_400) + 86_400) % 86_400;
    let days = unix_secs.div_euclid(86_400);
    let hour = (day_secs / 3600) as u32;
    let min = ((day_secs % 3600) / 60) as u32;
    let sec = (day_secs % 60) as u32;

    // Algorithm from Howard Hinnant / civil_from_days (public domain style).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32, hour, min, sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_regf() {
        let err = BaseBlock::parse(b"XXXX").unwrap_err();
        assert!(matches!(err, Error::BadSignature { .. }));
    }

    #[test]
    fn xor32_empty_is_zero() {
        assert_eq!(xor32_checksum(&[]), 0);
    }
}
