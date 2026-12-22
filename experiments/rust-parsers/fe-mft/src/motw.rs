//! Mark of the Web / Zone.Identifier alternate-data-stream text.
//!
//! Written from the public Zone.Identifier / ZoneTransfer layout used by
//! Windows (INI-style keys under `[ZoneTransfer]`), not from third-party
//! parser source.

/// Cap HostUrl / ReferrerUrl so a corrupt stream cannot blow up CSV rows.
pub const MOTW_URL_MAX_CHARS: usize = 2048;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MotwFields {
    pub zone_id: String,
    pub host_url: String,
    pub referrer_url: String,
}

/// True when the ADS attribute name is Zone.Identifier (ASCII case ignored).
pub fn is_zone_identifier_stream(name: &str) -> bool {
    name.eq_ignore_ascii_case("Zone.Identifier")
}

/// Decode resident ADS bytes as UTF-8 or UTF-16LE.
pub fn decode_ads_text(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xFE {
        return decode_utf16le(&data[2..]);
    }
    if looks_like_utf16le(data) {
        return decode_utf16le(data);
    }
    String::from_utf8_lossy(data).into_owned()
}

fn looks_like_utf16le(data: &[u8]) -> bool {
    if data.len() < 4 || data.len() % 2 != 0 {
        return false;
    }
    let mut zero_high = 0usize;
    let mut pairs = 0usize;
    for chunk in data.chunks_exact(2).take(32) {
        pairs += 1;
        if chunk[1] == 0 {
            zero_high += 1;
        }
    }
    pairs > 0 && zero_high * 2 >= pairs
}

fn decode_utf16le(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn truncate_url(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() <= MOTW_URL_MAX_CHARS {
        return t.to_string();
    }
    t.chars().take(MOTW_URL_MAX_CHARS).collect()
}

/// Parse ZoneTransfer-style MotW text.
pub fn parse_motw_text(text: &str) -> MotwFields {
    let mut out = MotwFields::default();
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("ZoneId") {
            out.zone_id = value.to_string();
        } else if key.eq_ignore_ascii_case("HostUrl") {
            out.host_url = truncate_url(value);
        } else if key.eq_ignore_ascii_case("ReferrerUrl") {
            out.referrer_url = truncate_url(value);
        }
    }
    out
}

/// Parse MotW from resident Zone.Identifier bytes.
pub fn parse_motw_from_bytes(data: &[u8]) -> MotwFields {
    parse_motw_text(&decode_ads_text(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf8_zone_transfer() {
        let text = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://files.contoso.com/drop.zip\r\nReferrerUrl=https://mail.contoso.com/\r\n";
        let m = parse_motw_text(text);
        assert_eq!(m.zone_id, "3");
        assert_eq!(m.host_url, "https://files.contoso.com/drop.zip");
        assert_eq!(m.referrer_url, "https://mail.contoso.com/");
    }

    #[test]
    fn parses_utf16le_bytes() {
        let utf8 = "[ZoneTransfer]\nZoneId=3\nHostUrl=https://files.contoso.com/a.zip\n";
        let mut utf16: Vec<u8> = Vec::new();
        for u in utf8.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let m = parse_motw_from_bytes(&utf16);
        assert_eq!(m.zone_id, "3");
        assert_eq!(m.host_url, "https://files.contoso.com/a.zip");
    }

    #[test]
    fn zone_identifier_name_match() {
        assert!(is_zone_identifier_stream("Zone.Identifier"));
        assert!(is_zone_identifier_stream("zone.identifier"));
        assert!(!is_zone_identifier_stream("SmartScreen"));
    }
}
