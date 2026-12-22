//! Hand-rolled ISO-8601 / RFC3339 timestamp formatting for fe-mft.
//!
//! Matches chrono `to_rfc3339_opts(SecondsFormat::AutoSi, true)` and the
//! Python `datetime.isoformat()`-style `@timestamp` strings previously built
//! with chrono `DelayedFormat` / strftime — byte-for-byte identical, without
//! strftime parsing.

use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};

/// Push chrono AutoSi + `Z` RFC3339 text for a UTC datetime.
///
/// Fractional seconds: omit if zero; otherwise shortest of 3 / 6 / 9 digits
/// (same rules as `SecondsFormat::AutoSi`). Years outside `0..=9999` use the
/// ISO explicit-sign form (`+60056-…`).
#[inline]
pub fn push_rfc3339_autosi_z(out: &mut String, dt: DateTime<Utc>) {
    let year = dt.year();
    let month = dt.month();
    let day = dt.day();
    let hour = dt.hour();
    let min = dt.minute();
    let mut sec = dt.second();
    let mut nano = dt.nanosecond();
    // Mirror chrono write_rfc3339 leap-smear / leap-second handling.
    if nano >= 1_000_000_000 {
        sec += 1;
        nano -= 1_000_000_000;
    }
    push_rfc3339_autosi_z_parts(out, year, month, day, hour, min, sec, nano);
}

/// Format chrono AutoSi + `Z` into a new `String`.
#[inline]
pub fn format_rfc3339_autosi_z(dt: DateTime<Utc>) -> String {
    let mut out = String::with_capacity(36);
    push_rfc3339_autosi_z(&mut out, dt);
    out
}

/// Same as [`format_rfc3339_autosi_z`], after truncating sub-microsecond digits
/// (legacy CSV / FlatRow contract).
#[inline]
pub fn format_rfc3339_autosi_z_micros(dt: DateTime<Utc>) -> String {
    let nanos = dt.nanosecond();
    let truncated = dt
        .with_nanosecond((nanos / 1000) * 1000)
        .unwrap_or(dt);
    format_rfc3339_autosi_z(truncated)
}

/// Format Elasticsearch `_source.@timestamp` from unix milliseconds.
///
/// Matches Python `datetime.fromtimestamp(ms/1000).isoformat()` with a fixed
/// `+00:00` offset (not `Z`). Microseconds appear only when the millisecond
/// remainder is non-zero, as six digits.
pub fn format_es_at_timestamp(time_ms: i64) -> String {
    let secs = time_ms.div_euclid(1000);
    let millis = time_ms.rem_euclid(1000) as u32;
    let (year, month, day, hour, min, sec) = match civil_hms_from_unix(secs) {
        Some(parts) => parts,
        None => {
            // Match prior fallback: format "now" with AutoSi+Z.
            return format_rfc3339_autosi_z(Utc::now());
        }
    };
    let mut out = String::with_capacity(32);
    push_civil_ymdhms(&mut out, year, month, day, hour, min, sec);
    if millis != 0 {
        out.push('.');
        // Fixed 6-digit microseconds like datetime.isoformat().
        push_n_digits(&mut out, millis * 1000, 6);
    }
    out.push_str("+00:00");
    out
}

#[inline]
fn push_rfc3339_autosi_z_parts(
    out: &mut String,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
    nano: u32,
) {
    push_civil_ymdhms(out, year, month, day, hour, min, sec);
    if nano == 0 {
        // no fraction
    } else if nano % 1_000_000 == 0 {
        out.push('.');
        push_n_digits(out, nano / 1_000_000, 3);
    } else if nano % 1_000 == 0 {
        out.push('.');
        push_n_digits(out, nano / 1_000, 6);
    } else {
        out.push('.');
        push_n_digits(out, nano, 9);
    }
    out.push('Z');
}

/// Shared `YYYY-MM-DDTHH:MM:SS` assembly for AutoSi and `@timestamp` paths.
#[inline]
fn push_civil_ymdhms(
    out: &mut String,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) {
    push_year(out, year);
    out.push('-');
    push_2(out, month);
    out.push('-');
    push_2(out, day);
    out.push('T');
    push_2(out, hour);
    out.push(':');
    push_2(out, min);
    out.push(':');
    push_2(out, sec);
}

#[inline]
fn push_year(out: &mut String, year: i32) {
    if (0..=9999).contains(&year) {
        push_n_digits(out, year as u32, 4);
    } else {
        // ISO 8601 requires the explicit sign for out-of-range years.
        // Match chrono: `write!(w, "{year:+05}")`.
        let _ = std::fmt::Write::write_fmt(out, format_args!("{year:+05}"));
    }
}

#[inline]
fn push_2(out: &mut String, n: u32) {
    debug_assert!(n < 100);
    out.push(char::from(b'0' + (n / 10) as u8));
    out.push(char::from(b'0' + (n % 10) as u8));
}

#[inline]
fn push_n_digits(out: &mut String, n: u32, width: usize) {
    // Stack buffer; write ASCII digits right-to-left (no unsafe / no alloc).
    let mut buf = [b'0'; 16];
    debug_assert!(width <= buf.len());
    let mut x = n;
    for i in (0..width).rev() {
        buf[i] = b'0' + (x % 10) as u8;
        x /= 10;
    }
    for &b in &buf[..width] {
        out.push(char::from(b));
    }
}

/// Convert unix seconds to (year, month, day, hour, min, sec).
///
/// Returns `None` when the civil date cannot be represented as chrono would
/// (same failure mode as `Utc.timestamp_opt` → non-`Single`).
fn civil_hms_from_unix(unix_secs: i64) -> Option<(i32, u32, u32, u32, u32, u32)> {
    // Validate the same way chrono does: reject values outside DateTime range
    // by attempting the conversion. Hot path still avoids DelayedFormat.
    match Utc.timestamp_opt(unix_secs, 0) {
        chrono::LocalResult::Single(dt) => Some((
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filetime;
    use chrono::{NaiveTime, SecondsFormat, TimeZone};

    fn chrono_autosi(dt: DateTime<Utc>) -> String {
        dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)
    }

    #[test]
    fn autosi_matches_chrono_fractional_rules() {
        let cases = [
            Utc.timestamp_opt(0, 0).unwrap(),
            Utc.timestamp_opt(0, 1_000_000).unwrap(), // 3-digit ms
            Utc.timestamp_opt(0, 1_000).unwrap(),     // 6-digit us
            Utc.timestamp_opt(0, 100).unwrap(),       // 9-digit ns
            Utc.timestamp_opt(1_577_836_800, 123_456_700).unwrap(),
            Utc.timestamp_opt(1_577_836_800, 123_000_000).unwrap(),
            Utc.timestamp_opt(1_577_836_800, 123_456_000).unwrap(),
        ];
        for dt in cases {
            assert_eq!(format_rfc3339_autosi_z(dt), chrono_autosi(dt), "dt={dt:?}");
        }
    }

    #[test]
    fn autosi_timezone_suffix_is_z() {
        let dt = Utc.timestamp_opt(1, 0).unwrap();
        let s = format_rfc3339_autosi_z(dt);
        assert!(s.ends_with('Z'), "{s}");
        assert!(!s.contains("+00:00"), "{s}");
        assert_eq!(s, "1970-01-01T00:00:01Z");
    }

    #[test]
    fn zero_filetime_formats_like_chrono() {
        let dt = filetime(0).unwrap();
        assert_eq!(format_rfc3339_autosi_z(dt), chrono_autosi(dt));
        assert_eq!(format_rfc3339_autosi_z(dt), "1601-01-01T00:00:00Z");
        // CSV path truncates (already whole seconds) — same string.
        assert_eq!(format_rfc3339_autosi_z_micros(dt), "1601-01-01T00:00:00Z");
    }

    #[test]
    fn out_of_range_filetime_max_matches_chrono_signed_year() {
        let dt = filetime(u64::MAX).expect("u64::MAX FILETIME is representable");
        let ours = format_rfc3339_autosi_z(dt);
        let theirs = chrono_autosi(dt);
        assert_eq!(ours, theirs);
        // Explicit ISO sign for year > 9999 (profiling / Python reject path).
        assert!(ours.starts_with('+'), "{ours}");
        assert!(ours.ends_with('Z'), "{ours}");
    }

    #[test]
    fn filetime_fractional_100ns_uses_9_digit_autosi() {
        // One 100ns tick past a whole second → 100 nanoseconds → 9 AutoSi digits.
        const EPOCH_TICKS: u64 = 116_444_736_000_000_000;
        let dt = filetime(EPOCH_TICKS + 1).unwrap();
        let s = format_rfc3339_autosi_z(dt);
        assert_eq!(s, chrono_autosi(dt));
        assert!(s.contains('.'), "{s}");
        // CSV truncates to microseconds → whole second, no fraction.
        assert_eq!(format_rfc3339_autosi_z_micros(dt), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn leap_second_nano_smear_matches_chrono_colon_60() {
        // Chrono stores leap seconds as second=59 with nanosecond >= 1e9.
        // write_rfc3339 then smears to second 60 (matching our push path).
        // After smear, AutoSi shortens 500_000_000 ns → `.500Z` (not 9 digits).
        let base = Utc
            .with_ymd_and_hms(2015, 6, 30, 23, 59, 59)
            .single()
            .expect("2015-06-30T23:59:59Z");
        let leap = base
            .with_nanosecond(1_500_000_000)
            .expect("leap-second nanosecond");
        assert!(leap.nanosecond() >= 1_000_000_000);
        assert_eq!(leap.second(), 59);

        let ours = format_rfc3339_autosi_z(leap);
        let theirs = chrono_autosi(leap);
        assert_eq!(ours, theirs);
        assert_eq!(ours, "2015-06-30T23:59:60.500Z");
        // Nanos form keeps 9 digits after smear; AutoSi must not.
        assert_eq!(
            leap.to_rfc3339_opts(SecondsFormat::Nanos, true),
            "2015-06-30T23:59:60.500000000Z"
        );
    }

    #[test]
    fn leap_second_micros_truncation_matches_chrono() {
        let base = Utc
            .with_ymd_and_hms(2015, 6, 30, 23, 59, 59)
            .single()
            .expect("2015-06-30T23:59:59Z");
        // Sub-microsecond remainder on a leap second (nano >= 1e9).
        let leap = base
            .with_nanosecond(1_500_000_123)
            .expect("leap-second nanosecond");
        assert!(leap.nanosecond() >= 1_000_000_000);

        let truncated = leap
            .with_nanosecond((leap.nanosecond() / 1000) * 1000)
            .expect("truncation on leap second should succeed");
        assert_eq!(truncated.nanosecond(), 1_500_000_000);

        let ours = format_rfc3339_autosi_z_micros(leap);
        let theirs = chrono_autosi(truncated);
        assert_eq!(ours, theirs);
        // Smear + AutoSi: `.500Z` (3 digits), identical to chrono oracle.
        assert_eq!(ours, "2015-06-30T23:59:60.500Z");
    }

    #[test]
    fn micros_truncation_falls_back_when_with_nanosecond_fails() {
        // Leap-second path: truncation via with_nanosecond succeeds and must
        // match formatting the truncated value (covers nano >= 1e9).
        let leap = Utc
            .with_ymd_and_hms(2015, 6, 30, 23, 59, 59)
            .single()
            .unwrap()
            .with_nanosecond(1_500_000_123)
            .unwrap();
        let truncated = leap
            .with_nanosecond((leap.nanosecond() / 1000) * 1000)
            .unwrap_or(leap);
        assert_eq!(
            format_rfc3339_autosi_z_micros(leap),
            format_rfc3339_autosi_z(truncated)
        );

        // Failure path: NaiveTime rejects nanosecond >= 2e9, so
        // with_nanosecond returns None → unwrap_or keeps the original dt.
        let failed = leap.with_nanosecond(2_000_000_000);
        assert!(failed.is_none(), "nano >= 2e9 must be rejected");
        let fallback = failed.unwrap_or(leap);
        assert_eq!(
            format_rfc3339_autosi_z(fallback),
            format_rfc3339_autosi_z(leap)
        );
        // And the micros helper's unwrap_or contract: if truncation were None,
        // output equals formatting the original (untruncated) leap second.
        assert_eq!(
            format_rfc3339_autosi_z(failed.unwrap_or(leap)),
            format_rfc3339_autosi_z(leap)
        );
    }

    #[test]
    fn feb29_leap_and_non_leap_century_years() {
        // 2000 is a leap century; Feb 29 exists.
        let leap_century = Utc
            .with_ymd_and_hms(2000, 2, 29, 12, 0, 0)
            .single()
            .expect("2000-02-29");
        assert_eq!(
            format_rfc3339_autosi_z(leap_century),
            chrono_autosi(leap_century)
        );
        assert_eq!(
            format_rfc3339_autosi_z(leap_century),
            "2000-02-29T12:00:00Z"
        );

        // 1900 is not a leap century; Feb 29 must not exist.
        assert!(
            Utc.with_ymd_and_hms(1900, 2, 29, 0, 0, 0).single().is_none(),
            "1900-02-29 must be invalid"
        );
        // Neighboring valid day still matches chrono.
        let non_leap = Utc
            .with_ymd_and_hms(1900, 2, 28, 12, 0, 0)
            .single()
            .expect("1900-02-28");
        assert_eq!(format_rfc3339_autosi_z(non_leap), chrono_autosi(non_leap));
        assert_eq!(format_rfc3339_autosi_z(non_leap), "1900-02-28T12:00:00Z");

        // Ordinary leap year.
        let y2004 = Utc
            .with_ymd_and_hms(2004, 2, 29, 6, 30, 15)
            .single()
            .expect("2004-02-29");
        assert_eq!(format_rfc3339_autosi_z(y2004), chrono_autosi(y2004));
    }

    #[test]
    fn year_zero_and_999_match_chrono() {
        for year in [0_i32, 999] {
            let dt = Utc
                .with_ymd_and_hms(year, 6, 15, 12, 30, 45)
                .single()
                .unwrap_or_else(|| panic!("year {year} should be representable"));
            assert_eq!(format_rfc3339_autosi_z(dt), chrono_autosi(dt), "year={year}");
        }
        // Year 0 is zero-padded (in 0..=9999), not signed.
        let y0 = Utc.with_ymd_and_hms(0, 1, 1, 0, 0, 0).single().unwrap();
        assert_eq!(format_rfc3339_autosi_z(y0), "0000-01-01T00:00:00Z");
        let y999 = Utc.with_ymd_and_hms(999, 12, 31, 23, 59, 59).single().unwrap();
        assert_eq!(format_rfc3339_autosi_z(y999), "0999-12-31T23:59:59Z");
    }

    #[test]
    fn es_at_timestamp_omits_zero_fraction_and_uses_plus_offset() {
        assert_eq!(format_es_at_timestamp(1_000), "1970-01-01T00:00:01+00:00");
        assert_eq!(
            format_es_at_timestamp(1_234),
            "1970-01-01T00:00:01.234000+00:00"
        );
        assert!(format_es_at_timestamp(1_234).ends_with("+00:00"));
        assert!(!format_es_at_timestamp(1_234).ends_with('Z'));
    }

    #[test]
    fn es_at_timestamp_matches_legacy_strftime_path_for_common_ms() {
        for ms in [
            0_i64, // formats epoch; callers use now() instead when time_ms==0
            1,
            999,
            1_000,
            1_001,
            1_234,
            1_609_459_200_000, // 2021-01-01T00:00:00+00:00
            1_609_459_200_123,
            -500,
            -1_234,
        ] {
            let expected = legacy_format_es_at_timestamp(ms);
            assert_eq!(format_es_at_timestamp(ms), expected, "ms={ms}");
        }
    }

    #[test]
    fn es_at_timestamp_overflow_falls_back_to_autosi_z_now() {
        // Unix seconds far outside chrono DateTime range → civil_hms_from_unix
        // returns None → AutoSi+Z "now" fallback (same as legacy strftime path).
        assert!(
            Utc.timestamp_opt(i64::MAX / 1000, 0).single().is_none(),
            "precondition: overflow ms must be unrepresentable"
        );
        let s = format_es_at_timestamp(i64::MAX);
        assert!(
            s.ends_with('Z'),
            "overflow fallback must use AutoSi+Z, got {s}"
        );
        assert!(
            !s.contains("+00:00"),
            "overflow fallback must not use +00:00, got {s}"
        );
        assert!(s.contains('T'), "{s}");
        // Also exercise negative extreme.
        let s_neg = format_es_at_timestamp(i64::MIN);
        assert!(s_neg.ends_with('Z'), "{s_neg}");
        assert!(!s_neg.contains("+00:00"), "{s_neg}");
    }

    /// Prior implementation (strftime) kept as an oracle for the hand-rolled path.
    fn legacy_format_es_at_timestamp(time_ms: i64) -> String {
        let secs = time_ms.div_euclid(1000);
        let millis = time_ms.rem_euclid(1000) as u32;
        let nanos = millis * 1_000_000;
        let dt = match Utc.timestamp_opt(secs, nanos) {
            chrono::LocalResult::Single(dt) => dt,
            _ => return chrono_autosi(Utc::now()),
        };
        if millis == 0 {
            dt.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
        } else {
            let us = nanos / 1000;
            dt.format("%Y-%m-%dT%H:%M:%S").to_string() + &format!(".{us:06}+00:00")
        }
    }

    #[test]
    fn year_boundaries_match_chrono() {
        for year in [0_i32, 1, 999, 9999, 10000, -1] {
            let Some(dt) = Utc.with_ymd_and_hms(year, 6, 15, 12, 30, 45).single() else {
                continue;
            };
            assert_eq!(format_rfc3339_autosi_z(dt), chrono_autosi(dt), "year={year}");
        }
    }

    #[test]
    fn leap_second_naive_time_construction_matches_chrono() {
        // Alternate construction: NaiveTime leap second → DateTime.
        let naive = chrono::NaiveDate::from_ymd_opt(2016, 12, 31)
            .unwrap()
            .and_time(NaiveTime::from_hms_nano_opt(23, 59, 59, 1_000_000_000).unwrap());
        let dt = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
        assert_eq!(format_rfc3339_autosi_z(dt), chrono_autosi(dt));
        assert_eq!(format_rfc3339_autosi_z(dt), "2016-12-31T23:59:60Z");
    }
}