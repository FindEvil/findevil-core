//! Clean-room Windows registry hive reader (spike).
//!
//! Implements base block, hbins, nk/vk/sk cells, lf/lh/li/ri lists, db big-data
//! values, new-format (HvLE) `.LOG1`/`.LOG2` replay, and deleted key/value
//! recovery from unallocated cells and allocated-cell slack (Metz REGF +
//! published transaction-log docs).
//!
//! Old-format (`DIRT`) log replay is a capped stretch and is not implemented.
//!
//! # Clean-room
//! Implementation uses published format docs and synthetic/public sample hex
//! checks only — not YARP or notatin source.

#![forbid(unsafe_code)]

mod bounds;
mod cells;
mod error;
mod header;
mod hive;
mod lists;
mod log_replay;
mod marvin;
mod record;
mod recovery;
#[cfg(test)]
mod synth;
mod util;
mod values;

pub use error::Error;
pub use header::{filetime_to_iso8601, BaseBlock, BASE_BLOCK_SIZE};
pub use hive::{parse_hive, parse_hive_with_logs, HiveResult};
pub use record::{sha256_hex, ValueRecord};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounds::MAX_DB_SEGMENTS;
    use crate::record::sha256_hex;
    use crate::synth::{
        hive_with_big_data, hive_with_deleted_unallocated, hive_with_dirt_log, hive_with_lf,
        hive_with_lh, hive_with_hvle_leading_applied_entry, hive_with_li,
        hive_with_live_list_free_vk, hive_with_minimal_hvle_log, hive_with_ri,
        hive_with_slack_remnant,
    };

    #[test]
    fn empty_buffer_is_truncated_not_panic() {
        let r = parse_hive(b"").expect("ok");
        assert!(r.truncated);
        assert!(r.records.is_empty());
    }

    #[test]
    fn short_regf_prefix_is_truncated() {
        let r = parse_hive(b"regf").expect("ok");
        assert!(r.truncated);
    }

    #[test]
    fn garbage_magic_is_malformed_error() {
        let err = parse_hive(b"XXXX........").expect_err("bad magic");
        assert!(matches!(err, Error::BadSignature { .. }));
    }

    #[test]
    fn lf_hive_reads_cells_sk_and_value() {
        let data = hive_with_lf();
        let r = parse_hive(&data).expect("ok");
        assert!(!r.truncated, "synthetic lf hive should be complete");
        assert!(r.security_keys_seen >= 1);
        assert_eq!(r.records.len(), 1);
        let rec = &r.records[0];
        assert_eq!(rec.value_name, "Answer");
        assert_eq!(rec.value_type, "REG_DWORD");
        assert_eq!(rec.data_size, 4);
        assert_eq!(rec.data_sha256, sha256_hex(&42u32.to_le_bytes()));
        assert!(!rec.is_deleted);
        assert!(rec.deleted_kind.is_empty());
        assert!(!rec.recovered_from_logs);
        assert!(rec.key_path.contains("ROOT"));
        let bb = r.base_block.expect("header");
        assert!(bb.checksum_ok);
    }

    #[test]
    fn lh_list_resolves_child() {
        let r = parse_hive(&hive_with_lh()).expect("ok");
        assert!(!r.truncated);
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].value_name, "FromLh");
        assert!(r.records[0].key_path.ends_with("Leaf"));
    }

    #[test]
    fn li_list_resolves_child() {
        let r = parse_hive(&hive_with_li()).expect("ok");
        assert!(!r.truncated);
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].value_name, "FromLi");
    }

    #[test]
    fn ri_list_resolves_nested_li() {
        let r = parse_hive(&hive_with_ri()).expect("ok");
        assert!(!r.truncated);
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].value_name, "FromRi");
    }

    #[test]
    fn big_data_db_value() {
        let (hive, expected) = hive_with_big_data();
        let r = parse_hive(&hive).expect("ok");
        assert!(!r.truncated, "big-data synthetic hive should be complete");
        assert_eq!(r.records.len(), 1);
        let rec = &r.records[0];
        assert_eq!(rec.value_name, "Blob");
        assert_eq!(rec.value_type, "REG_BINARY");
        assert_eq!(rec.data_size, expected.len() as u64);
        assert_eq!(rec.data_sha256, sha256_hex(&expected));
    }

    #[test]
    fn truncated_buffer_partial_output_and_flag() {
        let full = hive_with_lf();
        let cut = &full[..full.len() / 2];
        let r = parse_hive(cut).expect("ok");
        assert!(r.truncated);
        for rec in &r.records {
            assert_eq!(rec.data_sha256.len(), 64);
        }
    }

    #[test]
    fn truncated_after_header_only() {
        let full = hive_with_lf();
        let cut = &full[..BASE_BLOCK_SIZE];
        let r = parse_hive(cut).expect("ok");
        assert!(r.truncated);
        assert!(r.records.is_empty());
    }

    #[test]
    fn huge_value_count_bounded_and_truncated() {
        let mut hive_bins = vec![0u8; 64];
        hive_bins[0..4].copy_from_slice(&(-16i32).to_le_bytes());
        let mut truncated = false;
        let offs =
            crate::lists::read_value_list_offsets(&hive_bins, 0, u32::MAX, &mut truncated);
        assert!(truncated);
        assert!(offs.len() <= 3);
        assert!(offs.capacity() <= 64);
    }

    #[test]
    fn huge_db_declared_size_bounded_and_truncated() {
        use crate::cells::ValueKey;
        let mut hive_bins = vec![0u8; 128];
        hive_bins[0..4].copy_from_slice(&(-16i32).to_le_bytes());
        hive_bins[4..6].copy_from_slice(b"db");
        hive_bins[6..8].copy_from_slice(&0u16.to_le_bytes());
        hive_bins[8..12].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        let vk = ValueKey {
            name: "x".into(),
            data_size_raw: 0x7fff_ffff,
            data_offset: 0,
            data_type: 3,
            flags: 0,
        };
        let mut truncated = false;
        let data = crate::values::resolve_value_data(&hive_bins, &vk, &mut truncated);
        assert!(truncated);
        assert!(data.len() < 1024);
        assert!(data.capacity() < 1024 * 1024);
    }

    #[test]
    fn huge_db_segment_count_bounded_and_truncated() {
        use crate::cells::ValueKey;
        let mut hive_bins = vec![0u8; 256];
        hive_bins[0..4].copy_from_slice(&(-16i32).to_le_bytes());
        hive_bins[4..6].copy_from_slice(b"db");
        hive_bins[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
        let list_off = 32u32;
        hive_bins[8..12].copy_from_slice(&list_off.to_le_bytes());
        hive_bins[32..36].copy_from_slice(&(-16i32).to_le_bytes());
        for i in 0..3 {
            let o = 36 + i * 4;
            hive_bins[o..o + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        }
        let vk = ValueKey {
            name: "seg".into(),
            data_size_raw: 100,
            data_offset: 0,
            data_type: 3,
            flags: 0,
        };
        let mut truncated = false;
        let data = crate::values::resolve_value_data(&hive_bins, &vk, &mut truncated);
        assert!(truncated);
        assert!(data.len() <= 100);
        assert!(MAX_DB_SEGMENTS >= 3);
    }

    #[test]
    fn partial_value_reports_declared_data_size() {
        let rec = ValueRecord::from_parts(
            "\\ROOT".into(),
            "Partial".into(),
            "REG_BINARY".into(),
            &[1, 2, 3],
            100,
            "1601-01-01T00:00:00.0000000Z".into(),
        );
        assert_eq!(rec.data_size, 100);
        assert_eq!(rec.data_sha256, sha256_hex(&[1, 2, 3]));
        let line = rec.to_jsonl_line();
        assert!(line.contains("\"data_size\":100"));
    }

    #[test]
    fn deleted_key_in_unallocated_space() {
        let hive = hive_with_deleted_unallocated();
        let r = parse_hive(&hive).expect("ok");
        let live: Vec<_> = r.records.iter().filter(|x| !x.is_deleted).collect();
        let deleted: Vec<_> = r.records.iter().filter(|x| x.is_deleted).collect();
        assert!(live.iter().any(|x| x.value_name == "Alive"));
        assert!(
            deleted.iter().any(|x| x.deleted_kind == "unallocated"),
            "expected unallocated recovery, got {:?}",
            deleted
        );
        assert!(
            deleted
                .iter()
                .any(|x| x.value_name == "Secret" || x.value_name == "(key)"),
            "expected deleted key/value remnant, got {:?}",
            deleted
        );
    }

    #[test]
    fn slack_remnant_recovery() {
        let hive = hive_with_slack_remnant();
        let r = parse_hive(&hive).expect("ok");
        assert!(r.records.iter().any(|x| !x.is_deleted && x.value_name == "Live"));
        let slack: Vec<_> = r
            .records
            .iter()
            .filter(|x| x.is_deleted && x.deleted_kind == "slack")
            .collect();
        assert!(
            slack.iter().any(|x| x.value_name == "SlackVal"),
            "expected slack remnant, got {:?}",
            slack
        );
    }

    #[test]
    fn minimal_hvle_log_replay_sets_recovered_from_logs() {
        let (hive, log1, before, after) = hive_with_minimal_hvle_log();
        let before_r = parse_hive(&hive).expect("ok");
        let before_rec = before_r
            .records
            .iter()
            .find(|x| x.value_name == "Patched")
            .expect("patched value");
        assert_eq!(before_rec.data_sha256, sha256_hex(&before.to_le_bytes()));
        assert!(!before_rec.recovered_from_logs);

        let after_r = parse_hive_with_logs(&hive, Some(&log1), None).expect("ok");
        assert!(after_r.recovered_from_logs);
        let after_rec = after_r
            .records
            .iter()
            .find(|x| x.value_name == "Patched" && !x.is_deleted)
            .expect("patched value after replay");
        assert_eq!(after_rec.data_sha256, sha256_hex(&after.to_le_bytes()));
        assert!(after_rec.recovered_from_logs);
        // Entry sequence is written back as primary/secondary (not +1).
        let bb = after_r.base_block.expect("header");
        let log_entry_seq = u32::from_le_bytes(log1[512 + 12..512 + 16].try_into().unwrap());
        assert_eq!(bb.primary_sequence, log_entry_seq);
        assert_eq!(bb.secondary_sequence, log_entry_seq);
    }

    #[test]
    fn hvle_skips_leading_already_applied_entries() {
        let (hive, log1, after) = hive_with_hvle_leading_applied_entry();
        let r = parse_hive_with_logs(&hive, Some(&log1), None).expect("ok");
        assert!(r.recovered_from_logs);
        let rec = r
            .records
            .iter()
            .find(|x| x.value_name == "Patched" && !x.is_deleted)
            .expect("patched");
        assert_eq!(rec.data_sha256, sha256_hex(&after.to_le_bytes()));
    }

    #[test]
    fn hvle_bad_marvin_hash_refuses_apply() {
        let (hive, mut log1, before, _after) = hive_with_minimal_hvle_log();
        // Corrupt Hash-1 inside the first HvLE entry.
        if log1.len() > 512 + 32 {
            log1[512 + 24] ^= 0xff;
        }
        let r = parse_hive_with_logs(&hive, Some(&log1), None).expect("ok");
        assert!(!r.recovered_from_logs);
        let rec = r
            .records
            .iter()
            .find(|x| x.value_name == "Patched")
            .expect("value");
        assert_eq!(rec.data_sha256, sha256_hex(&before.to_le_bytes()));
    }

    #[test]
    fn dirt_log_sets_old_format_skipped() {
        let (hive, dirt) = hive_with_dirt_log();
        let r = parse_hive_with_logs(&hive, Some(&dirt), None).expect("ok");
        assert!(r.old_format_log_skipped);
        assert!(!r.recovered_from_logs);
    }

    #[test]
    fn live_list_free_vk_labelled_unallocated() {
        let hive = hive_with_live_list_free_vk();
        let r = parse_hive(&hive).expect("ok");
        let freed = r
            .records
            .iter()
            .find(|x| x.value_name == "Freed")
            .expect("freed vk");
        assert!(freed.is_deleted);
        assert_eq!(freed.deleted_kind, "unallocated");
    }

    #[test]
    fn hvle_oversized_hive_bins_size_refused() {
        use crate::bounds::MAX_HIVE_BYTES;
        use crate::synth::build_hvle_entry;
        // Valid-looking entry that asks to grow past MAX_HIVE_BYTES — parse_one_hvle
        // rejects it before apply, so replay applies nothing.
        let (hive, mut log1, before, _after) = hive_with_minimal_hvle_log();
        let huge = ((MAX_HIVE_BYTES - crate::BASE_BLOCK_SIZE) as u32) + 4096;
        let page = vec![0u8; 512];
        let bad = build_hvle_entry(1, huge, 0, &page);
        // Replace the entry after the 512-byte log header.
        log1.truncate(512);
        log1.extend_from_slice(&bad);
        // Fix log primary to match entry seq 1.
        log1[4..8].copy_from_slice(&1u32.to_le_bytes());
        log1[8..12].copy_from_slice(&1u32.to_le_bytes());
        let csum = crate::header::xor32_checksum(&log1[..508]);
        log1[508..512].copy_from_slice(&csum.to_le_bytes());
        let r = parse_hive_with_logs(&hive, Some(&log1), None).expect("ok");
        assert!(!r.recovered_from_logs);
        let rec = r
            .records
            .iter()
            .find(|x| x.value_name == "Patched")
            .expect("value");
        assert_eq!(rec.data_sha256, sha256_hex(&before.to_le_bytes()));
    }

    #[test]
    fn bit_flip_and_truncation_never_panic() {
        let base = hive_with_lf();
        for cut in [0usize, 4, 512, 4096, base.len() / 3, base.len()] {
            let slice = &base[..cut.min(base.len())];
            let _ = parse_hive(slice);
            let _ = parse_hive_with_logs(slice, Some(slice), Some(slice));
        }
        // Deterministic bit flips across the buffer.
        for bit in 0..64 {
            let mut buf = base.clone();
            let idx = (bit * 97) % buf.len();
            buf[idx] ^= 1u8 << (bit % 8);
            let _ = parse_hive(&buf);
            let _ = parse_hive_with_logs(&buf, Some(&buf[..512.min(buf.len())]), None);
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]

        #[test]
        fn random_buffers_do_not_panic(
            blob in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8192)
        ) {
            let _ = parse_hive(&blob);
            let mid = blob.len() / 2;
            let (a, b) = blob.split_at(mid);
            let _ = parse_hive_with_logs(&blob, Some(a), Some(b));
        }

        #[test]
        fn bit_flipped_synthetic_hive_does_not_panic(
            flips in proptest::collection::vec(0usize..4096, 0..32)
        ) {
            let mut buf = hive_with_lf();
            for (i, off) in flips.into_iter().enumerate() {
                if buf.is_empty() {
                    break;
                }
                let idx = off % buf.len();
                buf[idx] ^= 1u8 << (i % 8);
            }
            let _ = parse_hive(&buf);
            let log = buf.get(..512.min(buf.len())).unwrap_or(&[]);
            let _ = parse_hive_with_logs(&buf, Some(log), None);
        }
    }
}

