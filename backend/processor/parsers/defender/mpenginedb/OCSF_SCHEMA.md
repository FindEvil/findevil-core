# MpEngineDb OCSF schema

Microsoft Defender's engine database (`mpenginedb.db`, plus a `-wal` or `~wal` sibling) is an encrypted SQLite file from an offline collection. This parser maps all eight v1 tables. Schema version: **OCSF 1.7.0**.

- [Detection Finding (2004)](https://schema.ocsf.io/1.7.0/classes/detection_finding)
- [File System Activity (1001)](https://schema.ocsf.io/1.7.0/classes/file_activity)
- [Process Activity (1007)](https://schema.ocsf.io/1.7.0/classes/process_activity)
- [ADR-0018](../../../../../docs/adr/0018-mpenginedb-family-and-ocsf-classes.md)

## Classes

| record_kind | Source | class_uid | activity_id | type_uid |
| --- | --- | --- | --- | --- |
| `path_tag` | AttributePersistContext path rows | 2004 | 99 Other | 200499 |
| `asr_rule_state` | `AsrRuleStateChangeFor:` prefix | 2004 | 99 Other | 200499 |
| `attack_score` | RollingQueuesValues (Tech/Tact/Inherited*, gTechniques/gTactics) | 2004 | 99 Other | 200499 |
| `recent_threat` | `RecentThreatsOnMachine` queue | 2004 | 99 Other | 200499 |
| `dropped_executable` | `RQ_RecentExecDropped%` queue | 2004 | 99 Other | 200499 |
| `queue_entry` | other RollingQueuesValues rows | 2004 | 99 Other | 200499 |
| `file_hashed` | FileHashes | 1001 | 99 Other | 100199 |
| `lowfi_cloud_lookup` | FileLowFiAsync | 1001 | 99 Other | 100199 |
| `rollback_tracked` | BackupProcessInfo (InstanceTime) | 1007 | 99 Other | 100799 |
| `process_first_start` | BackupProcessInfo (FirstStartTime, executables) | 1007 | 1 Launch | 100701 |
| `asr_block` | ProcessBlockHistory | 2004 | 1 Create | 200401 |
| `process_monitored` | BmProcessInfo | 1007 | 1 Launch | 100701 |
| `ransomware_detected` | RansomwareDetections (DetectionTime) | 2004 | 1 Create | 200401 |
| `ransomware_remediated` | RansomwareDetections (RemediationCompleteTime) | 2004 | 99 Other | 200499 |

`asr_block` sets `is_alert` false and severity Medium when `IsAudit` is true; otherwise alert and severity High. `ransomware_detected` is an alert at severity High.

## Times

Main times are FILETIME → Unix milliseconds UTC (`time`). Source FILETIME integers are kept in `unmapped.*_raw` beside converted values. Secondary expiry times use `unmapped.expire_time` / `*_raw` where applicable. FILETIME 0, negative, or outside 1980–2107 are unusable; text is never reinterpreted as a timestamp.

## WAL provenance

When the WAL contributed committed frames, each emitted row is labeled `unmapped.provenance`:

| Value | Meaning |
| --- | --- |
| `db` | Row unchanged from the base database image |
| `wal-only` | Row present only after WAL replay |
| `wal-modified` | Row changed by WAL vs the base image |
| `unknown` | WAL contributed frames but the table has no usable `rowid` for comparison |

When no WAL frames were applied, every row is `db`.

## FileHashes MD5 / SHA-1 swap

The column named `SHA1` holds MD5 and the column named `MD5` holds SHA-1. The extractor swaps them back. Raw SQL against the database disagrees with `file.hashes[]`.

## Envelope

Every record includes `unmapped.record_kind`, `source_table`, `row_id` (when available), `provenance`, `artifact_path`, and `db_sha16`. WITHOUT ROWID tables omit `row_id` and include `unmapped.row_key` (a stable hash of the row). Document ids use `hashed_document_id(case, system, db_sha16, source_table, row_id or row_key, record_kind)`. `ransomware_remediated` sets OCSF `status_id` 4 (Resolved).

## UNVERIFIED

See the lab brief and `docs/parsers/mpenginedb.md`. The parser stores undocumented columns in `unmapped` without asserting Defender semantics.