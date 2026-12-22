# MpEngineDb

Offline collections (for example a KAPE `WindowsDefender` target) can include Microsoft Defender's engine database `mpenginedb.db` and a WAL named `mpenginedb.db-wal` or `mpenginedb.db~wal`. Pages are RC4-encrypted. Find Evil Core routes the database by file name (and by the SQLite header when the file is already plaintext), decrypts it with `known_keys.json`, applies WAL replay when a sibling WAL is present, and indexes eight v1 tables into the `mpenginedb` family with per-row WAL provenance (`db`, `wal-only`, `wal-modified`, `unknown`).

| Table | record_kind (examples) | OCSF |
| --- | --- | --- |
| AttributePersistContext | `path_tag`, `asr_rule_state` | Detection Finding 2004 |
| RollingQueuesValues | `attack_score`, `recent_threat`, `queue_entry`, … | Detection Finding 2004 |
| FileHashes | `file_hashed` | File System Activity 1001 |
| BackupProcessInfo | `rollback_tracked`, `process_first_start` | Process Activity 1007 |
| FileLowFiAsync | `lowfi_cloud_lookup` | File System Activity 1001 |
| ProcessBlockHistory | `asr_block` | Detection Finding 2004 |
| BmProcessInfo | `process_monitored` | Process Activity 1007 |
| RansomwareDetections | `ransomware_detected`, `ransomware_remediated` | Detection Finding 2004 |

Search-row polish beyond the summary line and derived-key fallback remain later tickets under #335.

## Layout

| Path | Role |
| --- | --- |
| `mpenginedb.yaml` | Scanner: `(?i)^mpenginedb\.db$` → `mpenginedb2es` |
| `container.py` | Decrypt and WAL replay (ticket 1) |
| `known_keys.json` | RC4 keys with provenance and MIT notice. The key is not inlined in code |
| `reader.py` | Read-only SQLite image, authorizer, caps |
| `mpenginedb.py` | OCSF records for all eight tables |
| `provenance.py` | WAL vs base image row comparison |
| `mpenginedb2es.py` | Elasticsearch uploader, index `mpenginedb` |
| `OCSF_SCHEMA.md` | Field mapping, MD5/SHA-1 swap, UNVERIFIED list |
| `synthetic.py` | Test-only generator. Not used by the parser |

Class and index choice: [ADR-0018](../adr/0018-mpenginedb-family-and-ocsf-classes.md). Container details: [mpenginedb-container.md](mpenginedb-container.md).

## Evidence

Reads are strictly read-only. SHA-256 of the database and WAL is taken before and after. Nothing is written into the evidence directory. Symlinks, UNC paths, and device prefixes are refused before a read. No public real-world sample is committed; tests build a synthetic database with placeholder rows (`contoso`, `WS-01`, `alice`).

## UNVERIFIED

Copied forward from the lab brief. The parser does not treat these as facts:

- Engine / Windows version matrix beyond the published key's build id.
- Column meanings that are stored raw.
- `MpSqliteCodecDisable` (plaintext is detected by the SQLite magic only).
- What an empty or wiped database proves.
- Per-table retention.
- ASR rule names (GUIDs are kept as collected).

No additional third-party source was ported for this ticket. The key file notice is in `known_keys.json` and `THIRD_PARTY_NOTICES.md`.
