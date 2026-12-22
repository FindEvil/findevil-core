# MpEngineDb is its own index; path tags and hashes use different OCSF classes

**MpEngineDb** (`mpenginedb.db` from an offline collection) is one searchable family and one Elasticsearch index, `mpenginedb`, separate from Defender MPLog (`defender`). MPLog is a text detection log. MpEngineDb is an encrypted SQLite database of engine observations. Folding them into one index would mix two collection shapes and two schemas. ADR-0009 already says the Sigma category is the canonical index, so the Log source id is `mpenginedb`.

Three OCSF classes cover the eight v1 tables:

- **Detection Finding (2004)** for path tags, ASR state, queue scoring, ASR blocks, ransomware, and similar observation or block records. Severity and `is_alert` follow the mapping in `OCSF_SCHEMA.md` (for example audit-mode ASR blocks are not alerts).
- **File System Activity (1001)** for file-hash and LowFi rows. FileHashes has no path column; hashes and MFT/USN pivots are the record.
- **Process Activity (1007)** for monitored processes, rollback tracking, and executable first-start times from BackupProcessInfo. Rows are tied to what Defender stored about a process or binary, not inferred parentage.

Changing either class later would rewrite the `mpenginedb` index. MD5 and SHA-1 are stored in each other's columns; the parser swaps them back in the FileHashes extractor only, and `OCSF_SCHEMA.md` says so.

**Considered options:** index MpEngineDb under `defender`; map every row to Detection Finding 2004; map file hashes to Process Activity 1007.
