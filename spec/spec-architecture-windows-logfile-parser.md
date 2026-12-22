---
title: Windows NTFS $LogFile Parser — Architecture and Data Contract
version: 1.0
date_created: 2026-08-19
last_updated: 2026-09-12
owner: Platform / Spec Engineer → Forensic Parser + OCSF + Elasticsearch + Frontend
tags: [architecture, data, schema, forensic, logfile, ntfs, ocsf, parsers, mft, usnjrnl, timeline]
---

# Introduction

This specification defines how FindEvil Analyzer (`file_processor`) discovers, parses, normalizes (OCSF), indexes, and surfaces **NTFS `$LogFile`** transaction records so analysts can correlate recent filesystem metadata activity with **MFT**, **USN Journal**, and **LNK** (and ShellBags) via shared MFT **`reference_number`** joins on the NTFS related-events timeline.

The artifact type / Elasticsearch index name **`logfile`** is reserved in `KNOWN_ARTIFACT_INDICES` and the frontend artifact catalog. **v1 is implemented** (parser, ES index, formatter, NTFS timeline). This document remains the normative contract for behavior and joins.

### Implementation status (v1 shipped)

| Surface | Location | Status |
|---------|----------|--------|
| Parser + YAML | `backend/processor/parsers/logfile/` | Shipped |
| ES uploader (`logfile` index) | `logfile2es.py` | Shipped |
| OCSF catalog + validation | `ocsf_catalog.yaml`, `validate_logfile_ocsf.py` | Shipped |
| Search formatter + chips | `frontend/findevilanalyzer/lib/formatters/logfile.tsx` | Shipped |
| NTFS related-events timeline | `lib/ntfs-timeline-kind.ts` (`mft,usnjrnl,shellbags,lnk,logfile`) | Shipped |
| Acquisition KPI rollup | `ARTIFACT_AREA_ALIASES` → `logfile` | Shipped |

Operator context: [docs/parse-pipeline.md](../docs/parse-pipeline.md).

Companion JSON Schema: [`spec-schema-windows-logfile-record.schema.json`](spec-schema-windows-logfile-record.schema.json).

## 1. Purpose & Scope

**Purpose:** Give forensic parser, OCSF, Elasticsearch, Celery, Frontend, Security, and QA agents an unambiguous contract for a v1 `$LogFile` parser that:

1. Plugs into the existing scan → parse → index pipeline per `instructions/adding_new_parsers.md`.
2. Decodes `$LogFile` **without requiring `$MFT` at parse time** (path enrichment is a later join).
3. Emits USN/MFT-compatible `reference_number` values (`"entry-sequence"`) when the child File Record Segment (FRS) is known.
4. Emits parent directory FRS fields for `$I30` index operations so directory-centric pivots remain possible.
5. Appears on the **NTFS related-events timeline** in the system sidebar alongside `mft`, `usnjrnl`, `shellbags`, and `lnk`.

**Audience:** Forensic parser, OCSF mapping, Elasticsearch, Celery, Frontend, Security, QA agents; human reviewers of SDD contracts.

**Assumptions:**

- Evidence trees may contain a standalone extracted `$LogFile` (or path segments containing `$LogFile`).
- OCSF version **1.7.x** (`metadata.version`) consistent with MFT / USN / ShellBags / LNK.
- Tenant scoping via `case_name` / `system_name` added by the `*2es` uploader.
- `$LogFile` is a circular buffer; v1 surfaces only transactions still present in the captured file.

### 1.1 In scope (v1)

1. **Discovery** of `$LogFile` via scanner YAML (basename / path pattern).
2. **Decode** using Python + `dfir_ntfs` `LogFile.LogFileParser` (locked for v1).
3. **Filtered emit** of analyst-useful NTFS log operations only (section 3.3).
4. **OCSF File System Activity (1001)** mapping with `activity_id` from redo operation class.
5. **Join fields:** `unmapped.reference_number`, top-level `reference_number`, parent FRS fields.
6. **Pipeline registration** with artifact type / index name **`logfile`**.
7. **Frontend (minimal):** search formatter, filterable chips, sidebar overview, NTFS timeline inclusion.
8. **`OCSF_SCHEMA.md`**, `ocsf_catalog.yaml`, sample JSON, and `validate_logfile_ocsf.py`.

### 1.2 Out of scope (v1)

- Full NTFS recovery / redo-replay / cluster carving engines.
- Emitting high-volume noise operations (bitmap bit sets, forget-transaction, mapping-pair storms, restart table dumps) as first-class search documents.
- Requiring `$MFT` or `$UsnJrnl` at parse time for path resolution.
- Declaring malice; parsers emit facts only.
- Live customer / pilot / triage identifiers in fixtures or examples (placeholders only: `contoso`, `WS-01`, `alice`, synthetic SIDs / FRNs).
- Application code authored by the Spec engineer.
- Custom from-scratch LFS decoder (deferred; may replace `dfir_ntfs` later behind the same OCSF contract).

### 1.3 Locked product decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Decoder | **Python + `dfir_ntfs` LogFileParser** | Validated on sample; fastest path to OCSF + joins. |
| MFT at parse | **Not required** | Same pattern as USN; join later via `reference_number`. |
| OCSF class | File System Activity **1001** | Matches MFT / USN / ShellBags / LNK. |
| Artifact / index | Literal **`logfile`** | Already reserved in backend + frontend stubs. |
| Document strategy | **One ES document per emitted log transaction** (filtered ops) | Timeline-friendly; avoid indexing every bitmap update. |
| Wall-clock time | Prefer `$FILE_NAME` / index MACB from redo/undo; else omit `time` / rely on LSN | `$LogFile` records are LSN-ordered; many ops lack native event time. |

## 2. Definitions

| Term | Definition |
|------|------------|
| **`$LogFile`** | NTFS metadata file (typically MFT record 2) storing the Logging File Service (LFS) transaction journal for filesystem metadata updates. |
| **LFS** | Logging File Service — structures that organize restart pages and log record pages inside `$LogFile`. |
| **RSTR** | Restart page signature / structure at the start of `$LogFile` (two copies). |
| **RCRD** | Log record page signature / structure holding packed client log records. |
| **LSN** | Log Sequence Number — monotonic identifier and locator for an LFS record. |
| **Redo / Undo** | NTFS client operation payloads describing how to apply or reverse a metadata change. |
| **FRS** | File Record Segment — an MFT record; identified by entry number (lower 48 bits) and sequence (upper 16 bits). |
| **`$I30`** | Directory index attribute (`$INDEX_ROOT` / `$INDEX_ALLOCATION`) holding child names and `$FILE_NAME` metadata. |
| **FILE_NAME MACB** | Created / modified / MFT-modified / accessed timestamps inside a `$FILE_NAME` or index entry structure. |
| **reference_number** | String `"<mftEntryNumber>-<mftSeqNumber>"` used across MFT and USN (and top-level on indexed docs) for NTFS timeline joins. |
| **parent_reference_number** | String identifying the parent directory FRS for `$I30` ops; MAY be entry-only `"<pMftEntryNumber>"` when sequence is unknown. |
| **Artifact type `logfile`** | Canonical string for scanner registration, `PARSER_MAPPING` key, Celery module paths, ES `INDEX_NAME`, and document `type` field. |
| **OCSF** | Open Cybersecurity Schema Framework. |
| **BaseParser** | Shared Elasticsearch uploader base class used by `*2es.py` modules. |
| **NTFS related-events timeline** | System sidebar panel that queries ES for hits sharing an MFT `reference_number` across NTFS-family indices. |

## 3. Requirements, Constraints & Guidelines

### 3.1 Product and pipeline

- **REQ-001**: The system MUST discover `$LogFile` evidence via scanner YAML with `scan_type: REGEX` matching path/basename forms that include `$LogFile` or `LogFile` (case-insensitive; allow `$` escaping as required by the scanner engine).
- **REQ-002**: Scanner registration keys (`PARSER_MAPPING`, `MODULE_PATHS`, `PARSER_CLASSES`), Elasticsearch `INDEX_NAME`, OCSF catalog `artifact_type`, and indexed document field `type` MUST all be the literal **`logfile`** (YAML `file_type` MAY be `LOGFILE` if scanners uppercase `file_type`; ES/`type`/catalog/`PARSER_MAPPING` MUST remain lowercase `logfile`).
- **REQ-003**: Implementation MUST live under `backend/processor/parsers/logfile/` with the layout in section 4.1.
- **REQ-004**: v1 decode MUST use `dfir_ntfs.LogFile.LogFileParser` (or an equivalent wrapper that yields the same logical NTFS log records). Missing dependency MUST fail the parse task with a clear error, not silently skip.
- **REQ-005**: Parse MUST succeed for a standalone `$LogFile` input **without** a companion `$MFT`.
- **REQ-006**: Implementers MUST follow `instructions/adding_new_parsers.md` for YAML, parser, `*2es`, OCSF docs, registration, and frontend hooks.

### 3.2 OCSF classification and activity mapping

- **REQ-010**: Each emitted record MUST use `class_uid` **1001**, `category_uid` **1**, `severity_id` **1**, and `metadata.version` matching OCSF **1.7.x** (e.g. `"1.7.0"`).
- **REQ-011**: `type_uid` MUST equal `100100 + activity_id`.
- **REQ-012**: `activity_id` MUST be derived from the redo operation (highest-priority match):

| Redo operation (dfir_ntfs name) | activity_id | OCSF meaning |
| -------------------------------- | ----------- | ------------ |
| `InitializeFileRecordSegment`, `CreateAttribute`, `AddIndexEntryRoot`, `AddIndexEntryAllocation` | 1 | Create |
| `UpdateResidentValue`, `UpdateNonresidentValue`, `UpdateFileNameRoot`, `UpdateFileNameAllocation`, `WriteEndOfIndexBuffer`, `SetNewAttributeSizes` (only if emitted) | 3 | Update |
| `DeallocateFileRecordSegment`, `DeleteAttribute`, `DeleteIndexEntryRoot`, `DeleteIndexEntryAllocation` | 4 | Delete |
| All other **emitted** ops | 99 | Other |

- **REQ-013**: `metadata.product.name` MUST be `"FindEvil LogFile Parser"`.

### 3.3 v1 operation filter (start simple)

- **REQ-020**: The producer MUST emit documents **only** for redo operations in this allow-list (unless a later revision expands it):
  - `InitializeFileRecordSegment`
  - `DeallocateFileRecordSegment`
  - `CreateAttribute`
  - `DeleteAttribute`
  - `AddIndexEntryRoot`
  - `AddIndexEntryAllocation`
  - `DeleteIndexEntryRoot`
  - `DeleteIndexEntryAllocation`
  - `UpdateFileNameRoot`
  - `UpdateFileNameAllocation`
  - `WriteEndOfIndexBuffer`
  - `UpdateResidentValue` — **only when** a recoverable file/directory name is present in redo/undo data
- **REQ-021**: The producer MUST NOT emit first-class search documents for: `SetBitsInNonresidentBitMap`, `ClearBitsInNonresidentBitMap`, `ForgetTransaction`, `UpdateMappingPairs`, `OpenAttributeTableDump`, `AttributeNamesDump`, `DirtyPageTableDump`, `TransactionTableDump`, `Noop`, `PrepareTransaction`, `CommitTransaction` (v1).
- **REQ-022**: When redo/undo blobs contain multiple `$FILE_NAME` / index names, the producer MAY emit **one document per distinct recoverable name** for that LSN/op, or one document with the primary name and additional names in `unmapped.alternate_names` (array). v1 MUST pick one strategy and document it in `OCSF_SCHEMA.md`; default is **one document per distinct clean name**, capped at **20** names per LSN/op to bound volume.

### 3.4 Join fields (NTFS timeline)

- **REQ-030**: When the child FRS entry and sequence are known, the record MUST emit:
  - `unmapped.mftEntryNumber` (integer)
  - `unmapped.mftSeqNumber` (integer)
  - `unmapped.reference_number` (string `"<entry>-<seq>"`)
- **REQ-031**: The Elasticsearch uploader MUST copy `unmapped.reference_number` to top-level `reference_number` when present (same pattern as USN / MFT uploaders).
- **REQ-032**: Cross-artifact join contract (normative string equality on `"entry-sequence"` when both sides have a full reference):
  - LogFile `reference_number` / `unmapped.reference_number` ↔ MFT `reference_number` / `unmapped.reference_number`
  - LogFile `reference_number` / `unmapped.reference_number` ↔ USN `unmapped.reference_number`
  - LogFile `reference_number` ↔ LNK `unmapped.mft_reference` (when LNK target MFT is known)
- **REQ-033**: For `$I30` / index operations, when the target directory FRS is known, the record MUST emit `unmapped.pMftEntryNumber` (integer, entry number, low 48 bits of packed FRN when applicable) and SHOULD emit `unmapped.parent_reference_number` (string). Sequence MAY be omitted when unknown.
- **REQ-034**: Missing child `reference_number` MUST NOT fail the parse; parent-only records remain valid for directory-centric analysis.
- **REQ-035**: `unmapped.lsn` MUST be present on every emitted record (integer or string decimal of the LSN).

### 3.5 Timestamps and file object

- **REQ-040**: When `$FILE_NAME` / index MACB timestamps are recoverable from redo/undo, the producer MUST set:
  - `time` = Unix milliseconds for the preferred stamp (prefer modified, else created, else accessed, else MFT-modified)
  - `file.created_time` / `file.modified_time` / `file.accessed_time` when available (Unix ms)
- **REQ-041**: When no wall-clock stamp is recoverable, the producer MUST omit `time` **or** set `time` to `0` only if validators require a numeric field — prefer omission of `@timestamp` derivation and document LSN-only ordering in `OCSF_SCHEMA.md`. Uploader MUST NOT invent a wall-clock from LSN.
- **REQ-042**: `file.name` MUST be the recovered basename when available; `file.path` MAY equal `file.name` in v1 (full path deferred to MFT join).
- **REQ-043**: `file.type_id` MUST be `2` when directory flags indicate a directory, `1` when a regular file is indicated, else `0`.
- **REQ-044**: `file.size` MUST be set from `$FILE_NAME` real size when present.

### 3.6 Unmapped LogFile fields (minimum)

- **REQ-050**: Every emitted record MUST include `unmapped` with at least:
  - `lsn`
  - `redo_operation` (string, dfir_ntfs / NTFS op name)
  - `undo_operation` (string, when available)
  - `source` literal `"logfile"`
- **REQ-051**: When applicable, `unmapped` SHOULD include: `target_attribute` (e.g. `"$I30"`), `target_vcn`, `record_offset`, `attribute_offset`, `transaction_id`, `fileAttributes`, `name_type`, parent/child FRS fields from REQ-030–033.

### 3.7 Frontend — search, sidebar, NTFS timeline

- **REQ-060**: Frontend MUST register a detail formatter for artifact `logfile` (icon + primary fields: name, redo op, LSN, reference_number / parent FRS).
- **REQ-061**: Filterable artifact chips for `logfile` MUST include at minimum: `reference_number`, `unmapped.redo_operation`, `unmapped.lsn`, `unmapped.pMftEntryNumber` (or parent reference).
- **REQ-062**: System sidebar MUST provide a minimal overview for `recordType === 'logfile'` showing name, redo/undo, LSN, `reference_number`, parent FRS, and `@timestamp` when present.
- **REQ-063**: The NTFS related-events timeline in `SystemSidebar` MUST include index **`logfile`** in the multi-index search string with `mft,usnjrnl,shellbags,lnk` (order MAY vary; `logfile` MUST be present).
- **REQ-064**: Timeline join query MUST continue to match `reference_number`, `unmapped.reference_number`, and existing LNK/ShellBags MFT reference fields; LogFile documents with a populated `reference_number` MUST appear when that reference is selected.
- **REQ-065**: `timelineIndexKind` (or equivalent) MUST recognize `logfile` as a distinct kind for display styling (MUST NOT silently map LogFile hits as USN).

### 3.8 Security and data hygiene

- **SEC-001**: Parser and uploader MUST treat evidence paths as untrusted; no shell interpolation of paths; open files with safe path joins under the evidence root.
- **SEC-002**: Fixtures, samples, specs, and commit messages MUST NOT contain live customer hostnames, usernames, SIDs, or case names — use placeholders (`contoso`, `WS-01`, `alice`, synthetic FRNs).
- **CON-001**: Do not vendor multi-hundred-megabyte parse dumps or local `tmp_logfile_parse/` scratch trees into git.
- **GUD-001**: Prefer streaming / iterative parse over loading entire decoded histories into memory when practical.
- **GUD-002**: Partial decode errors on individual LSNs SHOULD be logged and skipped; fatal I/O errors fail the task.
- **PAT-001**: Follow USN layout: `logfile.py` (OCSF JSONL) + `logfile2es.py` (BaseParser) + `OCSF_SCHEMA.md` + `ocsf_catalog.yaml` + `validate_logfile_ocsf.py` + `samples/sample_logfile_ocsf.json`.

## 4. Interfaces & Data Contracts

### 4.1 Parser package layout

```
backend/processor/parsers/logfile/
├── logfile.yaml
├── logfile.py              # CLI: --ocsf → JSONL
├── logfile2es.py           # BaseParser, INDEX_NAME = "logfile"
├── OCSF_SCHEMA.md
├── ocsf_catalog.yaml
├── validate_logfile_ocsf.py
├── samples/
│   └── sample_logfile_ocsf.json
└── __init__.py
```

### 4.2 Scanner YAML (illustrative)

```yaml
name: NTFS LogFile
description: NTFS $LogFile transaction journal
scan_type: REGEX
pattern: \$LogFile$|[/\\]LogFile$
file_type: LOGFILE
parser: logfile2es
parser_params: '{input_file} {output_file}'
artifact_type: logfile
icon: File
color: text-cyan-500
```

(Exact regex MUST be validated against the scanner engine’s escaping rules.)

### 4.3 OCSF + ES envelope

Normative JSON Schema: [`spec-schema-windows-logfile-record.schema.json`](spec-schema-windows-logfile-record.schema.json).

Illustrative document (placeholders only):

```json
{
  "class_uid": 1001,
  "type_uid": 100104,
  "activity_id": 4,
  "category_uid": 1,
  "severity_id": 1,
  "time": 1673996325097,
  "file": {
    "name": "example.exe",
    "path": "example.exe",
    "type_id": 1,
    "size": 52446219,
    "created_time": 1673996325097,
    "modified_time": 1673996325097,
    "accessed_time": 1673996325097
  },
  "device": {
    "name": "unknown",
    "type_id": 0
  },
  "unmapped": {
    "lsn": 102309322447,
    "redo_operation": "DeleteIndexEntryAllocation",
    "undo_operation": "AddIndexEntryAllocation",
    "target_attribute": "$I30",
    "mftEntryNumber": 114608,
    "mftSeqNumber": 26,
    "reference_number": "114608-26",
    "pMftEntryNumber": 97684,
    "parent_reference_number": "97684",
    "source": "logfile"
  },
  "metadata": {
    "version": "1.7.0",
    "product": {
      "name": "FindEvil LogFile Parser",
      "version": "1.0"
    },
    "profiles": ["host"]
  },
  "type": "logfile",
  "case_name": "demo_case",
  "system_name": "WS-01",
  "reference_number": "114608-26",
  "@timestamp": "2023-01-17T22:58:45.097Z"
}
```

### 4.4 NTFS correlation

```mermaid
flowchart LR
  LogFile["logfile index"] -->|"reference_number"| MFT["mft index"]
  LogFile -->|"reference_number"| USN["usnjrnl index"]
  LogFile -->|"parent_reference / pMftEntry"| MFT
  LNK["lnk unmapped.mft_reference"] --> MFT
  Sidebar["SystemSidebar NTFS timeline"] -->|"mft,usnjrnl,shellbags,lnk,logfile"| ES["Elasticsearch"]
```

### 4.5 Registration surfaces (implementer checklist)

| Surface | Requirement |
|---------|-------------|
| `parsers/__init__.py` `PARSER_MAPPING` | `'logfile': LogFileParser` (class name MAY vary; key MUST be `logfile`) |
| Celery / `tasks.py` `MODULE_PATHS` / `PARSER_CLASSES` | Module path to `logfile2es` |
| ES index | `logfile` |
| Frontend `artifacts.tsx` | Already stubbed; keep name LOGFILE / cyan |
| `SystemSidebar` timeline indices | MUST include `logfile` |
| Investigation name-hunt indices | SHOULD add `logfile` when file-pivot is next updated (not blocking v1 timeline) |

### 4.6 Dependency

- **PLT-001**: Runtime MUST provide `dfir_ntfs` (document in `requirements.txt` / worker image). Version pin is an implementer choice; API used is `LogFile.LogFileParser` + `parse_ntfs_records()` + `ResolveNTFSOperation`.

## 5. Acceptance Criteria

- **AC-001**: Given a standalone synthetic `$LogFile` fixture, When `logfile.py --ocsf` runs, Then JSONL lines validate against `spec-schema-windows-logfile-record.schema.json` (core OCSF + `unmapped.lsn` + `unmapped.redo_operation`) and `validate_logfile_ocsf.py --no-api` exits 0.
- **AC-002**: Given an allow-listed delete index op with recoverable name and parent FRS, When parsed, Then the document has `activity_id` 4, `file.name` set, `unmapped.pMftEntryNumber` set, and `type` / index `logfile`.
- **AC-003**: Given a record with known child entry+seq, When uploaded via `logfile2es`, Then both `unmapped.reference_number` and top-level `reference_number` equal `"<entry>-<seq>"`.
- **AC-004**: Given noise-only ops (e.g. `ForgetTransaction`), When parsed, Then no ES documents are produced for those ops.
- **AC-005**: Given the NTFS related-events timeline for a `reference_number` that exists in MFT/USN and LogFile, When the sidebar loads related events, Then at least one hit from index `logfile` is eligible in the query (index list includes `logfile`) and displays with a LogFile-distinct kind.
- **AC-006**: Given fixtures and samples under `parsers/logfile/`, When reviewed, Then no live customer host/user/case identifiers are present.
- **AC-007**: Given parse without `$MFT`, When `$LogFile` alone is provided, Then the task completes successfully for a valid journal file.

## 6. Test Automation Strategy

- **Test Levels**: Unit (OCSF mapping / activity_id / reference_number formatting); Integration (parser CLI → JSONL → schema validate); Frontend unit (formatter / timeline kind / filterable fields) when UI lands.
- **Frameworks**: pytest / Django tests for backend; Vitest for frontend (match repo norms).
- **Test Data Management**: Tiny synthetic `$LogFile` fragment or recorded minimal fixture under `parsers/logfile/` **or** validate via static `samples/sample_logfile_ocsf.json` without multi-megabyte journals in git. Never commit `tmp_logfile_parse/` scratch output.
- **CI/CD Integration**: `validate_logfile_ocsf.py --no-api` and/or pytest hooked via existing verify / parser test patterns.
- **Coverage Requirements**: Activity mapping table, reference_number formatting, allow-list filter, parent FRS low-48 normalization.
- **Performance Testing**: Not required for v1 beyond “64 MiB journal completes in worker timeout”; document if streaming is needed later.

## 7. Rationale & Context

`$LogFile` records low-level NTFS metadata transactions (including `$I30` directory index updates). It often retains recent activity after `$UsnJrnl` clearing or MFT reuse and supplies independent timestamps inside `$FILE_NAME` payloads useful against timestomping. FindEvil already correlates MFT, USN, and LNK on `reference_number` / `mft_reference`; LogFile must emit the same join keys to appear on the NTFS timeline. Filtering noise ops keeps the index analyst-usable. Deferring MFT-at-parse matches the USN pattern and unblocks standalone `$LogFile` evidence drops.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Elasticsearch — index `logfile`, bulk ingest via BaseParser.

### Third-Party Services

- None required for parse (schema.ocsf.io optional for live validation).

### Infrastructure Dependencies

- **INF-001**: Celery worker image with parser dependencies including `dfir_ntfs`.
- **INF-002**: Evidence storage paths already used by scan/parse pipeline.

### Data Dependencies

- **DAT-001**: Input `$LogFile` bytes (standalone file or path ending in `$LogFile` / `LogFile`).
- **DAT-002**: Optional later join to indexed `mft` / `usnjrnl` / `lnk` documents (not required at parse).

### Technology Platform Dependencies

- **PLT-001**: Python 3.x runtime used by backend workers.
- **PLT-002**: `dfir_ntfs` library providing `LogFile.LogFileParser`.
- **PLT-003**: OCSF 1.7.x field conventions already used by sibling parsers.

### Compliance Dependencies

- **COM-001**: No live client/triage identifiers in repo fixtures (`no-client-data-in-repo`).

## 9. Examples & Edge Cases

```text
Edge: Index delete with name in undo blob, parent packed FRN
  → activity_id=4, file.name set, pMftEntryNumber = packed & 0xFFFFFFFFFFFF

Edge: DeallocateFileRecordSegment with no recoverable name
  → Still emit if on allow-list; file.name MAY be omitted/empty; reference_number if FRS known

Edge: UpdateResidentValue without recoverable name
  → Do not emit (REQ-020)

Edge: Multiple FILE_NAME structs in one redo (long + 8.3)
  → Prefer long name; 8.3 MAY be alternate_names or separate doc per REQ-022 strategy

Edge: No FILETIME in payload
  → Emit with lsn; omit wall-clock @timestamp derivation

Edge: Truncated / corrupt page
  → Skip record; continue; do not fail entire file unless restart pages unreadable
```

## 10. Validation Criteria

1. Architecture + JSON Schema committed under `spec/` and listed in `spec/README.md`.
2. Implementer delivers package layout in section 4.1 and registration surfaces in 4.5.
3. AC-001 through AC-007 satisfied before marking feature complete.
4. `./scripts/verify.sh` passes after implementation (not required for this contracts-only change).
5. NTFS timeline query string includes `logfile`.

## 11. Related Specifications / Further Reading

- [`instructions/adding_new_parsers.md`](../instructions/adding_new_parsers.md)
- [`spec-schema-windows-logfile-record.schema.json`](spec-schema-windows-logfile-record.schema.json)
- [`spec-architecture-windows-lnk-parser.md`](spec-architecture-windows-lnk-parser.md) — MFT join / timeline patterns
- [`spec-design-ocsf-field-catalog.md`](spec-design-ocsf-field-catalog.md)
- [`backend/processor/parsers/usnjrnl/OCSF_SCHEMA.md`](../backend/processor/parsers/usnjrnl/OCSF_SCHEMA.md)
- [`backend/processor/parsers/mft/OCSF_SCHEMA.md`](../backend/processor/parsers/mft/OCSF_SCHEMA.md)
- [NTFS `$LogFile` layout (linux-ntfs / flatcap)](https://flatcap.github.io/linux-ntfs/ntfs/files/logfile.html)
- [dfir_ntfs LogFile.py](https://github.com/msuhanov/dfir_ntfs/blob/master/dfir_ntfs/LogFile.py)
- [OCSF File System Activity 1001](https://schema.ocsf.io/1.7.0/classes/file_activity)

### Implementer handoff order

1. **Forensic parser** — `logfile.yaml`, `logfile.py`, allow-list + name/FRS extraction via `dfir_ntfs`.
2. **OCSF mapping** — `OCSF_SCHEMA.md`, `ocsf_catalog.yaml`, sample, `validate_logfile_ocsf.py`.
3. **Elasticsearch / Celery** — `logfile2es.py`, registration, dependency pin.
4. **Frontend** — formatter, filterable fields, sidebar overview, timeline index + kind.
5. **Security / QA** — path safety review; AC tests; `verify.sh`.
