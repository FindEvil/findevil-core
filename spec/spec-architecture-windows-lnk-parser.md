---
title: Windows LNK (Shell Link) Parser — Architecture and Data Contract
version: 1.0
date_created: 2026-08-03
last_updated: 2026-08-03
owner: Platform / Spec Engineer → Forensic Parser + OCSF + Elasticsearch
tags: [architecture, data, schema, forensic, lnk, shell-link, shellitems, ocsf, parsers, mft]
---

# Introduction

This specification defines how FindEvil Analyzer (`file_processor`) discovers, parses, normalizes (OCSF), and indexes **Windows Shell Link (`.lnk`) files** so analysts can correlate shortcut targets with **MFT**, **USN Journal**, **Prefetch**, **ShellBags**, and future **Jump List** records via shared MFT reference fields.

LNK files embed **Shell Item IDLists** — the same binary family already parsed for ShellBags via `backend/processor/parsers/shellitems/ShellItems.py`. Downstream investigation tooling already expects an artifact index named **`lnk`**. A stub README exists at `backend/processor/parsers/shellitems/lnk_files/README.md`; this document is the normative contract for implementation.

**This specification is contracts only.** It MUST NOT be satisfied by editing application code in the Spec engineer phase. Implementers follow the handoff order in section 11.

## 1. Purpose & Scope

**Purpose:** Give forensic parser, OCSF, Elasticsearch, Celery, Frontend, Security, and QA agents an unambiguous contract for a v1 Windows LNK parser that:

1. Plugs into the existing scan → parse → index pipeline per `instructions/adding_new_parsers.md`.
2. Reuses the shared shell-item framework under `backend/processor/parsers/shellitems/`.
3. Emits ShellBags-compatible `unmapped.mft_reference` values (`"entry-sequence"`) for cross-artifact joins.
4. Produces one searchable Elasticsearch document per LNK file.

**Audience:** Forensic parser, OCSF mapping, Elasticsearch, Celery, Frontend, Security, QA agents; human reviewers of SDD contracts.

**Assumptions:**

- Evidence trees preserve Windows path segments under case/system media roots (as with existing scanners).
- OCSF version **1.7.x** (`metadata.version`) consistent with existing parsers (ShellBags, MFT, USN).
- Tenant scoping via `case_name` / `system_name` added by the `*2es` uploader.
- Investigation lead file-pivot already includes `"lnk"` in name-hunt indices; registration MUST use that literal.

### 1.1 In scope (v1)

1. **ShellLinkHeader** and **LinkFlags** — parse and surface decoded boolean flags plus raw flag dword.
2. **LinkInfo** — local base path, volume ID (drive type, serial, label), common network relative link / UNC when present.
3. **IDList (Shell Item list)** — parse via shared `ShellItems.py`; reconstruct path; surface shell item types; extract MFT entry/sequence from extension blocks when present.
4. **StringData** — name, relative path, working directory, command-line arguments, icon location, description when present per LinkFlags.
5. **ExtraData** — **TrackerDataBlock** (machine ID, Droid volume/file IDs) required when the block is present; **PropertyStoreDataBlock** when reliably extractable; other ExtraData blocks deferred (see section 1.2).
6. **Network / remote shortcuts** — UNC / network share fields when LinkInfo indicates network volume.
7. **Source LNK identity** — absolute or evidence-relative path of the `.lnk` file; best-effort **source** MFT reference distinct from **target** MFT fields.
8. **OCSF mapping**, `OCSF_SCHEMA.md`, `ocsf_catalog.yaml`, sample JSON, and `validate_lnk_ocsf.py`-style validation approach.
9. **Pipeline registration** surface with artifact type / index name **`lnk`**.
10. **Frontend contract** — fields the UI formatter MUST prioritize (implementation deferred).

### 1.2 Out of scope (v1)

- Jump Lists, Recent Documents, Thumbcache, Recycle Bin, Control Panel, MTP (separate stubs under `shellitems/`).
- LNK payloads in **alternate data streams** or non-`.lnk` containers.
- Parsing LNK blobs embedded inside Jump List Custom/Automatic destinations (Jump List parser owns that).
- Declaring malice; parsers emit facts only.
- Live customer / pilot / triage identifiers in fixtures or examples (placeholders only: `contoso`, `WS-01`, `alice`, synthetic SIDs).
- Application code authored by the Spec engineer.

### 1.3 Locked product decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Multi-record strategy | **One Elasticsearch document per LNK file** | Flat, queryable primary target `mft_reference`; nested `shell_item_segments` for per-segment MFT refs without ShellBags-scale document explosion. |
| OCSF class / activity | File System Activity **1001**, activity_id **14** (Open), type_uid **100114** | Consistent with ShellBags: shortcut implies Explorer-mediated open/access of the target. |
| Source MFT reference | **Best-effort** from triage/FileVault naming; omit when unknown | Never fail parse solely because source MFT is missing. |
| v1 discovery | Standalone files matching `*.lnk` REGEX only | Avoid coupling to Jump Lists / ADS in v1. |

## 2. Definitions

| Term | Definition |
|------|------------|
| **LNK / Shell Link** | Windows shortcut file conforming to Microsoft MS-SHLLINK (Shell Link Binary File Format). |
| **MS-SHLLINK** | Microsoft Open Specification for the Shell Link binary format. |
| **IDList / LinkTargetIDList** | Sequence of Windows Shell Items describing the link target path. |
| **Shell Item** | Binary structure describing a path segment (volume, directory, file, GUID, etc.), parsed by `ShellItems.py`. |
| **Extension block** | Optional shell-item trailer that may contain DOS dates and an NTFS **file reference** (MFT entry + sequence). |
| **MFT entry** | Lower 48 bits of the NTFS file reference number. |
| **MFT sequence** | Upper 16 bits of the NTFS file reference number. |
| **mft_reference** | String `"<entry>-<sequence>"` (e.g. `"12345-2"`), ShellBags field name under `unmapped`. |
| **reference_number** | MFT and USN Journal field name for the same `"entry-sequence"` string under `unmapped` (and often top-level on MFT). |
| **Primary target MFT** | MFT identity of the leaf (or best available) target used for cross-artifact pivots; stored as top-level `unmapped.mft_*`. |
| **Source LNK** | The `.lnk` file itself (not its target). |
| **source_mft_reference** | Best-effort MFT reference of the source LNK file, distinct from target `mft_reference`. |
| **TrackerDataBlock** | ExtraData block with machine ID and Droid volume/file object IDs used for distributed link tracking. |
| **FileVault mft_ref token** | Evidence filename pattern `...__{entry}-{seq}__{random}_...` used by FileVault / `fe-mft` naming. |
| **Artifact type `lnk`** | Canonical string for scanner registration, `PARSER_MAPPING` key, Celery module paths, ES `INDEX_NAME`, and document `type` field. |
| **OCSF** | Open Cybersecurity Schema Framework. |
| **BaseParser** | Shared Elasticsearch uploader base class used by `*2es.py` modules. |

## 3. Requirements, Constraints & Guidelines

### 3.1 Product and pipeline

- **REQ-001**: The system MUST discover standalone Windows Shell Link files via scanner YAML with `scan_type: REGEX` and a pattern that matches `.lnk` basenames (case-insensitive), consistent with other scanners.
- **REQ-002**: Scanner `file_type`, parser registration keys (`PARSER_MAPPING`, `MODULE_PATHS`, `PARSER_CLASSES`), Elasticsearch `INDEX_NAME`, OCSF catalog `artifact_type`, and indexed document field `type` MUST all be the literal **`lnk`** (YAML `file_type` MAY be `LNK` if existing scanners uppercase `file_type`; the ES/`type`/catalog/`PARSER_MAPPING` key MUST remain lowercase `lnk` to match investigation tooling).
- **REQ-003**: Implementation MUST live under `backend/processor/parsers/shellitems/lnk_files/` with the layout in section 4.1.
- **REQ-004**: The IDList MUST be parsed using the shared shell-item framework in `backend/processor/parsers/shellitems/ShellItems.py` (not a forked duplicate of shell-item decoding).
- **REQ-005**: The parser MUST emit **exactly one** normalized record (one ES document) per successfully opened LNK input file. Partial records for recoverable sections are allowed; task failure is reserved for I/O / fatal structural errors per GUD-002.
- **REQ-006**: Implementers MUST follow `instructions/adding_new_parsers.md` for YAML, parser, `*2es`, OCSF docs, registration, and frontend hooks.

### 3.2 MFT linking and cross-artifact joins

- **REQ-010**: When an NTFS file reference is available from a shell-item extension block for the **primary target**, the record MUST emit:
  - `unmapped.mft_entry` (integer, lower 48 bits)
  - `unmapped.mft_sequence` (integer, upper 16 bits)
  - `unmapped.mft_reference` (string `"<entry>-<sequence>"`)
- **REQ-011**: Field names and placement for primary target MFT MUST match ShellBags (`unmapped.mft_entry`, `unmapped.mft_sequence`, `unmapped.mft_reference`).
- **REQ-012**: The record MUST include `unmapped.shell_item_segments` (array). Each segment that has an extension-block MFT reference MUST include that segment’s `mft_entry`, `mft_sequence`, and `mft_reference`. Segments without MFT data MUST omit those three keys.
- **REQ-013**: Primary target MFT selection MUST be: leaf shell-item segment with MFT data if present; else nearest ancestor segment with MFT data; else omit primary `mft_*` keys.
- **REQ-014**: Cross-artifact join contract (normative string equality on `"entry-sequence"`):
  - LNK `unmapped.mft_reference` ↔ ShellBags `unmapped.mft_reference`
  - LNK `unmapped.mft_reference` ↔ MFT `unmapped.reference_number` (and top-level `reference_number` when present)
  - LNK `unmapped.mft_reference` ↔ USN `unmapped.reference_number`
- **REQ-015**: When FileVault / triage naming encodes `__{entry}-{seq}__` in the source filename, the parser SHOULD populate `unmapped.source_mft_entry`, `unmapped.source_mft_sequence`, and `unmapped.source_mft_reference`. When not recoverable, those keys MUST be omitted. Missing source MFT MUST NOT fail the parse.
- **REQ-016**: `unmapped.source_path` MUST identify the source LNK path (evidence path or reconstructed Windows path). Target path remains in OCSF `file.path`.

### 3.3 Binary coverage (MS-SHLLINK)

- **REQ-020**: The parser MUST parse ShellLinkHeader fields required for timestamps, LinkFlags, FileAttributes, and icon/hotkey/show-command when present.
- **REQ-021**: When `HasLinkTargetIDList` is set, the parser MUST parse the IDList; when unset or empty, the record MUST still be emitted if header/LinkInfo/StringData allow a useful target path.
- **REQ-022**: When `HasLinkInfo` is set, the parser MUST parse VolumeID and LocalBasePath and/or CommonNetworkRelativeLink / UNC fields as applicable.
- **REQ-023**: StringData fields indicated by LinkFlags (NAME_STRING, RELATIVE_PATH, WORKING_DIR, COMMAND_LINE_ARGUMENTS, ICON_LOCATION) MUST be extracted when present.
- **REQ-024**: When a TrackerDataBlock is present in ExtraData, the parser MUST emit machine ID and Droid volume/file identifiers under `unmapped` (see section 4.3).
- **REQ-025**: PropertyStoreDataBlock MAY be parsed in v1 when extraction is reliable; if skipped, the ExtraData block MUST be counted or noted without failing the record.
- **REQ-026**: ExtraData blocks other than Tracker (and optional PropertyStore) are **deferred**: EnvironmentVariableDataBlock, ConsoleDataBlock, SpecialFolderDataBlock, KnownFolderDataBlock, VistaAndAboveIDListDataBlock, IconEnvironmentDataBlock, ShimDataBlock, etc. Implementers MAY store a raw `unmapped.extra_data_block_signatures` list of known signatures encountered.

### 3.4 OCSF, catalog, and Elasticsearch envelope

- **REQ-030**: Each record MUST use OCSF classification:
  - `class_uid`: `1001`
  - `activity_id`: `14`
  - `type_uid`: `100114`
  - `category_uid`: `1`
  - `severity_id`: `1`
- **REQ-031**: Implementers MUST author `OCSF_SCHEMA.md` and `ocsf_catalog.yaml` co-located with the parser; catalog MUST validate against `spec/spec-schema-ocsf-field-catalog.schema.json` and include `mft_reference` under `unmapped`.
- **REQ-032**: Sample fixture `samples/sample_lnk_ocsf.json` MUST use synthetic placeholders only (`contoso`, `WS-01`, `alice`, fake SIDs / MFT refs).
- **REQ-033**: A `validate_lnk_ocsf.py` script MUST exist (mirroring Prefetch/UAL): support at least `--no-api` (pydantic-ocsf or equivalent) and optional live/API validation.
- **REQ-034**: Case metadata added by `lnk2es.py` (not core OCSF) MUST include `@timestamp`, `type` (`"lnk"`), `case_name`, `system_name`.
- **REQ-035**: `@timestamp` / `time` derivation MUST follow section 4.5 precedence.
- **REQ-036**: When MFT fields are absent, keys MUST be **omitted** (not set to `null`) so Elasticsearch mappings for `long`/`keyword` are not polluted.

### 3.5 Security and data hygiene

- **SEC-001**: Parser path handling MUST stay within evidence / assigned input file boundaries; no path traversal to unrelated host paths.
- **SEC-002**: Fixtures, samples, specs, and tests MUST NOT contain live client/triage hostnames, domains, usernames, SIDs, or case names.
- **SEC-003**: No secrets (API keys, credentials) in fixtures or parser defaults.

### 3.6 Constraints, guidelines, patterns

- **CON-001**: Spec engineer deliverables are limited to `spec/` contracts; no application code in this phase.
- **CON-002**: v1 MUST NOT require ADS or Jump List container parsing.
- **GUD-001**: Timestamps MUST be timezone-aware; OCSF `time` and file MAC times use Unix milliseconds; `@timestamp` is ISO-8601 UTC from the uploader.
- **GUD-002**: Malformed or partial LNKs SHOULD yield a best-effort record with `unmapped.parse_warnings` (string array) rather than hard-failing the Celery task, unless the file cannot be opened or is not a Shell Link at all (wrong header signature).
- **GUD-003**: Prefer Unicode (UTF-16LE) string fields when LinkFlags indicate Unicode; fall back per MS-SHLLINK rules.
- **PAT-001**: Treat ShellBags (`shellbags/OCSF_SCHEMA.md`, `shellbags2es.py`, sample JSON) as the primary pattern for `unmapped` MFT fields and ES uploader shape.
- **PAT-002**: Treat Prefetch as the secondary pattern for file-level artifact → OCSF → `*2es` → `validate_*_ocsf.py`.
- **PAT-003**: Normative record shape for fixtures and validators is `spec/spec-schema-windows-lnk-record.schema.json`.

## 4. Interfaces & Data Contracts

### 4.1 Implementer directory layout

```text
backend/processor/parsers/shellitems/lnk_files/
├── README.md                 # Update stub to Implemented / usage
├── lnk.yaml                  # Scanner configuration
├── lnk.py                    # Binary parser + OCSF record builder
├── lnk2es.py                 # BaseParser Elasticsearch uploader
├── OCSF_SCHEMA.md            # Narrative OCSF mapping
├── ocsf_catalog.yaml         # Machine-readable catalog (artifact_type: lnk)
├── validate_lnk_ocsf.py      # OCSF validation helper
└── samples/
    └── sample_lnk_ocsf.json  # Synthetic golden sample
```

Shared dependency (not copied):

```text
backend/processor/parsers/shellitems/ShellItems.py
```

### 4.2 Scanner YAML (normative shape)

```yaml
name: LNK Parser
description: Parse Windows Shell Link (.lnk) shortcut files including shell item IDLists and MFT references
scan_type: REGEX
pattern: (?i)\.lnk$
file_type: LNK
parser: lnk2es
parser_params: '{input_file} {output_file}'
```

Registration (implementer checklist):

| Surface | Value |
|---------|--------|
| `PARSER_MAPPING` key | `lnk` |
| `MODULE_PATHS` | `processor.parsers.shellitems.lnk_files.lnk2es` |
| `PARSER_CLASSES` | class name of BaseParser subclass (e.g. `LnkParser`) |
| `INDEX_NAME` | `lnk` |
| Document `type` | `lnk` |
| Catalog `artifact_type` | `lnk` |

### 4.3 OCSF record contract

Normative JSON Schema: [`spec-schema-windows-lnk-record.schema.json`](spec-schema-windows-lnk-record.schema.json).

#### Classification

| Field | Value | Meaning |
|-------|-------|---------|
| `class_uid` | 1001 | File System Activity |
| `activity_id` | 14 | Open |
| `type_uid` | 100114 | `class_uid * 100 + activity_id` |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

#### `file` (target)

| Field | Description |
|-------|-------------|
| `file.name` | Target basename |
| `file.path` | Reconstructed target path (drive letter or UNC); prefer `/` or `\` consistently with ShellBags (document choice in `OCSF_SCHEMA.md`; ShellBags sample uses `/`) |
| `file.type_id` | OCSF file type: 1 file, 2 directory, 3 volume, 0 other/unknown — map from leaf shell type like ShellBags |
| `file.size` | Target size in bytes from ShellLinkHeader.FileSize (not the `.lnk` size); required on every valid header parse (may be `0`) |
| `file.created_time` | From LNK header creation time when valid |
| `file.modified_time` | From LNK header write time when valid |
| `file.accessed_time` | From LNK header access time when valid |
| `file.ext` | Extension when `type_id=1` |

#### `device` / `actor`

| Field | Rule |
|-------|------|
| `device.name` | `"unknown"` unless a reliable hostname is available (Tracker machine ID is **not** copied into `device.name`; keep under `unmapped`) |
| `device.type_id` | `0` |
| `actor.user.name` | Best-effort username from target or source path (`C:\Users\<user>\...`); omit `actor` if unknown |

#### `unmapped` — link metadata

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `link_flags_raw` | integer | yes | Raw LinkFlags dword |
| `link_flags` | object | yes | Decoded booleans (at minimum: has_id_list, has_link_info, has_name, has_relative_path, has_working_dir, has_arguments, has_icon_location, is_unicode, has_exp_string, run_as_user, has_exp_icon) |
| `file_attributes_raw` | integer | no | Header FileAttributes |
| `show_command` | integer/string | no | ShowWindow value / label |
| `hotkey` | integer/string | no | Hotkey value |
| `icon_index` | integer | no | Icon index |
| `arguments` | string | no | Command-line arguments |
| `working_directory` | string | no | Working directory |
| `relative_path` | string | no | Relative path string |
| `description` | string | no | NAME_STRING / description |
| `icon_location` | string | no | Icon location |
| `local_base_path` | string | no | From LinkInfo |
| `volume_serial` | string | no | Hex or decimal serial as string |
| `volume_label` | string | no | Volume label |
| `drive_type` | integer/string | no | Drive type |
| `network_share_name` | string | no | UNC / share |
| `network_device_name` | string | no | When present |
| `shell_type` | string | no | Leaf shell item type label |
| `navigation_path` | string | no | Reconstructed shell-item path (ShellBags-aligned name) |
| `shell_item_created_time` / `shell_item_modified_time` / `shell_item_accessed_time` | integer | no | Leaf shell-item DOS times (Unix ms); also on each `shell_item_segments[]` entry when present |
| `has_extension_blocks` | boolean | no | Whether any segment had extension blocks |
| `mft_entry` | integer | conditional | Primary target |
| `mft_sequence` | integer | conditional | Primary target |
| `mft_reference` | string | conditional | Primary target `"entry-sequence"` |
| `shell_item_segments` | array | yes | Per-segment objects (see below) |
| `source_path` | string | yes | Path of the `.lnk` file |
| `source_mft_entry` | integer | conditional | Source LNK |
| `source_mft_sequence` | integer | conditional | Source LNK |
| `source_mft_reference` | string | conditional | Source LNK `"entry-sequence"` |
| `tracker_machine_id` | string | conditional | TrackerDataBlock |
| `tracker_droid_volume_id` | string | conditional | GUID string |
| `tracker_droid_file_id` | string | conditional | GUID string |
| `tracker_birth_droid_volume_id` | string | conditional | GUID string |
| `tracker_birth_droid_file_id` | string | conditional | GUID string |
| `extra_data_block_signatures` | array of strings | no | Signatures seen (deferred blocks) |
| `parse_warnings` | array of strings | no | Non-fatal parse issues |
| `miscellaneous` | string | no | e.g. `"NTFS file system"` when MFT present |

#### `shell_item_segments[]` item

| Field | Type | Description |
|-------|------|-------------|
| `index` | integer | Zero-based order in IDList |
| `shell_type` | string | Segment type label |
| `name` | string | Segment name when available |
| `mft_entry` | integer | Omit if absent |
| `mft_sequence` | integer | Omit if absent |
| `mft_reference` | string | Omit if absent |
| `has_extension_blocks` | boolean | Optional |

### 4.4 Cross-artifact join diagram

```mermaid
flowchart LR
  LNK["lnk unmapped.mft_reference"]
  MFT["mft unmapped.reference_number"]
  USN["usnjrnl unmapped.reference_number"]
  SB["shellbags unmapped.mft_reference"]
  LNK -->|"entry-seq string equality"| MFT
  LNK -->|"entry-seq string equality"| USN
  LNK -->|"same field name and shape"| SB
```

Name/path pivots: investigation lead file-pivot already searches index `lnk` alongside `mft`, `usnjrnl`, `prefetch`, `jumplist`.

### 4.5 `@timestamp` / `time` precedence

Set OCSF `time` (Unix ms) and uploader `@timestamp` (ISO-8601 UTC) from the first available value in this order:

1. ShellLinkHeader **access** time (if valid / non-zero)
2. ShellLinkHeader **write** time
3. ShellLinkHeader **creation** time
4. First shell-item extension-block timestamp (access, then create) with a valid value
5. Evidence file mtime (filesystem) as last resort

Document the chosen source in `unmapped.timestamp_source` with one of: `header_access`, `header_write`, `header_create`, `shell_item`, `evidence_mtime`.

### 4.6 Example record (synthetic)

```json
{
  "class_uid": 1001,
  "type_uid": 100114,
  "activity_id": 14,
  "category_uid": 1,
  "severity_id": 1,
  "time": 1704192686000,
  "device": {
    "name": "unknown",
    "type_id": 0
  },
  "file": {
    "name": "budget.xlsx",
    "path": "C:/Users/alice/Documents/budget.xlsx",
    "type_id": 1,
    "size": 24576,
    "ext": "xlsx",
    "created_time": 1704100000000,
    "modified_time": 1704192000000,
    "accessed_time": 1704192686000
  },
  "actor": {
    "user": {
      "name": "alice"
    }
  },
  "unmapped": {
    "link_flags_raw": 524443,
    "link_flags": {
      "has_id_list": true,
      "has_link_info": true,
      "has_name": false,
      "has_relative_path": true,
      "has_working_dir": true,
      "has_arguments": false,
      "has_icon_location": false,
      "is_unicode": true
    },
    "working_directory": "C:\\Users\\alice\\Documents",
    "relative_path": "..\\Documents\\budget.xlsx",
    "local_base_path": "C:\\Users\\alice\\Documents\\budget.xlsx",
    "volume_serial": "0x1234ABCD",
    "volume_label": "OS",
    "drive_type": 3,
    "shell_type": "File",
    "navigation_path": "My Computer\\C:\\Users\\alice\\Documents\\budget.xlsx",
    "has_extension_blocks": true,
    "mft_entry": 12345,
    "mft_sequence": 2,
    "mft_reference": "12345-2",
    "shell_item_segments": [
      {
        "index": 0,
        "shell_type": "Root folder: GUID",
        "name": "My Computer"
      },
      {
        "index": 1,
        "shell_type": "Drive letter",
        "name": "C:\\"
      },
      {
        "index": 2,
        "shell_type": "Directory",
        "name": "Users",
        "mft_entry": 1001,
        "mft_sequence": 1,
        "mft_reference": "1001-1",
        "has_extension_blocks": true
      },
      {
        "index": 3,
        "shell_type": "Directory",
        "name": "alice",
        "mft_entry": 2200,
        "mft_sequence": 3,
        "mft_reference": "2200-3",
        "has_extension_blocks": true
      },
      {
        "index": 4,
        "shell_type": "Directory",
        "name": "Documents",
        "mft_entry": 3400,
        "mft_sequence": 1,
        "mft_reference": "3400-1",
        "has_extension_blocks": true
      },
      {
        "index": 5,
        "shell_type": "File",
        "name": "budget.xlsx",
        "mft_entry": 12345,
        "mft_sequence": 2,
        "mft_reference": "12345-2",
        "has_extension_blocks": true
      }
    ],
    "source_path": "C:/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/budget.lnk",
    "source_mft_entry": 55667,
    "source_mft_sequence": 1,
    "source_mft_reference": "55667-1",
    "tracker_machine_id": "ws-01",
    "tracker_droid_volume_id": "00000000-0000-0000-0000-000000000001",
    "tracker_droid_file_id": "00000000-0000-0000-0000-000000000002",
    "miscellaneous": "NTFS file system",
    "timestamp_source": "header_access"
  },
  "metadata": {
    "version": "1.7.0",
    "product": {
      "name": "FindEvil LNK Parser",
      "version": "1.0"
    },
    "profiles": ["host"]
  },
  "@timestamp": "2024-01-02T10:51:26.000Z",
  "type": "lnk",
  "case_name": "demo_case",
  "system_name": "WS-01"
}
```

### 4.7 Frontend contract (fields only)

When Frontend implements the formatter / `artifacts.tsx` entry for `lnk`, prioritize:

1. Target `file.path` / `file.name`
2. `unmapped.arguments`, `unmapped.working_directory`
3. Header / `@timestamp` times
4. `unmapped.mft_reference` (and source MFT when present)
5. Network share / UNC when present
6. Tracker machine ID when present

## 5. Acceptance Criteria

- **AC-001**: Given this specification, When an implementer creates the parser package, Then the directory layout under `shellitems/lnk_files/` matches section 4.1 (`lnk.yaml`, `lnk.py`, `lnk2es.py`, `OCSF_SCHEMA.md`, `ocsf_catalog.yaml`, `validate_lnk_ocsf.py`, `samples/sample_lnk_ocsf.json`).
- **AC-002**: Given a LNK whose leaf shell item has an extension-block MFT reference `entry=12345`, `sequence=2`, When the parser emits a record, Then `unmapped.mft_reference` equals `"12345-2"` and `mft_entry` / `mft_sequence` are integers 12345 and 2 under `unmapped`.
- **AC-003**: Given ShellBags and LNK records for the same NTFS file reference, When an analyst queries both indices on the MFT string, Then LNK `unmapped.mft_reference` matches ShellBags `unmapped.mft_reference` and equals MFT/USN `unmapped.reference_number` for that file.
- **AC-004**: Given a LNK IDList with MFT data on intermediate directories and the leaf, When the record is built, Then `shell_item_segments` includes per-segment `mft_reference` values and primary `unmapped.mft_reference` equals the leaf’s reference.
- **AC-005**: Given a LNK with no extension blocks, When the record is emitted, Then `mft_entry`, `mft_sequence`, and `mft_reference` keys are omitted (not null) at both primary and segment levels where absent.
- **AC-006**: Given header access/write/create times, When `@timestamp` is assigned, Then precedence in section 4.5 is followed and `unmapped.timestamp_source` records which rule won.
- **AC-007**: Given pipeline registration, When Celery/scanner maps the artifact, Then index name, document `type`, and mapping keys are `lnk` and investigation file-pivot can query the `lnk` index.
- **AC-008**: Given `samples/sample_lnk_ocsf.json`, When `validate_lnk_ocsf.py --no-api` runs, Then validation succeeds; catalog YAML validates against `spec-schema-ocsf-field-catalog.schema.json`.
- **AC-009**: Given a network-only LNK (UNC target, no local MFT), When parsed, Then `file.path` / network unmapped fields are populated and primary `mft_*` keys are omitted without task failure.
- **AC-010**: Given a LNK without LinkInfo but with IDList, When parsed, Then path reconstruction from shell items still populates `file.path` when possible.
- **AC-011**: Given a broken/truncated IDList, When parsed, Then the record includes `unmapped.parse_warnings` and retains header/StringData/LinkInfo that were successfully read (GUD-002).
- **AC-012**: Given non-ASCII (Unicode) path/arguments, When LinkFlags indicate Unicode, Then strings round-trip correctly in the JSON record.
- **AC-013**: Given very long command-line arguments, When parsed, Then arguments are preserved in `unmapped.arguments` without truncating below MS-SHLLINK length (document any hard ES/`keyword` indexing strategy in `lnk2es` if `text` mapping is used).
- **AC-014**: Given an Advertisement / MSI-style link when detectable, When parsed, Then either a `parse_warnings` entry or `miscellaneous` note identifies the special link class without inventing a fake filesystem `mft_reference`.
- **AC-015**: Given a FileVault-style source filename containing `__55667-1__`, When parsed, Then `unmapped.source_mft_reference` is `"55667-1"`; Given a filename without that token, When parsed, Then source MFT keys are omitted and parse still succeeds.
- **AC-016**: Given synthetic fixtures only, When the PR is reviewed, Then no live client hostnames, users, SIDs, or case names appear in samples or tests (SEC-002).

## 6. Test Automation Strategy

- **Test Levels**:
  - Unit: header flags, LinkInfo local vs network, IDList path rebuild, MFT bit-split, TrackerDataBlock, source MFT token extraction, timestamp precedence.
  - Contract: JSON records validate against `spec-schema-windows-lnk-record.schema.json`.
  - OCSF: `validate_lnk_ocsf.py` (`--no-api`, optional API/live).
  - Integration: scanner YAML match → `lnk2es` index mapping → document `type: lnk` (post-implementation).
- **Frameworks**: pytest (Django/processor conventions already used in-repo); pydantic-ocsf or schema.ocsf.io for OCSF checks (mirror Prefetch/UAL).
- **Test Data Management**: Synthetic `.lnk` binaries or hex fixtures under parser tests/samples; placeholders only (`contoso`, `WS-01`, `alice`). No production triage packages in git.
- **CI/CD Integration**: After implementation, `./scripts/verify.sh` MUST pass; catalog drift gates from `spec-design-ocsf-field-catalog.md` apply when `ocsf_catalog.yaml` is added.
- **Coverage Requirements**: Critical paths — MFT reference formatting, omit-vs-null, primary vs segment MFT, network-only LNK, malformed IDList — MUST have automated tests.
- **Performance Testing**: Not required for v1 beyond “typical Recent folder batch” reasonableness; avoid loading entire IDList into unbounded memory copies unnecessarily.

## 7. Rationale & Context

- **Shell item reuse:** LNK targets are shell-item IDLists. Duplicating shell-item codecs would diverge from ShellBags/Jump List work; `ShellItems.py` already extracts MFT entry/sequence from extension blocks.
- **One document per LNK:** Analysts pivot primarily on the shortcut’s target file, not every path segment. Nested segments preserve join richness without ShellBags-like MRU cardinality.
- **activity_id 14 (Open):** Aligns with ShellBags semantics (Explorer open/access). Creation of the `.lnk` file itself is not the primary IR question; target access is.
- **Naming asymmetry with MFT/USN:** MFT/USN historically use `reference_number`; ShellBags use `mft_reference`. LNK follows ShellBags for field names and joins to MFT/USN by **value**.
- **Best-effort source MFT:** FileVault naming often encodes the source file’s MFT ref; requiring it would break non-FileVault evidence layouts.
- **Investigation readiness:** `lnk` is already listed in investigation case artifact maps and lead file-pivot name-hunt indices; shipping under another index name would break those consumers.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Elasticsearch — index `lnk` for bulk ingest and analyst search / file pivots.
- **EXT-002**: Case/system evidence storage — input `.lnk` files discovered by scanners.

### Third-Party Services

- **SVC-001**: schema.ocsf.io validation API (optional during development; `--no-api` path MUST work offline).

### Infrastructure Dependencies

- **INF-001**: Celery workers executing parse tasks.
- **INF-002**: Redis / existing task orchestration (unchanged contract).
- **INF-003**: Scanner discovery loading `*.yaml` under `backend/processor/parsers/`.

### Data Dependencies

- **DAT-001**: Windows Shell Link binary files (MS-SHLLINK).
- **DAT-002**: Shared shell-item semantics from `ShellItems.py`.
- **DAT-003**: Optional FileVault/`fe-mft` filename tokens for source MFT.

### Technology Platform Dependencies

- **PLT-001**: Python 3.x runtime used by Django/Celery processor workers.
- **PLT-002**: OCSF 1.7.x field model already used by ShellBags/MFT/USN.

### Compliance Dependencies

- **COM-001**: No live client/triage identifiers in git (workspace rule `no-client-data-in-repo`).
- **COM-002**: Evidence path safety / AppSec expectations in `secops.mdc`.

## 9. Examples & Edge Cases

### 9.1 Network-only LNK (no MFT)

```json
{
  "class_uid": 1001,
  "type_uid": 100114,
  "activity_id": 14,
  "category_uid": 1,
  "severity_id": 1,
  "time": 1704192686000,
  "device": { "name": "unknown", "type_id": 0 },
  "file": {
    "name": "shareddoc.docx",
    "path": "//fileserver.contoso.com/share/shareddoc.docx",
    "type_id": 1,
    "size": 0,
    "ext": "docx"
  },
  "unmapped": {
    "link_flags_raw": 0,
    "link_flags": { "has_id_list": false, "has_link_info": true, "is_unicode": true },
    "network_share_name": "\\\\fileserver.contoso.com\\share",
    "local_base_path": "\\\\fileserver.contoso.com\\share\\shareddoc.docx",
    "shell_item_segments": [],
    "source_path": "C:/Users/alice/Desktop/shareddoc.lnk",
    "timestamp_source": "header_access",
    "parse_warnings": ["no_id_list"]
  },
  "metadata": {
    "version": "1.7.0",
    "product": { "name": "FindEvil LNK Parser", "version": "1.0" },
    "profiles": ["host"]
  },
  "type": "lnk",
  "case_name": "demo_case",
  "system_name": "WS-01"
}
```

### 9.2 Edge cases implementers MUST cover in tests

| Case | Expected behavior |
|------|-------------------|
| Broken / truncated IDList | Best-effort record + `parse_warnings` |
| No LinkInfo | Path from IDList / StringData when possible |
| Network-only | UNC fields; omit target `mft_*` |
| Very long arguments | Preserve full string; map ES field as `text` if needed |
| Non-ASCII paths | Unicode LinkFlags path |
| Missing extension blocks | Omit `mft_*` keys |
| Advertisement / MSI-style (detectable) | Warning/miscellaneous; no invented MFT |
| Wrong header signature | Fail that file; do not index garbage as `lnk` |
| FileVault `__entry-seq__` in source name | Populate `source_mft_*` |
| Ordinary path without token | Omit `source_mft_*` |

## 10. Validation Criteria

A delivery is compliant with this specification when:

1. Architecture decisions in section 1.3 are implemented as specified (one doc per LNK; class 1001 / activity 14; best-effort source MFT; `.lnk`-only discovery).
2. Records conform to [`spec-schema-windows-lnk-record.schema.json`](spec-schema-windows-lnk-record.schema.json).
3. All **REQ-*** and **SEC-*** items in section 3 are satisfied.
4. Acceptance criteria **AC-001** through **AC-016** are demonstrably met (tests and/or review checklist).
5. `OCSF_SCHEMA.md` + `ocsf_catalog.yaml` exist; catalog lists `mft_reference`; sample uses placeholders only.
6. Pipeline registers artifact type / index `lnk` compatible with investigation file-pivot.
7. `./scripts/verify.sh` passes after implementation (QA gate).
8. No application code was introduced solely to “complete” the Spec engineer phase — this document and the JSON Schema are the Spec engineer deliverables.

## 11. Related Specifications / Further Reading

### Handoff order (implementers)

1. **Forensic parser** (`ai-forensic-parser`) — MS-SHLLINK binary parse; IDList via `ShellItems.py`; source MFT token extraction; `lnk.py` + `lnk.yaml`.
2. **OCSF mapping** (`ai-ocsf-mapping`) — `OCSF_SCHEMA.md`, `ocsf_catalog.yaml`, `validate_lnk_ocsf.py`, sample JSON; update catalog discovery table in `spec-design-ocsf-field-catalog.md` REQ-011 when landing the catalog file.
3. **Elasticsearch** — `lnk2es.py` mappings (keyword `mft_reference`, nested/object segments as appropriate), bulk upload, aliases.
4. **Celery** — `tasks.py` `MODULE_PATHS` / `PARSER_CLASSES`; ensure scanner discovery picks up `lnk.yaml`.
5. **Frontend** — formatter + `artifacts.tsx` entry for `lnk` (section 4.7 fields).
6. **Security + QA** — path safety, placeholder audit, `./scripts/verify.sh`.

### Related specs and code

- [`spec-schema-windows-lnk-record.schema.json`](spec-schema-windows-lnk-record.schema.json) — normative record schema
- [`spec-design-ocsf-field-catalog.md`](spec-design-ocsf-field-catalog.md) — catalog requirements
- [`spec-schema-ocsf-field-catalog.schema.json`](spec-schema-ocsf-field-catalog.schema.json) — catalog YAML schema
- [`spec-architecture-rmm-local-artifact-parsers.md`](spec-architecture-rmm-local-artifact-parsers.md) — peer architecture tone
- `instructions/adding_new_parsers.md` — parser onboarding checklist
- `backend/processor/parsers/shellitems/README.md` — shellitems family
- `backend/processor/parsers/shellitems/lnk_files/README.md` — stub
- `backend/processor/parsers/shellitems/shellbags/OCSF_SCHEMA.md` — MFT field placement reference
- `backend/processor/parsers/mft/OCSF_SCHEMA.md` — `reference_number` join
- `backend/processor/parsers/usnjrnl/OCSF_SCHEMA.md` — `reference_number` join
- `backend/processor/parsers/shellitems/ShellItems.py` — IDList / extension-block MFT extraction
- [MS-SHLLINK: Shell Link Binary File Format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/)
- [OCSF File System Activity (1001)](https://schema.ocsf.io/1.7.0/classes/file_activity)
