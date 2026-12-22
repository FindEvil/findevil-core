# NTFS $LogFile OCSF Schema

## Overview

The `$LogFile` parser emits **Open Cybersecurity Schema Framework (OCSF)**
**File System Activity** (class 1001) records. Each document is one allow-listed
NTFS log transaction (optionally one document per distinct recoverable name).

`$I30` directory-index payloads are **kept**: child basename, MACB, type, size,
child `reference_number`, and parent `pMftEntryNumber` / `parent_reference_number`.
Full path reconstruction is deferred to an MFT join.

## References

- [OCSF File System Activity Class (1001)](https://schema.ocsf.io/1.7.0/classes/file_activity)
- [NTFS `$LogFile` layout](https://flatcap.github.io/linux-ntfs/ntfs/files/logfile.html)
- Normative contract: `spec/spec-architecture-windows-logfile-parser.md`
- JSON Schema: `spec/spec-schema-windows-logfile-record.schema.json`

## Classification Fields

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 1001 | File System Activity |
| `type_uid` | 100100 + activity_id | e.g. 100104 = Delete |
| `activity_id` | per table below | Mapped from redo operation |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## Redo operation to OCSF activity_id

Highest-priority match on the **redo** operation name:

| Redo operation | activity_id | OCSF meaning |
| -------------- | ----------- | ------------ |
| InitializeFileRecordSegment, CreateAttribute, AddIndexEntryRoot, AddIndexEntryAllocation | 1 | Create |
| UpdateResidentValue, UpdateNonresidentValue, UpdateFileNameRoot, UpdateFileNameAllocation, WriteEndOfIndexBuffer, SetNewAttributeSizes (only if emitted) | 3 | Update |
| DeallocateFileRecordSegment, DeleteAttribute, DeleteIndexEntryRoot, DeleteIndexEntryAllocation | 4 | Delete |
| All other **emitted** ops | 99 | Other |

## v1 operation filter

Emitted: InitializeFileRecordSegment, DeallocateFileRecordSegment, CreateAttribute,
DeleteAttribute, AddIndexEntryRoot, AddIndexEntryAllocation, DeleteIndexEntryRoot,
DeleteIndexEntryAllocation, UpdateFileNameRoot, UpdateFileNameAllocation,
WriteEndOfIndexBuffer, and UpdateResidentValue **only when** a recoverable name is present.

Dropped: SetBitsInNonresidentBitMap, ClearBitsInNonresidentBitMap, ForgetTransaction,
UpdateMappingPairs, OpenAttributeTableDump, AttributeNamesDump, DirtyPageTableDump,
TransactionTableDump, Noop, PrepareTransaction, CommitTransaction.

## Name strategy (REQ-022)

**One document per distinct clean name**, capped at **20** names per LSN/op.
Win32 (`name_type` 1) and Win32+DOS (3) rank above POSIX (0) and 8.3 (2).

## Timestamp

- `time`: Unix milliseconds from `$FILE_NAME` / index MACB. Preference: modified,
  else created, else accessed, else MFT-modified.
- When no wall-clock stamp is recoverable, `time` and `@timestamp` are **omitted**.
  Ordering by LSN is documented on `unmapped.lsn`. The uploader MUST NOT invent a
  wall-clock from LSN.

## OCSF objects

### file

| Field | Description |
| ----- | ----------- |
| `name` | Recovered basename from redo/undo (`$I30` / `$FILE_NAME`) when available |
| `path` | Same as `name` in v1 (full path deferred to MFT join) |
| `type_id` | 0 unknown, 1 file, 2 directory — **child** `$FILE_NAME` flags (`DIRECTORY` 0x10) |
| `size` | Real size from `$FILE_NAME` when present |
| `created_time` / `modified_time` / `accessed_time` | Unix ms when recoverable |

### device

| Field | Description |
| ----- | ----------- |
| `name` | `"unknown"` at parse; uploader fills `system_name` |
| `type_id` | 0 (Unknown) |

## Unmapped fields

| Field | Type | Required | Description |
| ----- | ---- | -------- | ----------- |
| `lsn` | integer / decimal string | yes | Log sequence number |
| `redo_operation` | string | yes | NTFS redo op name |
| `undo_operation` | string | no | NTFS undo op name |
| `source` | string | yes | Literal `"logfile"` |
| `target_attribute` | string | no | `"$I30"` for directory index ops |
| `mftEntryNumber` | integer | no | Child FRS entry (low 48) |
| `mftSeqNumber` | integer | no | Child FRS sequence |
| `reference_number` | string | no | `"entry-seq"` join key when both known |
| `pMftEntryNumber` | integer | no | Parent directory FRS entry for `$I30` |
| `pMftSeqNumber` | integer | no | Parent sequence when known |
| `parent_reference_number` | string | no | Parent FRS string (entry-only allowed) |
| `fileAttributes` | string | no | `$FILE_NAME` flags |
| `name_type` | integer | no | `$FILE_NAME` namespace 0–3 |
| `transaction_id` | integer / string | no | NTFS transaction id |
| `target_vcn` | integer / string | no | Target VCN |
| `record_offset` | integer / string | no | Record offset |
| `attribute_offset` | integer / string | no | Attribute offset |
| `alternate_names` | string[] | no | Unused in v1 (separate docs per name) |

## Metadata

| Field | Value |
| ----- | ----- |
| `metadata.version` | `"1.7.0"` |
| `metadata.product` | `{"name": "FindEvil LogFile Parser", "version": "1.0"}` |
| `metadata.profiles` | `["host"]` |

## Case metadata (uploader)

Added by `logfile2es.py`:

| Field | Description |
| ----- | ----------- |
| `@timestamp` | ISO-8601 from `time` when `time` is present; omitted otherwise |
| `type` | `"logfile"` |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |
| `reference_number` | Copy of `unmapped.reference_number` when present |

## `$I30` directory data

Index add/delete/update operations copy the directory payload onto the document.
Parent FRS (`pMftEntryNumber`) is the folder that owns `$I30`. Child
`reference_number` / `file.name` / `file.type_id` describe the indexed name.

## Validation

```bash
cd backend/processor/parsers/logfile
python validate_logfile_ocsf.py --no-api
python validate_logfile_ocsf.py --live --file /path/to/LogFile
```
