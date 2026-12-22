# USN Journal OCSF Schema

## Overview

The USN Journal parser outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format. The NTFS Update Sequence Number (USN) Journal records file system changes (create, delete, rename, data overwrite, etc.). Each USN record is mapped to an OCSF **File System Activity** (class 1001) event so that USN data can be queried and correlated with other OCSF artifacts (e.g., ShellBags, MFT).

## References

- [OCSF File System Activity Class (1001)](https://schema.ocsf.io/1.7.0/classes/file_activity)
- [OCSF Schema Browser](https://schema.ocsf.io/)
- [Microsoft USN Journal](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)

## Classification Fields

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 1001 | File System Activity |
| `type_uid` | 100100 + activity_id | e.g., 100101 = Create, 100104 = Delete |
| `activity_id` | per table below | Mapped from USN reason |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## USN Reason to OCSF activity_id Mapping

| USN reason(s) | activity_id | OCSF meaning |
| -------------- | ----------- | ------------ |
| FILE_CREATE | 1 | Create |
| FILE_DELETE | 4 | Delete |
| RENAME_OLD_NAME, RENAME_NEW_NAME | 5 | Rename |
| DATA_OVERWRITE, DATA_EXTEND, DATA_TRUNCATION, NAMED_DATA_* | 3 | Update |
| SECURITY_CHANGE | 7 | Set Security |
| BASIC_INFO_CHANGE | 6 | Set Attributes |
| ENCRYPTION_CHANGE | 10 | Encrypt |
| CLOSE, all others | 99 | Other |

When a USN record has multiple reason flags, the highest-priority matching reason is used (e.g., FILE_CREATE over CLOSE).

## Timestamp

- **time**: Event time in Unix milliseconds (from USN record timestamp). The uploader derives `@timestamp` (ISO 8601) from this for Elasticsearch indexing.

## OCSF Objects Used

### file

| Field | Description |
| ----- | ----------- |
| `name` | File or directory name from the USN record |
| `path` | Basename at parse time. After MFT path enrichment (`path_enrichment.py`), may be the full path `parent_path/name` when `unmapped.path_status` is `resolved`. **Path is as of MFT collection** (the directory tree at the time the `$MFT` was captured), not a historical rebuild of rename chains. |
| `type_id` | 0 = Unknown, 1 = File, 2 = Directory (from fileAttributes; DIRECTORY → 2) |

### device

| Field | Description |
| ----- | ----------- |
| `name` | Set to "unknown" by parser; uploader fills from system_name (path) |
| `type_id` | 0 (Unknown) |

### actor

Not populated (USN Journal does not record user/process).

## Unmapped Fields

USN-specific fields are stored in the `unmapped` object:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `reason` | string | Raw USN reason string (e.g., "FILE_CREATE", "DATA_OVERWRITE CLOSE") |
| `fileAttributes` | string | File attributes (e.g., "ARCHIVE", "DIRECTORY") |
| `usn` | long | Update Sequence Number |
| `fileReferenceNumber` | long | MFT file reference (raw) |
| `parentFileReferenceNumber` | long | Parent MFT file reference (raw) |
| `mftEntryNumber` | long | MFT entry number |
| `mftSeqNumber` | long | MFT sequence number |
| `pMftEntryNumber` | long | Parent MFT entry number |
| `pMftSeqNumber` | long | Parent MFT sequence number |
| `reference_number` | string | "mftEntryNumber-mftSeqNumber" for correlation |
| `sourceInfo` | string | Source info flags (when present) |
| `securityId` | long | Security ID (when present) |
| `path_status` | keyword | Set by post-parse MFT join enrichment: `resolved`, `stale`, `parent_not_found`, or `no_mft` |
| `path_note` | keyword | When `path_status` is `stale`: `"path may be stale"`. Empty otherwise. |

### Path enrichment (MFT join)

USN records do not carry a full path. After both USN and MFT for the same system/volume are indexed, `enrich_usn_full_paths` joins each USN parent ref (`pMftEntryNumber` / `pMftSeqNumber`) to the `mft` index:

| Condition | `file.path` | `path_status` | `path_note` |
| --------- | ----------- | ------------- | ----------- |
| Parent found, sequence matches, usable directory path | `parent_path/name` | `resolved` | (empty) |
| Parent entry exists, sequence differs | basename (unchanged) | `stale` | `path may be stale` |
| Parent missing, or parent path is orphan / unknown-parent marker | basename | `parent_not_found` | (empty) |
| No MFT for the volume, or volume pairing ambiguous | basename | `no_mft` | (empty) |

A sequence mismatch **never** writes a guessed path into `file.path`. Resolved paths are **as of MFT collection**. Re-running enrichment is idempotent. See `docs/parsers/usn-full-path-decision.md`.

## Metadata

| Field | Value |
| ----- | ----- |
| `metadata.version` | "1.7.0" |
| `metadata.product` | {"name": "FindEvil USN Journal Parser", "version": "1.0"} |
| `metadata.profiles` | ["host"] |

## Case Metadata

The following fields are added by the Elasticsearch uploader (`usn.py`) and are not part of core OCSF:

| Field | Description |
| ----- | ----------- |
| `@timestamp` | Derived from `time` for Elasticsearch indexing |
| `type` | "usnjrnl" (artifact type) |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |

## Validation (Development)

When developing or changing the USN OCSF output, validate before merging:

```bash
cd backend/processor/parsers/usnjrnl
python validate_usnjrnl_ocsf.py           # Validate sample via schema.ocsf.io API
python validate_usnjrnl_ocsf.py --no-api  # Validate via pydantic-ocsf (no network)
python validate_usnjrnl_ocsf.py --live     # Validate live output from usnjrnl.py --ocsf (requires test file)
```

Or POST sample records to `https://schema.ocsf.io/api/v2/validate`.
