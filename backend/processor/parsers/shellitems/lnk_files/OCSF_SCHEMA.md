# LNK (Shell Link) OCSF Schema

## Overview

The LNK parser outputs **one record per `.lnk` file** in the **Open Cybersecurity Schema Framework (OCSF)** format. Each shortcut maps to an OCSF **File System Activity** (class 1001) event with activity_id **14 (Open)**, representing Explorer-mediated access to the link target — consistent with ShellBags.

## Official OCSF References

- [File System Activity Class (1001)](https://schema.ocsf.io/1.7.0/classes/file_activity)
- [File Object](https://schema.ocsf.io/1.7.0/objects/file)
- [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/)

## Classification Fields

| Field | Value | Meaning |
|-------|-------|---------|
| `class_uid` | 1001 | File System Activity |
| `type_uid` | 100114 | File System Activity: Open |
| `activity_id` | 14 | Open |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## File Object

| Field | Description |
|-------|-------------|
| `file.name` | Target basename |
| `file.path` | Target path (forward slashes; drive or UNC) |
| `file.type_id` | 1 file, 2 folder, 3 volume, 0 other |
| `file.size` | Target size in bytes from ShellLinkHeader.FileSize (not the `.lnk` file size); may be `0` for folders/special links |
| `file.created_time` / `modified_time` / `accessed_time` | From ShellLinkHeader FILETIMEs (Unix ms) |
| `file.ext` | Extension when `type_id=1` |

## Cross-artifact MFT joins

Primary target MFT fields live under `unmapped` (ShellBags-compatible names):

| LNK field | Join to |
|-----------|---------|
| `unmapped.mft_reference` (`"entry-sequence"`) | ShellBags `unmapped.mft_reference` |
| `unmapped.mft_reference` | MFT / USN `unmapped.reference_number` (same string value) |

When MFT data is absent, `mft_*` keys are **omitted** (not null).

Per-segment MFT refs (when extension blocks exist) are in `unmapped.shell_item_segments[]`.

Source LNK identity (best-effort FileVault `__entry-seq__` token):

- `unmapped.source_path`
- `unmapped.source_mft_entry` / `source_mft_sequence` / `source_mft_reference`

## Unmapped Fields (selected)

| Field | Description |
|-------|-------------|
| `link_flags_raw` / `link_flags` | Raw dword + decoded booleans |
| `arguments` / `working_directory` / `relative_path` | StringData |
| `local_base_path` / volume / network fields | LinkInfo |
| `shell_type` / `navigation_path` | Leaf shell item + reconstructed IDList path |
| `mft_entry` / `mft_sequence` / `mft_reference` | Primary target |
| `shell_item_segments` | Per-IDList-segment metadata including optional `created_time` / `modified_time` / `accessed_time` (shell-item / Beef0004 DOS dates, Unix ms) |
| `shell_item_created_time` / `shell_item_modified_time` / `shell_item_accessed_time` | Flat copies of the leaf segment’s shell-item times for search |
| `tracker_*` | TrackerDataBlock when present |
| `timestamp_source` | Which rule set `time` |
| `content_sha256` | SHA-256 of raw `.lnk` bytes (dedupe / resident recovery) |
| `recovered_from_mft_resident` | `true` when parsed from `raw/recovered/lnk/` (FileVault resident) |
| `recovery_source` | `"mft_resident"` when recovered from MFT resident `$DATA` |
| `IsDeleted` / `is_deleted` | Source MFT deleted flag when known (recovered docs) |
| `parse_warnings` | Non-fatal parse issues |

## Case Metadata (`lnk2es.py`)

| Field | Description |
|-------|-------------|
| `@timestamp` | ISO-8601 from `time` |
| `type` | `"lnk"` |
| `case_name` / `system_name` | Case / system identifiers |

## Validation

```bash
cd backend/processor/parsers/shellitems/lnk_files
python validate_lnk_ocsf.py --no-api
```
