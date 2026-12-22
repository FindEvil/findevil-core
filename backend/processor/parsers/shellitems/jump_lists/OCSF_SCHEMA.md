# Jump List OCSF Schema

## Overview

The Jump List parser outputs **one record per embedded LNK destination** in the
**Open Cybersecurity Schema Framework (OCSF)** format. Each destination maps to
an OCSF **File System Activity** (class 1001) event with activity_id **14 (Open)**
— the same class as the LNK parser.

Supports **custom destinations** (`*.customDestinations-ms`) and **automatic
destinations** (`*.automaticDestinations-ms`, OLE CFB + DestList).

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

Same keys as `lnk`: `file.name`, `file.path`, `file.type_id`, `file.size`,
target times (`created_time` / `modified_time` / `accessed_time`), and optional
`file.ext`. For automatic destinations, the primary `time` is the DestList
last-access FILETIME (UTC); embedded LNK target times remain on `file.*`.
Zero or invalid FILETIME values are omitted (null), never 1601-01-01.

## Jump List unmapped fields

| Field | Description |
|-------|-------------|
| `app_id` | Hex AppID from the Jump List file name |
| `app_name` | Application name from the static AppID table (null if unknown) |
| `jumplist_type` | `"custom"` or `"automatic"` |
| `category` | Category label (custom destinations only) |
| `category_type` | 0 custom / 1 known / 2 tasks |
| `entry_number` | DestList entry id (automatic) or index (custom) |
| `access_count` | DestList access count; null for custom |
| `pinned` | DestList pin (automatic) or Tasks category (custom) |
| `destlist_hostname` | NetBIOS hostname from DestList (automatic) |
| `destlist_path` | Path string from DestList (automatic) |
| `droid_*` / `birth_droid_*` | DestList droid GUIDs (automatic) |
| `mft_entry` / `mft_sequence` / `mft_reference` | From the embedded LNK |
| `source_path` | Path of the Jump List file |
| `content_sha256` | SHA-256 of the embedded LNK bytes |
| `parse_warnings` | Non-fatal parse issues (including orphans) |

Embedded LNK fields (`link_flags`, shell-item segments, tracker IDs, arguments,
working directory, etc.) are preserved under `unmapped` the same way as `lnk`.

## Attribution

- **User** (`actor.user.name`): best-effort from the Jump List source path
  (`Users\<user>\…\CustomDestinations\…`), reusing the LNK helper.
- **Host** (`system_name`): Collection host, added by `jumplist2es.py`.

## Case Metadata (`jumplist2es.py`)

| Field | Description |
|-------|-------------|
| `@timestamp` | ISO-8601 from `time` |
| `type` | `"jumplist"` |
| `case_name` / `system_name` | Case / system identifiers |
| `_id` | Deterministic hash of case, system, source path, entry, and LNK content hash |

## Validation

```bash
cd backend/processor/parsers/shellitems/jump_lists
python validate_jumplist_ocsf.py --no-api
```
