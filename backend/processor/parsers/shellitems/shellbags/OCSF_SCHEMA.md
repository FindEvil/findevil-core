# ShellBags OCSF Schema

## Overview

The ShellBags parser outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format. Each shellbag entry is mapped to an OCSF **File System Activity** (class 1001) event, representing folder view preferences stored in Windows registry hives (`UsrClass.dat` and `NTUSER.DAT`). We use activity_id 14 (Open) because ShellBags record when a user *opened* or explored a folder in Explorer, not file creation.

## Official OCSF References

- [File System Activity Class (1001)](https://schema.ocsf.io/1.7.0/classes/file_activity)
- [File Object](https://schema.ocsf.io/1.7.0/objects/file)
- [OCSF Schema Browser](https://schema.ocsf.io/)

## Classification Fields

| Field | Value | Meaning |
|-------|-------|---------|
| `class_uid` | 1001 | File System Activity |
| `type_uid` | 100114 | File System Activity: Open (`class_uid * 100 + activity_id`) |
| `activity_id` | 14 | Open |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## File Object `type_id` Mapping

The `file.type_id` field uses OCSF's file type enumeration:

| type_id | OCSF Meaning |
|---------|--------------|
| 0 | Unknown / Other |
| 1 | Regular File |
| 2 | Folder/Directory |
| 3 | Volume/Drive |

## Shell Type to OCSF `file.type_id` Mapping

Shellbag shell types are mapped to OCSF `file.type_id` as follows:

| Shell Type | file.type_id |
|------------|--------------|
| Directory, Root folder: GUID, Control Panel Category | 2 (Folder) |
| File | 1 (Regular File) |
| Drive letter, Network location | 3 (Volume/Drive) |
| GUID: Control panel, Variable: Users property view | 0 (Other) |
| Unknown, Compressed folder, Application, CD Burn, etc. | 0 (Other/Unknown) |

## OCSF Objects Used

### device
| Field | Value | Description |
|-------|-------|--------------|
| `name` | "unknown" | Device name (not available from shellbags) |
| `type_id` | 0 | Unknown |

### file
| Field | Description |
|-------|-------------|
| `name` | File or folder name |
| `path` | Clean file system path (drive letter or UNC) |
| `type_id` | OCSF file type (see mapping above) |
| `created_time` | Creation time (Unix ms) |
| `modified_time` | Last modified time (Unix ms) |
| `accessed_time` | Last accessed time (Unix ms) |
| `ext` | File extension (only for type_id=1) |

### actor
| Field | Description |
|-------|-------------|
| `actor.user.name` | Windows username (extracted from navigation path) |

## Unmapped Fields

ShellBags-specific fields are stored in the `unmapped` object (OCSF allows source-specific attributes here):

| Field | Type | Description |
|-------|------|-------------|
| `shell_type` | string | Raw shell item type (e.g., "Directory", "Drive letter") |
| `navigation_path` | string | Full registry navigation path (e.g., "Desktop\\My Computer\\C:\\") |
| `mft_entry` | long | MFT entry number (when extension block present) |
| `mft_sequence` | long | MFT sequence number |
| `mft_reference` | string | Combined "entry-sequence" reference |
| `mru_position` | integer | Most Recently Used position in the bag |
| `child_bags_count` | integer | Number of child shellbags |
| `has_extension_blocks` | boolean | Whether MFT extension block is present |
| `has_been_explored` | boolean | Whether folder was opened (has children) |
| `extension_block_count` | integer | Count of extension blocks |
| `miscellaneous` | string | e.g., "NTFS file system" when MFT ref present |
| `registry_key` | string | Source registry key path |
| `registry_value` | string | Registry value/slot identifier |
| `registry_data` | string | Registry data identifier |
| `registry_modified_time` | timestamp | Last write time of registry key (Unix ms) |
| `is_deleted` | boolean | True when the BagMRU value came from YARP remnant/slack or deleted-key scan |
| `recovered_from_logs` | boolean | True when sibling `.LOG`/`.LOG1`/`.LOG2` replay updated the hive |

## Recovery flags (top-level)

Mirrored at the document root (same meaning as registry / Amcache) for ES filters:

| Field | Type | Description |
|-------|------|-------------|
| `is_deleted` | boolean | Remnant or scanner-recovered BagMRU entry |
| `recovered_from_logs` | boolean | Hive opened with successful transaction-log replay |

## Case Metadata

The following fields are added by the Elasticsearch uploader (`shellbags2es.py`) and are not part of core OCSF:

| Field | Description |
|-------|-------------|
| `@timestamp` | Derived from `time` for Elasticsearch indexing |
| `type` | "shellbags" (artifact type) |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |
