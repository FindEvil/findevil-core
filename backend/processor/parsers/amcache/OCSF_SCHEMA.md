# Amcache OCSF Schema

## Overview

The Amcache decoder outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format from `Amcache.hve`. Amcache inventories executables and installed programs the system has recorded. **On Windows 10/11 an entry means the file was inventoried, not that it ran.** Classes are Discovery inventory classes (not Process Activity) so the schema does not overclaim execution.

## References

- [OCSF File Query (5007)](https://schema.ocsf.io/1.7.0/classes/file_query)
- [OCSF Software Inventory Info (5020)](https://schema.ocsf.io/1.7.0/classes/software_info)
- [OCSF Schema Browser](https://schema.ocsf.io/)

## Classification Fields

### File entries (`InventoryApplicationFile`, legacy `File`)

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 5007 | File Query |
| `type_uid` | 500701 | File Query: Query |
| `activity_id` | 1 | Query |
| `category_uid` | 5 | Discovery |
| `severity_id` | 1 | Informational |
| `query_result_id` | 1 | Exists |

### Program entries (`InventoryApplication`, legacy `Programs`)

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 5020 | Software Inventory Info |
| `type_uid` | 502002 | Software Inventory Info: Collect |
| `activity_id` | 2 | Collect |
| `category_uid` | 5 | Discovery |
| `severity_id` | 1 | Informational |

## Timestamp

- **`time` / `@timestamp`**: the Amcache **entry key last-write** (UTC). This is when the inventory last wrote the registry key. It is **not** a run time.
- **`unmapped.link_date`**: PE link/compile time when present. Forgeable. Never used as `time`.
- **`unmapped.install_date`**: install time when present. Never used as `time`.
- Legacy values `11` / `12` / `17` are stored as `unmapped.legacy_time_11` / `_12` / `_17` only. They are never named `first_run`, `executed`, or `first_seen`.

Document field order (for `search_blob`): OCSF class fields, then `file` / `package`, then `device`, then time fields, then `unmapped`.

## OCSF Objects Used

### file (file entries)

| Field | Description |
| ----- | ----------- |
| `name` | Basename when present (omitted on sparse entries) |
| `path` | Full path when present |
| `type_id` | 1 (File) |
| `size` | Size in bytes when present |
| `version` | Product / binary version |
| `company_name` | Publisher |
| `hashes` | SHA-1 fingerprint (`algorithm_id` 2) when FileId normalizes cleanly |

### package (program entries)

| Field | Description |
| ----- | ----------- |
| `name` | Program name when present (omitted on sparse entries) |
| `version` | Version |
| `vendor_name` | Publisher |

### device

| Field | Description |
| ----- | ----------- |
| `name` | Host `system_name` |
| `hostname` | Same as `name` (hunt pivots) |
| `type_id` | 0 (Unknown) |

### actor

Not populated. `UserSid` on InventoryApplication is stored as `unmapped.user_sid` (installing profile), not as an actor who ran the file.

## Unmapped Fields

| Field | Type | Description |
| ----- | ---- | ----------- |
| `entry_kind` | string | `inventory_application_file`, `inventory_application`, `legacy_file`, or `legacy_program` |
| `format` | string | `inventory` or `legacy` |
| `key_path` | string | Absolute registry path |
| `key_last_write` | string | ISO UTC of the key last-write |
| `file_id_raw` | string | Raw FileId / legacy `101` |
| `program_id` | string | ProgramId |
| `program_name` | string | Resolved program name when the program exists in the same hive |
| `program_publisher` | string | Resolved publisher |
| `link_date` | string | PE link time (ISO or raw) |
| `install_date` | string | Install time from Inventory `InstallDate` (ISO or raw). Legacy Programs value `a` is not mapped. |
| `binary_type` | string | Inventory BinaryType |
| `product_name` | string | Product name |
| `description` | string | Legacy description (`c`) |
| `is_os_component` | boolean | Inventory IsOsComponent |
| `usn` | integer | USN when present |
| `long_path_hash` | string | Inventory LongPathHash |
| `file_reference` | string | Legacy NTFS file reference from the subkey name |
| `legacy_time_11` | string | Legacy value 11 (sources: file last-modification FILETIME) |
| `legacy_time_12` | string | Legacy value 12 (sources: file creation FILETIME) |
| `legacy_time_17` | string | Legacy value 17 (sources: entry write FILETIME; not OCSF `time`) |
| `sha1_partial_file` | boolean | Size above ANSSI 2019 cutoff (31,457,280 bytes) |
| `user_sid` | string | InventoryApplication UserSid |
| `root_dir_path` | string | Program install root |
| `uninstall_string` | string | Uninstall command |
| `entry_type` / `uninstall_key` / `file_paths` / `product_code` / `package_code` / `msi_*` | string | Legacy Programs extras |
| `hive_source` | string | Which hive copy |
| `recovered_from_logs` | boolean | Transaction-log recovery |

## Metadata

| Field | Value |
| ----- | ----- |
| `metadata.version` | "1.7.0" |
| `metadata.product` | {"name": "FindEvil Amcache Parser", "version": "1.0"} |
| `metadata.profiles` | ["host"] |

## Case / upload fields

| Field | Description |
| ----- | ----------- |
| `@timestamp` | ISO from key last-write |
| `type` | `"amcache"` |
| `case_name` | Case identifier |
| `system_name` | Host identifier |
| `source_path` | Path to `Amcache.hve` |
| `hive_source` | e.g. `primary` |
| `recovered_from_logs` | bool |

## Validation

```bash
cd backend/processor/parsers/amcache
python validate_amcache_ocsf.py --no-api
python validate_amcache_ocsf.py           # schema.ocsf.io API when network is available
```
