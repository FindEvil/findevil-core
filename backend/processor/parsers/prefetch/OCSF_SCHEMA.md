# Prefetch OCSF Schema

## Overview

The Prefetch parser outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format. Windows Prefetch (`.pf`) files are a forensic artifact that prove an executable was run on the system; they record execution count, last run timestamps (up to 8 on Windows 8+), and file/DLL access during the first ~10 seconds of execution. Each execution (each valid last run time) is mapped to an OCSF **Process Activity** (class 1007) **Launch** (activity_id 1) event so that prefetch data can be queried and correlated with other OCSF process-execution data (e.g., EDR, ETW). The source is forensic; the actor is not populated.

## References

- [OCSF Process Activity Class (1007)](https://schema.ocsf.io/1.7.0/classes/process_activity)
- [OCSF Schema Browser](https://schema.ocsf.io/)

## Classification Fields

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 1007 | Process Activity |
| `type_uid` | 100701 | Process Activity: Launch (class_uid * 100 + activity_id) |
| `activity_id` | 1 | Launch |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## Timestamp

- **time**: Event time in Unix milliseconds (that execution’s last run time from the prefetch file). The uploader derives `@timestamp` (ISO 8601) from this for Elasticsearch indexing.

## OCSF Objects Used

### process

| Field | Description |
| ----- | ----------- |
| `name` | Executable filename (e.g. `EXECUTABLE.EXE`) from the prefetch file |

### device

| Field | Description |
| ----- | ----------- |
| `name` | Set to "unknown" by parser; uploader fills from system_name |
| `type_id` | 0 (Unknown) |

### actor

Not populated (prefetch does not record who launched the process).

## Unmapped Fields

Prefetch-specific fields are stored in the `unmapped` object:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `prefetch_hash` | string | Prefetch file hash (hex, uppercase) |
| `run_count` | string | Total number of times the executable was run |
| `version` | string | Windows version from format version (30 = Windows 10/11, 31 = Windows 11) |
| `loaded_dll_count` | integer | Number of filenames/DLLs referenced |
| `loaded_dlls` | array of string | Loaded DLL/filename paths |
| `file_metrics_count` | integer | Number of file metrics entries |
| `file_metrics` | array | Objects with `filename`, `file_reference`, `flags` |
| `total_block_count` | long or string | Total block count (format-dependent) |
| `directories` | object | `count` and `paths` (unique directories referenced) |
| `source_file` | string | Input prefetch file path |
| `volumes` | array | Volume information (when `--volumes` used); each has `device_path`, `creation_time`, `serial_number`, `file_refs_count`, `directories_count`, etc. |
| `number_of_volumes` | integer | Number of volumes (when `--volumes` used) |

## Metadata

| Field | Value |
| ----- | ----- |
| `metadata.version` | "1.7.0" |
| `metadata.product` | {"name": "FindEvil Prefetch Parser", "version": "1.0"} |
| `metadata.profiles` | ["host"] |

## Case Metadata

The following fields are added by the Elasticsearch uploader (`prefetch2es.py`) and are not part of core OCSF:

| Field | Description |
| ----- | ----------- |
| `@timestamp` | Derived from `time` for Elasticsearch indexing |
| `type` | "prefetch" (artifact type) |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |

## Validation (Development)

When developing or changing the Prefetch OCSF output, validate before merging:

```bash
cd backend/processor/parsers/prefetch
python validate_prefetch_ocsf.py           # Validate sample via schema.ocsf.io API
python validate_prefetch_ocsf.py --no-api # Validate via pydantic-ocsf (no network)
python validate_prefetch_ocsf.py --live   # Validate live output from prefetch.py --ocsf (requires test .pf file)
```

Or POST sample records to `https://schema.ocsf.io/api/v2/validate`.
