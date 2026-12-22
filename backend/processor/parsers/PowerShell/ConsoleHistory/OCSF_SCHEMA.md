# Console History (PowerShell) OCSF Schema

## Overview

The Console History parser outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format. PowerShell Console History (`ConsoleHost_history.txt`) files record commands run in a user's PowerShell session. Each parsed command is mapped to an OCSF **Process Activity** (class 1007) **Launch** (activity_id 1) event so that console history can be queried and correlated with other OCSF process-execution data (e.g., Prefetch, EDR). The actor is populated from the file path (username) when available.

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

Console history files do **not** store per-command execution times. The parser applies the following rules:

| Command | `time` | `@timestamp` | Notes |
| ------- | ------ | ------------ | ----- |
| Last command in file | MFT `StandardInfoLastModified` (fallback: file stat mtime) | ISO 8601 from `time` | Append-only file: last line ≈ last write |
| All earlier commands | `0` | `1970-01-01T00:00:00.000Z` (sentinel) | `unmapped.execution_time_unknown: true`; UI shows "Unknown" |

- **Never** uses index/parse time (`datetime.now()`) as `@timestamp`.
- After parallel parsing, `enrich_console_history_timestamps` re-applies MFT lookup for last-command docs when MFT was indexed after console history.
- **command_index**: 1-based position in file (oldest first).
- **is_last_command**: `true` only for the final parsed command in the file.

## OCSF Objects Used

### process

| Field | Description |
| ----- | ----------- |
| `name` | Always `powershell.exe` |
| `command_line` | The parsed command string (single-line or multi-line) |

### device

| Field | Description |
| ----- | ----------- |
| `name` | Set to "unknown" by parser; uploader fills from system_name |
| `type_id` | 0 (Unknown) |

### actor

| Field | Description |
| ----- | ----------- |
| `user.name` | Windows username when derived from file path (e.g. path contains `Users/<name>/AppData/`); otherwise omitted |

## Unmapped Fields

Console-history-specific fields are stored in the `unmapped` object:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `source_file` | string | Relative path to the history file |
| `file_path` | string | Same as source_file |
| `file_name` | string | History file name (e.g. ConsoleHost_history.txt) |
| `file_extension` | string | File extension (e.g. txt) |
| `artifact_type` | string | "console_history" |
| `command_index` | integer | 1-based order in file (oldest first) |
| `is_last_command` | boolean | True for the most recent command |
| `execution_time_unknown` | boolean | True when `@timestamp` is the sentinel epoch (no real execution time) |

## Metadata

| Field | Value |
| ----- | ----- |
| `metadata.version` | "1.7.0" |
| `metadata.product` | {"name": "FindEvil Console History Parser", "version": "1.0"} |
| `metadata.profiles` | ["host"] |

## Case Metadata

The following fields are added by the Elasticsearch uploader and are not part of core OCSF:

| Field | Description |
| ----- | ----------- |
| `@timestamp` | Derived from `time` for Elasticsearch indexing |
| `type` | "console_history" (artifact type) |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |

## Validation (Development)

When developing or changing the Console History OCSF output, validate before merging:

```bash
cd backend/processor/parsers/PowerShell/ConsoleHistory
python validate_console_history_ocsf.py           # Validate sample via schema.ocsf.io API
python validate_console_history_ocsf.py --no-api   # Validate via pydantic-ocsf (no network)
python validate_console_history_ocsf.py --live     # Validate live output from parser (requires temp history file)
```

Or POST sample records to `https://schema.ocsf.io/api/v2/validate`.
