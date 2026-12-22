# SRUM OCSF Schema

## Overview

The SRUM parser indexes Windows System Resource Usage Monitor (`SRUDB.dat`)
rows as **Open Cybersecurity Schema Framework (OCSF)** Process Activity
events. Class choice is recorded in
[ADR 0014](../../../../docs/adr/0014-srum-ocsf-process-activity.md).

**Important:** each row's `time` is when SRUM wrote that **hour's totals**, not
an exact app start time. SRUM retains roughly 30 days and may lag up to about
an hour.

## Classification

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 1007 | Process Activity |
| `type_uid` | 100799 | Process Activity: Other |
| `activity_id` | 99 | Other (hourly aggregate, not a discrete launch) |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## Objects

### process

| Field | Description |
| ----- | ----------- |
| `name` | Basename of the resolved app path, or the full package/service string |
| `file.path` | Full resolved app path when the IdMap value looks path-like |

### actor

| Field | Description |
| ----- | ----------- |
| `user.uid` | Resolved user SID (`S-1-…`) from `SruDbIdMapTable` |

### device

| Field | Description |
| ----- | ----------- |
| `name` | Collection host / `system_name` |
| `type_id` | 0 (Unknown) |

## Unmapped fields (`unmapped.srum`)

All SRUM-specific fields from the Network Data Usage, Application Resource
Usage, and Network Connectivity tables live under `unmapped.srum`:

| Field | Tables | Description |
| ----- | ------ | ----------- |
| `srum_table` | all | `network_usage` / `app_resource_usage` / `network_connectivity` |
| `timestamp` | all | Row TimeStamp (UTC ISO-8601); same instant as OCSF `time` |
| `app_id` / `app_name` | all | Raw IdMap index + resolved app string (null if unresolved) |
| `user_id` / `user_sid` | all | Raw IdMap index + resolved SID (null if unresolved) |
| `interface_luid` / `l2_profile_id` | network tables | Interface / L2 profile IDs (not resolved to Wi-Fi names) |
| `bytes_sent` / `bytes_received` | network_usage | Byte counters |
| `connected_time` / `connect_start_time` | network_connectivity | Connected duration + start (UTC) |
| `foreground_*` / `background_*` / `face_time` | app_resource_usage | Cycle time, I/O bytes/ops, face time |
| `db_state` | all | `clean` / `dirty` (ESE header state) |
| `source_path` | all | Path of the `SRUDB.dat` evidence file |

## Case metadata (`srum2es.py`)

| Field | Description |
| ----- | ----------- |
| `@timestamp` | ISO-8601 derived from `time` |
| `type` | `srum` |
| `case_name` / `system_name` | Case / system identifiers |

## Validation

```bash
cd backend/processor/parsers/srum
python validate_srum_ocsf.py
python validate_srum_ocsf.py --no-api
```

## References

- [OCSF Process Activity 1.7.0](https://schema.ocsf.io/1.7.0/classes/process_activity)
- libyal esedb-kb SRUM format notes (public table/column names)
