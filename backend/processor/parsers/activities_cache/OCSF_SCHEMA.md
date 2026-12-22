# Activities cache OCSF schema

Indexed records from Windows `ActivitiesCache.db` (Connected Devices Platform).

OCSF **1.7.0**. Class split: [ADR-0005](../../../../docs/adr/0005-activities-cache-ocsf-classes.md). Clipboard plaintext: [ADR-0004](../../../../docs/adr/0004-activities-cache-clipboard-plaintext.md).

| Record kind | `unmapped.record_kind` | class_uid | activity_id | type_uid | category_uid |
|-------------|------------------------|-----------|-------------|----------|--------------|
| App engagement | `app_engagement` | 1007 Process Activity | 1 Launch | 100701 | 1 |
| Clipboard | `clipboard` | 1007 Process Activity | 1 Launch | 100701 | 1 |
| Other | `other` | 1007 Process Activity | 1 Launch | 100701 | 1 |
| Content opened | `content_opened` | 1001 File System Activity | 2 Read | 100102 | 1 |

`severity_id` is 1. `time` is Unix milliseconds UTC (`StartTime`, else last-modified).

## Objects

| Path | Used when |
|------|-----------|
| `process.name` | App engagement, clipboard, other |
| `file.path` / `file.name` | Content opened |
| `actor.user.name` | OS account from evidence path |
| `device.name` | Host / system name (uploader may fill) |

## unmapped

| Path | Meaning |
|------|---------|
| `record_kind` | `app_engagement` / `content_opened` / `clipboard` / `other` |
| `on_host` | true when origin device is this Host |
| `source_table` | `activity` or `activity_operation` |
| `activity_type` | Native ActivityType integer |
| `operation_type` | ActivityOperation.OperationType when present |
| `activity_id` | Row GUID |
| `app_display_name` | Payload appDisplayName |
| `display_text` | Payload displayText |
| `content_uri` | Payload content URI |
| `clipboard_text` | Clipboard plaintext (indexed) |
| `platform_device_id` | Native PlatformDeviceId |
| `active_duration_seconds` | UserEngaged duration |
| `source_path` | Evidence path of the database |

## Timestamps

SQLite values are Unix seconds (or already milliseconds if ≥ 10^12). Converted to Unix ms UTC.
