# Defender MP Log OCSF Schema

## Overview

The Defender MP Log parser outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format. Windows Defender Microsoft Protection Logs (`MPLog-*.log` and `MPDetection-*.log`) record detections, service events, version info, process impact, and telemetry. Events are mapped to two OCSF classes:

- **Detection Finding (2004)** for detections, alerts, service/version events, and operational events (MiniFilterBlocked, ResourceScan, Service, Version, ExclusionList, etc.).
- **Process Activity (1007)** for process-centric events (CommandLine, EstimatedImpact, BMTelemetry).

Artifact-specific fields are stored in `unmapped` so the frontend can branch on `event_type` and display all MP log event types.

## References

- [OCSF Detection Finding Class (2004)](https://schema.ocsf.io/1.7.0/classes/detection_finding)
- [OCSF Process Activity Class (1007)](https://schema.ocsf.io/1.7.0/classes/process_activity)
- [OCSF Schema Browser](https://schema.ocsf.io/)

## Classification Fields

### Detection Finding (class_uid 2004)

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 2004 | Detection Finding |
| `category_uid` | 2 | Findings |
| `activity_id` | 1 | Create (for detections, ResourceScan, MiniFilterBlocked) |
| `activity_id` | 99 | Other (for Service, Version, ExclusionList, OriginalFilename, EMS) |
| `type_uid` | 200401 | Detection Finding: Create (2004 * 100 + 1) |
| `type_uid` | 200499 | Detection Finding: Other (2004 * 100 + 99) |
| `severity_id` | 1 | Informational (Service, Version, Other) |
| `severity_id` | 4 | High (detections, ResourceScan, MiniFilterBlocked) |
| `status_id` | 1 | New |
| `impact_id` | 3 | High (set for alertable events: Detection, ResourceScan, MiniFilterBlocked) |
| `is_alert` | true | For Detection, ResourceScan, MiniFilterBlocked; false for Service/Version/Other |

### Process Activity (class_uid 1007)

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 1007 | Process Activity |
| `type_uid` | 100701 | Process Activity: Launch (1007 * 100 + 1) |
| `activity_id` | 1 | Launch |
| `category_uid` | 1 | System Activity |
| `severity_id` | 1 | Informational |

## Timestamp

- **time**: Event time in Unix milliseconds. The parser converts log timestamps (ISO or filetime) to Unix ms. The uploader derives `@timestamp` (ISO 8601) from `time` for Elasticsearch indexing.

## OCSF Objects Used

Objects are added only when the source log has the corresponding data (so not every event has `resources`, `malware`, `process`, or `observables`).

| Object | When present |
| ------ | ------------- |
| **finding_info** | Always (required); title/desc vary by event type. |
| **message** | Always. |
| **resources** | Detection/ResourceScan/MiniFilterBlocked when `file_path`, `cmdline`, `resource_path`, or `process_info` is present. |
| **malware** | Detection/Detection_add only when `av_signature` is present. |
| **observables** | **Detection Finding:** `file_path` → type_id 45; `cmdline` → type_id 13; `process_info.pid` or `process_id` → type_id 15. **Process Activity (1007):** Process ID (type_id 15) when `process.pid` present; for EstimatedImpact, file path (type_id 45) from `max_time_file` when present. |
| **process** | **Detection Finding:** when `process_name`/`process_id` (e.g. MiniFilterBlocked, EMS) or when Detection/Detection_add with `process_info`; optional `created_time` when `process_info.process_start` exists. **Process Activity (1007):** always present (CommandLine, EstimatedImpact, BMTelemetry). |
| **file** | Detection Finding only, when `file_path` is present (Detection, Detection_add, MiniFilterBlocked, ResourceScan). OCSF File object: `path`, `name` (basename), `type_id` 1 (Regular File) or 8 (Executable for .exe, .bat, .cmd, .com, etc.). |
| **evidences** | Detection Finding only, when file or process target exists. Array of [Evidence Artifacts](https://schema.ocsf.io/1.7.0/objects/evidences): one entry with `file` (same as top-level file) when `file_path` present, and/or one entry with `process` (same as top-level process) when Detection/Detection_add with `process_info`. |

### finding_info (Detection Finding events, required)

| Field | Requirement | Description |
| ----- | ----------- | ----------- |
| `uid` | Required | Stable unique id for the finding (SHA-256 hash of time + title + desc + file_path/cmdline). |
| `title` | Recommended | Short title (e.g. detection signature, "Service started", "Resource Scan"). |
| `desc` | Optional | Description or message from the log. |

### message (recommended)

Human-readable description of the finding. For detections: `"Microsoft Defender detection: {av_signature} ({detection_type}): {file_path or cmdline}."`

### resources (recommended)

Array of [Resource Details](https://schema.ocsf.io/1.7.0/objects/resource_details) describing the affected target. Each entry has `name`, `role_id` (1 = Target), and optional `type` ("file", "cmdline", "process"). Populated for Detection, Detection_add, ResourceScan, MiniFilterBlocked when `file_path`, `cmdline`, `resource_path` (ResourceScan), or `process_info` is present.

### malware (optional)

Array of [Malware](https://schema.ocsf.io/1.7.0/objects/malware) objects for Detection/Detection_add when an AV signature exists. Each entry has `name`, `uid` (signature string), `provider` ("Microsoft Defender"), and `classification_ids` (see mapping below).

#### detection_category to malware classification_id

| Defender detection_category | OCSF classification_id | Meaning |
| ---------------------------- | ----------------------- | ------- |
| Trojan | 18 | Trojan |
| Ransom, Ransomware | 10 | Ransomware |
| Virus | 19 | Virus |
| Worm | 22 | Worm |
| Backdoor | 2 | Backdoor |
| Adware | 1 | Adware |
| Spyware | 17 | Spyware |
| Rootkit | 15 | Rootkit |
| Exploit | 8 | Exploit |
| Behavior, other | 99 | Other |

### observables (recommended)

Array of [Observable](https://schema.ocsf.io/1.7.0/objects/observable) objects. Added only when the corresponding data is present:

| Data present | type_id | Description |
| ------------ | ------- | ----------- |
| `file_path` | 45 | File Path – full path to the file. |
| `cmdline` | 13 | Command Line – command line string (truncated to 2000 chars). |
| `process_info.pid` or `process_id` | 15 | Process ID – process identifier. |

So **file-only** detections get only the file path observable; **process-only** detections get only the process ID observable (and top-level `process` when `process_info` exists); **cmdline** detections get the command-line observable.

**Process Activity (1007)** events may include `observables` when data is present: Process ID (type_id 15) when `process.pid` is set; for EstimatedImpact, a file path observable (type_id 45) from `max_time_file` (truncated to 2000 chars).

### file (Detection Finding, when applicable)

Top-level [File](https://schema.ocsf.io/1.7.0/objects/file) object for the affected file. Added only when `file_path` is present on Detection, Detection_add, MiniFilterBlocked, or ResourceScan events.

| Field | Description |
| ----- | ----------- |
| `path` | Full path to the file (e.g. `C:\Windows\2.bat`). |
| `name` | Basename of the path (e.g. `2.bat`). |
| `type_id` | 1 = Regular File (default), 8 = Executable File when extension is .exe, .bat, .cmd, .com, .ps1, .vbs, .js, .scr. |

### evidences (Detection Finding, when applicable)

Array of [Evidence Artifacts](https://schema.ocsf.io/1.7.0/objects/evidences). Each entry has either `file` (File object) or `process` (Process object). Populated when the finding has a file target (`file_path`) and/or a process target (Detection/Detection_add with `process_info`). The same `file` or `process` object is reused from the top-level `file` and `process` fields.

### process (when applicable)

| Field | Description |
| ----- | ----------- |
| `name` | Process image name or executable name; for EstimatedImpact when empty, "System" (pid 4) or "Idle" (pid 0) when applicable. |
| `command_line` | Full command line (CommandLine events). |
| `pid` | Process ID when available. |
| `created_time` | Process start time in Unix ms (Detection process events only; from Windows FILETIME `process_info.process_start` when present). |

For **Detection/Detection_add** with `detection_type` "process", the top-level `process` object is populated from `unmapped.process_info` (pid, process_id) and `unmapped.process_image_name`; when the log provides `process_info.process_start` (Windows FILETIME), it is converted to `process.created_time` (Unix ms). For **Process Activity** events (CommandLine, EstimatedImpact, BMTelemetry), `process` is always present (name, optional command_line, pid as available).

### device

| Field | Description |
| ----- | ----------- |
| `name` | Set to "unknown" by parser; uploader fills from system_name |
| `type_id` | 0 (Unknown) |

### actor

Rarely populated; can be set when username is derivable from context.

## Unmapped Fields

All MP log–specific fields are stored in `unmapped` so the UI can render all event types. The frontend uses `unmapped.event_type` to branch.

| Field | Type | Description |
| ----- | ---- | ----------- |
| `event_type` | string | Event type (Detection, Service, Version, CommandLine, EstimatedImpact, BMTelemetry, ResourceScan, MiniFilterBlocked, ExclusionList, OriginalFilename, EMS) |
| `log_type` | string | "mplog" or "detection" |
| `artifact_type` | string | "mplog" |
| `av_signature` | string | Full AV signature (e.g. "Ransom:Win64/Ransomhub.B") |
| `detection_type` | string | "file", "cmdline", or "process" |
| `detection_category` | string | e.g. "Ransom", "Behavior", "Trojan" |
| `detection_platform` | string | e.g. "Win64", "Win32" |
| `detection_name` | string | Signature name |
| `file_path` | string | Affected file path |
| `cmdline` | string | Command line (for cmdline detections) |
| `process_info` | object | `pid`, `process_id`, `process_start` |
| `service_action` | string | "started" or "stopped" |
| `service_name` | string | Service display name |
| `service_id` | string | Service identifier |
| `message` | string | Raw message text |
| `exit_code` | integer | Exit code (service stopped) |
| `version_info` | object | `product`, `service`, `engine`, `as_version`, `av_version` |
| `process_image_name` | string | Process image (EstimatedImpact) |
| `process_id` | string | PID |
| `total_time` | long | Total time (EstimatedImpact) |
| `scan_count` | long | Scan count |
| `max_time` | long | Max time |
| `max_time_file` | string | File with max time |
| `estimated_impact` | string | Impact string |
| `impact_percentage` | float | Impact percentage |
| `taint_info` | object | `friendly`, `reason`, `modules`, `parents` |
| `is_friendly` | boolean | Whether process is friendly |
| `operations` | array | Operations list (BMTelemetry) |
| `engine` | string | e.g. "command line" |
| `executable` | string | Executable name (CommandLine) |
| `command` | string | Command part (CommandLine) |
| `full_command` | string | Full command line |
| `path_with_drive` | string | Exclusion path with drive |
| `path_with_device` | string | Exclusion path with device |
| `original_filename` | string | Original filename |
| `full_path` | string | Full path |
| `hr_code` | string | HR code |
| `process_name` | string | Process name (single-line events) |
| `status` | string | Status (e.g. MiniFilterBlocked) |
| `sig_seq` | string | Signature sequence (EMS) |
| `start_time` | string | ResourceScan start time (ISO) |
| `result_count` | integer | ResourceScan result count |
| `number_of_resources` | integer | ResourceScan resource count |
| `severity` | integer | ResourceScan severity |
| `creationtime` | string | BMTelemetry creation time |
| `imagepath` | string | Image path (BMTelemetry) |
| `processid` | string | Process ID (BMTelemetry) |
| `source_file` | string | Input log file path (optional) |

## Metadata

| Field | Value |
| ----- | ----- |
| `metadata.version` | "1.7.0" |
| `metadata.product` | {"name": "FindEvil Defender MP Log Parser", "version": "1.0"} |
| `metadata.profiles` | ["host"] |

## Case Metadata

The following fields are added by the Elasticsearch uploader and are not part of core OCSF:

| Field | Description |
| ----- | ----------- |
| `@timestamp` | Derived from `time` for Elasticsearch indexing |
| `type` | "defender" (artifact type) |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |

## Validation (Development)

When developing or changing the Defender MP Log OCSF output, validate before merging:

```bash
cd backend/processor/parsers/defender/mplog
python validate_mplog_ocsf.py           # Validate sample via schema.ocsf.io API
python validate_mplog_ocsf.py --no-api  # Validate via pydantic-ocsf (no network)
python validate_mplog_ocsf.py --live    # Validate live output from parser (requires test .log file)
```

Or POST sample records to `https://schema.ocsf.io/api/v2/validate`.
