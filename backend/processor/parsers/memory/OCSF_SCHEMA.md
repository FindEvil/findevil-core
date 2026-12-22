# Memory image OCSF schema

Windows memory images analyzed with MemProcFS land in the **`memory`** Artifact family. Tickets 3–5 (#518 / #519 / #520) emit **process**, **network**, **module**, and **suspicious** rows.

Schema version: **OCSF 1.7.0**.

- [Process Activity (1007)](https://schema.ocsf.io/1.7.0/classes/process_activity)
- [Network Activity (4001)](https://schema.ocsf.io/1.7.0/classes/network_activity)
- [Module Activity (1005)](https://schema.ocsf.io/1.7.0/classes/module_activity)
- [Detection Finding (2004)](https://schema.ocsf.io/1.7.0/classes/detection_finding)
- Family and class choice: [ADR-0016](../../../../../docs/adr/0016-memory-image-analysis-memprocfs.md)

## Classes

| kind | Source | class_uid | activity_id | type_uid |
| --- | --- | --- | --- | --- |
| `process` | MemProcFS process list + cmdline/path/sid | 1007 | 1 Launch when create time known; else 99 Other | `1007*100+activity_id` |
| `network` | MemProcFS `maps.net()` TCP endpoints | 4001 | 1 Open (ESTABLISHED), 7 Listen, else 99 Other | `4001*100+activity_id` |
| `module` | MemProcFS `process.module_list()` | 1005 | 1 Load when load time known; else 99 Other | `1005*100+activity_id` |
| `suspicious` | MemProcFS FindEvil (`findevil.txt`) | 2004 | 1 Create when time known; else 99 Other | `2004*100+activity_id` |

Connections from memory stay in the **`memory`** index (`kind: network`), not the existing `network` Artifact family. Log source label: **Memory (live connections)**.

Suspicious signs are reported as the engine reports them (no new detection logic). Allowed FindEvil types: `PE_INJECT`, `PRIVATE_RWX`, `PRIVATE_RX`, `NOIMAGE_RWX`, `NOIMAGE_RX`, `PROC_NOLINK`, `PE_NOLINK`, `PEB_BAD_LDR`. Yara (`YR_*`) and other FindEvil types are dropped. Analysis enables MemProcFS forensic mode (`-forensic 1`) with Yara still disabled.

## Times

| kind | Time source |
| --- | --- |
| `process` | Earliest thread `time-create` FILETIME; exit from latest `time-exit` |
| `network` | Connection FILETIME from `maps.net()` when valid |
| `module` | Null unless the engine reports a load time |
| `suspicious` | Null unless the engine ties a time |

| Field | Meaning |
| --- | --- |
| `time` | Unix milliseconds when known |
| `capture_time_known` | `false` when time is missing (`time` is null) |

Bounded time-range Search excludes `capture_time_known: false` by default (ADR-0016).

## Envelope

Every record has `type` = `memory`, `kind`, `case_name`, `system_name`, `device.name` (Host), and:

| unmapped field | Meaning |
| --- | --- |
| `kind` | `process`, `network`, `module`, or `suspicious` |
| `processed_file_id` | Django ProcessedFile id for this parse |
| `image_sha256` | SHA-256 of the memory image bytes |
| `engine` | `memprocfs` |
| `engine_version` | Pinned version (for example `5.19.5`) |
| `os_build` | Windows build from `vmm.kernel.build` when known |
| `state` | TCP state name (network rows) |
| `base` / `size` | Numeric base and image size (module rows) |
| `sign_type` | FindEvil type name (suspicious rows) |
| `virtual_address` | Hex VA when the engine reports one (suspicious rows) |

Document ids are kind-specific hashes over case, system, image SHA-256, and the kind’s identifying fields.

## Process fields

| Concept | Path |
| --- | --- |
| Pid | `process.pid` |
| Ppid | `process.parent_process.pid` |
| Name | `process.name` |
| Path | `process.file.path` |
| Command line | `process.command_line` (unredacted) |
| User | `actor.user.uid` (token SID) |

## Network fields

| Concept | Path |
| --- | --- |
| Proto | `connection_info.protocol_name` (tcp) |
| Local address / port | `src_endpoint.ip` / `src_endpoint.port` |
| Remote address / port | `dst_endpoint.ip` / `dst_endpoint.port` |
| State | `unmapped.state` |
| Owning pid | `process.pid` |
| Time | `time` when the engine reports one |

## Module fields

| Concept | Path |
| --- | --- |
| Pid | `process.pid` / `actor.process.pid` |
| Module path | `module.file.path` |
| Base | `module.base_address` (hex) / `unmapped.base` |
| Size | `module.file.size` / `unmapped.size` |

## Suspicious fields

| Concept | Path |
| --- | --- |
| Pid | `process.pid` |
| Process name | `process.name` |
| Sign type | `unmapped.sign_type` / `finding_info.analytic.name` |
| Title | `finding_info.title` |
| Virtual address | `unmapped.virtual_address` |
| Engine detail | `finding_info.desc` / `unmapped.detail` (truncated; no page contents) |

Records never include raw strings or page contents. Credential extraction is out of scope.

## Read-only

The engine runs through the MemProcFS Python API with no FUSE mount. The module allowlist is `process`, `network`, `module`, and `suspicious` only.
