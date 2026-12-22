# UAL (User Access Logging) OCSF Schema

## Overview

The UAL parser outputs records in the **Open Cybersecurity Schema Framework (OCSF)** format. UAL tracks **remote access into Windows Servers** with a **Windows Server Role** (service type) attached. Each access record is mapped to a role-based OCSF **Network Activity** class (SMB, RDP, HTTP, etc.) to align with the DFIR use case of proving remote access when Event logs have rolled or been cleared.

**Important:** UAL "role" is NOT an IAM role. It is the Windows Server Role (service type) the user accessed—e.g., File Server (SMB), Remote Desktop Services, Web Server—installed via Server Manager → Add Roles and Features.

## References

- [CrowdStrike UAL overview](https://www.crowdstrike.com/en-us/blog/user-access-logging-ual-overview/)
- [DFIR Spot SUM UAL](https://www.thedfirspot.com/post/sum-ual-investigating-server-access-with-user-access-logging)
- [OCSF Schema Browser](https://schema.ocsf.io/)

## Access Records: Role-Based OCSF Class Selection

| UAL Role (role_description) | class_uid | OCSF Class | Rationale |
| --------------------------- | --------- | ---------- | --------- |
| File Server | 4006 | SMB Activity | SMB access (shares, PsExec, named pipes) |
| Remote Desktop Services, Remote Desktop Gateway | 4005 | RDP Activity | RDP remote desktop access |
| Remote Access | 4005 | RDP Activity | Remote access services |
| Web Server | 4002 | HTTP Activity | Web server access |
| FTP Server | 4008 | FTP Activity | FTP access |
| DHCP Server | 4004 | DHCP Activity | DHCP client requests |
| All others (AD DS, WSUS, Print, etc.) | 4001 | Network Activity | Generic network access |

## Classification Fields (Access Records)

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | per table above | Role-based (4001–4008) |
| `type_uid` | class_uid * 100 + 99 | e.g., 400599 for RDP Other |
| `activity_id` | 99 | Other (UAL is aggregated; we lack granular RDP/SMB activity type) |
| `category_uid` | 4 | Network Activity |
| `severity_id` | 1 | Informational |

## Timestamp Handling

UAL access records have two timestamps per record (**insert_date**, **last_access**). We emit **two OCSF records** per access for timeline coverage (one with `time` = insert_date, one with `time` = last_access). We only populate **start_time** (from insert_date—first access). We do **not** set **end_time**: last_access is the last time the UAL counter was updated, not when a session ended, so it must not be used as end_time.

| Record | `time` | `start_time` |
| ------ | ------ | ------------ |
| 1 | insert_date | insert_date |
| 2 | last_access | insert_date |

## OCSF Objects Used (Access Records)

### actor
| Field | Description |
| ----- | ----------- |
| `actor.user.name` | authenticated_user (domain\user) |

### src_endpoint
| Field | Description |
| ----- | ----------- |
| `ip` | Source IP address |
| `hostname` | DNS hostname (when correlated) |

### device
| Field | Description |
| ----- | ----------- |
| `name` | Target server name (system_name) — see **Device name priority** below |
| `type_id` | 0 (Unknown) |

**Device name priority:** When emitting OCSF (e.g. from `Current.mdb`), the parser loads a **hostname timeline** from a sibling `SystemIdentity.mdb` in the same directory: it reads all SYSTEM_IDENTITY rows (timestamp + hostname), sorts by time, then for **each** access or DNS record sets `device.name` to the hostname that was **in effect at that record’s time** (last SYSTEM_IDENTITY entry with timestamp ≤ event time). So if the machine was renamed from WIN-M5M48LSM8UB → DC-0 → DC-1, events after the last rename get DC-1; earlier events get the correct name for that time. If no sibling is found or the current file is already a SystemIdentity database, `device.name` is left empty/unknown and the Elasticsearch uploader (ual2es) fills it from the **path** (case/system folder name).

## Unmapped Fields (Access Records)

| Field | Type | Description |
| ----- | ---- | ----------- |
| `role_guid` | string | Windows Server Role GUID |
| `role_description` | string | Windows Server Role name (e.g., "File Server")—NOT IAM role |
| `insert_date` | string | First access timestamp |
| `last_access` | string | Last access timestamp |
| `tenant_id` | string | Tenant ID (if applicable) |
| `mac_address` | string | MAC address (when present for IPv6) |
| `source_file` | string | Source database filename |

## DNS Table Records: Device Inventory Info (5001)

**Source:** The UAL **DNS table** (in `Current.mdb` and GUID-named .mdb files). This table is **only populated when the server has the DNS Server role installed**. It stores historical IP↔hostname mappings (LastSeen, Address, HostName) and can aid in identifying client IPs when DHCP logs are not available.

**OCSF class:** We map each DNS table row to **Device Inventory Info (5001)** (Discovery category). This is inventory/discovery data (a table of resolutions), not network activity.

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 5001 | Device Inventory Info |
| `type_uid` | 500101 | 5001 * 100 + 1 |
| `activity_id` | 1 | Log |
| `category_uid` | 5 | Discovery |
| `severity_id` | 1 | Informational |

**Distinguishing from System Identity:** DNS table records include **`unmapped.ual_dns_table`: true**. System Identity records do not have `ual_dns_table` and have different unmapped fields (e.g. `build_number`, `machine_id`).

**Skipped rows:** Rows where the HostName column is an AD DNS zone name (e.g. **ForestDnsZones**, **DomainDnsZones**) are not emitted; those are partition names, not device hostnames.

### device (DNS table)

| Field | Description |
| ----- | ----------- |
| `name` | Hostname from the DNS table when present; otherwise system_name or "unknown" (same **device name priority** as access records: sibling SystemIdentity.mdb then path) |
| `ip` | IP address (Address column) when present — standard OCSF Device field |
| `type_id` | 0 (Unknown) |

### Unmapped fields (DNS table)

| Field | Type | Description |
| ----- | ---- | ----------- |
| `ual_dns_table` | boolean | true — identifies this 5001 record as coming from the UAL DNS table |
| `last_seen` | string | Raw LastSeen timestamp from table |
| `source_file` | string | Source database filename (e.g. Current.mdb) |

## System Identity Records: Device Inventory Info (5001)

**Source:** `SystemIdentity.mdb` (and optionally other .mdb files that contain a SYSTEM_IDENTITY table) at `C:\Windows\System32\LogFiles\Sum\`. This artifact holds server identification and role metadata; it is part of the UAL framework and is often retained 2–3 years. It can be used as a **host-list building** source: each record identifies a server (hostname, domain, OS build, manufacturer/model, etc.).

| Field | Value | Meaning |
| ----- | ----- | ------- |
| `class_uid` | 5001 | Device Inventory Info |
| `type_uid` | 500101 | 5001 * 100 + 1 |
| `activity_id` | 1 | Log |
| `category_uid` | 5 | Discovery |
| `severity_id` | 1 | Informational |

### device (System Identity)

| Field | Description |
| ----- | ----------- |
| `name` | **Hostname** from the SYSTEM_IDENTITY table when present (enables host-list building); otherwise system_name or "unknown" |
| `type_id` | 0 (Unknown) |

### Unmapped Fields (System Identity)

| Field | Type | Description |
| ----- | ---- | ----------- |
| `build_number` | string | OS build number (e.g. 17763, 20348) |
| `platform_id` | string | OS platform ID |
| `suite_mask` | string | OS suite mask |
| `timezone_raw` | string | Raw timezone value |
| `timezone` | string | Human-readable timezone (or "Invalid timezone value: ..." when raw out of range) |
| `manufacturer` | string | System manufacturer |
| `model` | string | System model |
| `source_file` | string | Source database filename (e.g. SystemIdentity.mdb, SystemIdentity_diff_host.mdb) |
| `identity_guid` | string | Identity GUID from SYSTEM_IDENTITY table |
| `machine_id` | string | Machine ID (dash-separated) |
| `hostname` | string | Computer/host name (same value used for `device.name` when present) |
| `domain` | string | Domain or WORKGROUP |
| `product_key_snippet` | string | Product key snippet when present |
| `counter_or_flags` | string | Counter or flags field |
| `snapshot_timestamp` | string | Snapshot/timestamp string from record |

## Validation (Development)

When developing or migrating parsers to OCSF, validate output manually (standalone script, no Django):

```bash
cd backend/processor/parsers/UAL
python validate_ual_ocsf.py --live    # Parse a local .mdb when present; otherwise validate the synthetic sample
python validate_ual_ocsf.py            # Validate sample via schema.ocsf.io API
python validate_ual_ocsf.py --no-api  # Validate via pydantic-ocsf (no network)
```

## Case Metadata

The following fields are added by the Elasticsearch uploader (`ual2es.py`) and are not part of core OCSF:

| Field | Description |
| ----- | ----------- |
| `@timestamp` | Derived from `time` for Elasticsearch indexing |
| `type` | "ual" (artifact type) |
| `case_name` | Case identifier |
| `system_name` | System/machine identifier |
