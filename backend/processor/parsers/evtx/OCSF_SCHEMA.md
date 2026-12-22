# EVTX to OCSF Schema Mapping

This document describes how Windows EVTX events (from fe-evtx JSONL) are converted to OCSF for the `evtx` index. It supports the user dashboard (actor.user.name, src_endpoint.ip) and distinguishes RDP (class_uid 4005) from other Authentication (class_uid 3002).

**Event Dossiers (field-by-field mapping):**

- [Security 4624 — Successful logon](event_dossiers/4624/README.md) (full `Event.System` / `EventData` tables, samples, `Data[]` index notes)

**References:**

- [JPCERT/CC lateral movement report](https://www.jpcert.or.jp/english/pub/sr/20170612ac-ir_research_en.pdf), Section 3.5.1 RDP (Remote Desktop Protocol)
- [FRSecure RDP connection event logs](https://frsecure.com/blog/rdp-connection-event-logs/)

**OCSF version:** 1.7.0 (metadata.product.version in records).

---

## Global metadata and `unmapped.evtx_system` (all EVTX)

Every indexed record—**known converters, RDP, and generic Event Log Activity (1008)**—gets:

- **`metadata`**: base `version`, `product`, `profiles` plus fields derived from **`Event.System`** where present (Sigma / OCSF–aligned naming; see [`parsers/ocsf.py`](../ocsf.py) for rule-side field names):

| Field | Source (`Event.System`) |
|-------|-------------------------|
| `event_code` | `EventID` (string, e.g. `"4624"`) |
| `log_name` | `Channel` |
| `log_source` | `Microsoft-Windows-EVTX/{Channel}` |
| `log_provider` | `Provider` → `#attributes.Name`; if absent, **`"Windows"`** (EventData `Provider_Name` on Security can still fill or override the placeholder via Sigma merge) |
| `original_event_uid` | `EventRecordID` (string) |
| `original_time` | `TimeCreated` / `TimeCreated_attributes` → `SystemTime` (ISO string) |
| `correlation_uid` | `Correlation` → `#attributes.ActivityID` |
| `log_format` | `"json"` (fe-evtx JSONL) |

- **`unmapped.evtx_system`**: structured snapshot of System (provider, task, execution, `system_time`, …) for queries without parsing nested raw JSON.

- **`metadata.profiles`**: always includes **`host`**.

### Universal OCSF baseline (all EVTX, mapping 2.7+; RDPClient outbound 2.8+)

After the specialized or generic converter, **`_apply_evtx_baseline_ocsf`** fill-gaps Host-profile and common EventData fields. Converter-set values are never overwritten.

| OCSF | Source (when present) |
|------|------------------------|
| `device.hostname` / `device.domain` / `device.os` | `Event.System.Computer` (FQDN split); OS always Windows |
| `actor.user.{name,domain,uid}` | Subject* preferred, then Target* / User / UserId / AccountName; SID via trustworthy filter (`TargetSid` alias supported) |
| `user.{name,domain,uid}` | Target* preferred (Sigma account-of-interest), then Subject*; `TargetSid` → `user.uid` |
| `actor.session.uid` + `unmapped.logon_id` | SubjectLogonId → TargetLogonId → LogonId |
| `actor.process` / `process` (+ parent) | ProcessId/Image/CommandLine **and** CallerProcess*/ClientProcess* |
| `src_endpoint` / `dst_endpoint` | IpAddress, SourceAddress, WorkstationName, DestAddress, ports |
| `logon_type_id` | LogonType (any channel) |
| `status_code` | Status / SubStatus / FailureCode |
| `win_service.*` | ServiceName / ServiceFileName / ImagePath |
| `severity_id` | System `Level` when still default Informational |

**EventData fidelity (2.7+):** `_event_data` expands named `Data[]` (`Name`/`#text`) into keyed fields and retains `_data_raw`. Positional layouts for known EIDs (including 4798/5379) are mapped by index. Generic 1008 keeps full trees in `evtx_raw`.

**Subject vs Target:** Subject → `actor`, Target → top-level `user`. Auth converters that already set Target as actor are left alone.

**All converters** (including generic **1008**) set **`unmapped.evtx_event_data`** (EventData + UserData). Generic 1008 also keeps the full tree in top-level **`evtx_raw`**.

### Sigma Security EventData → OCSF (Security channel only)

For **`Channel` = Security** (normalized), EventData fields are merged per **`SIGMA_SECURITY_EVENTDATA_TO_OCSF`** in [`ocsf_field_mappings.py`](../ocsf_field_mappings.py) (imported by [`evtx_ocsf.py`](evtx_ocsf.py) and [`ocsf.py`](../ocsf.py)). **`Provider_Name` → `metadata.log_provider`** in both pipelines.

Examples: `TargetUserName` → **`user.name`**, `LogonType` → **`logon_type_id`**, `IpAddress` → **`src_endpoint.ip`**, `WorkstationName` → **`src_endpoint.name`**, `ServiceName` / `ServiceFileName` → **`win_service.name`** / **`win_service.cmd_line`**, `Provider_Name` → **`metadata.log_provider`** when System did not already set a non-placeholder provider (does not overwrite e.g. `Microsoft-Windows-Security-Auditing`), many others as top-level or nested keys per that table. Placeholder values (`-`, `N/A`, empty) are skipped; `metadata.event_code` from EventData `EventID` is not applied if **`metadata.event_code`** was already set from **`Event.System`**.

---

## Dispatch key: (Channel, EventID)

Event ID alone is not unique across channels. The converter dispatches on **(channel, event_id)**. Channel is normalized (lowercase) for lookup.

| Channel (normalized) | Event ID | Description | OCSF class_uid | Notes |
|----------------------|----------|-------------|-----------------|-------|
| Security | 4624 | Successful logon | 4005 if Logon Type 10 or 7, else 3002 | Type 10 = RDP; Type 7 = RDP reconnect; promotes `actor.user.uid` + `unmapped.logon_id` |
| Security | 4625 | Failed logon | 3002 | disposition_id = Failed |
| Security | 4627 | Group membership at logon | 3002 | `unmapped.group_names` / `group_sids` |
| Security | 4634 | Logoff | 3002 | activity_id Logoff |
| Security | 4647 | User-initiated logoff | 3002 | activity_id Logoff |
| Security | 4648 | Explicit credentials (RunAs) | 3002 | activity_id Other |
| Security | 4672 | Special privileges assigned | 3002 | `unmapped.privilege_names` (Se*) |
| Security | 4798 | Local group membership enumerated | 1008 | Subject→`actor`, Target→`user`, CallerProcess→`process` |
| Security | 5379 | Credential Manager credentials read | 1008 | `resources[].name` / `unmapped.credential_target`; ClientProcess→`process.pid` |
| Security | 1100 | Event Log service shut down | 1008 | activity_id Other (no Subject SID) |
| Security | 1102 | Security log cleared | 3002 | activity_id Other; actor.user + session + resources |
| **System** | **104** | Non-Security log cleared (Application / PowerShell / Setup / …) | 3002 | activity_id Other; cleared channel + actor.user/session |
| Security | 4697 | Service installed | **201004** | Windows Service Activity |
| System | 7045 | Service installed | **201004** | Windows Service Activity |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 1149 | RDP authentication succeeded (inbound) | 4005 | src=client IP (Param3); dst=this host; `rdp_role=server`; message from→to |
| **Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational** | **1149** | RDP authentication succeeded (inbound) | 4005 | Same converter as LSM 1149 |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 21 | RDP session logon succeeded | 4005 | Session start |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 22 | RDP Shell start notification | 4005 | type_uid 400599 |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 23 | RDP session logged off | 4005 | type_uid 400599 |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 24 | RDP session disconnected | 4005 | type_uid 400599 |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 25 | RDP reconnecting to existing session | 4005 | type_uid 400599 |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 40 | RDP session disconnected (reason) | 4005 | type_uid 400599; unmapped.rdp_disconnect_reason 0–12 |
| **Microsoft-Windows-TerminalServices-RDPClient/Operational** | **1024** | Outbound RDP client connecting | 4005 | type_uid 400501; **src_endpoint**=initiating host (Computer); **dst_endpoint**=Server Name Value; `rdp_role=client` |
| Microsoft-Windows-TerminalServices-RDPClient/Operational | 1025 | Outbound RDP client connected | 4005 | Same endpoints as 1024; disposition Success from EID (not Keywords) |

**Not in table** (e.g. Windows Error Reporting 1001, Sysmon, Application): **Event Log Activity (1008)** — class_uid 1008, type_uid 100899, category_uid 1 (System Activity), with full raw event in top-level **`evtx_raw`**. These are **not** treated as authentication.

### Tier 2 — PowerShell and Defender (implemented)

| Channel (normalized) | Event ID | OCSF class_uid | activity_id | type_uid | Notes |
|----------------------|----------|----------------|-------------|----------|-------|
| Windows PowerShell | 400 | 1007 Process Activity | 1 Launch | 100701 | `process.command_line` ← HostApplication blob |
| Windows PowerShell | 403 | 1007 Process Activity | 2 Terminate | 100702 | Pair with 400 via `unmapped.ps_host_id` |
| Windows PowerShell | 600 | 1009 Script Activity | 99 Other | 100999 | `unmapped.provider_name` |
| Microsoft-Windows-PowerShell/Operational | 4103 | 1009 Script Activity | 99 Other | 100999 | `script.script_content` ← Payload |
| Microsoft-Windows-PowerShell/Operational | 4104 | 1009 Script Activity | 1 Execute | 100901 | `script.script_content` ← ScriptBlockText |
| Microsoft-Windows-Windows Defender/Operational | 1116 | 2004 Detection Finding | 1 Create | 200401 | Malware detected |
| Microsoft-Windows-Windows Defender/Operational | 1117 | 2004 Detection Finding | 2 Update | 200402 | Remediation action |

PowerShell events populate `unmapped.ps_host_id`, `unmapped.ps_runspace_id`, and `unmapped.ps_session_key` for hunt sequencing.

Sysmon events on `Microsoft-Windows-Sysmon/Operational` fall through to generic **1008** (stub registration only).

### Sigma 4624 query expansion

Security **4624** is ingested as class **3002** (network/interactive) or **4005** (RDP LogonType 7/10). Sigma rules map 4624 to 3002 statically. At query time, [`sigma_evtx_query.py`](../sigma_evtx_query.py) `expand_evtx_4624_class_uid_filters()` expands `class_uid: 3002` to `bool.should` [**3002**, **4005**] when `metadata.event_code` is 4624.

---

## OCSF class and type IDs

- **Authentication (3002)**  
  - category_uid: 3 (Identity & Access Management)  
  - type_uid: 300201 (Logon), 300202 (Logoff), 300299 (Other)  
  - severity_id: 1 (Informational)  
  - disposition_id: 1 (Success), 2 (Failure for 4625)

- **RDP Activity (4005)**  
  - category_uid: 4 (Network Activity)  
  - type_uid: 400501 (Connect) for session start / 4624 type 10 or 7 / 1149 / 21; 400599 (Other) for 22, 23, 24, 25, 40  
  - severity_id: 1

- **Network Activity (4001)** — Windows Firewall policy / rule changes  
  - category_uid: 4 (Network Activity)  
  - type_uid: 400199 (Other)  
  - activity_id: 99 (Other)  
  - severity_id: 1  
  - Semantic change type in `unmapped.firewall_change_activity`: `create` (4946), `update` (4947), `delete` (4948), `other` (4950/4954/4956–4958)  
  - Rule id/name/profile in `unmapped.firewall_rule_id` / `firewall_rule_name` / `firewall_profile` when present  
  - Connection allow/block (5156/5157) is **not** mapped in this family

- **Event Log Activity (1008)** — generic/unknown EVTX only  
  - category_uid: 1 (System Activity)  
  - type_uid: 100899 (Other)  
  - severity_id: 1  
  - Full raw event in top-level `evtx_raw`; not used for login/auth.

---

## EVTX login/auth events — full fields

These are the **only** EVTX (channel, event_id) pairs we treat as login or authentication. All others go to Event Log Activity (1008).

### Security channel — Authentication (3002)

| Event ID | Description | class_uid | type_uid | activity_id | category_uid | disposition_id | Unmapped (extra) | actor | src_endpoint |
|----------|-------------|-----------|----------|-------------|--------------|----------------|------------------|-------|--------------|
| **4624** | Successful logon (non-RDP) | 3002 | 300201 | 1 (Logon) | 3 (IAM) | 1 (Success) | logon_type, is_rdp=false | TargetDomainName\\TargetUserName (normalized) | IpAddress (if not local) |
| **4625** | Failed logon | 3002 | 300201 | 1 (Logon) | 3 (IAM) | 2 (Failure) | logon_type, is_rdp=false, status_code | TargetDomainName\\TargetUserName | IpAddress (if not local) |
| **4634** | Logoff | 3002 | 300202 | 2 (Logoff) | 3 (IAM) | — | is_rdp=false | TargetDomainName\\TargetUserName | — |
| **4647** | User-initiated logoff | 3002 | 300202 | 2 (Logoff) | 3 (IAM) | — | is_rdp=false | TargetDomainName\\TargetUserName | — |
| **4648** | Explicit credentials (RunAs) | 3002 | 300299 | 99 (Other) | 3 (IAM) | — | is_rdp=false, target_user | SubjectDomainName\\SubjectUserName | — |
| **104** | Non-Security log cleared | 3002 | 300299 | 99 (Other) | 3 (IAM) | — | is_rdp=false, **logon_id**, **cleared_log_channel** | **actor.user** name/domain/uid; **actor.session.uid**; **resources[]** = cleared channel | — |
| **1102** | Security log cleared | 3002 | 300299 | 99 (Other) | 3 (IAM) | — | is_rdp=false, **logon_id**, cleared_log_channel=Security | **actor.user** name/domain/uid; **actor.session.uid**; **resources[]**=Security | — |
| **1100** | Event Log service shut down | 1008 | 100899 | 99 (Other) | 1 (System) | — | event_log_service_shutdown=true | — (no Subject SID) | — |

**Common base fields (all):** time (Unix ms), device.name (Computer), metadata (version 1.7.0, product FindEvil EVTX Parser), unmapped.channel, unmapped.event_id.

**Source fields:**  
- 4624/4625: EventData TargetUserName, TargetDomainName, LogonType, IpAddress; 4625 also EventData Status → unmapped.status_code. **All Tier 1 Security/System/TS dedicated converters** store full EventData (and UserData when present) in `unmapped.evtx_event_data` plus `unmapped.evtx_system`.  
- 4634/4647: EventData TargetUserName, TargetDomainName.  
- 4648: EventData SubjectUserName, SubjectDomainName, TargetUserName, TargetDomainName.  
- 104/1102: UserData.LogFileCleared **SubjectUserSid** (→ ``actor.user.uid``, the account that cleared the log), SubjectUserName → ``actor.user.name`` + SubjectDomainName → ``actor.user.domain`` (split, not ``DOMAIN\\user``), SubjectLogonId → ``actor.session.uid`` (+ ``unmapped.logon_id``), cleared channel → ``resources[]`` and ``unmapped.cleared_log_channel``. Device gets ``hostname`` / DNS ``domain`` / ``os`` (Windows). For **104** the **Channel** field names which log was wiped (Application, Windows PowerShell, Microsoft-Windows-PowerShell/Operational, Setup, System, …). There is no separate PowerShell Event ID for log clear — clearing PS logs emits System **104**. Severity Medium. ``metadata.sequence`` = EventRecordID.
- 1100: Event Log service shut down (Security); no Subject SID — correlate temporally with 104/1102.

### Security 4624 — RDP branch (Logon Type 10 or 7)

| Event ID | When | class_uid | type_uid | activity_id | category_uid | disposition_id | Unmapped | actor | src_endpoint |
|----------|------|-----------|----------|-------------|--------------|----------------|---------|-------|--------------|
| **4624** | LogonType 10 (RemoteInteractive) or 7 (Unlock/RDP reconnect) | 4005 | 400501 | 1 | 4 (Network) | 1 (Success) | logon_type, is_rdp=true | TargetDomainName\\TargetUserName | IpAddress |

Same EventData as 4624 auth; only the LogonType branch (10 or 7) changes the class to RDP Activity.

### TerminalServices-LocalSessionManager/Operational — RDP (4005)

| Event ID | Description | class_uid | type_uid | activity_id | category_uid | Unmapped | actor | src_endpoint |
|----------|-------------|-----------|----------|-------------|--------------|----------|-------|--------------|
| **1149** | RDP authentication succeeded (inbound) | 4005 | 400599 | 99 | 4 (Network) | is_rdp, rdp_role=server | Param2\\Param1 | Param3 (client) → src; Computer → dst |
| **21** | RDP session logon succeeded | 4005 | 400501 | 1 | 4 (Network) | is_rdp=true | EventData User | Source Network Address / SourceAddress |
| **22** | RDP Shell start | 4005 | 400599 | 99 | 4 (Network) | is_rdp=true | EventData User | Source Network Address / SourceAddress |
| **23** | RDP session logged off | 4005 | 400599 | 99 | 4 (Network) | is_rdp=true | EventData User | Source Network Address / SourceAddress |
| **24** | RDP session disconnected | 4005 | 400599 | 99 | 4 (Network) | is_rdp=true | EventData User | Source Network Address / SourceAddress |
| **25** | RDP reconnecting to existing session | 4005 | 400599 | 99 | 4 (Network) | is_rdp=true | EventData User | Source Network Address / SourceAddress |
| **40** | RDP session disconnected (reason) | 4005 | 400599 | 99 | 4 (Network) | is_rdp=true, rdp_disconnect_reason (0–12) | EventData User | Source Network Address / SourceAddress |

### TerminalServices-RDPClient/Operational — outbound RDP (4005)

Client-side channel (machine initiating RDP). Keywords like `0x4000…` are operational bits — preserve under `unmapped.evtx_system.keywords`; do **not** map them to Audit Success/Failure.

| Event ID | Description | class_uid | type_uid | activity_id | category_uid | unmapped | src_endpoint | dst_endpoint |
|----------|-------------|-----------|----------|-------------|--------------|----------|--------------|--------------|
| **1024** | ClientActiveX trying to connect | 4005 | 400501 | 1 | 4 (Network) | is_rdp, rdp_role=client, rdp_server | System.Computer (initiating host) | EventData Value (Server Name) |
| **1025** | ClientActiveX connected | 4005 | 400501 | 1 | 4 (Network) | same; disposition Success from EID | System.Computer | EventData Value (Server Name) |

`System.Security.UserID` (when present) → `actor.user.uid`. Short `message`: `RDP client connecting from HOST to …` / `RDP client connected from HOST to …`.

**Source fields:**  
- 1149: UserData.EventXML Param1 (user), Param2 (domain), Param3 (IP).  
- 21, 22, 23, 24, 25, 40: EventData User, "Source Network Address" or "SourceAddress"; 40 also Reason/DisconnectReason/ReasonCode → unmapped.rdp_disconnect_reason.

**Common base (all):** time, device.name, metadata, unmapped.channel, unmapped.event_id.

---

## Required fields for user dashboard

- **actor.user.name**: Normalized `domain\user` (same as `user_artifacts.normalize_username_canonical`): domain lowercase, strip `.local` — **except 104/1102**, which use split OCSF fields (`actor.user.name` = SAM, `actor.user.domain` = SubjectDomainName) plus `actor.session.uid` and `resources[]` for the cleared log.
  - 4624/4625: EventData TargetDomainName + TargetUserName  
  - 1149: UserData.EventXML Param2 (domain) + Param1 (user)  
  - 21, 22, 23, 24, 25, 40: EventData User (parsed as domain\user when present)
  - 104/1102: UserData.LogFileCleared or EventData SubjectUserName/SubjectDomainName/SubjectLogonId
- **src_endpoint.ip**: EventData IpAddress (4624/4625); Param3 (1149); EventData "Source Network Address" or "SourceAddress" (21, 24, 25, 40). Omitted or "-" when empty/local.
- **device.name**: Event.System.Computer (target host).
- **time**: Unix milliseconds from Event.System.TimeCreated_attributes.SystemTime.

---

## Unmapped (EVTX-specific)

Stored in **unmapped** for UI and analytics:

| Field | Description |
|-------|-------------|
| channel | Event.System.Channel (e.g. Security, Microsoft-Windows-TerminalServices-LocalSessionManager/Operational) |
| event_id | Windows EventID (e.g. 4624, 1149) |
| logon_type | For 4624/4625: EventData LogonType (2, 3, 10, etc.) |
| is_rdp | Boolean for 4624 type 10/7, 1149, 21, 22, 23, 24, 25, 40 |
| logon_id | TargetLogonId / SubjectLogonId (Identity first-class) |
| linked_logon_id | TargetLinkedLogonId when present |
| ts_session_id | Terminal Services SessionID |
| group_names / group_sids | From Security 4627 GroupMembership |
| privilege_names | From Security 4672 PrivilegeList (Se*) |
| rdp_disconnect_reason | For event 40 only: disconnect reason code 0–12 (FRSecure: 0=no info, 5=user connected elsewhere, 11=user disconnected, 12=user logged off) |
| raw_evtx_event | Legacy **1008** generic events only (stripped at index) |
| evtx_event_data | **All Tier 1 dedicated converters**: full parsed **EventData** (+ UserData when applicable) |
| evtx_system | **All EVTX records**: structured summary of **Event.System** |

Identity also promotes trustworthy `TargetUserSid` / `SubjectUserSid` → **`actor.user.uid`** (placeholders like `S-1-0-0` are omitted).

---

## Logon type reference (Security 4624)

- 2 = Interactive  
- 3 = Network  
- 4 = Batch  
- 5 = Service  
- 7 = Unlock (RDP reconnect per FRSecure)  
- 8 = NetworkCleartext  
- 9 = NewCredentials  
- **10 = RemoteInteractive (RDP)**  
- 11 = CachedInteractive  

---

## Index mapping

The `evtx` index (alias → physical **`evtx-v2`**, mapping version **2.0**) includes OCSF-friendly fields: `actor.user.name` (text + keyword), `src_endpoint.ip` (ip), `class_uid`, `type_uid`, `unmapped` (object), `metadata` (object), plus `type` (keyword) and `case_name` / `system_name` for filtering and user aggregation.

### Index reset (test / dev)

Legacy physical index `evtx` (v1) is disposable in test environments. Reset to a fresh v2 index:

```bash
cd backend && python manage.py migrate_evtx_index --reset
# Re-upload or re-parse EVTX evidence
```

Optional: `--reindex` copies legacy data before delete; `--keep-legacy` skips deleting the old physical index.
