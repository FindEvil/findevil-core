# Event Dossier: Windows Security 4624

### Windows Security 4624 — An account was successfully logged on

- **Event code**: 4624  
- **Channel**: `Security`  
- **Description**: Successful account logon (EVTX → OCSF in this codebase).  
- **References**  
  - [Microsoft Learn — Audit Success 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)  
  - [Ultimate Windows Security — 4624](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4624)  
  - [OCSF examples (pattern reference)](https://github.com/ocsf/examples/tree/main/mappings/markdown/Microsoft/Windows%20Events/4624) — upstream uses older OCSF wording; this repo uses **OCSF 1.7.0** and FindEvil field names from **fe-evtx**.

### OCSF (this parser)

| Branch | `class_uid` | `category_uid` | `type_uid` | `activity_id` | `disposition_id` |
|--------|-------------|----------------|------------|---------------|------------------|
| Logon type **not** 7 or 10 | **3002** (Authentication) | 3 (IAM) | **300201** | 1 (Logon) | 1 (Success) |
| Logon type **7** or **10** (RDP / reconnect) | **4005** (RDP Activity) | 4 (Network) | **400501** | 1 | 1 (Success) |

`metadata.version` is **1.7.0**; `metadata.profiles` includes `host`.

### Actor: Target vs Subject

- **`actor.user.name`** uses **Target** account (`TargetDomainName` + `TargetUserName`), normalized via `user_artifacts.normalize_username_canonical` — this is the **account that logged on**.  
- **Subject** fields (`SubjectUserSid`, `SubjectUserName`, …) describe the **requesting** context and are often `S-1-0-0` / `-` for network logons. They are preserved in **`unmapped.evtx_event_data`**, not in `actor` for 4624.

### First-class OCSF fields (dashboard)

| OCSF path | Source (EVTX) |
|-----------|----------------|
| `time` | `Event.System` → `TimeCreated` / `TimeCreated_attributes` → `SystemTime` (Unix ms) |
| `device.name` | `Event.System.Computer` |
| `actor.user.name` | `Event.EventData` → `TargetDomainName` + `TargetUserName` |
| `src_endpoint.ip` | `Event.EventData` → `IpAddress` (omitted if `-`, empty, loopback) |
| `unmapped.channel` | `Event.System.Channel` |
| `unmapped.event_id` | `Event.System.EventID` |
| `unmapped.logon_type` | `Event.EventData.LogonType` |
| `unmapped.is_rdp` | `true` if LogonType ∈ {7, 10} |
| `unmapped.evtx_event_data` | Full parsed **EventData** dict (keyed or from `Data[]` index mapping) |
| `unmapped.evtx_system` | Summary of **Event.System** (provider, record id, correlation, execution, …) — **set on every EVTX record**, not only 4624 |

**OCSF `metadata` (all EVTX):** `metadata.event_code`, `log_name`, `log_source`, `log_provider`, `original_event_uid`, `original_time`, `correlation_uid`, `log_format` are filled from `Event.System` where present (see [`OCSF_SCHEMA.md`](../../OCSF_SCHEMA.md) “Global metadata”). Aligns with Sigma pipeline field names in [`parsers/ocsf.py`](../../../ocsf.py).

**Sigma Security EventData (Security channel only):** EventData fields are merged onto the document using the same paths as Sigma’s `ocsf_field_mappings_windows_security` (`TargetUserName` → `user.name`, `LogonType` → `logon_type_id`, `IpAddress` → `src_endpoint.ip`, …). See `SIGMA_SECURITY_EVENTDATA_TO_OCSF` in [`evtx_ocsf.py`](../../evtx_ocsf.py) and [`OCSF_SCHEMA.md`](../../OCSF_SCHEMA.md) “Sigma Security EventData”.

### Event.System — mapping (4624)

Typical fe-evtx / XML-shaped JSON. Map to OCSF or `unmapped.evtx_system` (summary).

| EVTX (`Event.System`) | OCSF / storage |
|----------------------|----------------|
| `TimeCreated` / `TimeCreated_attributes` → `SystemTime` | `time` |
| `Computer` | `device.name` and `unmapped.evtx_system.computer` |
| `Channel` | `unmapped.channel` and `unmapped.evtx_system.channel` |
| `EventID` | `unmapped.event_id` and `unmapped.evtx_system.event_id` |
| `Provider` / `#attributes` → `Name`, `Guid` | `unmapped.evtx_system.provider_name`, `provider_guid` |
| `Version` | `unmapped.evtx_system.version` |
| `Level`, `Task`, `Opcode`, `Keywords` | `unmapped.evtx_system.level`, `task`, `opcode`, `keywords` |
| `EventRecordID` | `unmapped.evtx_system.event_record_id` |
| `Correlation` → `ActivityID` | `unmapped.evtx_system.correlation_activity_id` |
| `Execution` → `ProcessID`, `ThreadID` | `unmapped.evtx_system.execution_process_id`, `execution_thread_id` |

### EventData (4624) — fields and retention

All keys below are stored under **`unmapped.evtx_event_data`** after parsing (keyed EventData as-is; `Data[]` uses index order in code — see below).

| Index (`Data[]` list) | Field name | Notes / future OCSF |
|----------------------|------------|---------------------|
| 0 | SubjectUserSid | Often `S-1-0-0` for anonymous |
| 1 | SubjectUserName | |
| 2 | SubjectDomainName | |
| 3 | SubjectLogonId | Hex string |
| 4 | TargetUserSid | |
| 5 | TargetUserName | Used with domain for `actor.user.name` |
| 6 | TargetDomainName | |
| 7 | TargetLogonId | |
| 8 | LogonType | Drives RDP vs auth branch; `unmapped.logon_type` |
| 9 | LogonProcessName | e.g. Kerberos |
| 10 | AuthenticationPackageName | e.g. Kerberos, Negotiate |
| 11 | WorkstationName | |
| 12 | LogonGuid | GUID |
| 13 | TransmittedServices | |
| 14 | LmPackageName | |
| 15 | KeyLength | |
| 16 | ProcessId | Hex on some builds |
| 17 | ProcessName | |
| 18 | IpAddress | Used for `src_endpoint.ip` when valid |
| 19 | IpPort | |
| 20 | ImpersonationLevel | Often `%%1833` style |
| 21 | RestrictedAdminMode | |
| 22 | TargetOutboundUserName | |
| 23 | TargetOutboundDomainName | |
| 24 | VirtualAccount | |
| 25 | TargetLinkedLogonId | |
| 26 | ElevatedToken | |
| 27+ | *(newer OS fields)* | Appended as Microsoft extends the schema |

**`Data[]` index risk:** Order must match **Windows** / fe-evtx for the build. Keyed `EventData` (no `Data` list) avoids index drift; if your pipeline only sees keyed JSON, indices are informational. If you see misaligned fields for `Data[]` exports, compare to [Microsoft 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and adjust `NAMES_4624_DATA_ORDER` in `evtx_ocsf.py`.

### Preservation strategy

- **Chosen approach:** `unmapped.evtx_event_data` (full parsed EventData) + `unmapped.evtx_system` (structured System summary). First-class OCSF fields remain the thin dashboard slice. Incremental OCSF attributes (e.g. `user.uid` for SID) can be added later without dropping raw fields.

### Sample files

- `sample_4624_raw.json` — minimal Security 4624 (network logon).  
- `sample_4624_ocsf.json` — expected `evtx_to_ocsf` output shape (no ES `case_name` / `@timestamp`).

### Code reference (implementation)

- **`NAMES_4624_DATA_ORDER`** — `EventData.Data[]` index → name for **4624 only** (see `evtx_ocsf.py`). Replaces the previous merged `uniq` list that mixed multiple event types and mis-ordered fields relative to Microsoft’s schema.
- **`_data_list_name_order()`** — per `(channel, event_id)` tuple for all known `Data[]` layouts (4624, 4625, 4634, 104, TS, …).
- **`_evtx_time_to_unix_ms()`** — reads `SystemTime` from `TimeCreated` / `TimeCreated_attributes`, including nested `#attributes` (common fe-evtx shape).

### Running tests

From `backend/`:

```bash
python processor/parsers/evtx/test_evtx_ocsf.py -v
```

(Imports `evtx_ocsf` in isolation so `processor.parsers` is not loaded.)
