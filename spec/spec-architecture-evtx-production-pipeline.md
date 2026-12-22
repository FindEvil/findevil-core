---
title: EVTX Production Pipeline — OCSF, Elasticsearch, Sigma, and Agent Contracts
version: 1.0
date_created: 2026-07-11
last_updated: 2026-07-11
owner: Platform / Forensic Parser + OCSF + Elasticsearch + Security
tags: [architecture, data, schema, forensic, evtx, ocsf, elasticsearch, sigma]
---

# Introduction

This specification defines the production-ready contract for the Windows EVTX ingestion pipeline in `file_processor`: raw `fe-evtx` JSONL → normalized OCSF 1.7.x events → Elasticsearch `evtx-v2` index (via `evtx` alias) → Sigma field mapping and query translation → future MCP agent read tools.

Implementation MUST follow this contract before adding additional event converters. Tier 1 events are fully specified; Tier 2 events use an extensible dispatcher stub.

## 1. Purpose & Scope

**Purpose:** Make EVTX evidence trustworthy for analyst search, detection (Sigma), and autonomous forensic investigation by establishing one authoritative, testable mapping chain.

**In scope:**

- OCSF 1.7.x normalization for Tier 1 Windows Security, System, and Terminal Services events
- Elasticsearch mapping version 2.0 (`evtx-v2` physical index, `evtx` read/write alias)
- Sigma Security EventData field parity with EVTX ingest
- Sigma 4624 multi-class query expansion (Authentication 3002 + RDP Activity 4005)
- Deterministic document IDs for idempotent re-ingest
- Timestamp integrity (no silent fabrication of source event time)
- Raw EVTX preservation without dynamic field explosion
- OCSF schema validation (pydantic-ocsf / schema.ocsf.io API)
- Future read-only MCP tool contracts

**Out of scope (v1):**

- Full EVTX ecosystem (Tier 2 converters beyond dispatcher registration)
- MCP server implementation
- OCSF Detection Finding (2004) emission on every Sigma hit (contract defined; emission Phase E+)

**Audience:** Forensic parser, OCSF mapping, Elasticsearch, Backend, Frontend, Security, QA agents.

**Assumptions:**

- OCSF version **1.7.0** (`metadata.version`)
- Tenant scoping via `case_name` per [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md)
- `fe-evtx` JSONL with `--separate-json-attributes`

## 2. Definitions

| Term | Definition |
|------|------------|
| **EVTX** | Windows XML Event Log binary format; parsed here via `fe-evtx` to JSONL. |
| **OCSF** | Open Cybersecurity Schema Framework; normalization target (1.7.x). |
| **Tier 1** | High-priority channel+event_id pairs with dedicated converters and golden fixtures. |
| **Tier 2** | Planned converters registered in dispatch matrix but not implemented in v1. |
| **Generic envelope** | OCSF Event Log Activity (1008) fallback for unknown events. |
| **Sigma merge** | Security-channel EventData → OCSF field mapping from `ocsf_field_mappings.py`. |
| **Compatibility mirror** | Legacy or Sigma-aligned field duplicated from canonical path during transition. |
| **evtx-v2** | Physical Elasticsearch index with explicit mapping version 2.0. |
| **evtx alias** | Read/write alias `evtx` pointing at `evtx-v2` after migration. |

## 3. Requirements, Constraints & Guidelines

### Pipeline contract

- **REQ-EVT-001**: Every indexed EVTX document MUST pass through `evtx_to_ocsf()` before bulk index.
- **REQ-EVT-002**: Dispatch key MUST be `(normalized_channel, event_id)`; event_id alone is insufficient.
- **REQ-EVT-003**: Unknown `(channel, event_id)` MUST fall back to class_uid **1008** (Event Log Activity).
- **REQ-EVT-004**: Arbitrary EventData keys MUST NOT be dynamically mapped at Elasticsearch root.

### Canonical OCSF field paths

| Concern | Canonical (indexed) | Compatibility mirror | Notes |
|---------|---------------------|----------------------|-------|
| User identity | `actor.user.name` (domain\user, canonicalized) | `user.name` (domain-stripped) | Aggregation uses `actor.user.name.keyword` |
| Logon type | `logon_type_id` (integer) | `unmapped.logon_type` | UI may read mirror during transition |
| Event code | `metadata.event_code` (keyword string) | `unmapped.event_id` (integer) | Frontend dual-path filters |
| Channel | `metadata.log_name` (keyword) | `unmapped.channel` (keyword) | Frontend dual-path filters |
| Provider | `metadata.log_provider` (keyword) | — | Sigma and EVTX aligned (not `unmapped.SourceName`) |

- **REQ-EVT-010**: `actor.user.name` MUST be the canonical user identity for dashboard aggregation.
- **REQ-EVT-011**: `user.name` MUST be populated from `actor.user.name` with domain-stripping when Sigma merge did not set it.
- **REQ-EVT-012**: `logon_type_id` MUST be the canonical typed logon field; `unmapped.logon_type` mirrors it for UI.

### Tier 1 dispatch matrix

| Channel (normalized) | Event ID | OCSF class_uid | activity_id | type_uid | Notes |
|----------------------|----------|----------------|-------------|----------|-------|
| `security` | 4624 | 3002 or 4005 | 1 | 300201 or 400501 | LogonType 7/10 → 4005 RDP |
| `security` | 4625 | 3002 | 1 | 300201 | disposition_id Failure |
| `security` | 4634, 4647 | 3002 | 2 | 300202 | Logoff |
| `security` | 4648 | 3002 | 99 | 300299 | Explicit credentials |
| `security` | 1102 | 3002 | 99 | 300299 | Security log cleared |
| `system` | 104 | 3002 | 99 | 300299 | System log cleared |
| `security` | 4697 | 201004 | 1 | 20100401 | Windows Service Activity — service installed |
| `system` | 7045 | 201004 | 1 | 20100401 | Windows Service Activity — service installed |
| `microsoft-windows-terminalservices-localsessionmanager/operational` | 21–25, 40 | 4005 | per event | 400501/400599 | RDP session lifecycle |
| `microsoft-windows-terminalservices-localsessionmanager/operational` | 1149 | 4005 | 99 | 400599 | User auth succeeded |
| `microsoft-windows-terminalservices-remoteconnectionmanager/operational` | 1149 | 4005 | 99 | 400599 | Same converter as LSM 1149 |
| *unknown* | *any* | 1008 | 99 | 100899 | Generic envelope |

**DEC-EVT-003 (confirmed):** `class_uid` **201004** is [Windows Service Activity](https://schema.ocsf.io/1.7.0/classes/win/windows_service_activity) per OCSF 1.7.x.

### Tier 2 dispatch matrix (planned — PowerShell + Defender)

| Channel (normalized) | Event ID | OCSF class_uid | activity_id | type_uid | Notes |
|----------------------|----------|----------------|-------------|----------|-------|
| `windows powershell` | 400 | 1007 Process Activity | 1 Launch | 100701 | Engine start; `process.command_line` ← `HostApplication` |
| `windows powershell` | 403 | 1007 Process Activity | 2 Terminate | 100702 | Engine stop; pair with 400 via `unmapped.ps_host_id` |
| `windows powershell` | 600 | 1009 Script Activity | 99 Other | 100999 | Provider load; `unmapped.provider_name` |
| `microsoft-windows-powershell/operational` | 4103 | 1009 Script Activity | 99 Other | 100999 | `script.script_content` ← `Payload`; `ContextInfo` in `unmapped` |
| `microsoft-windows-powershell/operational` | 4104 | 1009 Script Activity | 1 Execute | 100901 | `script.script_content` ← `ScriptBlockText`; `script.uid` ← `ScriptBlockId` |
| `microsoft-windows-windows defender/operational` | 1116 | 2004 Detection Finding | 1 Create | 200401 | Malware detected; `file.path`, `finding_info` |
| `microsoft-windows-windows defender/operational` | 1117 | 2004 Detection Finding | 2 Update | 200402 | Remediation action; pair with 1116 |

**Session correlation (PowerShell):** all Tier 2 PowerShell events SHOULD populate `unmapped.ps_host_id`, `unmapped.ps_runspace_id`, and `unmapped.ps_session_key` (sha256 of host+runspace) for hunt sequencing: 400 → 600 → 4104 → 403.

**Tier 2 Sysmon stub (unchanged):** 1, 3, 7, 10, 11, 13, 22 on `microsoft-windows-sysmon/operational`.

### Username extraction policy

- **REQ-EVT-015**: When a trustworthy username is present in source EventData, converters MUST populate canonical `actor.user.name` (domain\\user, canonicalized via `normalize_username_canonical`).
- **REQ-EVT-016**: When dedicated converters omit actor, `_extract_actor_name()` MUST attempt, in order: `UserId` → `ContextInfo` User → Security `Target*`/`Subject*` → `User` → `AccountName` → PowerShell `Data` blob User → `UserData`/`LogFileCleared`.
- **REQ-EVT-017**: Placeholder values (`-`, `N/A`, empty) MUST NOT produce `actor.user.name`.
- **REQ-EVT-018**: When `actor.user.name` is set, compatibility mirror `user.name` MUST be populated (domain-stripped) unless Sigma merge already set it.
- **PAT-EVT-001**: User aggregation and Users tab continue to use `actor.user.name.keyword` only.

| Source field | Typical events | Maps to |
|--------------|----------------|---------|
| `TargetUserName` + `TargetDomainName` | 4624, 4625, 4634 | `actor.user.name` |
| `SubjectUserName` + `SubjectDomainName` | 4648, 104, 1102, 4697 | `actor.user.name` |
| `User` | TS 21–40 | `actor.user.name` |
| `UserId` | 4103, 4104 | `actor.user.name` |
| `ContextInfo` User line | 4103 | `actor.user.name` |
| `Data` blob User= | 400, 403, 600 | `actor.user.name` |
| `AccountName` | 7045 | `actor.user.name` |
| `Param1` + `Param2` | 1149 | `actor.user.name` |

### Raw preservation

| Event class | Raw storage | Indexed? | UI retrieval |
|-------------|-------------|----------|--------------|
| Generic 1008 | top-level `evtx_raw` | `enabled: false` | `evtx-normalize.ts` `getEvtxEventBlock()` |
| Tier 1 dedicated | `unmapped.evtx_event_data` + `unmapped.evtx_system` | `enabled: false` | Same helper chain |
| Legacy | `unmapped.raw_evtx_event` | stripped at index | Frontend fallback only |

- **REQ-EVT-020**: Full raw EVTX MUST remain available for forensic review without indexing nested EventData.
- **CON-EVT-001**: MUST NOT enable uncontrolled dynamic mapping on `metadata` or root.

### Timestamp integrity

- **REQ-EVT-030**: Missing or invalid `SystemTime` MUST NOT be written to OCSF `time` as the current clock.
- **REQ-EVT-031**: `unmapped.time_status` MUST be `"ok"`, `"missing"`, or `"invalid"`.
- **REQ-EVT-032**: `metadata.ingest_time` MAY record pipeline ingest ISO timestamp; it MUST NOT replace source `time`.
- **REQ-EVT-033**: `@timestamp` MAY use ingest time when source `time` is absent, with `time_status` ≠ `"ok"`.

### Stable document ID

```
_id = sha256(case_name | system_name | channel | computer | EventRecordID | source_time_ms | fingerprint)
```

- **REQ-EVT-040**: Re-parsing the same evidence artifact MUST produce the same `_id`.
- **REQ-EVT-041**: Missing `EventRecordID` MUST use SHA-256 of `Event.System` + `EventData` JSON fingerprint.
- **REQ-EVT-042**: Collision MUST append `:_N` suffix and log a warning.

### Elasticsearch mapping v2

- **REQ-EVT-050**: Physical index name MUST be `evtx-v2`.
- **REQ-EVT-051**: Alias `evtx` MUST point to `evtx-v2` for reads and writes after migration.
- **REQ-EVT-052**: `metadata` subfields MUST be explicitly mapped (not `dynamic: false` without properties).
- **REQ-EVT-053**: `metadata.mapping_version` MUST be `"2.0"` on all new documents.

Explicit `metadata` properties:

| Field | ES type |
|-------|---------|
| `event_code` | keyword |
| `log_name` | keyword |
| `log_provider` | keyword |
| `log_source` | keyword |
| `original_event_uid` | keyword |
| `original_time` | date (optional) |
| `correlation_uid` | keyword |
| `log_format` | keyword |
| `ingest_time` | date |
| `mapping_version` | keyword |
| `version` | keyword |

### Sigma mapping single source of truth

- **REQ-EVT-060**: `SIGMA_SECURITY_EVENTDATA_TO_OCSF` MUST live only in [`ocsf_field_mappings.py`](../backend/processor/parsers/ocsf_field_mappings.py).
- **REQ-EVT-061**: Parity test MUST fail when EVTX ingest and `ocsf.py` diverge.
- **REQ-EVT-062**: `Provider_Name` MUST map to `metadata.log_provider` in both pipelines.

**DEC-EVT-001 (confirmed):** Sigma 4624 rules MUST expand `class_uid` filter to `bool.should` [**3002**, **4005**] when `metadata.event_code` is 4624 (see [`sigma_evtx_query.py`](../backend/processor/parsers/sigma_evtx_query.py)).

### Index migration

**DEC-EVT-002 (confirmed):** Deployments MUST migrate via `python manage.py migrate_evtx_index`:

1. Create `evtx-v2` with v2 mapping if missing
2. Reindex `evtx` (legacy physical) → `evtx-v2` when legacy index exists
3. Atomically swap alias `evtx` → `evtx-v2`
4. Retain legacy physical index read-only (no delete in v1 command)

### Security

- **SEC-EVT-001**: MCP tools MUST be read-only and tenant-scoped via `case_name` injection.
- **SEC-EVT-002**: Raw EVTX MUST NOT be executed or parsed server-side beyond normalization.
- **SEC-EVT-003**: Document IDs MUST NOT embed secrets; only stable evidence identifiers.

## 4. Interfaces & Data Contracts

### OCSF event envelope (all EVTX)

```json
{
  "class_uid": 3002,
  "type_uid": 300201,
  "activity_id": 1,
  "category_uid": 3,
  "severity_id": 1,
  "time": 1731083772899,
  "device": {"name": "HOST01.example.local", "type_id": 0},
  "actor": {"user": {"name": "example\\jdoe"}},
  "src_endpoint": {"ip": "192.168.1.114"},
  "logon_type_id": 3,
  "user": {"name": "jdoe"},
  "metadata": {
    "version": "1.7.0",
    "mapping_version": "2.0",
    "event_code": "4624",
    "log_name": "Security",
    "log_provider": "Microsoft-Windows-Security-Auditing",
    "original_event_uid": "19128632",
    "original_time": "2024-11-08T16:36:12.899659Z"
  },
  "unmapped": {
    "channel": "Security",
    "event_id": 4624,
    "logon_type": 3,
    "time_status": "ok",
    "evtx_system": {},
    "evtx_event_data": {}
  },
  "case_name": "org_slug",
  "system_name": "host_folder",
  "type": "evtx",
  "@timestamp": "2024-11-08T16:36:12.899659Z"
}
```

### MCP read tool contracts (future)

| Tool | Input | Output |
|------|-------|--------|
| `search_evtx` | `case_name`, `query_dsl`, `limit` | Hit list with `doc_id`, `class_uid`, `metadata.event_code` |
| `get_evtx_event` | `case_name`, `doc_id` | Full `_source` including `evtx_raw` or `unmapped.evtx_event_data` |
| `run_sigma_rule` | `case_name`, `rule_yaml` | Expanded ES query + hit count |
| `get_event_dispatch_matrix` | — | Tier 1/2 coverage table |

### OCSF Detection Finding bridge (minimal)

Sigma hit → class_uid **2004** with `finding_info.uid` = rule id, `resources[]` referencing source `metadata.original_event_uid` and `case_name`.

## 5. Acceptance Criteria

- **AC-001**: Given Tier 1 golden fixtures, When validated, Then each passes OCSF 1.7.x pydantic model or schema.ocsf.io API for its class.
- **AC-002**: Given indexed fixture with `metadata.event_code: "4624"`, When term query on `metadata.event_code`, Then document is returned.
- **AC-003**: Given fixture with `actor.user.name`, When `terms` agg on `actor.user.name.keyword`, Then expected username bucket appears.
- **AC-004**: Given same EVTX parsed twice, When bulk indexed, Then exactly one document exists (same `_id`).
- **AC-005**: Given `ocsf_field_mappings.py` change without consumer update, When parity test runs, Then test fails.
- **AC-006**: Given representative Sigma rules (4624 network, 4624 RDP, 4625, 4648, 4697, 7045, 1102, 4104, 4103, 1116, 1117), When translated and queried against fixtures, Then expected hits occur.
- **AC-007**: Given `./scripts/verify.sh`, When run after implementation, Then all gates pass.
- **AC-008**: Given SearchResults EVTX hit, When detail expanded, Then normalized fields and raw event block are both available.

## 6. Test Automation Strategy

| Level | Framework | Scope |
|-------|-----------|-------|
| Unit | `unittest` / `pytest-django` | `evtx_to_ocsf`, Sigma parity, query expansion |
| Integration | Django tests + Elasticsearch (skip if unavailable) | Mapping, search, idempotency, tenant scope |
| OCSF validation | `pydantic-ocsf` or schema.ocsf.io API | Per-class golden outputs |
| Frontend | Vitest/Jest (`npm run test`) | `evtx-normalize.ts` helpers |
| CI | `scripts/verify.sh` | Full gate |

**Golden fixtures required:** 4624 network, 4624 RDP, 4625, 4634, 4647, 4648, 4697, 7045, 104, 1102, TS 21/24/40, 1149 RemoteConnectionManager, generic 1008.

## 7. Rationale & Context

Dual paths (`actor.user.name` vs `user.name`) arose from merging Sigma field mappings after dedicated converters. Canonicalizing `actor.user.name` preserves dashboard aggregation while `user.name` maintains Sigma query compatibility.

RDP 4624 as class 4005 is semantically correct per OCSF; Sigma static 3002 is expanded at query time rather than flattening ingest semantics.

`metadata` was `dynamic: false` without properties, making detection-critical fields unqueryable despite being present in `_source`.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-EVT-001**: `fe-evtx` — JSONL extraction from EVTX binaries
- **EXT-EVT-002**: Elasticsearch 7.x/8.x — bulk index and search

### Infrastructure Dependencies

- **INF-EVT-001**: Celery worker with `fe-evtx` on PATH or `FE_EVTX_PATH`
- **INF-EVT-002**: `evtx-v2` index + `evtx` alias management

### Technology Platform Dependencies

- **PLT-EVT-001**: OCSF 1.7.0 schema — [schema.ocsf.io](https://schema.ocsf.io/1.7.0/)
- **PLT-EVT-002**: pySigma processing pipeline — [`ocsf.py`](../backend/processor/parsers/ocsf.py)
- **PLT-EVT-003**: Optional `pydantic-ocsf` for offline validation

## 9. Examples & Edge Cases

### Missing SystemTime

```json
{
  "class_uid": 1008,
  "unmapped": {"time_status": "missing", "event_id": 1},
  "metadata": {"ingest_time": "2026-07-11T06:00:00.000Z"},
  "@timestamp": "2026-07-11T06:00:00.000Z"
}
```

`time` field omitted; `@timestamp` uses ingest time; UI shows time_status warning.

### Sigma 4624 class expansion

```json
{
  "bool": {
    "must": [
      {"term": {"metadata.event_code": "4624"}},
      {"bool": {"should": [{"term": {"class_uid": 3002}}, {"term": {"class_uid": 4005}}], "minimum_should_match": 1}}
    ]
  }
}
```

### Document ID collision

When SHA-256 collides, append `:_1`, `:_2`, … and log `evtx document id collision`.

## 10. Validation Criteria

- All REQ-EVT-* satisfied in code and tests
- Golden fixtures pass OCSF validation
- ES integration tests pass when `ELASTICSEARCH_HOSTS` reachable
- `verify.sh` exit 0
- No dynamic field explosion (`mapping.total_fields` stable on fixture bulk)

## 11. Related Specifications / Further Reading

- [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md)
- [`spec-architecture-identity-module.md`](spec-architecture-identity-module.md) — Identity module consumes promoted SID, LogonId/SessionID, 4627/4672 groups/privileges, and RDP EVTX; extends Tier-1 treatment for Identity
- [`spec-api-identity.openapi.yaml`](spec-api-identity.openapi.yaml)
- [`backend/processor/parsers/evtx/OCSF_SCHEMA.md`](../backend/processor/parsers/evtx/OCSF_SCHEMA.md)
- [OCSF Authentication 3002](https://schema.ocsf.io/1.7.0/classes/iam/authentication)
- [OCSF RDP Activity 4005](https://schema.ocsf.io/1.7.0/classes/network/rdp_activity)
- [OCSF Windows Service Activity 201004](https://schema.ocsf.io/1.7.0/classes/win/windows_service_activity)
- [OCSF Event Log Activity 1008](https://schema.ocsf.io/1.7.0/classes/system/event_log_activity)

### Elasticsearch migration runbook

```bash
# 1. Ensure stack is up and Django can reach Elasticsearch
cd backend && python manage.py migrate_evtx_index --dry-run

# 2. Execute migration (reindex legacy evtx → evtx-v2, swap alias)
python manage.py migrate_evtx_index

# 3. Verify alias
curl -s "$ELASTICSEARCH_HOSTS/evtx/_alias" | jq .

# 4. Re-parse evidence only if needed for OCSF field updates (idempotent _id prevents dupes)
```

Legacy physical index `evtx` (v1) remains for rollback; delete manually after validation.
