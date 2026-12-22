---
title: Post-ingest Detection Autoruns — Rule Engines, OCSF 2004 Findings, and Analyst Contracts
version: 1.0
date_created: 2026-07-11
last_updated: 2026-07-11
owner: Platform / Backend + Celery + Elasticsearch + OCSF + Frontend + Security
tags: [architecture, process, data, schema, forensic, evtx, ocsf, elasticsearch, detection]
---

# Introduction

This specification defines **Detection autoruns**: automatic evaluation of stored detection rules after EVTX evidence is parsed and bulk-indexed, producing analyst-visible **detection findings** as OCSF 1.7.x Detection Finding events (`class_uid` 2004).

The product surface is **Detections** — not a Sigma feature. Sigma is the **v1 rule engine adapter** for importing and translating community rules. The contract is engine-agnostic so **custom detections** (native DSL, built-in rules, future engines) can be added without renaming APIs, UI labels, or finding documents.

EVTX normalization, mapping, and Sigma field parity are defined in [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md). This spec covers orchestration, rule execution, finding emission, APIs, security, and phased delivery only.

## 1. Purpose & Scope

**Purpose:** When forensic EVTX data is ingested for a case/system, run enabled detection rules automatically and surface hits in the same **Detection findings** experience analysts already use for Defender and other `class_uid: 2004` sources.

**In scope (v1):**

- Post-EVTX-ingest detection autorun orchestration (Celery)
- Rule engine abstraction with **Sigma engine** as first implementation
- Organization-scoped rule selection via autorun-enabled `DetectionGroup`s
- Elasticsearch query execution against the `evtx` alias with mandatory tenant filters
- OCSF 2004 finding emission to a dedicated `findings` index
- Authenticated detection-finding list/detail APIs and detection-run progress
- PowerShell 4103/4104 multipart script-block reassembly policy
- Hayabusa-compatible extension fields on findings (for timeline UX in Phase 2)
- Golden acceptance scenarios (ransomware wallpaper, lateral movement, encoded execution, benign noise, multi-rule hits)

**Out of scope (v1):**

- Custom detection authoring UI or native rule DSL execution
- Full Hayabusa / SigmaHQ corpus import as a product feature
- Real-time streaming / live tail of events
- MFT, YARA, registry hive, or non-EVTX index autoruns
- Running rules against indices other than `evtx` (alias → `evtx-v2`)
- Replacing or duplicating EVTX converter logic (see EVTX production spec)

**Audience:** Backend, Celery, Elasticsearch, OCSF mapping, Frontend, Security, QA agents.

**Assumptions:**

- EVTX production pipeline (PR #20) is deployed: `evtx-v2` physical index, `evtx` alias, OCSF 1.7.0 ingest
- Tenant scoping uses `case_name` (organization `folder_path`) per EVTX spec
- Existing `Detection` / `DetectionGroup` Django models store rule YAML; APIs will gain org scope and auth as part of implementation
- OCSF Detection Finding validation against [schema.ocsf.io 1.7.0](https://schema.ocsf.io/1.7.0/classes/detection_finding) where feasible

## 2. Definitions

| Term | Definition |
|------|------------|
| **Detection** | Platform capability: stored rules + autorun orchestration + findings — not synonymous with Sigma. |
| **Detection rule** | A persisted rule row (`Detection` model) with `type` (`sigma`, `yara`, `suricata`, future `custom`) and `content`. |
| **Rule engine** | Pluggable translator from a detection rule to an Elasticsearch query and metadata (severity, title). v1: `SigmaRuleEngine`. |
| **Detection autorun** | Celery-triggered pass that evaluates enabled rules for one ingest scope (case + optional system) after EVTX index success. |
| **Detection run** | Persisted job record (`DetectionRun`) tracking autorun progress, rule counts, errors, and idempotency key. |
| **Detection finding** | OCSF `class_uid` 2004 document in the `findings` index representing one rule hit on one source EVTX event. |
| **Sigma engine** | Internal adapter using pySigma + [`ocsf.py`](../backend/processor/parsers/ocsf.py) + [`ocsf_field_mappings.py`](../backend/processor/parsers/ocsf_field_mappings.py). |
| **Hayabusa-style columns** | Analyst-facing hit shape: Timestamp, RuleTitle, Level, Computer, Channel, EventID, RecordID, Details, ExtraFieldInfo, RuleID — mapped to OCSF + `unmapped` extensions. |
| **Script block reassembly** | v1 policy: merge multipart 4104 fragments (same `ScriptBlockId`) into one derived logical EVTX document before content-matching rules run. |
| **Dedupe key** | Stable identity for a finding: one row per `(case_name, rule_id, source_evtx_doc_id)`; correlation tuple `(case_name, rule_id, metadata.original_event_uid)` exposed for analysts. |

## 3. Requirements, Constraints & Guidelines

### Product naming (non-negotiable)

- **REQ-NAM-001**: User-facing copy MUST use **Detection**, **Detection findings**, **Detection run**, **Detection timeline** — MUST NOT use “Sigma autoruns”, “Sigma findings”, or “Sigma feature” as product labels.
- **REQ-NAM-002**: Public HTTP paths MUST NOT include `/sigma-*`; use `/detection-runs/`, `/detection-findings/`, and existing `/detections/` rule library routes.
- **REQ-NAM-003**: Internal code MAY use `sigma_engine`, `SigmaRuleEngine`, and pySigma types in adapter modules only.

### Trigger and orchestration

- **REQ-ORC-001**: Autoruns MUST fire after EVTX `ProcessedFile` reaches `status=COMPLETED` with `parser_name=evtx` and `records_processed >= 0` (empty EVTX files still run autoruns; zero hits expected).
- **REQ-ORC-002**: Dispatch MUST occur from [`process_parser_task`](../backend/processor/tasks.py) on parse success — not inside `EVTXParser.process_to_elasticsearch` — via `run_detection_autorun.delay(...)`.
- **REQ-ORC-003**: Celery task name MUST be `processor.tasks.run_detection_autorun` (queue: `detections`, dedicated worker recommended).
- **REQ-ORC-004**: A `DetectionRun` row MUST be created per autorun invocation with fields: `organization_id`, `system_id`, `processed_file_id`, `status`, `rules_total`, `rules_completed`, `findings_emitted`, `error`, `idempotency_key`, `started_at`, `completed_at`.
- **REQ-ORC-005**: **Idempotency key** MUST be `sha256(case_name | system_name | processed_file_id | detection_run_schema_version)` where `detection_run_schema_version` is `"1"`. Re-dispatch with the same key MUST NOT create duplicate findings (upsert by finding `_id`).
- **REQ-ORC-006**: Re-ingest of the same EVTX artifact (same stable EVTX event `_id` per EVTX spec) MUST NOT duplicate findings for the same rule.
- **REQ-ORC-007**: Partial rule failure MUST NOT roll back successful findings; run ends `partial` with per-rule errors logged on `DetectionRun`.
- **REQ-ORC-008**: At most one active `DetectionRun` per `(organization_id, system_id)` SHOULD be enforced via DB lock or `select_for_update` to avoid concurrent duplicate work.
- **REQ-ORC-009**: Task retries: `max_retries=2`, `default_retry_delay=60` for transient ES errors; permanent failures (invalid YAML, unsupported logsource) MUST NOT retry.

**Idempotency matrix:**

| Event | Expected behavior |
|-------|-------------------|
| Same file re-parsed (same `ProcessedFile` id) | Skip autorun if prior run `completed` for same idempotency key |
| Same file new `ProcessedFile` row | New autorun; findings upsert by finding `_id` (no duplicate rows) |
| Disabled rule mid-run | Rule skipped on next run; existing findings remain until case delete |
| Case/system ES data deleted | Findings for that scope deleted via same `case_name` / `system_name` filter |

### Rule library, not hardcoded detections

Detections are **data**, never code. The autorun engine is a generic evaluator over the rule library — the same model Hayabusa uses with its curated Sigma rule set.

- **REQ-LIB-001**: The engine MUST evaluate every selected rule through the same generic translate-and-query path regardless of event code, channel, or scenario. There MUST NOT be per-event-ID detection logic (e.g. a special-cased "4103 ransomware" code path) anywhere in the autorun pipeline.
- **REQ-LIB-002**: Rules enter the library only via the existing import surfaces — repository clone (`clone_detection_repo`, e.g. SigmaHQ), ZIP upload (`upload_zip_detections`), and single-rule upload (`upload_single_rule`) in [`views.py`](../backend/processor/views.py). Adding a new detection MUST NOT require a code change or deploy.
- **REQ-LIB-003**: The library MUST support bulk-imported rule packs at Hayabusa-comparable scale (thousands of rules); the per-group cap (see Sigma YAML limits) bounds one autorun, not the library size.
- **REQ-LIB-004**: Rules that target any supported logsource (PowerShell 4103/4104, Security, System, Defender, etc.) run through the identical pipeline; coverage grows by importing rules and extending OCSF field mappings, not by writing scenario handlers.
- **GUD-LIB-001**: The acceptance scenarios in §5 (ransomware wallpaper 4103, multipart Invoke-WMIExec 4104, etc.) are **golden test fixtures** proving the generic engine works end-to-end — they are not the detection catalog and MUST NOT be implemented as bespoke detections.

### Rule selection (v1 default)

- **REQ-RUL-001**: v1 MUST run only rules where: `Detection.is_enabled=True`, `Detection.type='sigma'`, rule is member of at least one `DetectionGroup` with `autorun_enabled=True` and `organization_id` matching the case.
- **REQ-RUL-002**: Ungrouped rules, globally disabled rules, and rules in groups without `autorun_enabled` MUST NOT execute on autorun (manual “run detections” API reserved for Phase 2).
- **REQ-RUL-003**: `DetectionGroup` MUST gain `organization` FK (required) and `autorun_enabled` boolean (default `False`).
- **REQ-RUL-004**: Global rule library MAY remain shared across organizations for import convenience; **execution** is always scoped by org-owned autorun groups.
- **GUD-RUL-001**: Future phases MAY add per-case group overrides and `custom` rule type; v1 spec MUST NOT assume Sigma-only `Detection.type` forever — reserve `rule_engine` field on findings.

### Rule execution engine

- **REQ-ENG-001**: Implement `RuleEngine` interface: `translate(rule) -> TranslatedRule` with `es_query: dict`, `rule_id: str`, `title: str`, `level: str`, `logsource: dict`.
- **REQ-ENG-002**: v1 MUST ship `SigmaRuleEngine` using [`ocsf_pipeline()`](../backend/processor/parsers/ocsf.py) and Elasticsearch backend from pySigma; MUST NOT fork [`ocsf_field_mappings.py`](../backend/processor/parsers/ocsf_field_mappings.py).
- **REQ-ENG-003**: Every translated query MUST be post-processed with [`expand_evtx_4624_class_uid_filters()`](../backend/processor/parsers/sigma_evtx_query.py) before execution.
- **REQ-ENG-004**: Every executed query MUST inject immutable tenant scope:

```json
{
  "bool": {
    "must": [
      { "term": { "case_name": "<case_name>" } },
      { "term": { "type": "evtx" } },
      "<translated_rule_query>"
    ],
    "filter": []
  }
}
```

When autorun is scoped to one system, MUST also inject `{ "term": { "system_name": "<system_name>" } }`.

- **REQ-ENG-005**: Rules MUST execute **per-rule** (one ES search per rule) in v1 for simpler progress and hit caps; batching MAY be added in Phase 3.
- **REQ-ENG-006**: Concurrency: max **4** concurrent ES searches per `DetectionRun` (configurable `DETECTION_AUTORUN_MAX_CONCURRENCY`).
- **REQ-ENG-007**: Per-rule timeout: **30s** ES `timeout`; per-run wall clock: **25 min** (align with `CELERY_TASK_SOFT_TIME_LIMIT`).
- **REQ-ENG-008**: Per-rule max hits: **500** (`size` cap); excess MUST log warning `detection_rule_hit_cap_exceeded` and MUST NOT emit findings beyond cap.
- **REQ-ENG-009**: Unsupported Sigma logsource (no OCSF mapping path) MUST skip rule with `skipped_unsupported` status, not fail entire run.
- **CON-ENG-001**: v1 MUST NOT accept arbitrary ES DSL from API clients; only server-side translation from stored rule content.

**Sigma YAML limits:**

| Limit | Value |
|-------|-------|
| Max rule content size | 256 KiB per `Detection.content` |
| Max rules per autorun group | 2,000 enabled sigma rules |
| Max detection groups per org with autorun | 50 |

### 4104 script block reassembly (v1 decision)

- **DEC-4104-001 (confirmed):** v1 uses **derive-then-query**: after EVTX bulk index for a file, build reassembled 4104 documents before rule matching.

**Algorithm:**

1. Query indexed fragments: `metadata.event_code:4104`, same `case_name`, `system_name`, `script.uid` (ScriptBlockId).
2. Group by `script.uid`; sort by `unmapped.message_number` ascending.
3. If `unmapped.message_total` present, require fragment count == `message_total` before reassembly; incomplete groups MAY still reassemble with `unmapped.reassembly_status: "partial"`.
4. Concatenate `script.script_content` in order; emit **one derived document** per ScriptBlockId with:
   - Same `class_uid` 1009, `type_uid` 100901
   - `unmapped.reassembled: true`, `unmapped.source_fragment_ids: [<evtx _id>, ...]`
   - Stable derived `_id`: `sha256(case_name | system_name | "reassembled-4104" | script.uid)`
5. Original fragments remain indexed unchanged.
6. Rules using `match_phrase` on `script.script_content` SHOULD target reassembled docs; engine SHOULD add `bool.should` [ fragments OR reassembled ] only when rule does not already constrain `script.uid`.

**Tradeoffs documented:**

| Approach | Pros | Cons |
|----------|------|------|
| Query per fragment | No ingest change | Misses cross-fragment signatures |
| Reassemble before match (v1) | Hayabusa parity for split Invoke-WMIExec | Extra ES writes; incomplete groups risk partial content |
| Post-filter only | Simple | False negatives on phrase rules |

### Elasticsearch mapping prerequisite

- **REQ-ES-001**: Before autoruns run in production, EVTX mapping **v2.1** MUST add explicit properties for Sigma-query fields missing today: `script.script_content`, `script.uid`, `process.command_line`, `finding_info.title`, `reg_key.path` (future), and extended `unmapped.message_number`, `unmapped.message_total`, `unmapped.script_block_id`, `unmapped.reassembled`. See EVTX spec; parity tests currently pass in-memory only.
- **REQ-ES-002**: Findings MUST index to physical index `findings-v1`, read/write alias `findings`.
- **REQ-ES-003**: Finding `_id` MUST be deterministic:

```
sha256(case_name | rule_id | source_index | source_doc_id)
```

where `source_doc_id` is the matched EVTX document `_id` (reassembled or fragment).

- **REQ-ES-004**: Finding documents MUST use `type: "detection_finding"` (not `evtx`) to distinguish from source events in mixed searches.

### OCSF 2004 output contract

- **REQ-OUT-001**: Every emitted finding MUST validate as OCSF 1.7.x Detection Finding (`class_uid` 2004, `category_uid` 2, `activity_id` 1, `type_uid` 200401) where validator permits indexed extensions.
- **REQ-OUT-002**: Required finding fields:

| Field | Source |
|-------|--------|
| `finding_info.uid` | Stable rule id (Sigma YAML `id` or `Detection.id` string) |
| `finding_info.title` | Rule title |
| `finding_info.desc` | Match summary (e.g. script excerpt, logon detail) |
| `severity_id` | Mapped from rule level (table below) |
| `time` | Source event `time` (Unix ms) |
| `case_name`, `system_name` | Tenant scope |
| `resources[]` | At least one entry: `name` = source `metadata.original_event_uid`, `role_id` 1, `type` = `evtx_event` |
| `unmapped.source_index` | `evtx` |
| `unmapped.source_doc_id` | EVTX ES `_id` |
| `unmapped.rule_engine` | `"sigma"` (v1) |
| `unmapped.rule_id` | Same as `finding_info.uid` |
| `is_alert` | `true` for `high`/`critical`; else `false` |
| `status_id` | 1 (New) |

**Sigma level → OCSF `severity_id`:**

| Sigma level | OCSF `severity_id` | UI label |
|-------------|-------------------|----------|
| informational | 1 | info |
| low | 2 | low |
| medium | 3 | med |
| high | 4 | high |
| critical | 5 | critical |

**Hayabusa-compatible `unmapped` extensions (Phase 2 UI):**

| Column | Field path |
|--------|------------|
| Timestamp | `time` / `@timestamp` |
| RuleTitle | `finding_info.title` |
| Level | `unmapped.rule_level` |
| Computer | `device.name` |
| Channel | `unmapped.channel` or `metadata.log_name` |
| EventID | `metadata.event_code` |
| RecordID | `metadata.original_event_uid` |
| Details | `unmapped.details` (primary match snippet) |
| ExtraFieldInfo | `unmapped.extra_field_info` (serialized key facts) |
| RuleID | `finding_info.uid` |

Populate `device.name` from source EVTX `device.name`; `unmapped.details` from `script.script_content` (truncated 2 KiB) or `message` fallback.

**Multi-rule same event:** One finding per rule per source event — **no collapse**. Analysts see multiple rows sharing `RecordID` (expected Hayabusa behavior).

**Benign noise / false positives (v1 policy):** No global suppression engine in v1. Rules with `level: informational` map to `severity_id` 1; UI MAY filter `severity_id >= 3` by default. Phase 3 adds rule packs and suppression lists. Document `CL_Utility.ps1` class rules as low-severity or org-disabled via `Detection.is_enabled=False`.

### API and UI contract

- **REQ-API-001**: All detection autorun and finding endpoints MUST require `IsAuthenticated` and organization membership (mirror [`record_comments`](../backend/processor/views.py) pattern).
- **REQ-API-002**: Implement frontend-expected org routes (currently missing):

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/organizations/{id}/detection-groups/` | List groups + `autorun_enabled` |
| POST | `/api/organizations/{id}/detection-groups/` | Create group |
| POST | `/api/organizations/{id}/detection-groups/{gid}/toggle/` | Toggle autorun |
| DELETE | `/api/organizations/{id}/detection-groups/{gid}/` | Delete group |
| GET | `/api/organizations/{id}/detection-findings/` | List findings (paginated) |
| GET | `/api/organizations/{id}/detection-findings/{finding_id}/` | Finding detail + source link |
| GET | `/api/organizations/{id}/detection-runs/` | List runs |
| GET | `/api/organizations/{id}/detection-runs/{run_id}/` | Run status / progress |

- **REQ-API-003**: `GET detection-findings` query params: `page` (default 1), `page_size` (max 100), `system_name`, `severity_id_min`, `rule_id`, `since`, `until`, `sort` (`-time` default).
- **REQ-API-004**: Finding detail MUST include `source: { index, doc_id, original_event_uid }` for deep link into existing SearchResults / SystemSidebar EVTX detail.
- **REQ-API-005**: Progress: poll `detection-runs/{id}` every 2–5s; optional WebSocket `progress_group` message type `detection_run_progress` with `{ organization_id, run_id, rules_completed, rules_total, status }`.
- **REQ-API-006**: MUST NOT expose unrestricted ES DSL for findings; server builds queries only.
- **GUD-API-001**: Extend [`CaseOverviewDetectionFindingsCard.tsx`](../frontend/findevilanalyzer/components/CaseOverviewDetectionFindingsCard.tsx) to query alias `findings` (or `findings,evtx` with `class_uid:2004` filter) — include Sigma-sourced and Defender-sourced findings uniformly.

### Security and tenancy

- **SEC-DET-001**: Findings and runs MUST be readable only for organizations the user can access (IDOR prevention on `organization_id`).
- **SEC-DET-002**: ES queries MUST NEVER run without `case_name` term filter; cross-case queries are forbidden.
- **SEC-DET-003**: Rule `content` is stored server-side only; responses MAY omit full YAML on list endpoints.
- **SEC-DET-004**: Detection management endpoints currently `@csrf_exempt` without auth — implementation MUST migrate to DRF + JWT before production autoruns.
- **SEC-DET-005**: Script content in findings MUST be truncated in API responses (2 KiB) to limit exfiltration surface; full content remains in source EVTX doc for authorized drill-down.

## 4. Interfaces & Data Contracts

### Sequence diagram

```mermaid
sequenceDiagram
    participant Analyst
    participant API as Django_API
    participant Celery as Celery_detections_queue
    participant EVTX as EVTXParser
    participant ES as Elasticsearch
    participant Engine as SigmaRuleEngine

    Analyst->>API: Upload_EVTX_evidence
    API->>Celery: process_parser_task
    Celery->>EVTX: parse_and_bulk_index
    EVTX->>ES: bulk_evtx_docs
    EVTX-->>Celery: success_ProcessedFile
    Celery->>Celery: run_detection_autorun
    Celery->>ES: reassemble_4104_fragments
    Celery->>API: load_enabled_sigma_rules
    loop each_rule
        Celery->>Engine: translate_rule
        Engine-->>Celery: es_query
        Celery->>ES: search_evtx_scoped
        ES-->>Celery: hits
        Celery->>ES: bulk_findings_2004
    end
    Celery-->>API: DetectionRun_completed
    Analyst->>API: GET_detection_findings
    API-->>Analyst: paginated_findings
    Analyst->>API: GET_finding_detail
    API-->>Analyst: source_link_to_EVTX
```

### Rule engine interface

```python
class TranslatedRule(TypedDict):
    rule_id: str
    title: str
    level: str
    es_query: dict[str, Any]
    logsource: dict[str, Any]

class RuleEngine(Protocol):
    def translate(self, detection: Detection) -> TranslatedRule: ...
    def supported(self, detection: Detection) -> bool: ...
```

v1: only `detection.type == "sigma"` → `SigmaRuleEngine`.

### DetectionRun (new model sketch)

```json
{
  "id": 42,
  "organization_id": 1,
  "system_id": 7,
  "processed_file_id": 128,
  "status": "running",
  "rules_total": 150,
  "rules_completed": 45,
  "findings_emitted": 12,
  "idempotency_key": "a1b2c3...",
  "error": "",
  "started_at": "2026-07-11T12:00:00Z",
  "completed_at": null
}
```

Statuses: `queued`, `running`, `completed`, `partial`, `failed`, `skipped`.

### Detection finding document (OCSF 2004)

```json
{
  "class_uid": 2004,
  "type_uid": 200401,
  "activity_id": 1,
  "category_uid": 2,
  "severity_id": 4,
  "status_id": 1,
  "is_alert": true,
  "time": 1731083772899,
  "device": { "name": "WS-01.contoso.com", "type_id": 0 },
  "finding_info": {
    "uid": "73be1519-4648-4ed7-b305-605504afc242",
    "title": "Potentially Malicious PwSh, Malicious PowerShell Commandlets - ScriptBlock",
    "desc": "ScriptBlock: function Invoke-WMIExec { ... }"
  },
  "message": "Detection: Potentially Malicious PwSh...",
  "resources": [
    {
      "name": "10465",
      "role_id": 1,
      "type": "evtx_event",
      "uid": "evtx/abc123..."
    }
  ],
  "metadata": {
    "version": "1.7.0",
    "event_code": "4104",
    "log_name": "Microsoft-Windows-PowerShell/Operational",
    "original_event_uid": "10465",
    "mapping_version": "1.0"
  },
  "unmapped": {
    "rule_engine": "sigma",
    "rule_id": "73be1519-4648-4ed7-b305-605504afc242",
    "rule_level": "high",
    "channel": "PwSh",
    "event_id": 4104,
    "record_id": "10465",
    "details": "function Invoke-WMIExec { ... }",
    "extra_field_info": "MessageNumber: 3 | MessageTotal: 7 | ScriptBlockId: d67ad3c0-...",
    "source_index": "evtx",
    "source_doc_id": "sha256...",
    "script_block_id": "d67ad3c0-..."
  },
  "case_name": "org_slug",
  "system_name": "host_folder",
  "type": "detection_finding",
  "@timestamp": "2024-11-08T16:36:12.899659Z"
}
```

### API list response (findings)

```json
{
  "page": 1,
  "page_size": 25,
  "total": 142,
  "findings": [
    {
      "id": "sha256...",
      "time": "2023-01-15T14:38:36.660-08:00",
      "rule_title": "Potentially Malicious PwSh...",
      "level": "high",
      "computer": "WS-01.contoso.com",
      "channel": "PwSh",
      "event_id": "4104",
      "record_id": "10465",
      "system_name": "host_folder",
      "source": { "index": "evtx", "doc_id": "..." }
    }
  ]
}
```

## 5. Acceptance Criteria

### Orchestration and idempotency

- **AC-001**: Given EVTX `ProcessedFile` completes successfully, When ingest finishes, Then `run_detection_autorun` is queued on the `detections` queue.
- **AC-002**: Given the same `ProcessedFile` completes twice without error, When autorun idempotency key matches a prior `completed` run, Then no duplicate findings are created.
- **AC-003**: Given a rule is disabled (`is_enabled=False`), When autorun executes, Then no finding is emitted for that rule.
- **AC-004**: Given a rule is not in an autorun-enabled org group, When autorun executes, Then that rule is not evaluated.

### Representative detection scenarios (Hayabusa parity)

These scenarios validate the **generic** library-driven engine end-to-end (per GUD-LIB-001). The rules named below are ordinary library rules imported from SigmaHQ/Hayabusa rule sets — implementers MUST NOT hardcode them as standalone detections.

- **AC-010**: Given 4103 ransomware wallpaper fixture (`Add-Type System.Drawing`, `GET_YOUR_FILES_BACK.txt` in Host Application), When autorun runs post-ingest, Then rules such as “PwSh Pipeline Exec” and “WinAPI Library Calls Via PowerShell Scripts” produce expected findings.
- **AC-011**: Given seven 4104 fragments with same `ScriptBlockId` and `MessageNumber` 1–7, When autorun runs, Then “Potentially Malicious PwSh” / “Malicious PowerShell Commandlets - ScriptBlock” (high) fire once against reassembled content.
- **AC-012**: Given encoded 4104 one-liner (`invoke-wmiexec ... -e <base64>`), When autorun runs, Then “Suspicious PowerShell WindowStyle Option” and related malicious cmdlet rules produce findings.
- **AC-013**: Given benign `Microsoft CL_Utility.ps1` 4104 fixture, When autorun runs, Then findings are absent OR only `informational`/`low` severity (org policy); MUST NOT surface as `high` without rule level justification.
- **AC-014**: Given one `RecordID` matching multiple rules, When autorun runs, Then separate findings are emitted per rule (no merge).

### Security and API

- **AC-020**: Given user A without access to organization X, When requesting `detection-findings` for org X, Then HTTP 403.
- **AC-021**: Given authenticated user with org access, When listing findings with `page_size=50`, Then response includes at most 50 items and correct `total`.
- **AC-022**: Given a finding with `source.doc_id`, When analyst opens detection detail, Then UI can navigate to source EVTX event in SearchResults / SystemSidebar.

### Regression gate

- **AC-030**: Given `./scripts/verify.sh`, When run after implementation, Then all gates pass including new `test_detection_autorun_*` integration tests (mock ES acceptable).

## 6. Test Automation Strategy

| Level | Framework | Scope |
|-------|-----------|-------|
| Unit | `unittest` / `pytest-django` | `SigmaRuleEngine.translate`, scope injection, severity mapping, finding `_id`, 4104 reassembly |
| Parity | existing `test_sigma_evtx_parity.py` | Sigma field mapping unchanged |
| Integration | Django + ES (skip if down) | End-to-end autorun on golden EVTX fixtures → findings index |
| API | Django API tests | Authz, pagination, org isolation, idempotency |
| OCSF | `validate_*_ocsf.py` pattern | Sample finding docs vs schema.ocsf.io |
| Frontend | Vitest | Detection findings list columns (Phase 2 timeline) |
| CI | `scripts/verify.sh` | Full gate |

**New test modules (required):**

- `backend/processor/test_detection_autorun.py` — orchestration, idempotency, disabled rules
- `backend/processor/parsers/evtx/test_detection_autorun_scenarios.py` — AC-010 through AC-014 golden fixtures
- `backend/processor/test_detection_findings_api.py` — authz and pagination

**Test data:** Add Hayabusa-style dossiers under `backend/processor/parsers/evtx/event_dossiers/` for ransomware 4103, multipart Invoke-WMIExec 4104, encoded execution, CL_Utility benign.

**Mock ES:** Unit tests MAY mock `elasticsearch.Elasticsearch.search` and `bulk`; integration tests use real ES when `ELASTICSEARCH_HOSTS` is reachable.

## 7. Rationale & Context

Today, Sigma rules can be imported into `Detection` rows but nothing executes them after ingest. Defender 1116/1117 and FileVault YARA provide isolated finding-like behavior; analysts expect a **unified Detections** experience (see [`CaseOverviewDetectionFindingsCard.tsx`](../frontend/findevilanalyzer/components/CaseOverviewDetectionFindingsCard.tsx)).

Framing the feature as **Detections** (not Sigma) matches the roadmap for custom rules and avoids rebranding when additional engines ship. Sigma remains the best v1 engine because EVTX production pipeline already proves Sigma↔OCSF parity ([`test_sigma_evtx_parity.py`](../backend/processor/parsers/evtx/test_sigma_evtx_parity.py)).

Separate `findings` index keeps source EVTX documents immutable and makes case-level deletion straightforward (`delete_by_query` on `case_name`). Deterministic finding `_id` gives idempotent re-runs without analyst-visible duplicates.

4104 reassembly is required because Windows splits large script blocks; Hayabusa correlates on `ScriptBlockId` — without reassembly, high-value PowerShell rules false-negative on fragmented logs.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-DET-001**: Elasticsearch — `evtx` alias (read), `findings` alias (write)
- **EXT-DET-002**: pySigma — rule parsing and OCSF backend pipeline

### Infrastructure Dependencies

- **INF-DET-001**: Celery worker consuming `detections` queue (may share default worker in dev)
- **INF-DET-002**: Redis broker (existing)
- **INF-DET-003**: EVTX mapping v2.1 deployed before production autoruns

### Data Dependencies

- **DAT-DET-001**: Indexed EVTX OCSF documents per [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md)
- **DAT-DET-002**: `Detection` / `DetectionGroup` rows with org-scoped autorun configuration

### Technology Platform Dependencies

- **PLT-DET-001**: OCSF 1.7.0 — [Detection Finding 2004](https://schema.ocsf.io/1.7.0/classes/detection_finding)
- **PLT-DET-002**: Django 5.x + DRF JWT auth
- **PLT-DET-003**: Channels WebSocket (optional progress)

### Compliance Dependencies

- **COM-DET-001**: Tenant isolation via `case_name` — consistent with EVTX spec SEC-EVT-001

## 9. Examples & Edge Cases

### Empty EVTX file

Autorun runs; `rules_completed == rules_total`; `findings_emitted == 0`; run status `completed`.

### ES bulk partial failure during EVTX ingest

If `ProcessedFile.status == FAILED`, autorun MUST NOT dispatch.

### Rule YAML parse error

Rule marked `failed` in run detail; other rules continue; run status `partial`.

### Incomplete 4104 fragment set

Reassembly proceeds with `unmapped.reassembly_status: "partial"`; content-matching rules MAY false-negative — logged for analyst review.

### Case delete

`delete_elasticsearch_case_data` MUST be extended to include `findings` / `findings-v1` index.

## 10. Validation Criteria

Implementation is compliant when:

1. All **REQ-*** and **SEC-DET-*** items are satisfied in code and tests.
2. Acceptance criteria **AC-001** through **AC-022** and **AC-030** pass.
3. `./scripts/verify.sh` exits 0.
4. No product UI copy refers to “Sigma feature”; Sigma appears only in rule import/admin contexts.
5. OCSF 2004 sample findings pass validator (API or pydantic-ocsf).
6. Cross-reference bridge in EVTX spec § OCSF Detection Finding remains accurate; emission is implemented here, not in EVTX parser.

## 11. Related Specifications / Further Reading

- [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md) — EVTX ingest, Sigma parity, 2004 bridge
- [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) — verify gate before merge
- [`backend/processor/parsers/evtx/OCSF_SCHEMA.md`](../backend/processor/parsers/evtx/OCSF_SCHEMA.md)
- [`backend/processor/parsers/defender/mplog/OCSF_SCHEMA.md`](../backend/processor/parsers/defender/mplog/OCSF_SCHEMA.md) — Defender 2004 reference pattern
- [OCSF Detection Finding](https://schema.ocsf.io/1.7.0/classes/detection_finding)
- [Hayabusa](https://github.com/Yamato-Security/hayabusa) — column semantics reference (not a dependency)

---

## Phased delivery

| Phase | Scope | Outcome |
|-------|-------|---------|
| **Phase 1** | Celery autorun + Sigma engine + findings index + mapping v2.1 + imported rule library (SigmaHQ/Hayabusa packs, validated via 4103/4104/Security fixtures) + API list | Analysts see detection findings after EVTX ingest |
| **Phase 2** | Hayabusa-style detection timeline table UI + run progress WS + manual “run detections” | Operational visibility and hunt workflow |
| **Phase 3** | Additional curated rule packs, tuning, suppression lists, custom detection engine stub | Enterprise operability |

## Open questions (product input)

| ID | Question | v1 default if unanswered |
|----|----------|--------------------------|
| **OQ-001** | Global Sigma repo vs per-org rule packs? | Shared import library; org groups select subsets |
| **OQ-002** | Default autorun for newly cloned rules? | `is_enabled=True` but group `autorun_enabled=False` until analyst toggles |
| **OQ-003** | Suppression: per-rule per-case FP marks? | Defer to Phase 3; disable rule globally in v1 |
| **OQ-004** | Findings index topology: single `findings` vs per-case alias? | Single `findings-v1` + `case_name` filter |
| **OQ-005** | Include Defender-native 2004 EVTX docs in autorun timeline or only engine-emitted findings? | Unified query on `class_uid:2004` across `findings` + `evtx` |
| **OQ-006** | Max rules per org before throttling? | 2,000 enabled sigma rules per autorun (CON) |

## Implementation handoff checklist

### Backend (Django / DRF)

- [ ] Add `DetectionRun` model and migrations
- [ ] Extend `DetectionGroup` with `organization` FK + `autorun_enabled`
- [ ] Implement org-scoped detection group APIs (toggle, list, delete) per REQ-API-002
- [ ] Implement `detection-findings` and `detection-runs` list/detail endpoints with authz
- [ ] Migrate legacy `@csrf_exempt` detection endpoints to DRF + `IsAuthenticated`
- [ ] Extend `delete_elasticsearch_case_data` for `findings` index
- [ ] Add `rule_engine` / stable rule id helpers on `Detection`

### Celery / workflow

- [ ] Implement `run_detection_autorun` task on `detections` queue
- [ ] Hook dispatch from `process_parser_task` after successful `evtx` parse
- [ ] Implement idempotency via `DetectionRun.idempotency_key`
- [ ] Optional: `detection_run_progress` WebSocket messages

### Elasticsearch

- [ ] Publish EVTX mapping v2.1 (`script.*`, extended `unmapped`, queryable Sigma fields)
- [ ] Create `findings-v1` index + `findings` alias with explicit 2004 mapping
- [ ] Implement finding bulk upsert with deterministic `_id`
- [ ] Implement 4104 reassembly writer (derived docs in `evtx`)

### OCSF mapping

- [ ] Implement finding builder (2004) from rule hit + source EVTX doc
- [ ] Severity mapping table; Hayabusa `unmapped` extensions
- [ ] Add `validate_detection_finding_ocsf.py` (or extend existing validator)

### Sigma engine adapter (internal)

- [ ] Implement `SigmaRuleEngine` using `ocsf.py` + pySigma ES backend
- [ ] Wire `expand_evtx_4624_class_uid_filters` post-translation
- [ ] Enforce tenant scope injection on every query
- [ ] Do not fork `ocsf_field_mappings.py`

### Frontend

- [ ] Wire org detection group APIs in `CaseDashboard`
- [ ] Extend `CaseOverviewDetectionFindingsCard` to `findings` index
- [ ] Phase 2: Hayabusa-style `DetectionTimeline` table component
- [ ] Finding detail → source EVTX navigation (existing SearchResults)

### Security

- [ ] IDOR review on all new org-scoped endpoints
- [ ] Confirm no cross-case ES queries
- [ ] Rule content size limits enforced on import
- [ ] Run `./scripts/verify.sh` before merge

### QA

- [ ] Add `test_detection_autorun.py` and scenario fixtures (AC-010–014)
- [ ] Add API authz tests
- [ ] Document manual test plan: upload EVTX → wait for run → list findings → open source event
- [ ] Gate in `scripts/verify.sh`
