---
title: System Management Table — Endpoint Inventory and Acquisition-Centric Progress
version: 1.0
date_created: 2026-06-23
last_updated: 2026-06-23
owner: Frontend / UX / Backend
tags: [design, app, frontend, backend, systems, acquisition]
---

# Introduction

This specification redefines the organization **Systems** table and related **system sidebar** acquisition views so they meet modern SaaS endpoint-inventory expectations. The Systems table answers one question per row: **is the endpoint reachable via an EDR agent?** Acquisition collection progress and forensic parsing progress move into the **system sidebar**, scoped to individual acquisition jobs and their artifacts.

The goal is to eliminate conflation of EDR connectivity with evidence pipeline state (`Pending`, `Parsing Files`, `Ready for Analysis`, etc.) in the primary systems list, while preserving full visibility of acquisition and parsing lifecycle in the contextual sidebar analysts already use.

## 1. Purpose & Scope

**Purpose:** Provide an unambiguous UX and API contract for the organization Systems module so implementers can revamp the table, align the Overview mini-list, and enhance acquisition cards without re-litigating information architecture.

**Scope:**

- Organization Systems table column set and display semantics (`/organization/[id]/systems`)
- Organization Overview mini system list alignment (`/organization/[id]/overview`)
- System sidebar **Acquisitions** section (`SystemInfoSidebar` → `AcquisitionsPanel` with drill-down to `AcquisitionDetailPanel`)
- `SystemSerializer` computed fields for agent status and last seen
- Acquisition job/artifact API extensions for parse summary
- Backend separation of agent connectivity from pipeline status on `System` rows

**Audience:** Frontend implementers (`ai-frontend-next`), backend implementers (`ai-backend-django`), UX reviewers (`ai-ux-design`), QA (`ai-qa`), and orchestrator agents.

**Assumptions:**

- Primary frontend app root is `frontend/findevilanalyzer/`.
- Systems module is registered in `config/org-modules.ts` and routed at `/organization/[id]/systems` per [spec-design-organization-navigation.md](spec-design-organization-navigation.md).
- Row click opens `SystemInfoSidebar` in a right `Sheet` (existing behavior).
- EDR agent data is stored on `System.system_metadata` (CrowdStrike Falcon sync); there is no separate `Agent` Django model.
- Organization authorization is enforced by existing Django API endpoints; UI changes MUST NOT grant access to unauthorized org data.

**Out of scope (v1):**

- Home dashboard system progress (`app/page.tsx`)
- Legacy `CaseDashboard.tsx` views
- New `Agent` database model
- `ProcessedFile` foreign key to `AcquisitionJob` (noted as future enhancement)
- Table column sorting/filtering UI (recommended guideline only)
- System-scoped navigation (`/system/[id]` timeline page)

## 2. Definitions

| Term | Definition |
|------|------------|
| **Organization (org)** | A forensic case/workspace entity. Identified by numeric `id` in URL `/organization/[id]`. |
| **System** | An endpoint or forensic target within an organization. Represented by Django `System` model and `SystemSerializer`. |
| **EDR-managed system** | A system with Falcon/EDR metadata (`system_info_source === "edr_api"` or `system_metadata.edr_platform` / `edr_system_id` present). Determined by `isEdrManagedSystem()`. |
| **Agent Status** | User-facing connectivity state for the EDR sensor on a system: Online, Offline, Unknown, No agent, or transient Acquiring…. Distinct from evidence pipeline state. |
| **Last Seen** | Timestamp when the EDR sensor last checked in (`system_metadata.last_edr_sync`, sourced from Falcon `last_seen`). |
| **Pipeline Status** | Evidence ingest/scan/parse lifecycle state (e.g., idle, processing, ready, error). Formerly mixed into `System.status`. |
| **Acquisition Job** | One wizard run collecting artifacts on a system (`AcquisitionJob` model). Status: `queued`, `running`, `complete`, `partial`, `failed`, `cancelled`. |
| **Acquisition Artifact** | One file/path within an acquisition job (`AcquisitionArtifact` model). Status: `pending`, `running`, `success`, `failed`, `skipped`. |
| **Parse Summary** | Aggregated indexing outcome for a collected artifact: records indexed to Elasticsearch vs records that failed parsing. Sourced from `ProcessedFile`. |
| **Systems table** | `SystemManagementTable` component in the organization Systems module. |
| **System sidebar** | `SystemInfoSidebar` panel opened when a table row is clicked. |
| **Compact acquisition mode** | `AcquisitionsPanel` with `mode="sidebar"` and `compact={true}` in the system sidebar. |
| **Active acquisition** | An org-level acquisition job with `status` in `queued` or `running`, polled by `ActiveAcquisitionJobsPanel`. |

## 3. Requirements, Constraints & Guidelines

### Systems table

- **REQ-001**: The Systems table MUST display **Agent Status**, not pipeline/evidence parsing status strings.
- **REQ-002**: Agent Status MUST support these display values: **Online**, **Offline**, **Unknown**, **No agent**, and transient **Acquiring…** (when an active org-level acquisition job targets that system).
- **REQ-003**: The Systems table MUST include a **Last Seen** column showing EDR last-check-in time or `—` when not applicable.
- **REQ-004**: The Systems table MUST NOT include a **Progress** column or parsing progress bar.
- **REQ-005**: The Systems table column order MUST be: Checkbox, System Name, IP Addresses, OS, Agent Status, Last Seen, Actions.
- **REQ-006**: Pipeline status strings (`Pending`, `Parsing Files`, `Ready for Analysis`, `Scanning Files`, etc.) MUST NOT appear in the Systems table Agent Status column.

### System sidebar — acquisitions

- **REQ-010**: Acquisition job cards in `AcquisitionsPanel` MUST show an **acquisition progress bar** on the card header when job `status` is `queued` or `running`.
- **REQ-011**: Acquisition progress percent MUST be computed from terminal artifact counts (`success` + `failed` + `skipped`) divided by total artifacts, matching `artifactProgressPercent()` in `ActiveAcquisitionJobsPanel`.
- **REQ-012**: When evidence from a job is being scanned or parsed, the job card SHOULD show a **secondary parsing progress indicator** (bar or percent) on the card header.
- **REQ-013**: Acquisition detail view MUST show per-artifact parse KPIs (parser name, record counts, timestamps, errors) sourced from linked `ProcessedFile` rows via `processed_files[]` on job detail API.
- **REQ-014**: In **sidebar mode**, job list cards MUST show abbreviated acquisition summary (`succeeded/total`) and parse summary; clicking a card opens **AcquisitionDetailPanel** with a back control returning to host info.
- **REQ-015**: The legacy sidebar **Artifacts** section (`GET /processed-files/` list) is **removed**; all upload and EDR collection flows MUST create an `AcquisitionJob` so parse KPIs appear under Acquisitions.

### Overview module

- **REQ-020**: The organization Overview mini system list MUST use Agent Status semantics (not pipeline status).
- **REQ-021**: The Overview mini system list MUST NOT render a progress bar per system row.

### API / data model

- **REQ-030**: `SystemSerializer` MUST expose computed `agent_status`, `agent_status_label`, and `last_seen_at` fields (see Section 4).
- **REQ-031**: `SystemSerializer` SHOULD expose `pipeline_status` and retain `processing_progress` for sidebar/artifact use; table UI MUST NOT consume them for display.
- **REQ-032**: Acquisition job detail serialization MUST be extended with per-artifact parse summary fields when linkage is possible (see Section 4).
- **REQ-033**: Backend pipeline tasks MUST stop writing pipeline strings into `System.status` once `pipeline_status` is introduced; Falcon sync idle connectivity logic MUST NOT regress.

### Security

- **SEC-001**: No new API endpoints without existing org/system authorization checks.
- **SEC-002**: Parse summary and agent fields MUST be scoped to systems the authenticated user can already access.

### Constraints

- **CON-001**: A system MAY be Offline or No agent and still have forensic evidence; Agent Status MUST NOT imply absence of data.
- **CON-002**: `ActiveAcquisitionJobsPanel` org-level active jobs UX MUST remain functional; `acquiringSystemIds` override for table rows depends on it.
- **CON-003**: `System.status` (legacy string field) MAY remain in API responses during migration but MUST be deprecated for table display.
- **CON-004**: Table UI MUST NOT subscribe to WebSocket `parsing_progress` or poll extraction progress solely for table rendering after this change.

### Guidelines

- **GUD-001**: Reuse `onlineStateLabel()` and `isEdrManagedSystem()` from `frontend/findevilanalyzer/lib/edr-system.ts`.
- **GUD-002**: Reuse `formatEdrLastSeen()` for Last Seen column formatting.
- **GUD-003**: Follow shadcn `Badge`, `Progress`, and `Table` patterns from `ActiveAcquisitionJobsPanel`, `AcquisitionsPanel`, and `AcquisitionDetailPanel`.
- **GUD-004**: Agent Status badges SHOULD use muted styling for Offline/Unknown/No agent and positive styling for Online; Acquiring… uses amber/warning styling (existing pattern).
- **GUD-005**: Table sorting and filtering by Agent Status and Last Seen are recommended follow-ups, not v1 requirements.

### Patterns

- **PAT-001**: Information architecture follows endpoint-inventory-at-a-glance (table) + operational detail-in-context (sidebar).
- **PAT-002**: Progress indicators belong at the lowest relevant scope: acquisition job card for collection; artifact row for parse outcome.

## 4. Interfaces & Data Contracts

### 4.1 Information architecture

```mermaid
flowchart LR
  subgraph table [SystemsTable]
    Name[SystemName]
    IP[IPAddresses]
    OS[OS]
    AgentStatus[AgentStatus]
    LastSeen[LastSeen]
    Actions[Actions]
  end
  subgraph sidebar [SystemInfoSidebar]
    Endpoint[Endpoint_Acquire_Timeline]
    AgentDetail[AgentSection]
    Acquisitions[Acquisitions_List]
    AcqDetail[AcquisitionDetail_ParseKPIs]
  end
  table -->|row click| sidebar
  Acquisitions -->|click job| AcqDetail
  AcqDetail -->|back| sidebar
```

### 4.2 Systems table — before and after

| Column (before) | Column (after) | Change |
|-----------------|----------------|--------|
| Checkbox | Checkbox | Unchanged |
| System Name | System Name | Unchanged |
| IP Addresses | IP Addresses | Unchanged |
| OS | OS | Unchanged |
| Status | **Agent Status** | Renamed; semantics changed |
| Progress | — | **Removed** |
| — | **Last Seen** | **Added** |
| Actions | Actions | Unchanged |

### 4.3 Agent Status derivation

**Persisted source fields** (on `System`):

| Field | Location | Values |
|-------|----------|--------|
| `edr_online_state` | `system_metadata` | `online`, `offline`, `unknown` (lowercase from Falcon sync) |
| `edr_status` | `system_metadata` | `Online`, `Offline`, `Unknown` (display label, legacy) |
| `last_edr_sync` | `system_metadata` | ISO 8601 timestamp from Falcon `last_seen` |
| `edr_platform` | `system_metadata` | e.g., `CrowdStrike` |
| `edr_system_id` | `system_metadata` | Falcon device ID |

**Computed `agent_status` (API enum, lowercase):**

| `agent_status` | `agent_status_label` | Derivation rule |
|----------------|----------------------|-----------------|
| `online` | Online | EDR-managed AND `edr_online_state` is `online` (case-insensitive) |
| `offline` | Offline | EDR-managed AND `edr_online_state` is `offline` |
| `unknown` | Unknown | EDR-managed AND `edr_online_state` is `unknown`, empty, or unrecognized |
| `no_agent` | No agent | NOT EDR-managed (`isEdrManagedSystem()` is false) |
| `acquiring` | Acquiring… | **UI-only override**: system `id` is in active acquisition jobs list from org poll; takes precedence over persisted values |

**Precedence:** `acquiring` (UI) > persisted `online` / `offline` / `unknown` > `no_agent`.

**`last_seen_at` derivation:**

| Condition | `last_seen_at` |
|-----------|----------------|
| EDR-managed AND `last_edr_sync` is non-empty parseable ISO string | That timestamp |
| Otherwise | `null` (UI renders `—`) |

**Display formatting (frontend):**

- Agent Status: use `agent_status_label` from API when present; fall back to `onlineStateLabel(edr_online_state)` for EDR-managed rows; `No agent` otherwise.
- Last Seen: use `formatEdrLastSeen(last_seen_at)` → absolute time with relative suffix when parseable.
- Acquiring…: show `Loader2` spinner + amber badge (existing `getStatusDisplay` pattern).

### 4.4 SystemSerializer extension

**Endpoint:** `GET /api/organizations/{id}/systems/`, `GET /api/organizations/{id}/`, `GET /api/systems/{id}/`

Add computed read-only fields to `SystemSerializer`:

```json
{
  "id": 42,
  "name": "WORKSTATION-01",
  "hostname": "WORKSTATION-01",
  "os": "Windows",
  "ip_addresses": ["10.0.0.15"],
  "system_metadata": { "edr_platform": "CrowdStrike", "edr_online_state": "online", "last_edr_sync": "2026-06-20T14:32:00Z" },
  "status": "Ready for Analysis",
  "processing_progress": 100,
  "agent_status": "online",
  "agent_status_label": "Online",
  "last_seen_at": "2026-06-20T14:32:00Z",
  "pipeline_status": "ready",
  "pipeline_status_label": "Ready for Analysis"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `agent_status` | string enum | yes | `online`, `offline`, `unknown`, `no_agent` |
| `agent_status_label` | string | yes | Human label for table display |
| `last_seen_at` | string (ISO 8601) \| null | yes | EDR last seen; null when no agent |
| `pipeline_status` | string enum | yes | `idle`, `processing`, `ready`, `error` |
| `pipeline_status_label` | string | yes | Human label for sidebar/artifacts (maps from legacy `System.status`) |
| `processing_progress` | integer 0–100 | yes | Retained; used by sidebar, not table |
| `status` | string | yes (deprecated) | Legacy field; table MUST NOT display |

**`pipeline_status` mapping from legacy `System.status`:**

| Legacy `System.status` values | `pipeline_status` | `pipeline_status_label` |
|------------------------------|-------------------|-------------------------|
| `Pending`, `Uploading`, `Extracting`, `Processing`, `Parsing Files`, `Parsing in Progress`, `Scanning Files`, `System Info Ready` | `processing` | Original string preserved in label |
| `Ready for Analysis` | `ready` | Ready for Analysis |
| `Extraction Failed`, `No Scanners Found`, `No Files Matched` | `error` | Original string preserved in label |
| `Online`, `Offline`, `Unknown` (EDR idle, no evidence) | `idle` | — or empty |
| Other / empty | `idle` | — |

**Implementation note:** v1 MAY compute `agent_status` and `pipeline_status` in the serializer without a DB migration. A follow-up MAY add `System.pipeline_status` CharField and stop dual-use of `System.status`.

### 4.5 Acquisition job API extension

**Endpoints:**

- `GET /api/systems/{system_id}/acquisition-jobs/`
- `GET /api/systems/{system_id}/acquisition-jobs/{job_id}/`
- `GET /api/systems/{system_id}/acquisition-jobs/{job_id}/status/`

**Job-level additions:**

```json
{
  "id": 7,
  "system_id": 42,
  "status": "running",
  "summary": { "total": 12, "succeeded": 8, "failed": 1, "skipped": 0 },
  "acquisition_progress_percent": 75,
  "parse_progress_percent": 40,
  "parse_status": "parsing",
  "parse_summary": { "records_indexed": 4200, "records_failed": 12 }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `acquisition_progress_percent` | integer 0–100 | Terminal artifacts / total; computed server-side or client-side per PAT-002 |
| `parse_progress_percent` | integer 0–100 \| null | System or job-scoped parsing progress when linkage exists |
| `parse_status` | string enum | `pending`, `parsing`, `complete`, `failed`, `not_applicable` |
| `parse_summary` | object \| null | `{ records_indexed, records_failed }` aggregated for job |

**Per-artifact additions (`artifacts[]`):**

```json
{
  "id": 101,
  "label": "Windows.EventLogs.Security",
  "status": "success",
  "parse_status": "complete",
  "records_indexed": 12340,
  "records_failed": 3,
  "notes": "12,340 indexed / 3 failed",
  "processed_files": [
    {
      "id": 99,
      "file_name": "Security.evtx",
      "file_type": "evtx",
      "parser_name": "evtx",
      "status": "COMPLETED",
      "records_processed": 12340,
      "failed_records": 3,
      "started_at": "2026-06-23T15:00:00Z",
      "completed_at": "2026-06-23T15:05:00Z"
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `parse_status` | string enum | `pending`, `parsing`, `complete`, `failed`, `not_applicable` |
| `records_indexed` | integer | From `ProcessedFile.records_processed` aggregate |
| `records_failed` | integer | From `ProcessedFile.failed_records` aggregate |
| `notes` | string | Combined display: acquisition notes OR parse summary OR upload error |
| `processed_files` | array | Job detail only: matched `ProcessedFile` rows with full parse KPI fields |

### 4.6 Parse summary linkage strategy

**Preferred (v1):** Match `ProcessedFile.file_path` to files collected under `AcquisitionJob.storage_folder` or `AcquisitionArtifact.local_filename` / `SystemAcquisition` cloud key prefix.

Algorithm:

1. For each `AcquisitionArtifact` with `status === "success"`, resolve local or cloud path.
2. Query `ProcessedFile` rows for the parent `system_id` where `file_path` contains the artifact filename or storage folder segment.
3. Aggregate `records_processed` → `records_indexed`, `failed_records` → `records_failed`.
4. Derive `parse_status` from `ProcessedFile.status`: `PENDING` → `pending`, `PARSING` → `parsing`, `COMPLETED` → `complete`, `FAILED` → `failed`; no matching `ProcessedFile` → `not_applicable`.

**Fallback (v1):** When per-artifact linkage fails, attach **system-level** `parse_progress_percent` from `GET /api/systems/{id}/parsing-progress/` to the **most recent completed job** that has `summary.succeeded > 0`. Document in UI as job-level indicator, not per-file.

**Future (out of scope):** Add `ProcessedFile.acquisition_job_id` FK for deterministic linkage.

### 4.7 Frontend type updates

Update `OrganizationSystem` in `types/OrganizationDetail.ts`:

```typescript
export interface OrganizationSystem {
  // ...existing fields...
  agent_status?: "online" | "offline" | "unknown" | "no_agent";
  agent_status_label?: string;
  last_seen_at?: string | null;
  pipeline_status?: "idle" | "processing" | "ready" | "error";
  pipeline_status_label?: string;
}
```

Update `AcquisitionArtifactResult` in `components/acquire/types.ts` with optional `parse_status`, `records_indexed`, `records_failed`, `notes`.

### 4.8 WebSocket and polling changes

| Mechanism | Before | After |
|-----------|--------|-------|
| `SystemManagementTable` WebSocket `parsing_progress` | Updates table progress | **Remove** from table component |
| Table 4.5s status poll (`PROCESSING_STATUS_SET`) | Polls while pipeline active | **Remove** from table component |
| `SystemInfoSidebar` parsing poll | Sidebar artifacts | **Retain**; extend to acquisition cards |
| `ActiveAcquisitionJobsPanel` 3s poll | Org active jobs | **Retain** unchanged |

## 5. Acceptance Criteria

- **AC-001**: Given an EDR-managed system with `edr_online_state: "online"`, When the user views the Systems table, Then Agent Status shows **Online** and Last Seen shows the formatted `last_edr_sync` timestamp.
- **AC-002**: Given a system that is not EDR-managed (upload-only forensic), When the user views the Systems table, Then Agent Status shows **No agent** and Last Seen shows `—`.
- **AC-003**: Given a system whose legacy `status` is `Ready for Analysis`, When the user views the Systems table, Then Agent Status does **not** display `Ready for Analysis`.
- **AC-004**: Given an active acquisition job (`queued` or `running`) for a system, When the user views the Systems table, Then that system's row shows **Acquiring…** with spinner regardless of persisted `agent_status`.
- **AC-005**: Given a system that is EDR-managed and offline with existing evidence, When the user views the Systems table, Then Agent Status shows **Offline** and evidence presence is not implied by the status badge.
- **AC-006**: Given the Systems table, When rendered, Then no Progress column or progress bar is visible.
- **AC-007**: Given a running acquisition job in the system sidebar, When the user views Acquisitions, Then the job card header shows an acquisition progress bar with percent.
- **AC-008**: Given a completed acquisition, When the user opens acquisition detail, Then artifact rows show parse KPIs (`processed_files[]`) when linkage exists.
- **AC-009**: Given compact acquisition mode in the sidebar, When jobs are listed, Then each card header shows abbreviated `succeeded/total` and parse summary when available.
- **AC-010**: Given the organization Overview module mini system list, When systems are displayed, Then no progress bar is shown and status text matches Agent Status semantics.
- **AC-011**: Given `GET /api/organizations/{id}/systems/`, When the response is returned, Then each system object includes `agent_status`, `agent_status_label`, and `last_seen_at`.
- **AC-012**: Given an unauthorized user, When requesting system or acquisition job data, Then existing 401/403 behavior is unchanged.

## 6. Test Automation Strategy

- **Test Levels**: Unit, Integration, End-to-End (manual analyst workflow)
- **Frameworks**: pytest-django (backend serializer and linkage tests), Jest/React Testing Library or existing frontend test setup if present
- **Backend unit tests**:
  - `SystemSerializer` agent_status derivation for online/offline/unknown/no_agent
  - `pipeline_status` mapping from legacy status strings
  - Acquisition artifact parse summary aggregation with fixture `ProcessedFile` rows
- **Frontend tests**:
  - `SystemManagementTable` renders Agent Status + Last Seen columns, no Progress column
  - Acquiring… override when `acquiringSystemIds` includes system id
  - `AcquisitionHistoryPanel` compact mode shows summary lines
- **Integration tests**:
  - Org systems list API response shape includes new fields
  - Job detail API returns parse fields when linkage fixtures exist
- **Test Data Management**: Use existing org/system/acquisition fixtures; add `ProcessedFile` rows with paths under known `storage_folder` values
- **CI/CD Integration**: `./scripts/verify.sh` MUST pass before merge
- **Coverage Requirements**: New serializer helper functions SHOULD have unit tests; no minimum coverage threshold change for v1
- **Performance Testing**: No new requirements; table poll/WS removal SHOULD reduce client load

## 7. Rationale & Context

The current Systems table overloads `System.status` with two unrelated lifecycles:

1. **EDR connectivity** (Falcon sync writes `Online`/`Offline`/`Unknown` when no evidence exists)
2. **Evidence pipeline** (Celery tasks write `Parsing Files`, `Ready for Analysis`, etc.)

Analysts scanning the table cannot tell whether a row means "agent is down" or "parsing is done." Modern SaaS endpoint inventories (CrowdStrike, SentinelOne, Microsoft Defender portals) separate **agent health** from **job/workload status**.

Acquisition and parsing are already detailed in the system sidebar; this spec formalizes that the sidebar is the correct home for progress indicators. The table becomes a scannable inventory: name, network, OS, agent reachability, last seen.

**No agent vs Offline:** Upload-only forensic systems have no EDR sensor. Displaying `Offline` would incorrectly imply a missing agent that was once online. **No agent** communicates absence of EDR integration.

**Last Seen column:** Chosen over Last acquisition for v1 because it directly supports agent health triage and data already exists from Falcon sync.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: CrowdStrike Falcon API — Host inventory sync provides `edr_online_state` and `last_edr_sync` via existing `crowdstrike_sync.py` integration.

### Third-Party Services

- **SVC-001**: None new for v1.

### Infrastructure Dependencies

- **INF-001**: Redis — Parsing progress cache (`parsing_progress_{system_id}`) for sidebar indicators.
- **INF-002**: WebSocket (Channels) — Retained for sidebar/artifact progress; removed from table client.

### Data Dependencies

- **DAT-001**: `System.system_metadata` — Source for agent connectivity and last seen.
- **DAT-002**: `ProcessedFile` — Source for parse summary aggregates.
- **DAT-003**: `AcquisitionJob.storage_folder` — Path prefix for parse linkage.

### Technology Platform Dependencies

- **PLT-001**: Django REST Framework — `SystemSerializer` computed fields.
- **PLT-002**: Next.js App Router + shadcn/ui — Table and sidebar components.

### Compliance Dependencies

- **COM-001**: None new; existing org-scoped authz applies.

## 9. Examples & Edge Cases

### Example: EDR online system

```json
{
  "id": 1,
  "hostname": "FINANCE-PC",
  "system_metadata": {
    "edr_platform": "CrowdStrike",
    "edr_online_state": "online",
    "last_edr_sync": "2026-06-23T08:15:00Z"
  },
  "agent_status": "online",
  "agent_status_label": "Online",
  "last_seen_at": "2026-06-23T08:15:00Z",
  "pipeline_status": "ready",
  "status": "Ready for Analysis"
}
```

Table row: Agent Status = **Online** (green/muted-positive badge), Last Seen = `Jun 23, 2026 8:15 AM (2 hours ago)`.

### Example: Offline forensic collection

```json
{
  "id": 2,
  "name": "USB Image Upload",
  "system_info_source": "upload",
  "system_metadata": {},
  "agent_status": "no_agent",
  "agent_status_label": "No agent",
  "last_seen_at": null,
  "pipeline_status": "ready"
}
```

Table row: Agent Status = **No agent**, Last Seen = `—`. Sidebar **Acquisitions** section lists collection jobs and parse KPIs in detail view.

### Example: EDR offline but has evidence

Falcon sync does not overwrite `status` when `CompressedFile` evidence exists (`crowdstrike_sync.py`). After migration, `agent_status` still derives from `edr_online_state` regardless of evidence.

Table row: Agent Status = **Offline**, Last Seen = last Falcon check-in. Sidebar shows acquisitions and artifacts.

### Example: Concurrent acquire and parse

- Table: **Acquiring…** (UI override from active jobs poll).
- Sidebar job card: acquisition progress bar at 60%.
- After job completes: table returns to **Online**/**Offline**; job card shows parse progress if pipeline running.

### Example: Artifact Notes composition priority

1. Parse summary when `records_indexed` or `records_failed` > 0: `"12,340 indexed / 3 failed"`
2. Acquisition error: `artifact.error`
3. Cloud upload: `"Uploaded to cloud"` or `cloud_upload_error`
4. Local file: `local_filename`
5. Default: `—`

### Edge case: Unknown EDR state

Empty or missing `edr_online_state` on EDR-managed system → `agent_status: "unknown"`, label **Unknown**.

### Edge case: Direct sidebar upload

Non-wizard uploads via **Upload Evidence** create an offline `AcquisitionJob` during `extract_files_task` (discovered artifacts + optional cloud zip upload). Parse KPIs appear under **Acquisitions** like EDR and offline wizard flows.

## 10. Validation Criteria

Implementation is compliant when:

1. All **REQ-*** and **SEC-*** items in Section 3 are satisfied.
2. All **AC-*** items in Section 5 pass manual or automated verification.
3. API responses match Section 4 field contracts.
4. `./scripts/verify.sh` exits 0.
5. No pipeline status strings appear in Systems table Agent Status column (visual QA).
6. `ActiveAcquisitionJobsPanel` behavior is unchanged for org-level active job monitoring.

## 11. Related Specifications / Further Reading

### Related specifications

- [spec-design-organization-navigation.md](spec-design-organization-navigation.md) — Organization Systems module routing and sidebar chrome
- [spec-process-sdd-pipeline.md](spec-process-sdd-pipeline.md) — SDD verification gate and agent orchestration

### Implementation file handoff

| Layer | Primary files |
|-------|---------------|
| Spec | `spec/spec-design-system-management-table.md` |
| Backend serializer | `backend/processor/serializers.py` |
| Backend Falcon sync | `backend/processor/crowdstrike_sync.py` |
| Backend acquisition API | `backend/processor/views_acquire.py` |
| Backend pipeline tasks | `backend/processor/tasks.py`, `backend/processor/views.py` |
| Frontend table | `frontend/findevilanalyzer/components/SystemManagementTable.tsx` |
| Frontend systems module | `frontend/findevilanalyzer/components/org-modules/systems-module.tsx` |
| Frontend sidebar | `frontend/findevilanalyzer/components/SystemInfoSidebar.tsx` |
| Frontend acquisitions | `frontend/findevilanalyzer/components/acquire/AcquisitionsPanel.tsx`, `AcquisitionDetailPanel.tsx`, `ActiveAcquisitionJobsPanel.tsx`, `types.ts` |
| Frontend overview | `frontend/findevilanalyzer/components/org-modules/overview-module.tsx` |
| Frontend types/helpers | `frontend/findevilanalyzer/types/OrganizationDetail.ts`, `lib/edr-system.ts` |

### Suggested implementation order

1. Backend: `SystemSerializer` computed fields + `pipeline_status` mapping
2. Backend: Acquisition job parse summary aggregation
3. Frontend: Table columns (Agent Status, Last Seen; remove Progress, WS, poll)
4. Frontend: `AcquisitionHistoryPanel` progress and parse summary
5. Frontend: Overview module alignment
6. Cleanup: Deprecate table use of `System.status` and `processing_progress`

### External documentation

- [CrowdStrike Falcon API — Hosts](https://falcon.crowdstrike.com/documentation/92/host-and-host-group-management-apis) (host `last_seen`, `status`)
- [shadcn/ui Table](https://ui.shadcn.com/docs/components/table)
- [shadcn/ui Progress](https://ui.shadcn.com/docs/components/progress)
