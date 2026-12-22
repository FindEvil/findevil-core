---
title: Acquisition Parse KPIs — Per-Job Size, Duration, and Record Stats
version: 1.0
date_created: 2026-08-20
last_updated: 2026-08-20
owner: Product / Backend / Frontend / Celery / QA
tags: [design, data, app, acquisition, parsing, kpi]
---

# Introduction

This specification defines **Phase 1 parse KPIs** for a single acquisition job: how much source data was parsed, how long parsing took, and how many records were indexed — at job, artifact-area, and per-file levels. The intended client use case is the existing acquisition detail **Acquisition stats** card and type-grouped artifact list: an analyst (or customer) can see that an MFT was 512 MB, took 30 seconds, and produced 600,000 records, then drill into other areas such as EVTX.

Phase 1 is **per acquisition** and **tenant-scoped**. Cross-customer historical trends (“across 90 MFTs, is average parse time going down?”) are recorded in Section 12 as a deferred Phase 2 and are **not** specified here.

Normative HTTP shapes live in [spec-api-acquisition-parse-kpis.openapi.yaml](spec-api-acquisition-parse-kpis.openapi.yaml). This document is the product, UX, persistence, and aggregation contract implementers must follow.

## 1. Purpose & Scope

**Purpose:** Give organization members who can already view an acquisition job a complete, honest picture of parse **size**, **time**, and **records** for that job, with drill-down by artifact area and file.

**Scope (Phase 1):**

- Additive fields on existing acquisition job APIs (no new public URL):
  - `GET /api/systems/{system_id}/acquisition-jobs/`
  - `GET /api/systems/{system_id}/acquisition-jobs/{job_id}/`
  - `GET /api/systems/{system_id}/acquisition-jobs/{job_id}/status/`
- Persistence of `size_bytes` and `duration_ms` on `ProcessedFile`
- Worker-start timing (`started_at` set when the Celery worker begins parse, not at enqueue)
- Server-side rollup `parse_by_type[]` keyed by canonical artifact area
- UI: `AcquisitionDetailPanel` Acquisition stats headlines; type collapsible headers; `ArtifactParseCard` size and elapsed
- Authz: reuse `check_system_access` and existing job visibility (`_user_can_view_acquisition_job`)

**Audience:** Frontend (`ai-frontend-next`), Backend (`ai-backend-django`), Celery (`ai-celery-workflow`), UX (`ai-ux-design`), QA (`ai-qa`), Security (`ai-security`), orchestrator agents.

**Assumptions:**

- Primary frontend app root is `frontend/findevilanalyzer/`.
- Job overlay and artifact-to-file matching already live in [`backend/processor/acquisition_parse_summary.py`](../backend/processor/acquisition_parse_summary.py).
- `ProcessedFile.records_processed` / `failed_records` remain Elasticsearch bulk success/fail counts.
- `SystemAcquisition.size_bytes` is acquired-blob size and is a **fallback** for parse size, not the primary source once the parser worker can `stat` the file.
- Spec examples use synthetic placeholders only (`contoso`, `WS-01`, `$MFT`).

**Out of scope (Phase 1):**

- Org-wide, cross-tenant, or SuperAdmin fleet dashboards and time-series charts
- New metrics database or Elasticsearch parse-telemetry index
- Backfill of historical parser `total_time` / `records_per_second` (those values are currently discarded)
- Changing acquisition **collection** timing (`AcquisitionArtifact.started_at` / `completed_at` remain pull times)
- Replacing `ParseOutcomeBar` file/record progress bars
- New public endpoints for KPI query (Phase 1 extends existing GETs only)

## 2. Definitions

| Term | Definition |
|------|------------|
| **Acquisition Job** | One wizard run collecting or ingesting artifacts for a system (`AcquisitionJob`). |
| **Acquisition Artifact** | One collected path within a job (`AcquisitionArtifact`). |
| **ProcessedFile** | One parser attempt on one source file (`ProcessedFile`). Identity is conventionally `(system, file_path, parser_name)`. |
| **Parse KPI** | A numeric measure of parse work: source size, duration, or record counts. Distinct from collection progress. |
| **Source size (`size_bytes`)** | Byte length of the artifact file on disk at parse worker start (`os.path.getsize`). Not NTFS `$MFT` `file.size` of entries inside the table, and not Elasticsearch document bytes. |
| **Parse span (`duration_ms`)** | Wall-clock milliseconds from the earliest worker-start (`started_at`) to the latest `completed_at` among files in the aggregation set. Answers “how long until this job/area finished” when files parse in parallel. |
| **Parse work (`work_duration_ms`)** | Sum of per-file `duration_ms` in the aggregation set. Answers “how much parse work” and may exceed span when files run concurrently. |
| **Per-file duration** | `completed_at - started_at` after the worker starts, persisted as `ProcessedFile.duration_ms`. Does not include broker queue wait once **REQ-040** is implemented. |
| **Records indexed** | Sum of `ProcessedFile.records_processed` (ES bulk successes). |
| **Records failed** | Sum of `ProcessedFile.failed_records` (ES bulk failures). |
| **Artifact area (`file_type` grouping key)** | Canonical lowercase key used to roll up files (for example `mft`, `evtx`). Derived from `ProcessedFile.file_type` / `parser_name` via **PAT-002**, not from frontend path heuristics. |
| **Display name** | Analyst-facing label for an artifact area (`MFT`, `EVTX`). |
| **Unknown metric** | A KPI the API cannot compute. Encoded as JSON `null`. The UI MUST render `—`, never a fake `0 B` or `0s` that implies a measured zero. |
| **Known zero** | A measured value of zero (empty file, zero records). Encoded as integer `0` and displayed as `0 B` / `0`. |
| **Terminal parse status** | `ProcessedFile.status` in `{COMPLETED, FAILED}`. |
| **In-progress parse status** | `ProcessedFile.status` in `{PENDING, PARSING}`. |
| **Unique source file** | Distinct `file_path` within an aggregation set. Size MUST be counted once per path even if two parsers processed the same file. |

## 3. Requirements, Constraints & Guidelines

### Product / UX

- **REQ-001**: The acquisition detail **Acquisition stats** card MUST show three parse headlines in addition to existing collection counts: **Data parsed** (source size), **Parse time** (span), and **Records indexed**.
- **REQ-002**: The existing `ParseOutcomeBar` (file parsing + records indexed bars) MUST remain on the Acquisition stats card.
- **REQ-003**: Artifact parsing groups MUST be keyed by server-provided `parse_by_type[].file_type`, not by client-side `artifactTypeFromArtifact` heuristics.
- **REQ-004**: Each artifact-area collapsible header MUST show `display_name`, source size, span duration, and records indexed (see **PAT-001**). Artifact/file row count MAY remain as a secondary count.
- **REQ-005**: Expanding an artifact area MUST show each linked `processed_files[]` entry with size, elapsed duration, and record counts (`ArtifactParseCard`). Started/completed timestamps remain secondary.
- **REQ-006**: Headline **Parse time** MUST use span `duration_ms`, not `work_duration_ms`. Work duration MAY appear as secondary copy (for example “4m 12s wall · 11m 40s parse work”) when it differs from span by more than 1 second.
- **REQ-007**: When `size_bytes` or `duration_ms` is JSON `null`, the UI MUST render `—`. The UI MUST NOT display `0 B` or `0s` for unknown metrics.
- **REQ-008**: When `size_bytes` is integer `0`, the UI MUST display a measured zero (for example `0 B`), not `—`.
- **REQ-009**: Live jobs MUST continue to poll job detail or status at the existing interval (approximately 4.5 seconds). Partial KPIs MUST update as files complete.
- **REQ-010**: In-progress files MUST omit a **final** `duration_ms` (`null` in the API). The UI MUST NOT present an in-progress file’s duration as a completed parse time.
- **GUD-001**: Compact acquisition list cards MAY show a one-line terminal summary such as `1.2 GB · 4m 12s` when `parse_status` is `complete`, `partial`, or `failed` and both size and span are known. This is not required for Phase 1.
- **GUD-002**: Byte display SHOULD use 1024-based units with labels `B`, `KB`, `MB`, `GB`, `TB`; one fractional digit when the scaled value is not a whole number (example: `512 MB`, `1.0 GB`, `500.5 MB`).
- **GUD-003**: Duration display SHOULD be compact: `{n}s` under 60 seconds; `{m}m {s}s` under 60 minutes; `{h}h {m}m` otherwise. Round span headlines to the nearest second.
- **GUD-004**: Derived throughput (MB/s, records/s) MAY be shown on per-file cards when both size and duration are known and duration is greater than zero. Not required for Phase 1 headlines.
- **PAT-001**: Type header pattern: `{display_name} · {size} · {span} · {records}` — example `MFT · 512 MB · 30s · 600,000`. Use `—` for any unknown segment.

### API aggregation

- **REQ-020**: Job `parse_summary` MUST keep existing fields (`records_indexed`, `records_failed`, `files_total`, `files_completed`, `files_failed`, `files_parsing`, `files_pending`) and MUST add `size_bytes`, `duration_ms`, and `work_duration_ms` as integers or `null`.
- **REQ-021**: Job detail and job status responses MUST include `parse_by_type` as an array of artifact-area rollups (see Section 4). List responses MAY omit `parse_by_type`.
- **REQ-022**: Each `processed_files[]` object MUST include `size_bytes` and `duration_ms` (integer or `null`) in addition to existing fields.
- **REQ-023**: Artifact payloads on detail/status MUST include `size_bytes`, `duration_ms`, and `work_duration_ms` aggregated from matched files, using the same null rules as job rollups.
- **REQ-024**: Job and type `size_bytes` MUST be the sum of **unique** `file_path` sizes. If two `ProcessedFile` rows share a path, count bytes once.
- **REQ-025**: Job and type `records_indexed` / `records_failed` MUST sum across all matched rows (do **not** unique-by-path for records).
- **REQ-026**: Aggregate `duration_ms` (span) MUST be `null` until every file in the aggregation set is terminal. While any file is `PENDING` or `PARSING`, span is not final.
- **REQ-027**: Aggregate `work_duration_ms` MUST be the sum of non-null per-file `duration_ms` (completed/failed files that have a duration). It MAY be non-null while span is still `null`.
- **REQ-028**: Aggregate `size_bytes` MUST be `null` if any **worker-started** unique path in the set has unknown size (null `size_bytes` after fallback). Files that never started (`PENDING` with no size) MUST be excluded from the unique-path size set rather than poisoning the total.
- **REQ-029**: Aggregation MUST use the same job-to-file matching as today’s parse summary (`processed_files_for_job` / artifact path heuristics). A nullable `acquisition_job` FK, when present, MUST take precedence over path heuristics (**REQ-044**).
- **REQ-030**: `parse_by_type` MUST include every artifact area present in the matched files. Order SHOULD be descending `records_indexed`, then `file_type` ascending for stability.
- **REQ-031**: List endpoint `parse_summary` MUST include the new size/duration fields so compact cards can render **GUD-001** without fetching detail.

### Persistence and Celery

- **REQ-040**: `process_parser_task` MUST set `ProcessedFile.started_at` to the UTC time when the worker **begins** the parse attempt, not when the row is inserted or the task is enqueued.
- **REQ-041**: `ProcessedFile` MUST gain nullable `size_bytes` (`BigIntegerField`) and nullable `duration_ms` (`BigIntegerField`).
- **REQ-042**: At worker start, the task MUST set `size_bytes` from `os.path.getsize(input_file)` when the path exists. If `stat` fails, the task MUST fall back to the linked `SystemAcquisition.size_bytes` when an acquisition row can be matched; otherwise leave `size_bytes` null.
- **REQ-043**: In the task `finally` (or equivalent completion path), when status leaves `PARSING`, the task MUST set `completed_at` and `duration_ms = round((completed_at - started_at).total_seconds() * 1000)` when both timestamps exist. Failed attempts MUST still persist duration when a start timestamp exists.
- **REQ-044**: When parser dispatch is known to belong to an `AcquisitionJob` (EDR job parse or offline job parse), `ProcessedFile.acquisition_job` MUST be set to that job (nullable FK). Historical rows without a job remain valid; matchers MUST fall back to path heuristics.
- **REQ-045**: Parser-internal `total_time` / `records_per_second` MUST NOT be required as stored Phase 1 fields. Client KPIs use worker wall-clock (**REQ-040**, **REQ-043**).
- **REQ-046**: Re-parse of the same `ProcessedFile` row MUST overwrite `started_at`, `size_bytes`, `duration_ms`, and `completed_at` for that attempt. Implementers SHOULD update the existing row rather than inserting a duplicate.
- **REQ-047**: No backfill job is required for historical `total_time`. Historical duration MAY be derived at read time as `completed_at - started_at` (this interval MAY include queue wait). Historical size MAY use `SystemAcquisition.size_bytes` when matched; otherwise `null`.

### Security

- **SEC-001**: KPI fields MUST be returned only on acquisition job endpoints the caller is already authorized to use (`check_system_access` plus existing job visibility). No new unauthenticated or cross-org KPI route.
- **SEC-002**: Users who cannot access the system MUST receive the existing 403 (system) or 404 (job not found / not visible) behavior. The response MUST NOT include another tenant’s parse KPIs.
- **SEC-003**: KPI payloads MUST contain counts, bytes, milliseconds, parser names, and already-exposed file names/paths only. They MUST NOT add live customer hostnames, usernames, SIDs, or org display names beyond fields already on the job payload.
- **SEC-004**: Specs, tests, and examples MUST use placeholders (`contoso`, `WS-01`, `$MFT`). Live tenant identifiers are forbidden.

### Constraints

- **CON-001**: Phase 1 MUST NOT add org-wide or cross-tenant KPI APIs.
- **CON-002**: Job `started_at` / `completed_at` remain **acquisition** timestamps. Parse span MUST NOT be computed from those fields.
- **CON-003**: Artifact pull `started_at` / `completed_at` MUST NOT be used as parse duration.
- **CON-004**: `parse_summary` MAY be `null` when `parse_status` is `not_applicable` (no matched parse work). In that case `parse_by_type` MUST be `[]` or omitted, not a fabricated zero summary.
- **CON-005**: Elasticsearch MUST NOT become the system of record for parse KPIs.
- **CON-006**: Stale-`PARSING` reconciliation that currently keys off `started_at` MUST keep working after **REQ-040**. Rows still `PENDING` with null `started_at` MUST NOT be marked stale solely because the insert is old.

### Guidelines and patterns

- **GUD-010**: Prefer computing rollups in `acquisition_parse_summary.py` at read time from `ProcessedFile` rows; do not persist a separate job-level KPI snapshot in Phase 1.
- **GUD-011**: Frontend SHOULD format bytes and durations in one shared helper so list, detail, and cards stay consistent.
- **PAT-002**: Canonical artifact area keys and display names:

  | `file_type` / `parser_name` (case-insensitive) | Area key | Display name |
  |---|---|---|
  | `mft`, `mft2es` | `mft` | MFT |
  | `evtx` | `evtx` | EVTX |
  | `usn`, `usnjrnl` | `usn` | USN |
  | `registry` | `registry` | REGISTRY |
  | `mplog`, `defender` | `mplog` | MPLOG |
  | `console_history`, `powershell` | `powershell` | POWERSHELL |
  | `prefetch`, `prefetch2es` | `prefetch` | PREFETCH |
  | `ual`, `ual2es`, `useraccesslogging` | `ual` | UAL |
  | `shellbags`, `shellbags2es` | `shellbags` | SHELLBAGS |
  | `lnk`, `lnk2es` | `lnk` | LNK |
  | any other non-empty value | lowercase `file_type` | uppercase of that key |
  | empty / missing | `other` | OTHER |

- **PAT-003**: Null vs zero — unknown is `null` / `—`; measured empty is `0` / `0 B`.

## 4. Interfaces & Data Contracts

Normative schemas: [spec-api-acquisition-parse-kpis.openapi.yaml](spec-api-acquisition-parse-kpis.openapi.yaml).

### 4.1 Endpoints (existing; additive fields)

| Method | Path | KPI payload |
|--------|------|-------------|
| GET | `/api/systems/{system_id}/acquisition-jobs/` | Each job: extended `parse_summary`. `parse_by_type` optional. `artifacts` usually omitted. |
| GET | `/api/systems/{system_id}/acquisition-jobs/{job_id}/` | Extended `parse_summary`, required `parse_by_type`, artifacts with `processed_files`. |
| GET | `/api/systems/{system_id}/acquisition-jobs/{job_id}/status/` | Same KPI fields as detail, plus existing Celery poll extras. |

**Authentication:** JWT Bearer or Django session (`IsAuthenticated`).

**Authorization:** `check_system_access(request, system_id, …)` then job visibility. Cross-tenant or invisible jobs: **404** `{ "error": "Acquisition job not found" }`. System access denied: **403**. Unauthenticated: **401**.

**Idempotency:** GET is read-only. Metric writes occur in Celery; retries overwrite the same row’s size/duration (**REQ-046**).

### 4.2 Job `parse_summary` (extended)

```json
{
  "records_indexed": 600000,
  "records_failed": 0,
  "files_total": 1,
  "files_completed": 1,
  "files_failed": 0,
  "files_parsing": 0,
  "files_pending": 0,
  "size_bytes": 536870912,
  "duration_ms": 30000,
  "work_duration_ms": 30000
}
```

| Field | Type | Rule |
|-------|------|------|
| `size_bytes` | integer \| null | Unique-path sum (**REQ-024**, **REQ-028**) |
| `duration_ms` | integer \| null | Span; null until all files terminal (**REQ-026**) |
| `work_duration_ms` | integer \| null | Sum of per-file durations; null only if no file has a duration yet |

### 4.3 `parse_by_type[]` item

```json
{
  "file_type": "mft",
  "display_name": "MFT",
  "files_total": 1,
  "files_completed": 1,
  "files_failed": 0,
  "files_parsing": 0,
  "files_pending": 0,
  "size_bytes": 536870912,
  "duration_ms": 30000,
  "work_duration_ms": 30000,
  "records_indexed": 600000,
  "records_failed": 0
}
```

### 4.4 Per-file additions

Existing `serialize_processed_file_summary` fields plus:

| Field | Type | Rule |
|-------|------|------|
| `size_bytes` | integer \| null | Disk size at worker start, or fallback, or null |
| `duration_ms` | integer \| null | Null while `PENDING` or `PARSING`; set when terminal |

### 4.5 Persistence (implementer contract)

`ProcessedFile` additions:

| Column | Type | Null | Written |
|--------|------|------|---------|
| `size_bytes` | bigint | yes | Worker start (**REQ-042**) |
| `duration_ms` | bigint | yes | Terminal (**REQ-043**) |
| `acquisition_job_id` | FK, nullable | yes | Dispatch when job is known (**REQ-044**) |

`started_at` semantics change: nullable or overwritten at worker start (**REQ-040**). Insert MUST NOT freeze enqueue time as parse start.

## 5. Acceptance Criteria

- **AC-001**: Given a completed job with one MFT file of 536870912 bytes, `duration_ms` 30000, and 600000 indexed records, When an authorized user opens acquisition detail, Then Acquisition stats show approximately 512 MB, 30s, and 600,000 records.
- **AC-002**: Given multiple EVTX files that parsed in parallel, When the user views the EVTX group header, Then it shows unique-path summed size, span duration, and summed records; When they expand the group, Then each file shows its own size, duration, and records.
- **AC-003**: Given a job with one COMPLETED file and one PARSING file, When the user polls job detail, Then the completed file contributes records and size to totals, the in-progress file has `duration_ms` null, and job `parse_summary.duration_ms` is null.
- **AC-004**: Given a historical job with timestamps but no persisted `size_bytes` and no matchable `SystemAcquisition.size_bytes`, When the API serializes the job, Then `size_bytes` is `null` and the UI shows `—`, not `0 B`.
- **AC-005**: Given a user without access to the system, When they request the job detail or status URL, Then the API returns the existing 403 or 404 and no KPI payload for that job.
- **AC-006**: Given two `ProcessedFile` rows that share `file_path` and each have `size_bytes` 1000, When job `size_bytes` is aggregated, Then the total is 1000, not 2000.
- **AC-007**: Given a 0-byte file that completed parse with 0 records, When the UI renders KPIs, Then size shows `0 B` (or equivalent) and records show `0`, not `—`.
- **AC-008**: Given parser dispatch for an EDR or offline acquisition job, When `ProcessedFile` is created or first updated for that parse, Then `acquisition_job_id` equals that job’s id.
- **AC-009**: Given a worker that begins parse 90 seconds after enqueue, When the file completes 30 seconds later, Then persisted `duration_ms` is approximately 30000, not 120000.
- **AC-010**: Given `parse_status` is `not_applicable`, When the detail panel renders, Then it MUST NOT show fabricated `0 B` / `0s` parse headlines; size and duration MUST be absent or `—`.

## 6. Test Automation Strategy

- **Test Levels**: Unit (aggregation helpers, PAT-002 mapping, null/zero rules, unique-path size), Integration (job detail/status JSON after fixture `ProcessedFile` rows), End-to-End optional (detail panel headlines). Parser binary correctness is out of scope.
- **Frameworks**: Django `TestCase` in `backend/processor/test_acquisition_parse_summary.py` (extend) and `test_acquisition_jobs.py`; frontend component tests if the repo already tests `AcquisitionDetailPanel` / `ArtifactParseCard`; otherwise TypeScript types plus manual UX check.
- **Test Data Management**: Synthetic fixtures only (`WS-01`, `contoso`, `$MFT`, `Security.evtx`). Create `ProcessedFile` rows with known `size_bytes`, `started_at`, `completed_at`, `duration_ms`, `records_processed`. Do not copy live tenant payloads.
- **CI/CD Integration**: Existing `./scripts/verify.sh` and SDD workflow. No new third-party service.
- **Coverage Requirements**: Aggregation null rules (**REQ-026**–**REQ-028**), unique-path size (**AC-006**), authz (**AC-005**), worker-start duration (**AC-009**) MUST have automated backend tests.
- **Performance Testing**: Not required for Phase 1. Rollups MUST reuse the existing per-system `ProcessedFile` load (no N+1 per artifact `stat` on GET).

## 7. Rationale & Context

Today’s acquisition stats answer “how many files and records?” They do not answer “how big was the evidence?” or “how long did parse take?” Customers need those numbers on the job they just ran. Internally, persisting size and worker-start duration on `ProcessedFile` creates rows a later fleet-trend spec can aggregate without a second instrumentation pass.

**Span vs work:** EVTX channels often parse in parallel. Span matches the customer question “how long until this area was done.” Work duration remains available so a 10-minute span with 40 minutes of parse work is not mistaken for a slow single file.

**Worker-start vs enqueue:** `started_at` is currently `auto_now_add` at insert, so elapsed time includes Celery queue wait. Queue wait measures worker capacity, not parser speed. Phase 1 client KPIs therefore start the clock when the worker begins.

**Size at `stat`, not MFT record sizes:** The motivating example is “this MFT was 1 GB.” That is the source artifact’s byte length.

**No fleet API in Phase 1:** Mixing tenant-visible job stats with global parser-performance analytics would confuse authz and product. Phase 2 is a separate spec (Section 12).

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Elasticsearch — destination of indexed records; record counts already come from parser bulk results. ES is not the KPI store.

### Third-Party Services

- None required for Phase 1 KPIs.

### Infrastructure Dependencies

- **INF-001**: PostgreSQL — `ProcessedFile` columns and optional `acquisition_job` FK.
- **INF-002**: Celery workers — `process_parser_task` MUST write size, start, and duration.
- **INF-003**: Redis — existing parse-progress cache remains a fallback only when no `ProcessedFile` rows are linked; cache MUST NOT invent size or duration.

### Data Dependencies

- **DAT-001**: `ProcessedFile` rows matched to the job (FK when present, else path heuristics).
- **DAT-002**: `SystemAcquisition.size_bytes` as size fallback when `stat` fails or for historical rows.

### Technology Platform Dependencies

- **PLT-001**: Django / DRF acquisition job views and `acquisition_parse_summary` overlay.
- **PLT-002**: Next.js App Router acquisition UI (`AcquisitionDetailPanel`, `ParseOutcomeBar`, `ArtifactParseCard`).

### Compliance Dependencies

- **COM-001**: Tenant isolation per [spec-infrastructure-pilot-tenant-isolation.md](spec-infrastructure-pilot-tenant-isolation.md). KPI reads inherit job/system authorization.
- **COM-002**: No live client identifiers in git ([`.cursor/rules/no-client-data-in-repo.mdc`](../.cursor/rules/no-client-data-in-repo.mdc)).

## 9. Examples & Edge Cases

### 9.1 Completed single MFT (happy path)

```json
{
  "parse_status": "complete",
  "parse_summary": {
    "records_indexed": 600000,
    "records_failed": 0,
    "files_total": 1,
    "files_completed": 1,
    "files_failed": 0,
    "files_parsing": 0,
    "files_pending": 0,
    "size_bytes": 536870912,
    "duration_ms": 30000,
    "work_duration_ms": 30000
  },
  "parse_by_type": [
    {
      "file_type": "mft",
      "display_name": "MFT",
      "files_total": 1,
      "files_completed": 1,
      "files_failed": 0,
      "files_parsing": 0,
      "files_pending": 0,
      "size_bytes": 536870912,
      "duration_ms": 30000,
      "work_duration_ms": 30000,
      "records_indexed": 600000,
      "records_failed": 0
    }
  ]
}
```

UI: **Data parsed** `512 MB` · **Parse time** `30s` · **Records indexed** `600,000`. Header: `MFT · 512 MB · 30s · 600,000`.

### 9.2 Parallel EVTX (span less than work)

Four EVTX files, 100 MB each, each 60s, overlapping so first start to last complete is 90s:

- Type `size_bytes` = 400000000 (if unique paths)
- Type `duration_ms` = 90000 (span)
- Type `work_duration_ms` = 240000
- Headline parse time: `1m 30s` with optional secondary `4m 0s parse work`

### 9.3 In-progress job

One MFT COMPLETED (512 MB, 30s, 600000 records). One EVTX PARSING (`size_bytes` set at worker start to 104857600, `duration_ms` null).

```json
{
  "parse_status": "parsing",
  "parse_summary": {
    "records_indexed": 600000,
    "records_failed": 0,
    "files_total": 2,
    "files_completed": 1,
    "files_failed": 0,
    "files_parsing": 1,
    "files_pending": 0,
    "size_bytes": 641728512,
    "duration_ms": null,
    "work_duration_ms": 30000
  }
}
```

Job span is `null`. Size may be non-null if every worker-started unique path has size. UI parse time: `—`.

### 9.4 Historical unknown size

```json
{
  "size_bytes": null,
  "duration_ms": 45000,
  "work_duration_ms": 45000
}
```

UI: **Data parsed** `—` · **Parse time** `45s`. MUST NOT show `0 B`.

### 9.5 Measured empty file

```json
{
  "size_bytes": 0,
  "duration_ms": 12,
  "records_indexed": 0,
  "records_failed": 0
}
```

UI: `0 B`, not `—`.

### 9.6 Dual parsers same path

Two rows, `file_path` `/cases/Acme/WS-01/raw/Windows/System32/config/SYSTEM`, `size_bytes` 16777216 each, records 1000 and 50:

- Unique-path `size_bytes` = 16777216
- `records_indexed` = 1050

### 9.7 `not_applicable`

No matched parse files (collection failed or supporting hive log). `parse_summary` is `null`. UI MUST NOT invent parse headlines of zero.

## 10. Validation Criteria

A Phase 1 implementation complies when all of the following are true:

1. OpenAPI schemas in [spec-api-acquisition-parse-kpis.openapi.yaml](spec-api-acquisition-parse-kpis.openapi.yaml) match job detail/status JSON (additive fields present; existing fields preserved).
2. Every **REQ-*** and **SEC-*** in Section 3 is implemented or explicitly waived in a follow-up spec.
3. Automated tests cover **AC-001** (API shape), **AC-003**, **AC-004**, **AC-005**, **AC-006**, **AC-007**, **AC-009**.
4. UI uses `parse_by_type` for grouping; path heuristics are not the source of truth.
5. Unknown metrics render as `—`; measured zeros render as zero.
6. `./scripts/verify.sh` passes before merge.
7. Diff contains no live client hostnames, domains, usernames, SIDs, or org names.

## 11. Related Specifications / Further Reading

- [spec-api-acquisition-parse-kpis.openapi.yaml](spec-api-acquisition-parse-kpis.openapi.yaml) — normative HTTP field contract
- [spec-design-system-management-table.md](spec-design-system-management-table.md) — existing acquisition detail and `parse_summary` (this spec extends Section 4.5)
- [spec-infrastructure-pilot-tenant-isolation.md](spec-infrastructure-pilot-tenant-isolation.md) — org/system authorization
- [spec-infrastructure-pilot-celery-reliability.md](spec-infrastructure-pilot-celery-reliability.md) — stale `PARSING` reconciliation (`started_at` cutoff)
- [spec-process-sdd-pipeline.md](spec-process-sdd-pipeline.md) — SDD gates
- [docs/ai-agents.md](../docs/ai-agents.md) — implementer routing (Backend → Celery → Frontend → QA → Security)

## 12. Deferred: fleet parse KPI trends (Phase 2, not normative)

Phase 2 is a **separate** specification. It MUST NOT be implemented from this document.

Intended questions:

- Across many MFT (or other area) parses, is median `duration_ms` decreasing over calendar time?
- After normalizing by `size_bytes`, is throughput (MB/s, records/s) improving?
- Are trends org-scoped (customer-visible) or global internal-only?

Likely building blocks already required in Phase 1: persisted `size_bytes`, worker-start `duration_ms`, and `acquisition_job` FK.

Phase 2 will need its own authz model (especially any cross-tenant view), aggregation API, and UI. Do not overload Phase 1 job detail for that product.

Handoff for Phase 2: new `spec-data-parse-kpi-trends.md` (or similar) plus OpenAPI when product agrees on audience (internal vs customer).
