# EDR collection (profiles → provider backends)

Operator and developer guide for **multi-artifact EDR collection** on a Host: acquisition profiles, per-provider capability matrices, and `AcquisitionJob` orchestration. Falcon RTR is the only provider that can **start** a saved profile today; other linked EDRs appear in the UI with honest capability states until their backends ship.

Normative KPI and sidebar contracts: [`spec/spec-design-acquisition-parse-kpis.md`](../spec/spec-design-acquisition-parse-kpis.md), [`spec/spec-design-system-management-table.md`](../spec/spec-design-system-management-table.md).

## What it does

1. **Profiles** — Built-in acquisition profiles (for example `windows_quick`) are defined in `backend/processor/acquisition_profiles.yaml` as ordered lists of **catalog artifact ids**, resolved at load time to labeled remote paths. Profiles are OS-scoped (`windows` and `macos` today).
2. **Artifact catalog** — `backend/processor/artifact_catalog.yaml` plus `artifact_catalog.py` expose a read-only, analyst-facing catalog of logical artifacts (for example Chrome history, registry hive SYSTEM, Amcache) grouped by DFIR category. Each entry lists primary `paths` and companion `supporting_paths` (`-wal`, registry transaction logs, RegBack copies, and similar). Built-in profiles are composed from catalog ids only; custom profiles and UI pickers will build on this catalog in later tickets.
3. **Planner** — Pure translation from profile rows to a `CollectionPlan` (steps + optional limits) per **provider id** (`falcon`, `velociraptor`, `sentinelone`, `fortiedr`). No network or database I/O.
4. **Backends** — Each provider implements `CollectionBackend`: capability probe, optional `translate()`, `start()` / `poll()` / `cancel()`.
5. **Jobs** — `POST …/acquisition-jobs/` creates an `AcquisitionJob`, stores the plan JSON, enqueues Celery, and drives artifact rows. Parse KPIs follow the normal [parse pipeline](parse-pipeline.md).

Single-file Falcon RTR without a job still exists for legacy flows; see [CrowdStrike Falcon integration](falcon-integration.md#rtr-file-acquisition).

## UI workflow

1. Open a Host (system sidebar or system detail).
2. **Acquire evidence** opens the Acquire wizard (`AcquireWizard.tsx`).
3. The wizard calls `GET /api/systems/{id}/collection-capabilities/` and shows each **linked** provider with profile support counts (`supported` / `unsupported` steps).
4. When multiple providers are startable, the analyst must pick one (`provider` in the POST body). A single startable provider is chosen automatically.
5. After submit, collection progress and parse KPIs appear under **Acquisitions** on that Host (`AcquisitionsPanel`, `AcquisitionDetailPanel`).

## Provider matrix (ticket A / #642)

| Provider id | Host link rule | Profile collection | Notes |
|-------------|----------------|--------------------|-------|
| `falcon` | Org Falcon integration + CrowdStrike `edr_system_id` | **Supported** — wraps existing RTR multi-artifact executor | Requires `rtr_acquire` in capability snapshot; offline hosts → `limited` |
| `velociraptor` | Org Velociraptor integration + `system_metadata.velociraptor.client_id` | **Supported** (C1–C3) — `collect_client`, poll, cancel, FINISHED → #424 import on same job | Needs `investigator,api`; offline hosts queue on server |
| `sentinelone` | Org SentinelOne integration + SentinelOne platform + agent id | **Supported (Control)** — endpoint File Fetch for small exact paths | Saved profiles are translated: oversized or wildcard paths are skipped with plain reasons; requires `file_fetch` in the capability snapshot. Threat file → FileVault remains separate ([filevault.md](filevault.md)). |
| `fortiedr` | `edr_platform` FortiEDR + `edr_system_id` | **Not yet** — stub backend | No org integration model yet |

Registry: [`backend/processor/edr_collection/registry.py`](../backend/processor/edr_collection/registry.py).

## Capability states

Returned on each provider block from `collection-capabilities` and enforced before job start (`COLLECTION_STARTABLE_STATES`):

| `state` | Meaning | Can start job? |
|---------|---------|----------------|
| `supported` | Provider ready for this host | Yes |
| `limited` | May fail (for example host offline) | Yes |
| `unknown` | Capability not fully probed | Yes |
| `needs_permission` | Integration missing API scope (for example Falcon RTR) | No |
| `not_supported` | Provider not linked or not implemented | No |

## HTTP API

All routes require `Authorization: Bearer <access>` and tenant checks on the Host.

### Built-in profiles and artifact catalog

```http
GET /api/acquisition-profiles/?os=windows
GET /api/artifact-catalog/?os=windows
```

`acquisition-profiles` returns built-in profile metadata and the resolved file rows used when starting a job. When the caller belongs to an organization (non-staff tenant), org **custom** profiles are merged into the same list with `source: "custom"` and ids `custom:<db_id>`; built-ins include `source: "builtin"`. Staff and unassigned users still receive built-ins only.

`artifact-catalog` returns the canonical catalog (`categories` plus `artifacts` with `paths`, `supporting_paths`, and `file_count`) for analysts and custom-profile authoring. Both list endpoints accept optional `os=windows|macos` filtering and require authentication only (no org id on these two routes).

### Custom collection profiles (org-scoped)

Organizations can save editable profiles alongside built-ins. Built-in YAML profiles stay read-only; clone a built-in or existing custom profile to customize.

```http
GET /api/organizations/{org_id}/collection-profiles/?os=windows&include_archived=0
POST /api/organizations/{org_id}/collection-profiles/
GET|PATCH /api/organizations/{org_id}/collection-profiles/{id}/
POST /api/organizations/{org_id}/collection-profiles/{id}/archive/
POST /api/organizations/{org_id}/collection-profiles/clone/
```

Create/update bodies use `artifact_ids` (CP-1 catalog ids for the profile `os`) and optional `custom_paths` (`label` + `remote_path`). Clone accepts `{"source":"builtin","profile_id":"windows_quick","name":"..."}` or `{"source":"custom","id":12,"name":"..."}`. Names are unique per organization and OS among active profiles (case-insensitive). Creates, updates, clones, and archives write `CollectionAuditEvent` rows via `edr_collection/audit.py` (sanitized, no secrets).

Collection jobs and plan preview accept the same selections as built-in `profile_id`: org custom ids (`custom:<db_id>`), ad-hoc `artifact_ids` with optional `custom_paths`, and legacy `remote_paths`. All paths are translated through `planner.plan` per provider (Falcon, Velociraptor, SentinelOne); unsupported steps are skipped with reasons at job start. `POST` or `GET` `…/collection-plan/` previews the plan; use `POST` for ad-hoc bodies.

### Capability matrix

```http
GET /api/systems/{system_id}/collection-capabilities/
```

Example shape:

```json
{
  "system_id": 1,
  "providers": [
    {
      "provider": "falcon",
      "state": "supported",
      "reason": "",
      "profiles": [
        { "profile_id": "windows_quick", "supported": 12, "unsupported": 0 }
      ]
    }
  ]
}
```

### Start EDR acquisition job

```http
POST /api/systems/{system_id}/acquisition-jobs/
Content-Type: application/json

{
  "source": "edr",
  "provider": "falcon",
  "profile_id": "windows_quick"
}
```

Alternatives:

- `profile_id`: `custom:<id>` for an org custom profile (same organization as the host, not archived).
- Ad-hoc catalog selection: `artifact_ids`: `["win_mft", "…"]` plus optional `custom_paths`: `[{ "label": "Hosts file", "remote_path": "C:\\Windows\\System32\\drivers\\etc\\hosts" }]`.
- Legacy manual paths: omit `profile_id` and pass `remote_paths` (same object shape as `custom_paths`).
- Omit `provider` when exactly one linked provider is startable; otherwise the API returns **Choose which EDR** (400).

Job rows store a **plan snapshot** on `AcquisitionJob.plan` plus `profile_name` and `selection_type` (`builtin`, `custom_profile`, `ad_hoc`) in `summary` and plan metadata so edits to a saved custom profile do not rewrite history. `collection_start` audit events include `selection_type` and `profile_name`.

### Collection plan preview

```http
GET /api/systems/{system_id}/collection-plan/?profile_id=windows_quick&provider=falcon
POST /api/systems/{system_id}/collection-plan/
Content-Type: application/json

{
  "provider": "sentinelone",
  "profile_id": "custom:12"
}
```

`POST` accepts `artifact_ids`, `custom_paths`, or `remote_paths` for ad-hoc previews. Response includes per-step `status` (`ok` / `unsupported`), optional `reason`, and SentinelOne tier `notice` when applicable.

Success is **202 Accepted** with the serialized job, artifact placeholders, and `task_id` for Celery polling.

`source: "offline"` creates a job after an offline collection upload (no EDR provider). See [parse-pipeline.md](parse-pipeline.md#offline-evidence-ingest-before-parsers).

### List and detail

```http
GET /api/systems/{system_id}/acquisition-jobs/
GET /api/systems/{system_id}/acquisition-jobs/{job_id}/
GET /api/organizations/{organization_id}/acquisition-jobs/?active=1
```

Non-staff users only see jobs they initiated.

## Architecture

```text
acquisition_profiles.yaml
        │
        ▼
   planner.plan(profile, system, provider)  ──► CollectionPlan (steps, limits)
        │
        ▼
resolve_manual_provider(system, provider?)  ──► provider_id
        │
        ▼
create_edr_acquisition_job(…, plan=…)  ──► AcquisitionJob + AcquisitionArtifact rows
        │
        ▼
dispatch_collection_job(job_id)
        │
        ├─► backend.translate(plan)   (provider-specific tweaks)
        └─► backend.start(job, plan)    (Falcon → execute_acquisition_job / RTR)
```

Key modules:

| Module | Role |
|--------|------|
| [`edr_collection/planner.py`](../backend/processor/edr_collection/planner.py) | Profile → plan (pure) |
| [`edr_collection/dispatch.py`](../backend/processor/edr_collection/dispatch.py) | Provider resolution + job dispatch |
| [`edr_collection/capabilities.py`](../backend/processor/edr_collection/capabilities.py) | Capability API payload |
| [`edr_collection/falcon_backend.py`](../backend/processor/edr_collection/falcon_backend.py) | Falcon capability + RTR start |
| [`acquisition_job_service.py`](../backend/processor/acquisition_job_service.py) | Artifact pulls, retries, stale queued jobs |
| [`views_acquire.py`](../backend/processor/views_acquire.py) | DRF handlers |

## Audit events

`CollectionAuditEvent` rows record provider actions (for example `collection_start`) with **sanitized** details — secret-like keys and PEM blocks are stripped ([`edr_collection/audit.py`](../backend/processor/edr_collection/audit.py)). Do not rely on audit payloads for forensic paths in production logs; use acquisition job APIs.

## Adding a provider backend

1. Implement `CollectionBackend` in `backend/processor/edr_collection/`.
2. Register in `registry.py`.
3. Extend `linked_providers.py` with org + host metadata rules (mirror [EDR connector checklist](agents/edr-connectors.md) for region UI separately).
4. Teach `planner.py` how profile paths map to vendor-native steps (and mark unsupported paths explicitly).
5. Wire `start()` to enqueue work and update `AcquisitionJob` / `AcquisitionArtifact` statuses like Falcon.
6. Add tests in `test_edr_collection.py` and Acquire wizard e2e (`e2e/workflows/13-acquire-capabilities.spec.ts`).

## Troubleshooting

| Symptom | Check |
|---------|--------|
| Wizard shows no providers | Host missing `edr_system_id` / Velociraptor `client_id`; org integration not saved |
| `needs_permission` on Falcon | Refresh Falcon capabilities; API client needs RTR read/write (`rtr_acquire`) |
| `Choose which EDR` on POST | Pass `provider` when Falcon and Velociraptor (or S1) are both linked and startable |
| Job stuck `queued` | Celery worker on `celery` queue; stale queued reconcile (~120s) in `acquisition_job_service` |
| Profile shows unsupported steps | Expected on SentinelOne Control (size/wildcards) or Velociraptor (second drive); supported steps still run |

## Related docs

- [falcon-integration.md](falcon-integration.md) — Falcon OAuth, host sync, legacy single-file `POST …/acquire/`
- [parse-pipeline.md](parse-pipeline.md) — Parse states and acquisition KPIs after collection
- [filevault.md](filevault.md) — SentinelOne single-file fetch (not profile-based)
- [velociraptor-integration.md](velociraptor-integration.md) — Velociraptor host metadata and sync