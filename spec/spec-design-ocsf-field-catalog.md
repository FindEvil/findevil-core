---
title: OCSF Field Catalog — In-App Browser and Machine-Readable Registry
version: 1.0
date_created: 2026-07-17
last_updated: 2026-07-17
owner: Spec / OCSF / Frontend / Backend
tags: [design, architecture, ocsf, parsers, app, agents]
---

# Introduction

This specification defines an **OCSF Field Catalog**: a machine-readable per-artifact registry of Open Cybersecurity Schema Framework (OCSF) classification and field inventories, a read-only HTTP API that serves that registry, and an in-app browser under the existing **Parsers** surface (`/file-scanners`).

The goal is to let humans and Generative AI agents **see and understand** which OCSF fields each forensic artifact type emits—without scraping markdown, hardcoding field lists in React, or inferring schema from case-specific Elasticsearch documents—while preventing silent drift when ingest mappings change.

## 1. Purpose & Scope

**Purpose:** Establish an unambiguous product, data, API, UI, and CI contract so implementers can ship a thin catalog viewer that stays aligned with parser OCSF emission.

**Scope (v1):**

- Per-artifact catalog documents named `ocsf_catalog.yaml`, co-located under each OCSF-emitting parser package
- JSON Schema for catalog documents ([spec-schema-ocsf-field-catalog.schema.json](spec-schema-ocsf-field-catalog.schema.json))
- Read-only catalog HTTP API ([spec-api-ocsf-catalog.openapi.yaml](spec-api-ocsf-catalog.openapi.yaml))
- Parsers UI panel that renders API responses (no hardcoded field tables)
- CI drift gate comparing catalog-declared paths to checked-in sample OCSF fixtures
- Agent guidance: read catalog YAML and/or the API, not UI HTML
- Relationship of existing `OCSF_SCHEMA.md` files to the catalog (narrative vs authoritative field lists)

**Audience:** Backend (`ai-backend-django`), Frontend (`ai-frontend-next`), OCSF mapping (`ai-ocsf-mapping`), Forensic parser (`ai-forensic-parser`), QA (`ai-qa`), Security (`ai-security`), and orchestrator agents.

**Assumptions:**

- Primary frontend app root is `frontend/findevilanalyzer/`.
- Parsers admin UI lives at `/file-scanners` ([`app/file-scanners/page.tsx`](../frontend/findevilanalyzer/app/file-scanners/page.tsx)); global nav label is **Parsers**.
- Parser packages live under `backend/processor/parsers/`.
- Existing per-parser `OCSF_SCHEMA.md` files document OCSF mappings for: `mft`, `usnjrnl`, `shellbags`, `prefetch`, `console_history`, `mplog`, `ual`, `evtx`.
- Django REST Framework authentication (`IsAuthenticated`) matches read access used by `FileScannerViewSet` list/read actions.

**Out of scope (v1):**

- Public standalone docs site or MDX documentation portal
- In-app editing of OCSF mappings or catalog YAML
- Runtime Python AST introspection of mapping code
- Deriving field lists from live Elasticsearch case data
- Full mirror of schema.ocsf.io
- Sigma EventData → OCSF path editor (see `ocsf_field_mappings.py`; separate concern)
- Closing documentation for parsers that do not yet emit OCSF (e.g. registry) beyond listing them as uncovered
- Generating catalogs automatically from fixtures (allowed as a future enhancement; see GUD-003)

## 2. Definitions

| Term | Definition |
| ---- | ---------- |
| **OCSF** | Open Cybersecurity Schema Framework. This product targets OCSF 1.7.x unless a catalog overrides `ocsf_version`. |
| **Artifact type** | Stable string identifying a forensic parser output family used in indexes and uploader metadata (e.g. `mft`, `evtx`, `shellbags`). MUST match catalog `artifact_type` and typical ES `type` field. |
| **Catalog document** | One machine-readable YAML file (`ocsf_catalog.yaml`) describing classification, object fields, `unmapped` fields, uploader fields, examples, and notes for a single artifact type. |
| **Catalog registry** | The set of all discoverable `ocsf_catalog.yaml` files under `backend/processor/parsers/`. |
| **Declared field path** | Dot-notation path relative to the OCSF event root or object root as specified in the catalog (e.g. `file.path`, `unmapped.reference_number`, `class_uid`). |
| **Drift** | Mismatch between catalog-declared field paths and keys present in checked-in sample OCSF fixtures (or required core paths missing from samples). |
| **Drift gate** | Automated CI check that fails the build when drift is detected. |
| **Unmapped** | OCSF `unmapped` object holding artifact-specific fields not promoted to standard OCSF objects. |
| **Uploader fields** | Non-core OCSF fields added at Elasticsearch upload time (e.g. `@timestamp`, `type`, `case_name`, `system_name`). |
| **Sample fixture** | Checked-in JSON (or JSON-producing validator sample) representing realistic OCSF output for an artifact type. |
| **Parsers surface** | In-app page at `/file-scanners` for scanner YAML and (per this spec) OCSF field browsing. |
| **Thin viewer** | UI that renders catalog API JSON without embedding field inventories in frontend source. |
| **Event dispatch** | For EVTX (and similar multi-class artifacts): mapping from source identifiers (e.g. Windows Event Log channel + Event ID) to OCSF `class_uid`. |

## 3. Requirements, Constraints & Guidelines

### Catalog as source of truth

- **REQ-001**: Field inventories shown in the GUI and recommended for agent consumption MUST come from catalog documents (`ocsf_catalog.yaml`), not from hardcoded React tables and not from parsing `OCSF_SCHEMA.md` at runtime.
- **REQ-002**: Each OCSF-emitting parser in the v1 coverage set MUST ship exactly one `ocsf_catalog.yaml` in its package directory (or a single agreed subdirectory documented in the catalog `source_path` convention below).
- **REQ-003**: Catalog `artifact_type` MUST be unique across the registry.
- **REQ-004**: Catalog documents MUST validate against [spec-schema-ocsf-field-catalog.schema.json](spec-schema-ocsf-field-catalog.schema.json).
- **REQ-005**: Any pull request that changes OCSF emission paths for an artifact type MUST update that artifact’s `ocsf_catalog.yaml` in the same change.
- **REQ-006**: Existing `OCSF_SCHEMA.md` files remain allowed for human narrative, classification rationale, and external links. Authoritative field lists for tooling MUST be the catalog. When both exist, field tables in markdown MUST NOT contradict the catalog (CI MAY enforce this; see REQ-032).

### Discovery and file layout

- **REQ-010**: The backend MUST discover catalogs by walking `backend/processor/parsers/` (and subdirectories) for files named exactly `ocsf_catalog.yaml`.
- **REQ-011**: Recommended co-location (normative for new work):

  | Artifact type | Catalog path |
  | ------------- | ------------ |
  | `mft` | `backend/processor/parsers/mft/ocsf_catalog.yaml` |
  | `usnjrnl` | `backend/processor/parsers/usnjrnl/ocsf_catalog.yaml` |
  | `shellbags` | `backend/processor/parsers/shellitems/shellbags/ocsf_catalog.yaml` |
  | `lnk` | `backend/processor/parsers/shellitems/lnk_files/ocsf_catalog.yaml` |
  | `prefetch` | `backend/processor/parsers/prefetch/ocsf_catalog.yaml` |
  | `console_history` | `backend/processor/parsers/PowerShell/ConsoleHistory/ocsf_catalog.yaml` |
  | `mplog` | `backend/processor/parsers/defender/mplog/ocsf_catalog.yaml` |
  | `ual` | `backend/processor/parsers/UAL/ocsf_catalog.yaml` |
  | `evtx` | `backend/processor/parsers/evtx/ocsf_catalog.yaml` |
  | `logfile` | `backend/processor/parsers/logfile/ocsf_catalog.yaml` |

- **REQ-012**: v1 initial coverage MUST include all eight artifact types in REQ-011. Parsers without a catalog MUST NOT appear as “fully documented” in the UI; they MAY appear in a separate “missing catalog” list if discovered via scanner YAML / known parser maps.

### Sync model (GUI dynamism)

- **REQ-020**: The frontend MUST NOT embed per-artifact field inventories. It MUST render the response of the catalog detail API.
- **REQ-021**: The catalog API MUST load catalog YAML from the installed parser tree (filesystem). It MUST NOT persist field lists in a separate database as the source of truth.
- **REQ-022**: After a deploy that includes an updated `ocsf_catalog.yaml`, a client refresh of the Parsers OCSF panel MUST show the new fields without frontend code changes.
- **REQ-023**: The system MUST NOT derive the catalog from live Elasticsearch documents for a case. Case data is evidence; the catalog is the declared schema for the artifact type.
- **CON-001**: Runtime Python AST introspection of mapping code is out of scope for v1.
- **GUD-001**: Prefer updating sample fixtures and catalog in the same commit when emission changes, so the drift gate and human review stay aligned.

### HTTP API

- **REQ-030**: The system MUST expose read-only endpoints defined in [spec-api-ocsf-catalog.openapi.yaml](spec-api-ocsf-catalog.openapi.yaml):
  - `GET /api/ocsf-catalog/` — list summaries
  - `GET /api/ocsf-catalog/{artifact_type}/` — full catalog document (JSON serialization of the YAML)
- **REQ-031**: Unauthenticated access MUST be denied (`401`). Authenticated users with the same baseline as File Scanner read access (`IsAuthenticated`) MUST be able to list and retrieve catalogs.
- **REQ-032**: If a known/registered OCSF-emitting artifact type is missing its catalog file, list responses MUST surface a structured missing/error indicator; detail MUST return `503` with a machine-readable error body (see OpenAPI), not a silent empty 200.
- **REQ-033**: Unknown `artifact_type` MUST return `404`.
- **SEC-001**: Catalog endpoints MUST NOT accept write/update/delete methods in v1.
- **SEC-002**: Catalog content is product schema documentation, not tenant evidence; endpoints MUST NOT require organization ID and MUST NOT leak case/system evidence documents.

### CI drift gate

- **REQ-040**: CI MUST run a drift check that, for each catalog in the registry:
  1. Loads the catalog YAML and validates it against the JSON Schema.
  2. Loads one or more sample fixtures referenced by `examples[]` (paths relative to the catalog file’s directory).
  3. Fails if any **required** declared field path is absent from all samples (after flattening object-relative paths).
  4. Fails if samples contain keys under listed object roots / `unmapped` that are neither declared nor covered by an explicit `dynamic_key_patterns` allowlist in the catalog.
- **REQ-041**: The drift gate MUST be invokable locally (script or management command path documented in implementation; recommended location under `backend/processor/parsers/` or `scripts/`).
- **REQ-042**: Pull requests that change mapping code without updating catalog/examples MUST fail the drift gate when samples diverge.
- **GUD-002**: Dynamic or sparse keys (optional CSV columns, EVTX EventData variance) SHOULD use `dynamic_key_patterns` rather than omitting drift coverage entirely.
- **GUD-003**: A future generator that rebuilds declared paths from sample fixtures is permitted; it MUST remain an explicit regen step and MUST remain CI-gated. It MUST NOT watch production Elasticsearch.

### Agent readability

- **REQ-050**: Catalog YAML MUST be self-contained enough for an agent to answer: artifact type, OCSF classes used, standard object fields, `unmapped` fields, uploader fields, and example fixture paths.
- **REQ-051**: Agents SHOULD read `ocsf_catalog.yaml` on disk or `GET /api/ocsf-catalog/{artifact_type}/`. Agents MUST NOT scrape the Parsers HTML as the source of truth.
- **REQ-052**: Catalog `notes` and `activity_mappings` SHOULD capture non-obvious emission rules (e.g. MFT one-event-per-timestamp expansion; UAL dual timestamps; mplog dual classes).
- **GUD-004**: Keep descriptions concise and factual; link to schema.ocsf.io class URLs in `classes[].schema_url`.

### UI (Parsers surface)

- **REQ-060**: The Parsers page (`/file-scanners`) MUST add an **OCSF fields** view (tab or equivalent panel) alongside existing scanner YAML tooling.
- **REQ-061**: The OCSF fields view MUST provide:
  - Artifact type picker populated from `GET /api/ocsf-catalog/`
  - Classification strip: `class_uid`, class name, `category_uid` when present, links to `schema_url`
  - Activity mapping table when `activity_mappings` is non-empty
  - Searchable field tables for objects, `unmapped`, and uploader fields
  - Links to `documentation_md` (path or URL to `OCSF_SCHEMA.md`) and example fixtures when present
- **REQ-062**: For `evtx` (and any catalog with `event_dispatch`), the UI MUST allow filtering or browsing by channel + event_id → `class_uid`.
- **REQ-063**: When list API marks an artifact as missing catalog, the UI MUST show an explicit empty/error state (“mapping undocumented / catalog missing”), not an empty field table that looks successful.
- **REQ-064**: Field tables MUST be driven only by the detail API payload (thin viewer).
- **GUD-005**: Reuse existing shadcn/ui patterns on the Parsers page; do not introduce a separate global nav item for v1.

### EVTX and multi-class artifacts

- **REQ-070**: Catalogs that emit more than one `class_uid` MUST list all classes under `classes[]`.
- **REQ-071**: EVTX catalog MUST include `event_dispatch` entries sufficient for the UI to resolve common `(channel, event_id)` pairs to `class_uid`, OR reference structured dossier paths via `event_dispatch[].dossier_path`. Partial coverage is allowed if `notes` state that fallback class `1008` (or current product fallback) applies to unlisted events.
- **REQ-072**: Object field tables MAY be scoped with optional `applies_to_class_uids` when fields differ by class.

## 4. Interfaces & Data Contracts

### 4.1 Catalog document (YAML → JSON)

Normative schema: [spec-schema-ocsf-field-catalog.schema.json](spec-schema-ocsf-field-catalog.schema.json).

Logical shape:

| Property | Required | Description |
| -------- | -------- | ----------- |
| `artifact_type` | yes | Unique artifact type string |
| `title` | yes | Human label |
| `ocsf_version` | yes | e.g. `1.7.0` |
| `classes` | yes | Array of class descriptors |
| `objects` | yes | Array of OCSF object field groups (`file`, `actor`, …) |
| `unmapped` | yes | Array of unmapped field descriptors (may be empty) |
| `uploader_fields` | yes | Array of uploader field descriptors (may be empty) |
| `activity_mappings` | no | Source value → `activity_id` rows |
| `event_dispatch` | no | EVTX-style dispatch rows |
| `examples` | yes | Relative paths to sample JSON fixtures (at least one for drift gate) |
| `documentation_md` | no | Relative path to `OCSF_SCHEMA.md` |
| `notes` | no | Free-text rules for agents/humans |
| `dynamic_key_patterns` | no | Regex allowlist for undeclared sample keys |

Field descriptor common properties: `path`, `type`, `description`, `required` (boolean), optional `applies_to_class_uids`.

### 4.2 HTTP API

Normative OpenAPI: [spec-api-ocsf-catalog.openapi.yaml](spec-api-ocsf-catalog.openapi.yaml).

| Method | Path | Purpose |
| ------ | ---- | ------- |
| GET | `/api/ocsf-catalog/` | List artifact summaries + missing-catalog indicators |
| GET | `/api/ocsf-catalog/{artifact_type}/` | Full catalog as JSON |

### 4.3 Sync sequence (informative)

```text
Developer changes mapping code
  → updates ocsf_catalog.yaml (+ sample fixtures) in same PR
  → CI validates schema + drift gate
  → merge/deploy
  → GUI GET /api/ocsf-catalog/{type}/ reads YAML from disk
  → refresh shows new fields (no frontend field-list change)
```

## 5. Acceptance Criteria

- **AC-001**: Given catalogs exist for the eight v1 artifact types, When an authenticated user opens Parsers → OCSF fields and selects `mft`, Then the UI shows class `1001`, `file` object fields, and `unmapped` fields from the catalog API—not from hardcoded frontend data.
- **AC-002**: Given a catalog YAML is updated to add `unmapped.new_field` and the app is redeployed, When the user refreshes the OCSF fields panel for that artifact, Then `unmapped.new_field` appears without any frontend source change.
- **AC-003**: Given sample fixtures omit a catalog field marked `required: true`, When the drift gate runs, Then it exits non-zero.
- **AC-004**: Given sample fixtures include an undeclared `unmapped` key not matching `dynamic_key_patterns`, When the drift gate runs, Then it exits non-zero.
- **AC-005**: Given a valid catalog and matching samples, When the drift gate runs, Then it exits zero.
- **AC-006**: Given `GET /api/ocsf-catalog/` as an unauthenticated client, When the request is made, Then the response is `401`.
- **AC-007**: Given an unknown artifact type, When `GET /api/ocsf-catalog/{artifact_type}/` is called by an authenticated user, Then the response is `404`.
- **AC-008**: Given a registered OCSF-emitting parser missing `ocsf_catalog.yaml`, When list/detail are called, Then list marks it missing and detail returns `503` with an error code such as `catalog_missing`.
- **AC-009**: Given the `evtx` catalog includes `event_dispatch`, When the user filters by a listed Event ID in the UI, Then the corresponding `class_uid` is shown.
- **AC-010**: Given an agent reads `ocsf_catalog.yaml` for `prefetch`, When it extracts field paths, Then it can list process/unmapped fields without opening `OCSF_SCHEMA.md`.
- **AC-011**: Given the OCSF fields panel and a catalog with `documentation_md`, When the UI renders links, Then the link target corresponds to the catalog’s documentation path (repo-relative or served reference as implemented).
- **AC-012**: Catalog YAML documents MUST pass JSON Schema validation in CI.

## 6. Test Automation Strategy

- **Test Levels**: Unit (catalog load + schema validation), Integration (DRF API auth and payloads), Drift gate (script against fixtures), Frontend smoke (panel renders fields from mocked API).
- **Frameworks**: pytest / pytest-django for API; existing frontend test stack if present, otherwise manual QA checklist for v1 UI smoke; JSON Schema validation via a Python library already acceptable in the backend toolchain.
- **Test Data Management**: Use checked-in sample OCSF JSON under each parser package; do not require live Elasticsearch or schema.ocsf.io network calls for the drift gate.
- **CI/CD Integration**: Drift gate and schema validation MUST run in the same verification path used for parser/OCSF changes (wire into `scripts/verify.sh` or an equivalent CI job called from it / adjacent workflow—implementation choice MUST be documented in the PR that adds the gate).
- **Coverage Requirements**: All eight v1 catalogs present and gate-clean; API tests for 200/401/404/503; at least one UI path covered by component or e2e smoke if the project already has FE test infra.
- **Performance Testing**: Not required for v1 (catalog files are small). List endpoint SHOULD remain a simple filesystem walk without N+1 remote calls.

## 7. Rationale & Context

Today, OCSF field documentation is scattered across per-parser `OCSF_SCHEMA.md` files. Quality varies; some parsers lack validators; the Parsers UI edits scanner YAML only; Search/Identity views show live documents, not declared schema. Agents and humans cannot reliably answer “what fields does artifact X emit?” without reading code.

A markdown-only approach continues to drift. Inferring fields from Elasticsearch is case-dependent and incomplete. Runtime AST introspection is brittle across parser styles (Python, YAML dispatch, dual-class emitters).

The chosen model—**authoritative YAML catalog + thin API + thin UI + CI drift against fixtures**—gives:

1. One machine-readable format for agents and GUI
2. Immediate UI reflection after deploy when catalogs change (no FE field hardcoding)
3. Enforcement that mapping PRs update documentation-of-record

`OCSF_SCHEMA.md` remains useful prose; it is no longer the only or primary contract for field inventories.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: schema.ocsf.io — reference URLs for class/object documentation (links only; not required at runtime for catalog API).

### Third-Party Services

- None required for catalog serve path.

### Infrastructure Dependencies

- **INF-001**: Filesystem access to `backend/processor/parsers/**/ocsf_catalog.yaml` in API workers/web containers (same tree as scanners).
- **INF-002**: CI runners MUST include parser fixtures and catalog files in the checkout used for the drift gate.

### Data Dependencies

- **DAT-001**: Per-artifact sample OCSF JSON fixtures referenced by `examples[]`.
- **DAT-002**: Optional existing `OCSF_SCHEMA.md` for narrative links.

### Technology Platform Dependencies

- **PLT-001**: Django REST Framework API under `/api`, Next.js Parsers page.
- **PLT-002**: YAML parse library already used for scanner configs.
- **PLT-003**: JSON Schema validation tooling in CI/backend test environment.

### Compliance Dependencies

- **COM-001**: None specific; catalog is not regulated PII. Do not embed evidence samples containing real customer data in fixtures.

## 9. Examples & Edge Cases

### 9.1 Minimal `mft` catalog (illustrative)

```yaml
artifact_type: mft
title: Master File Table
ocsf_version: "1.7.0"
documentation_md: OCSF_SCHEMA.md
notes: >
  Each CSV row may expand into multiple File System Activity events,
  one per distinct timestamp type.
classes:
  - class_uid: 1001
    name: File System Activity
    category_uid: 1
    schema_url: https://schema.ocsf.io/1.7.0/classes/file_activity
activity_mappings:
  - source: FileNameCreated / StandardInfoCreated
    activity_id: 1
    meaning: Create
  - source: FileNameLastAccess / StandardInfoLastAccess
    activity_id: 2
    meaning: Read
  - source: FileNameLastModified / StandardInfoLastModified
    activity_id: 3
    meaning: Update
objects:
  - name: file
    fields:
      - path: name
        type: string
        description: File or directory name
        required: true
      - path: path
        type: string
        description: Full path
        required: true
      - path: type_id
        type: integer
        description: "1 = File, 2 = Directory"
        required: true
      - path: size
        type: integer
        description: Size in bytes
        required: false
unmapped:
  - path: reference_number
    type: string
    description: EntryId-Sequence for correlation
    required: true
uploader_fields:
  - path: "@timestamp"
    type: string
    description: ISO 8601 derived from time
    required: true
  - path: type
    type: string
    description: Artifact type literal "mft"
    required: true
  - path: case_name
    type: string
    description: Case identifier
    required: false
  - path: system_name
    type: string
    description: System identifier
    required: false
examples:
  - samples/sample_mft_ocsf.json
dynamic_key_patterns:
  - "^unmapped\\..+$"
```

Note: The illustrative `dynamic_key_patterns` above is permissive; production catalogs SHOULD tighten patterns or declare stable unmapped keys explicitly and only allowlist truly dynamic suffixes.

### 9.2 Edge cases

| Case | Expected behavior |
| ---- | ----------------- |
| Dual-class artifact (`mplog`, `ual`) | Multiple `classes[]`; fields MAY set `applies_to_class_uids` |
| EVTX unlisted Event ID | UI shows fallback note from `notes`; dispatch table may be partial |
| Empty `unmapped` | Allowed; table shows empty state |
| Catalog YAML invalid | Detail API returns `500`/`503` with parse/validation error; CI fails schema check |
| Agent asks for fields offline | Read YAML from repo path in REQ-011; no API required |

## 10. Validation Criteria

A delivery is compliant with this specification when:

1. All sections of this document’s requirements that are marked MUST are implemented or explicitly waived in a follow-up spec amendment.
2. [spec-schema-ocsf-field-catalog.schema.json](spec-schema-ocsf-field-catalog.schema.json) and [spec-api-ocsf-catalog.openapi.yaml](spec-api-ocsf-catalog.openapi.yaml) are treated as normative for implementers.
3. Eight v1 catalogs exist, schema-validate, and pass the drift gate against their examples.
4. Authenticated catalog list/detail APIs behave per AC-006–AC-008.
5. Parsers OCSF panel behaves as a thin viewer per AC-001–AC-002, AC-009, AC-011.
6. `./scripts/verify.sh` (or the agreed CI job) includes schema validation + drift gate before merge of catalog-related work.
7. No write API for catalogs is exposed.

## 11. Related Specifications / Further Reading

- [spec-schema-ocsf-field-catalog.schema.json](spec-schema-ocsf-field-catalog.schema.json) — catalog document schema
- [spec-api-ocsf-catalog.openapi.yaml](spec-api-ocsf-catalog.openapi.yaml) — HTTP API
- [spec-architecture-evtx-production-pipeline.md](spec-architecture-evtx-production-pipeline.md) — EVTX → OCSF → ES
- [spec-architecture-identity-module.md](spec-architecture-identity-module.md) — Identity consumption of OCSF-shaped events
- [spec-process-sdd-pipeline.md](spec-process-sdd-pipeline.md) — SDD gates
- Existing narrative docs: `backend/processor/parsers/*/OCSF_SCHEMA.md` (and nested paths in REQ-011)
- [OCSF Schema Browser](https://schema.ocsf.io/)
- [docs/ai-agents.md](../docs/ai-agents.md) — OCSF mapping and parser agent routing
