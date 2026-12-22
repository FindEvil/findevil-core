---
title: FileVault — Organization-Scoped Malware-Safe Forensic File Recovery
version: 1.0
date_created: 2026-06-30
last_updated: 2026-07-06
owner: Platform / Forensic Parser + Backend + Security
tags: [architecture, data, security, forensic, filevault, object-storage]
---

# Introduction

This specification defines **FileVault**, an organization-scoped, **opt-in** repository for recovered forensic file content. FileVault stores artifacts produced during investigations—such as MFT resident DATA streams, future EDR single-file acquisitions, and future PowerShell 4104 script-block recoveries—in **object storage** with **malware-safe** handling (non-executable extensions, attachment-only downloads, no server-side execution).

FileVault replaces the legacy, broken implementation where the MFT parser wrote to `VaultFile` on local disk while the UI read from `FileVaultFile`, and where resident extraction ran on every MFT parse (causing performance freezes on large volumes).

**Companion API contract:** [`spec-api-filevault.openapi.yaml`](spec-api-filevault.openapi.yaml)

## 1. Purpose & Scope

**Purpose:** Provide analysts a single, secure place to browse and download recovered file content across all hosts in an organization, with per-host filtering when investigating a specific system.

**In scope (v1):**

- Organization-level **opt-in** (`filevault_enabled`, default `false`)
- **MFT resident DATA stream** extraction pipeline (decoupled from standard MFT metadata indexing)
- **PowerShell 4104 script-block recovery** into FileVault (`source=4104`, malware-safe `.dontrun` names) with provenance metadata and Search deep-links
- Object storage persistence with quota accounting toward org `storage_limit_bytes`
- Organization-wide FileVault UI with table of acquired files
- Deep-link from system/host pages with `system_id` filter applied
- List and download REST APIs with tenant isolation
- File detail and **capped hex/text preview** APIs (read-only; no server-side execution)
- Celery tasks for MFT discovery, extraction, 4104 recovery, upload, and progress reporting
- Consolidation on extended **`FileVaultFile`** model; deprecation of **`VaultFile`** for FileVault use cases

**Out of scope (v1 — placeholders only):**

- **FUT-EDR-001:** Ad-hoc single-file acquisition via EDR API (e.g., CrowdStrike Falcon RTR `get` for a specific remote path)
- **FUT-REG-001:** Registry value recovery into FileVault
- Server-side malware scanning / sandbox analysis of vault contents
- In-browser **execution** of vault file contents; capped read-only preview of the first bytes is in scope (see REQ-FV-065)

**Audience:** Backend, Celery workflow, Forensic parser, Frontend, Security, QA, DevOps.

**Assumptions:**

- Tenant isolation per [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md)
- Canonical storage per [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md) (platform bucket or BYOB)
- Celery reliability per [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md)
- `fe-mft` Rust binary available in worker image ([`backend/Dockerfile`](../backend/Dockerfile))
- Parsers require local filesystem paths on worker scratch disk during extract/upload (acceptable ephemeral use)

## 2. Definitions

| Term | Definition |
|------|------------|
| **FileVault** | Organization-scoped feature and storage area for recovered forensic file bytes. |
| **Opt-in** | `Organization.filevault_enabled = true`; required before any resident extraction runs. |
| **Resident DATA stream** | NTFS MFT `$DATA` attribute (type `0x80`) where file content is stored inline in the MFT record rather than in cluster runs. |
| **`.dontrun`** | Safe file suffix applied to extracted resident streams so operating systems do not associate them with executable handlers. |
| **Artifact source** | Origin of a vault file: `mft`, `edr`, or `4104`. |
| **Host / System** | A `System` record representing an investigated endpoint; `host_name` is the display name (typically `System.hostname` or `System.name`). |
| **`collected_at`** | Timestamp when the file was extracted or acquired into FileVault (distinct from DB `created_at` if backfilled). |
| **`original_path`** | Full filesystem path of the file on the source host when derivable from MFT or EDR metadata. |
| **`cloud_object_key`** | S3-compatible object key for the canonical stored bytes. |
| **Resolved storage** | Effective object storage backend for an org: BYOB if configured and verified, else platform bucket. |
| **Scratch path** | Ephemeral worker directory under `INGEST_SCRATCH_ROOT`; deleted after task completion. |
| **Safe download** | HTTP response with `Content-Disposition: attachment` and `application/octet-stream`; no server-side open/exec. |
| **VaultFile (legacy)** | Deprecated model at [`VaultFile`](../backend/processor/models.py); MUST NOT be used for new FileVault writes. |
| **FileVaultFile** | Canonical model for vault metadata and download linkage. |

## 3. Requirements, Constraints & Guidelines

### PM sign-off decisions

| ID | Decision | Choice |
|----|----------|--------|
| **DEC-FV-001** | Navigation | **Organization-wide FileVault** page is primary; system pages deep-link with `system_id` filter. |
| **DEC-FV-002** | Default state | **Off** per organization; explicit enable required. |
| **DEC-FV-003** | Quota | FileVault object bytes **count toward** `Organization.storage_limit_bytes` (50 GiB pilot). |
| **DEC-FV-004** | Storage | Canonical bytes in **object storage**; not durable `MEDIA_ROOT`. |
| **DEC-FV-005** | v1 sources | **`mft` and `4104`** implemented; EDR ad-hoc remains phase-2. |
| **DEC-FV-006** | Model | Unify on **`FileVaultFile`**; deprecate **`VaultFile`** for FileVault. |
| **DEC-FV-007** | MFT parse coupling | Standard MFT metadata parse **MUST NOT** extract resident streams when FileVault is disabled or decoupled. |
| **DEC-FV-008** | 4104 vs detection | FileVault 4104 recovery **MUST NOT** replace detection ES reassembly (**DEC-4104-001**); both share group/concat logic, different sinks. |

### Functional requirements — organization control

- **REQ-FV-001**: `Organization` MUST expose `filevault_enabled` boolean field, default **`false`**.
- **REQ-FV-002**: Only **staff users** or **tenant users assigned to the organization** MAY read FileVault settings and file lists; only **staff** or designated org settings role (phase 1: staff + any org user) MAY toggle `filevault_enabled` via PATCH — align with existing org settings authorization patterns in [`tenant_permissions.py`](../backend/processor/tenant_permissions.py).
- **REQ-FV-003**: When `filevault_enabled` transitions to `true`, the application MUST enqueue `filevault_scan_mft_task(organization_id)` to discover eligible `$MFT` artifacts across all systems in the org, and MUST also enqueue `filevault_recover_4104_task` per system for PowerShell script recovery.
- **REQ-FV-004**: When `filevault_enabled` is `false`, the system MUST NOT enqueue new resident extraction tasks; existing stored objects and `FileVaultFile` rows remain until explicit delete (retention policy **FUT-RET-001**).
- **REQ-FV-005**: Enabling FileVault MUST NOT block the HTTP response; scan runs asynchronously via Celery.

### Functional requirements — MFT resident extraction (v1)

- **REQ-FV-010**: Resident extraction MUST run **only** when `filevault_enabled=true` for the organization owning the system.
- **REQ-FV-011**: Extraction MUST use `fe-mft --extract-resident-streams` ([`fe-mft.rs`](../experiments/rust-parsers/fe-mft/src/bin/fe-mft.rs)); output files on scratch MUST use `.dontrun` suffix.
- **REQ-FV-012**: Each successfully stored file MUST create or update a `FileVaultFile` row with at minimum: `filename`, `hash_md5` and/or `hash_sha256`, `system_id`, `collected_at`, `source=mft`, `size`, `cloud_object_key`, `storage_provider`.
- **REQ-FV-013**: `original_path` SHOULD be populated when derivable from MFT full path metadata; when unavailable, the field MAY be null and UI shows filename only.
- **REQ-FV-013a**: Resident extracts MUST preserve host path structure (nested dirs under scratch; not underscore-flattened). Leaf names MUST embed MFT `reference_number` (`{entry}-{sequence}`) and end with `.dontrun` so FileVault metadata and Search deep-links can uniquely correlate vault bytes to the MFT document.
- **REQ-FV-013b**: Search and NTFS timeline UIs SHOULD surface a "Resident data available" affordance when an MFT/USN/`reference_number` has a matching available FileVault `source=mft` file (batch presence API).
- **REQ-FV-014**: Extraction MUST be idempotent per `(system_id, hash_sha256)` — duplicate content MUST NOT create a second object or increment quota twice.
- **REQ-FV-015**: Standard MFT metadata parse (`mft2es` / `process_parser_task`) MUST NOT pass `--extract-resident-streams` unless explicitly invoked by FileVault extraction task (decouple indexing from vault ingest).
- **REQ-FV-016**: MFT discovery for scan MUST include `$MFT` files under each system's `raw/` tree and MAY include `ProcessedFile` records where parser is `mft2es` and source file is still reachable (scratch or re-download from `cloud_object_key`).
- **REQ-FV-017**: After a new MFT is parsed for a system in an org with FileVault enabled, the system SHOULD enqueue extraction for that MFT without requiring a full org rescan (incremental path).

### Functional requirements — PowerShell 4104 recovery (v1)

- **REQ-FV-021**: When `filevault_enabled=true`, the system MUST reassemble PowerShell Event ID 4104 script blocks from indexed EVTX for a system into recoverable FileVault objects with `source=4104` and malware-safe filenames (`.ps1.dontrun` via existing sanitizer).
- **REQ-FV-024**: Reassembly MUST group by ScriptBlockId (`script.uid` / `unmapped.script_block_id`), sort by MessageNumber, concatenate ScriptBlockText / `script.script_content`, and allow `reassembly_status=partial` when fragment count ≠ MessageTotal.
- **REQ-FV-025**: Filename MUST prefer basename of EventData `Path` when present; otherwise `{ScriptBlockId}.ps1`, then sanitize to `.dontrun`.
- **REQ-FV-026**: Each vaulted 4104 file MUST store provenance in `FileVaultFile.metadata`:
  - `script_block_id` (string)
  - `reassembly_status` (`complete` | `partial`)
  - `reassembled_doc_id` (stable ES id from DEC-4104-001)
  - `index` (e.g. `evtx`)
  - `source_fragment_ids` (array of fragment `_id`s)
  - `event_time` / `original_time` (forensic event time, not ingest)
  - optional `path` (raw EventData Path)
- **REQ-FV-027**: Recovery MUST be idempotent: skip upload when the same `(system, hash_sha256)` exists **or** the same `(system, metadata.script_block_id)` is already vaulted with `source=4104`.
- **REQ-FV-028**: Triggers MUST include: (a) incremental after successful high-signal EVTX parse when FileVault enabled; (b) `POST /api/systems/{system_id}/filevault/recover-4104/`; (c) org FileVault enable / scan fan-out per system.
- **REQ-FV-029**: UI detail for `source=4104` MUST expose capped preview (same as MFT) and a Search deep-link to the primary EVTX document (`reassembled_doc_id`, else first fragment id).

### Functional requirements — placeholders (phase 2)

> **Note:** The following requirements define future interfaces only. They are **out of scope for v1 implementation** but MUST appear in this spec so implementers can extend without redesign.

- **REQ-FV-020 (FUT / FUT-EDR-001)**: Ad-hoc EDR file acquisition — analyst selects a remote file path on a host; system acquires via EDR API (CrowdStrike RTR `get` or equivalent), stores bytes in FileVault with `source=edr`, populates `original_path`, `filename`, hashes, `system_id`, `collected_at`.
- **REQ-FV-022 (FUT / FUT-REG-001)**: Registry value binary recovery into FileVault with `source=registry` (legacy `FileVaultFile` choice retained for future use).
- **REQ-FV-023 (FUT)**: Phase-2 sources MUST follow the same security (**SEC-FV-***), storage (**REQ-FV-040–043**), quota, and API list/download patterns as MFT.

#### Interface — 4104 recovery (implemented)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `POST` | `/api/systems/{system_id}/filevault/recover-4104/` | Trigger 4104 script reassembly for the system (optional body filters) |

Response: `202 Accepted` with Celery task id; recovered files appear in org FileVault list with `source=4104`. Requires `filevault_enabled=true` (else `400`).

#### Phase-2 interface sketch (EDR ad-hoc)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `POST` | `/api/systems/{system_id}/filevault/acquire/` | Request EDR acquisition of single remote path into FileVault |

Request body (future): `{ "remote_path": "C:\\Users\\...\\malware.bat" }`  
Response (future): `202 Accepted` with `acquisition_job_id` or `filevault_file_id` when complete.

### Security requirements (malware safety)

- **SEC-FV-001**: Stored object keys and download filenames MUST NOT use executable extensions (`.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.msi`, `.dll`, `.scr`, etc.); use `.dontrun` or inner name within password-protected zip.
- **SEC-FV-002**: Download responses MUST use `Content-Disposition: attachment` and `Content-Type: application/octet-stream`; the server MUST NOT execute, interpret, or render vault contents.
- **SEC-FV-003**: Worker scratch directories containing extracted bytes MUST be treated as untrusted; MUST be deleted in `finally` blocks after upload or failure.
- **SEC-FV-004**: All object keys MUST pass [`assert_object_key_for_system`](../backend/processor/storage_backends/) (or successor) validation; list/download APIs MUST enforce tenant isolation via `check_org_access` / `check_system_access`.
- **SEC-FV-005**: API MUST NOT return presigned upload URLs that allow overwriting unrelated org prefixes.
- **SEC-FV-006**: Download endpoint MUST verify `FileVaultFile.system.organization_id` matches authorized org before streaming or presigning.

### Guidelines

- **GUD-FV-001**: Optional zip packaging for analyst download MAY use password `infected` (consistent with Falcon RTR archive pattern in [`falcon_acquire.py`](../backend/processor/falcon_acquire.py)); not mandatory for v1.
- **GUD-FV-002**: Hash computation SHOULD use chunked reads (e.g., 4 KiB) to limit memory use on large resident streams.
- **GUD-FV-003**: UI SHOULD display a prominent warning that vault files may contain malware and are for analyst download only.

### Performance requirements

- **REQ-FV-030**: Resident extraction MUST run as dedicated Celery task(s), not inline in `process_parser_task` MFT Elasticsearch indexing path.
- **REQ-FV-031**: Extraction tasks MUST report progress (MFTs discovered, MFTs processed, files extracted, files uploaded, quota errors) via existing acquisition/job progress patterns or a new `FileVaultScanJob` record.
- **CON-FV-001**: Configurable limits via settings:
  - `FILEVAULT_MAX_FILES_PER_MFT` (default: **10000**)
  - `FILEVAULT_MAX_BYTES_PER_MFT` (default: **5368709120** = 5 GiB per MFT)
  - `FILEVAULT_MAX_SCRIPTS_PER_4104_RUN` (default: **5000**)
  - `FILEVAULT_MAX_BYTES_PER_4104_SCRIPT` (default: **5242880** = 5 MiB)
  - When MFT limits exceeded: stop extraction for that MFT, mark job partial with warning, continue other MFTs.
  - When 4104 limits exceeded: skip remaining ScriptBlockIds / oversized scripts with errors logged.
- **CON-FV-002**: List API MUST support pagination (default page size 50, max 200).

### Storage and quota requirements

- **REQ-FV-040**: Canonical resident file bytes MUST be uploaded to resolved org object storage (platform or BYOB).
- **REQ-FV-041**: Object key layout MUST be:

  ```
  {app_prefix}/{org.folder_path}/{system.folder_path}/filevault/{source}/{filevault_file_id}/{safe_filename}.dontrun
  ```

  where `app_prefix` is `find-evil/` per [`s3_client.py`](../backend/processor/storage_backends/s3_client.py) and `safe_filename` is sanitized (no path separators, no executable extension).

- **REQ-FV-042**: Successful upload MUST increment `Organization.storage_used_bytes` by object size; upload MUST be rejected with quota error when `storage_used_bytes + size > storage_limit_bytes`.
- **REQ-FV-043**: New extractions MUST NOT write durable files under `MEDIA_ROOT/.../filevault/`; scratch only.
- **REQ-FV-044**: `FileVaultFile` MUST store `cloud_object_key`, `storage_provider` (`platform` | `customer`), and `size` for quota and download resolution.

### Model consolidation requirements

- **REQ-FV-050**: All new FileVault writes MUST use **`FileVaultFile`** only.
- **REQ-FV-051**: **`VaultFile`** MUST NOT receive new MFT resident records; existing rows MAY be migrated or left orphaned (migration script **FUT-MIG-001**).
- **REQ-FV-052**: Extended `FileVaultFile` fields (v1):

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `system` | FK → System | yes | Host attribution |
| `filename` | string | yes | Display name (basename) |
| `original_path` | string | no | Full path on host when known |
| `size` | bigint | yes | Bytes |
| `source` | enum | yes | `mft`, `edr`, `4104`, `registry` |
| `cloud_object_key` | string | yes | Canonical object key |
| `storage_provider` | string | yes | `platform` or `customer` |
| `hash_md5` | string | no* | *At least one hash required |
| `hash_sha256` | string | no* | Preferred dedup key |
| `collected_at` | datetime | yes | Extraction/acquisition time |
| `status` | enum | yes | `available`, `processing`, `failed`, `quota_rejected` |
| `metadata` | JSON | no | For MFT: `reference_number` (entry-sequence), stream name/index, approx path; for 4104: script_block provenance. |
| `created_at` | datetime | auto | DB insert time |

- **REQ-FV-053**: `Organization` field: `filevault_enabled` boolean, default `false`; optional `filevault_last_scan_at` datetime.

### UI requirements

- **REQ-FV-060**: Organization navigation MUST include a **FileVault** module route: `/organization/{orgId}/filevault`.
- **REQ-FV-061**: FileVault table columns (v1): **Filename**, **Path** (when `original_path` present), **Host**, **Source**, **MD5**, **SHA256**, **Size**, **Date collected**, **Download**.
- **REQ-FV-062**: System page FileVault tab MUST navigate to org FileVault with `?system_id={systemId}` filter (or equivalent) rather than hosting a separate isolated list long-term.
- **REQ-FV-063**: Org settings or FileVault page MUST expose enable/disable toggle and last scan status.
- **REQ-FV-064**: When FileVault is disabled, org FileVault page SHOULD show enable prompt; system tab MAY show link with disabled state message.
- **REQ-FV-065**: Detail view MUST offer capped preview (hex and optional text) via dedicated preview API; preview MUST NOT exceed `FILEVAULT_PREVIEW_MAX_FILE_BYTES` total object size and MUST NOT exceed `FILEVAULT_PREVIEW_MAX_LIMIT` bytes read per request; full content remains download-only.

### Deprecated API (backward compatibility)

- **REQ-FV-070**: Existing system-scoped routes `/api/systems/{system_id}/filevault/files/` and `.../download/` MAY remain as thin wrappers filtering by `system_id` but are **deprecated**; clients SHOULD migrate to org-scoped routes in [`spec-api-filevault.openapi.yaml`](spec-api-filevault.openapi.yaml).

## 4. Interfaces & Data Contracts

See [`spec-api-filevault.openapi.yaml`](spec-api-filevault.openapi.yaml) for full OpenAPI 3.x definitions.

### REST API summary (organization-primary)

| Method | Endpoint | Auth | Purpose |
|--------|----------|------|---------|
| `GET` | `/api/organizations/{org_id}/filevault/` | Org member | Settings: enabled, last scan, scan job status |
| `PATCH` | `/api/organizations/{org_id}/filevault/` | Org member | Enable/disable FileVault |
| `POST` | `/api/organizations/{org_id}/filevault/scan/` | Org member | Trigger MFT scan (idempotent) |
| `GET` | `/api/organizations/{org_id}/filevault/files/` | Org member | Paginated file list; filters: `system_id`, `source`, `q` |
| `GET` | `/api/organizations/{org_id}/filevault/files/{id}/` | Org member | File detail with metadata for UI panel |
| `GET` | `/api/organizations/{org_id}/filevault/files/{id}/preview/` | Org member | Capped hex/text preview (`limit` query param) |
| `GET` | `/api/organizations/{org_id}/filevault/files/{id}/download/` | Org member | Stream or redirect to presigned GET |
| `POST` | `/api/organizations/{org_id}/filevault/resident-presence/` | Org member | Batch: which MFT `reference_number`s have available resident FileVault bytes |

### List response example

```json
{
  "files": [
    {
      "id": 42,
      "filename": "payload.txt",
      "original_path": "C:\\Users\\admin\\AppData\\Local\\Temp\\payload.txt",
      "size": 4096,
      "source": "mft",
      "host_name": "WORKSTATION-01",
      "system_id": 3,
      "hash_md5": "d41d8cd98f00b204e9800998ecf8427e",
      "hash_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "collected_at": "2026-06-30T14:22:00Z",
      "status": "available"
    }
  ],
  "pagination": {
    "count": 1284,
    "next": "/api/organizations/5/filevault/files/?page=2",
    "previous": null
  }
}
```

### Celery tasks

| Task | Arguments | Behavior |
|------|-----------|----------|
| `filevault_scan_mft_task` | `organization_id` | Verify `filevault_enabled`; discover MFTs per system; fan out extract tasks; update `filevault_last_scan_at` |
| `filevault_extract_mft_resident_task` | `organization_id`, `system_id`, `mft_local_path` or `mft_object_key` | Download MFT to scratch if needed; run `fe-mft --extract-resident-streams`; upload each `.dontrun` to object storage; create `FileVaultFile` rows; enforce limits and quota |

Task reliability: `acks_late`, retries on transient S3 errors per Celery reliability spec.

### Legacy state (to be removed/refactored)

```mermaid
flowchart LR
  subgraph broken [Current broken state]
    MFTParser[mft2es.py] -->|writes| VaultFile[VaultFile model]
    VaultFile -->|path vault/| LocalDisk[MEDIA_ROOT]
    UI[FileVault.tsx] -->|reads| FileVaultFile[FileVaultFile model]
    FileVaultFile -->|path filevault/| LocalDisk
  end
```

### Target architecture

```mermaid
flowchart TB
  subgraph org [Organization]
    Flag[filevault_enabled false default]
    Quota[storage_used_bytes]
  end

  subgraph enableFlow [Opt-in flow]
    Admin[Org user enables FileVault] --> Flag
    Flag -->|true| ScanTask[filevault_scan_mft_task]
  end

  ScanTask -->|find MFT| RawOrProcessed[raw or ProcessedFile mft2es]
  ScanTask --> ExtractTask[filevault_extract_mft_resident_task per MFT]

  ExtractTask --> fe_mft[fe-mft extract resident streams]
  fe_mft --> Scratch[worker scratch .dontrun files]
  Scratch --> Upload[S3 upload per file]
  Upload --> DB[FileVaultFile plus cloud_object_key]
  Upload --> Quota

  subgraph ui [UI]
    OrgPage[Org FileVault page] --> ListAPI[GET org filevault files]
    SystemLink[System page tab] -->|system_id filter| OrgPage
    ListAPI --> DB
    DownloadAPI[GET download] -->|stream or presigned| S3
  end

  subgraph mftParse [Standard MFT parse unchanged]
    ProcessParser[process_parser_task mft2es] --> ES[Elasticsearch MFT index]
  end
```

## 5. Acceptance Criteria

- **AC-FV-001**: Given `filevault_enabled=false`, when an MFT is parsed via `process_parser_task`, then no resident files are extracted, no FileVault Celery extract tasks run, and no new `FileVaultFile` rows are created.
- **AC-FV-002**: Given `filevault_enabled=true`, when `POST .../filevault/scan/` is called, then `filevault_scan_mft_task` discovers `$MFT` under org systems and resident files appear in the org FileVault list with `filename`, at least one hash, `host_name`, and `collected_at`.
- **AC-FV-003**: Given a user on a system detail page, when the FileVault tab is clicked, then the org FileVault view opens with `system_id` filter applied showing only that host's files.
- **AC-FV-004**: Given a vault file with `status=available`, when the user downloads it, then the response is `application/octet-stream` with `Content-Disposition: attachment` and a safe filename; the server does not execute the content.
- **AC-FV-005**: Given an org at storage quota, when extraction would exceed `storage_limit_bytes`, then the upload is rejected, `FileVaultFile.status=quota_rejected` or file skipped with job warning, and `storage_used_bytes` is not exceeded.
- **AC-FV-006**: Given the same resident content already stored for a system (`hash_sha256` match), when extraction runs again, then no duplicate object is created and quota is not charged twice.
- **AC-FV-007**: Given a tenant user for org A, when they request org B FileVault APIs, then the response is **403 Forbidden**.
- **AC-FV-008**: Given FileVault enabled and a new MFT lands in `raw/`, when `scan_and_parse_system_task` completes MFT indexing, then an extract task is queued for that MFT without manual rescan.
- **AC-FV-009 (FUT)**: Given EDR integration configured, when analyst POSTs ad-hoc acquire with valid `remote_path`, then file appears in FileVault with `source=edr` — **phase 2**.
- **AC-FV-010**: Given PowerShell 4104 fragments indexed in ES and `filevault_enabled=true`, when `POST .../recover-4104/` is called (or incremental EVTX / org scan triggers recovery), then reassembled scripts appear in FileVault with `source=4104`, `.dontrun` filename, provenance metadata, and preview works for available files under the preview size cap.
- **AC-FV-011**: Given a vaulted 4104 file, when the analyst opens FileVault detail, then a Search link targets `reassembled_doc_id` (or first `source_fragment_ids` entry) via `doc_id` + `_id` filter.
- **AC-FV-012**: Given the same ScriptBlockId already vaulted for a system, when recovery runs again, then no duplicate object is created and quota is not charged twice.

## 6. Test Automation Strategy

- **Test levels**: Unit, integration, API, frontend component, end-to-end (enable → scan → list → download).
- **Frameworks**: pytest / Django REST framework API tests; frontend Jest/Vitest for FileVault table and deep-link; Celery task tests with eager or mocked broker.
- **Test data**: Small fixture MFT with known resident streams (checked into `backend/processor/parsers/mft/fixtures/` or test resources); mocked S3 via botocore stubber or project storage mock.
- **CI/CD**: New tests run under `./scripts/verify.sh`; no live S3 in CI.
- **Coverage requirements**: All **REQ-FV-001–017**, **SEC-FV-001–006**, **REQ-FV-040–044** have at least one automated test; phase-2 ACs excluded until implemented.
- **Performance testing**: Manual or load test with MFT containing >10k resident streams validates **CON-FV-001** partial completion without worker OOM.

## 7. Rationale & Context

**Why opt-in (default off):** The original FileVault ran resident extraction on every MFT parse. MFT volumes can contain tens of thousands of resident DATA streams; extracting and hashing all of them inline froze analyst workstations and blocked parse pipelines. Opt-in ensures organizations accept storage and performance implications explicitly.

**Why organization-scoped:** Investigations span multiple hosts; analysts need one vault with host attribution and filtering rather than isolated per-system silos. The organization is also the quota and storage-resolution boundary per pilot infrastructure specs.

**Why object storage:** Pilot architecture deprecates durable `MEDIA_ROOT` for forensic bytes. FileVault artifacts are durable evidence-adjacent content and must survive worker restarts; they belong in the same canonical store as raw collections.

**Why decouple from MFT parse:** Elasticsearch indexing of MFT metadata is high-value and time-sensitive; uploading thousands of small objects to S3 is I/O-heavy and should not block or fail the metadata parse path.

**Why consolidate models:** `VaultFile` and `FileVaultFile` diverged during rapid iteration; the UI never received data because parsers wrote to the wrong model and path. A single extended `FileVaultFile` eliminates this class of bug.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: S3-compatible object storage (AWS S3, Oracle OSS, or MinIO in dev) — canonical byte store per [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md).

### Third-Party Services

- **SVC-001**: CrowdStrike Falcon API — required for **FUT-EDR-001** ad-hoc file acquisition only (phase 2); existing [`OrganizationFalconIntegration`](../backend/processor/models.py) pattern applies.

### Infrastructure Dependencies

- **INF-001**: Celery workers with `fe-mft` binary and network access to resolved storage endpoint.
- **INF-002**: Redis broker per Celery reliability spec.
- **INF-003**: Worker scratch disk (`INGEST_SCRATCH_ROOT`) with sufficient space for largest single MFT extract batch (recommend ≥2× `FILEVAULT_MAX_BYTES_PER_MFT` per concurrent task).

### Data Dependencies

- **DAT-001**: `$MFT` files under `raw/` or linked via `ProcessedFile` / `cloud_object_key` from prior ingest.
- **DAT-002**: Indexed PowerShell operational EVTX (Event ID 4104) fragments in the `evtx` alias for FileVault 4104 recovery.

### Technology Platform Dependencies

- **PLT-001**: `fe-mft` from [`experiments/rust-parsers/fe-mft/`](../experiments/rust-parsers/fe-mft/); Linux ELF in production Docker image.
- **PLT-002**: Django / DRF for API; PostgreSQL for `FileVaultFile` and org settings.

### Compliance Dependencies

- **COM-001**: Handling of potentially malicious content — no execution on platform infrastructure; customer download at own risk (analyst workstation). Document in operator runbook.

## 9. Examples & Edge Cases

### Example: Enable and scan

1. Staff enables FileVault for org `acme-corp` via PATCH.
2. `filevault_scan_mft_task` finds `$MFT` under `raw/job_*/Content/...` for systems `WORKSTATION-01` and `SERVER-02`.
3. Each MFT triggers `filevault_extract_mft_resident_task`.
4. Analyst opens `/organization/5/filevault` — sees 1,284 files across hosts.
5. Analyst clicks FileVault on `WORKSTATION-01` system page → URL includes `?system_id=3` → table shows 412 files.

### Edge: MFT with 50,000 resident streams

Extraction stops at `FILEVAULT_MAX_FILES_PER_MFT` (10,000); job status `partial`; warning in UI: "MFT on WORKSTATION-01 exceeded file limit; 10,000 of ~50,000 streams stored."

### Edge: Duplicate hash across alternate data streams

Dedup key is `(system_id, hash_sha256)`. If two ADS streams have identical content, only one `FileVaultFile` is created. If same bytes but different paths and hashes differ, both are stored with distinct `original_path` in metadata.

### Edge: Missing full path in MFT

`fe-mft` may fail to resolve full path for deleted or orphan entries. `filename` is derived from sanitized stream name; `original_path` is null.

### Edge: FileVault enabled mid-investigation

Backfill scan processes MFTs already in `raw/` from prior uploads. No re-upload of collection required.

### Edge: BYOB organization

Objects land in customer bucket with identical key layout under `find-evil/{org.folder_path}/...`; `storage_provider=customer`.

### Edge: Disable after enable

No new extractions; existing files remain listable and downloadable until delete policy **FUT-RET-001** is defined.

```code
# Safe filename sanitization (illustrative)
# Input:  C:\Users\admin\malware.bat
# Output: malware.bat.dontrun  (executable extension replaced/neutralized)

# Object key example
# find-evil/acme-corp/workstation-01/filevault/mft/42/payload.txt.dontrun
```

## 10. Validation Criteria

Compliance with this specification is satisfied when:

1. All v1 **REQ-FV-***, **SEC-FV-***, and **AC-FV-001** through **AC-FV-008** are implemented and tested.
2. `./scripts/verify.sh` passes including new FileVault tests.
3. Manual pilot checklist: enable FileVault on test org → scan completes → table shows required columns → download works → quota increments → cross-tenant access denied.
4. `mft2es` no longer extracts resident streams during standard parse (grep / integration test).
5. No new `VaultFile` rows created for MFT resident data after migration.
6. Phase-2 requirements (**REQ-FV-020–023**, **AC-FV-009–010**) documented but not required for v1 sign-off.

## 11. Related Specifications / Further Reading

- [`spec-api-filevault.openapi.yaml`](spec-api-filevault.openapi.yaml) — REST contract
- [`docs/filevault.md`](../docs/filevault.md) — operator and developer runbook
- [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md) — object storage, quota, scratch ingest
- [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md) — org access control
- [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md) — task retries and acks
- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md) — org module routes (add FileVault module)
- [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) — SDD verification gate
- Legacy implementation references:
  - [`backend/processor/models.py`](../backend/processor/models.py) — `FileVaultFile`, `VaultFile`
  - [`backend/processor/parsers/mft/mft2es.py`](../backend/processor/parsers/mft/mft2es.py) — current always-on extraction (to remove)
  - [`frontend/findevilanalyzer/components/FileVault.tsx`](../frontend/findevilanalyzer/components/FileVault.tsx) — legacy system-scoped UI
  - [`backend/processor/views.py`](../backend/processor/views.py) — deprecated system filevault endpoints
