---
title: Pilot Infrastructure — Object Storage Ingest, Parse Pipeline & Storage Quota
version: 1.1
date_created: 2026-06-24
last_updated: 2026-09-17
owner: Platform / Backend + DevOps
tags: [infrastructure, architecture, data, pilot, object-storage]
---

# Introduction

This specification defines how the Find Evil Core / `file_processor` pilot stores **canonical raw forensic data** in **object storage**, ingests collections through the web application or customer-owned buckets, runs extract/parse on Celery workers using **ephemeral scratch disk**, and indexes searchable artifacts into **Elasticsearch**. It replaces long-term reliance on the Docker volume `backend_media` (`MEDIA_ROOT`) for evidence retention.

**Pilot commercial context (PM sign-off 2026-06-24):** ~**10 clients**, **$200/month**, **50 GB raw forensic data** per client. The **50 GB quota applies only to bytes stored in object storage** (raw ZIPs and durable forensic artifacts under the org prefix). **Elasticsearch index size is operational cost** to the platform and is **not** counted toward the customer quota unless changed in a future pricing spec.

## 1. Purpose & Scope

**Purpose:** Establish a single ingest architecture for the pilot where:

1. **Raw forensic collections** are durably stored in S3-compatible object storage.
2. Customers MAY use **their own bucket** (bring-your-own-bucket, BYOB) **or** a **platform-operated bucket** with per-organization prefixes.
3. Customers MAY upload from their workstation **through the web app**; uploads MUST land in the **resolved storage backend** for that organization (customer bucket when configured, otherwise platform bucket).
4. Celery workers **download** objects to ephemeral scratch, **extract**, **parse**, and **bulk-index** to Elasticsearch, then **delete scratch** data.
5. Storage usage is **metered and enforced** against the 50 GB pilot limit.

**In scope:**

- Storage resolution: platform default vs [`OrganizationStorageBackend`](../backend/processor/models.py) (existing model; extend behavior)
- Object key layout under org/system prefixes (align with [`upload.py`](../backend/processor/storage_backends/upload.py), [`s3_client.py`](../backend/processor/storage_backends/s3_client.py))
- Web upload flows: browser → API → object storage (direct server-side upload and/or presigned PUT for large ZIPs)
- Ingest Celery tasks: download object → scratch extract → existing `scan_and_parse` / `process_parser_task` pipeline
- `CompressedFile` / acquisition metadata: store `cloud_object_key`, `size_bytes`, `storage_provider`, checksum fields
- Quota model on `Organization` (or related table): `storage_limit_bytes`, `storage_used_bytes` (or computed + cached)
- Upload rejection when quota exceeded; usage surfaced in API/UI
- Deprecation path for durable files on `MEDIA_ROOT` (avatars and tiny app assets MAY remain local)
- Documentation in `docs/` for operators and pilot onboarding
- Tests with mocked S3 client

**Environments:**

| Environment | Storage target | Notes |
|-------------|----------------|-------|
| Pilot prod | Platform bucket and/or customer buckets | Primary |
| Docker dev | Local MinIO or dev bucket optional; MAY use scratch-only fallback behind feature flag | Parity preferred |
| CI | Mocked storage backend | No live S3 in `verify.sh` |

**Audience:** Backend, Celery workflow, DevOps, Security, QA, Frontend (upload UX).

**Assumptions:**

- Parsers and subprocesses continue to require **local filesystem paths** for the foreseeable implementation phase (**DEC-SCRATCH-001**: ephemeral worker scratch is acceptable).
- Elasticsearch remains the **search** tier; it does not store canonical raw ZIP binaries.
- PostgreSQL remains the control plane ([`spec-migration-sqlite-to-postgresql.md`](spec-migration-sqlite-to-postgresql.md)).
- Celery reliability requirements from [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md) apply to ingest tasks.
- Tenant isolation from [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md) MUST gate all storage and ingest APIs.

**Out of scope:**

- Customer billing automation (Stripe); manual invoicing is acceptable for pilot
- Multi-region object replication
- Full elimination of `MEDIA_ROOT` in one release (phased migration allowed)
- Parsing directly from object storage without download (future optimization)
- Azure Blob / GCS providers beyond existing enum if implementation is AWS S3/OCI OSS only in phase 1 (document as **FUT-001**)

## 2. Definitions

| Term | Definition |
|------|------------|
| **Canonical raw store** | Object storage location of record for forensic ZIPs and durable artifacts; survives worker/VM restarts. |
| **Platform bucket** | S3-compatible bucket operated by Find Evil Core with per-org key prefixes. |
| **BYOB** | Customer-configured [`OrganizationStorageBackend`](../backend/processor/models.py) (AWS S3, Oracle OSS, etc.). |
| **Resolved storage** | Effective backend for an org: BYOB if configured and verified, else platform default. |
| **Scratch path** | Ephemeral directory on Celery worker (e.g. `/tmp/fe-ingest/{job_id}/`) deleted after task completion or failure cleanup. |
| **Raw forensic data** | Uploaded collection archives (ZIP, etc.) and platform-persisted acquisition copies counted toward **50 GB**. |
| **Ingest job** | Celery task chain: resolve object key → download → extract → scan → dispatch parsers. |
| **Quota byte** | Sum of object sizes under the org's storage prefix (per **DEC-QUOTA-001**). |
| **`MEDIA_ROOT`** | Legacy Django local media root; **deprecated** for evidence; see **REQ-DEP-***. |

## 3. Requirements, Constraints & Guidelines

### PM sign-off decisions

| ID | Decision | Choice |
|----|----------|--------|
| **DEC-QUOTA-001** | What counts toward 50 GB? | **Raw bytes in object storage** for the organization (canonical archives and durable artifacts under org prefix). ES index size excluded. |
| **DEC-STORAGE-001** | Whose bucket? | **Either:** customer BYOB **or** platform-operated bucket with org prefix. |
| **DEC-UPLOAD-001** | Upload paths | **(1)** Web app upload from customer workstation → resolved bucket; **(2)** customer may pre-place objects in BYOB bucket and register/trigger ingest (phase 2 optional). |
| **DEC-SCRATCH-001** | Local disk on VM | **Allowed** for ephemeral extract/parse only; MUST be cleaned after task. |
| **DEC-MEDIA-001** | `MEDIA_ROOT` fate | **Deprecate** for evidence; pilot ingest MUST write canonical copies to object storage, not durable `backend_media`. |

### Functional requirements — storage resolution

- **REQ-STR-001**: The application MUST resolve storage per organization: if `OrganizationStorageBackend` exists and `verified_at` is set, use BYOB; otherwise use platform storage from environment configuration (`PLATFORM_STORAGE_*` settings).
- **REQ-STR-002**: Platform storage MUST use a single bucket (pilot) with object keys `{app_prefix}/{org.folder_path}/...` consistent with existing [`app_storage_prefix()`](../backend/processor/storage_backends/s3_client.py) patterns.
- **REQ-STR-003**: All new offline collection uploads for pilot orgs MUST persist the canonical bytes to resolved object storage before or atomically with queueing extract/parse.
- **REQ-STR-004**: Database rows (`CompressedFile`, `AcquisitionJob`, or successor ingest record) MUST store at minimum: `cloud_object_key`, `size_bytes`, `storage_provider` (`platform` | `customer`), and `sha256` when available.
- **REQ-STR-005**: Re-parse and retry flows MUST be able to start from `cloud_object_key` without requiring the customer to re-upload.

### Functional requirements — web upload

- **REQ-UPL-001**: Authenticated users (scoped to org per tenant spec) MUST upload collection files via the existing system upload API; implementation MUST stream or buffer to object storage instead of durable `MEDIA_ROOT`.
- **REQ-UPL-002**: For files larger than nginx `client_max_body_size` (currently **2 GiB** in [`deploy/nginx/nginx.conf`](../deploy/nginx/nginx.conf)), the API MUST offer **presigned multipart or single PUT** URLs targeting the org's resolved bucket and return object key to the client for completion callback.
- **REQ-UPL-003**: After successful object upload (direct or presigned), the client MUST call an existing or new **confirm ingest** endpoint to enqueue Celery download/parse (extend offline confirm pattern in [`views.py`](../backend/processor/views.py) / [`finalize_offline_evidence_task`](../backend/processor/tasks.py)).
- **REQ-UPL-004**: Upload MUST be rejected with HTTP **413** or **402**-class application error when `storage_used_bytes + upload_size > storage_limit_bytes`.

### Functional requirements — ingest pipeline

- **REQ-ING-001**: A Celery ingest task MUST download the object to scratch, verify size/checksum if recorded, and run extraction into scratch subfolder `raw/`.
- **REQ-ING-002**: After successful parse pipeline completion, scratch directories for that ingest job MUST be deleted (`finally` block).
- **REQ-ING-003**: On ingest failure, scratch MUST still be cleaned; object storage canonical copy MUST remain for operator retry.
- **REQ-ING-004**: Scanner discovery and `_dispatch_parser_task` MUST operate on scratch paths; `ProcessedFile.file_path` MAY store scratch path during `PARSING` but MUST retain `cloud_object_key` linkage on parent ingest record for audit.
- **REQ-ING-005**: Ingest tasks MUST use reliability settings from [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md) (`acks_late`, retries for transient S3/ES errors).
- **REQ-ING-006**: Download/unzip ingest tasks (`ingest_from_cloud_task`, `extract_and_enrich_system_task`, `extract_files_task`) MUST route to the dedicated `ingest` Celery queue so object-storage transfers and archive extract are not blocked by `process_parser_task` backlog. Parser tasks dispatched after extract MUST remain on `celery`.

### Functional requirements — quota

- **REQ-QOT-001**: `Organization` MUST expose `storage_limit_bytes` (default **53_687_091_200** = 50 GiB for pilot tier).
- **REQ-QOT-002**: The system MUST compute or refresh `storage_used_bytes` per org (periodic beat task acceptable; on-upload update required).
- **REQ-QOT-003**: API responses for organization detail MUST include `storage_used_bytes`, `storage_limit_bytes`, and `storage_used_percent`.
- **REQ-QOT-004**: Deleting an organization MUST delete or lifecycle-expire objects under that org prefix (platform bucket) or document customer responsibility (BYOB).

### Deprecation requirements (`MEDIA_ROOT`)

- **REQ-DEP-001**: New pilot deployments MUST NOT depend on `backend_media` volume for evidence retention.
- **REQ-DEP-002**: `FileField` on `CompressedFile` MAY remain for transition but MUST NOT be the sole copy of pilot evidence after ingest completes.
- **REQ-DEP-003**: Compose `backend_media` volume MAY be reduced to scratch/tmp mount or removed in a follow-up once migration verified.

### Security requirements

- **SEC-STR-001**: Platform storage credentials MUST come from environment/secrets manager; never committed to git.
- **SEC-STR-002**: Customer BYOB credentials MUST remain encrypted via [`integration_crypto`](../backend/processor/integration_crypto.py) (existing pattern).
- **SEC-STR-003**: Presigned URLs MUST be short-lived (≤ 1 hour), single-object scoped, and MUST NOT grant list/delete on bucket.
- **SEC-STR-004**: Object keys MUST include org prefix; workers MUST NOT download keys outside the requesting org's resolved prefix (tenant spec).
- **SEC-STR-005**: Scratch paths MUST be chmod-restricted and MUST NOT be served by nginx.

### Constraints

- **CON-STR-001**: Pilot phase 1 MAY implement AWS S3 and Oracle OSS only (existing providers); other enum values return "not yet supported."
- **CON-STR-002**: Elasticsearch configuration unchanged except ingest source paths.
- **CON-STR-003**: Implementation MUST pass [`scripts/verify.sh`](../scripts/verify.sh).

### Guidelines

- **GUD-STR-001**: Prefer S3-compatible API for both platform and BYOB to reuse [`boto3`](../backend/processor/storage_backends/upload.py) client builder.
- **GUD-STR-002**: Document pilot onboarding: configure BYOB **or** rely on platform bucket; web upload always targets resolved storage.
- **GUD-STR-003**: For platform bucket, use lifecycle rules (e.g. transition to infrequent access) only after pilot metrics exist.
- **GUD-STR-004**: Plan VM disk for **peak scratch** (one large extract at a time per worker × concurrency), not 10 × 50 GB.

### Patterns

- **PAT-STR-001**: **Canonical in object storage, search in ES, metadata in Postgres.**
- **PAT-STR-002**: **Download → process → discard** for worker scratch.
- **PAT-STR-003**: **Quota on raw object bytes**, not indexed documents.

## 4. Interfaces & Data Contracts

### 4.1 Environment variables (platform storage)

| Variable | Required | Description |
|----------|----------|-------------|
| `PLATFORM_STORAGE_PROVIDER` | Yes (prod) | e.g. `aws_s3`, `oracle_oss` |
| `PLATFORM_STORAGE_BUCKET` | Yes (prod) | Bucket name |
| `PLATFORM_STORAGE_REGION` | Provider-dependent | Region or endpoint |
| `PLATFORM_STORAGE_ACCESS_KEY_ID` | Yes (prod) | Platform IAM user |
| `PLATFORM_STORAGE_SECRET_ACCESS_KEY` | Yes (prod) | Secret |
| `PLATFORM_STORAGE_ENDPOINT_URL` | No | Custom endpoint (OCI, MinIO) |
| `INGEST_SCRATCH_ROOT` | No | Default `/tmp/fe-ingest` |

### 4.2 Organization fields (additive migration)

| Field | Type | Default | Notes |
|-------|------|---------|-------|
| `storage_limit_bytes` | `BigIntegerField` | `53687091200` | Pilot tier |
| `storage_used_bytes` | `BigIntegerField` | `0` | Cached; refreshed by job |
| `storage_backend_mode` | `CharField` | `platform` | `platform` \| `customer` |

### 4.3 Presigned upload API (illustrative)

**POST** `/api/systems/{system_id}/uploads/presign/`

Request:

```json
{
  "filename": "collection.zip",
  "content_type": "application/zip",
  "size_bytes": 8589934592
}
```

Response:

```json
{
  "upload_method": "presigned_put",
  "object_key": "find-evil/acme_corp/system_12/raw/collection.zip",
  "url": "https://...",
  "headers": { "Content-Type": "application/zip" },
  "expires_at": "2026-06-24T12:00:00Z"
}
```

**POST** `/api/systems/{system_id}/uploads/complete/`

```json
{
  "object_key": "find-evil/acme_corp/system_12/raw/collection.zip",
  "size_bytes": 8589934592,
  "sha256": "..."
}
```

→ enqueues ingest Celery task; returns `job_id` / `compressed_file_id`.

### 4.4 Object key layout

```text
{app_prefix}/{org.folder_path}/{system.folder_path}/raw/{filename}
{app_prefix}/{org.folder_path}/{system.folder_path}/acquisitions/{edr}/{job_folder}/{filename}
```

### 4.5 Quota check (pseudocode)

```python
def assert_quota(org: Organization, additional_bytes: int) -> None:
    if org.storage_used_bytes + additional_bytes > org.storage_limit_bytes:
        raise QuotaExceededError(
            used=org.storage_used_bytes,
            limit=org.storage_limit_bytes,
        )
```

## 5. Acceptance Criteria

- **AC-STR-001**: Given a pilot org without BYOB, When a user uploads a ZIP via the web app, Then the object exists in the platform bucket under the org prefix and `storage_used_bytes` increases accordingly.
- **AC-STR-002**: Given BYOB configured and verified, When a user uploads via the web app, Then the object is written to the **customer** bucket (not platform bucket) using customer credentials.
- **AC-STR-003**: Given an org at 49 GiB used, When a 2 GiB upload is attempted, Then the API rejects with a clear quota error and no object is committed.
- **AC-STR-004**: Given a completed ingest, When the Celery task finishes, Then scratch directory for that job no longer exists on the worker.
- **AC-STR-005**: Given a canonical object in storage, When ingest is re-triggered after worker failure, Then parse can complete without customer re-upload (from **REQ-STR-005**).
- **AC-STR-006**: Given a 5 GiB file, When the user uploads via presigned flow, Then upload succeeds without proxying 5 GiB through Django/nginx body limits.
- **AC-STR-007**: Given ingest completes, When search is queried, Then ES documents exist with correct `case_name` / org routing (existing parser behavior).
- **AC-STR-008**: `./scripts/verify.sh` passes.

## 6. Test Automation Strategy

- **Unit:** quota math, key builder, storage resolver (platform vs customer), presigned URL parameter validation (mock boto3).
- **Integration:** ingest task with tmpdir scratch and moto/local MinIO if available; else mock download.
- **E2E:** manual pilot checklist with real bucket (not CI).
- **Frameworks:** Django `TestCase`, existing [`test_acquisition_cloud_upload.py`](../backend/processor/test_acquisition_cloud_upload.py) patterns.
- **CI:** mocked S3 only; no secrets in GitHub Actions.

## 7. Rationale & Context

Forensic SaaS at **10 × 50 GB** cannot durably store all raw and extracted data on a single VM Docker volume. Object storage provides durable, metered, per-tenant isolation aligned with the **$200/month** pilot offer. Counting **only raw object bytes** toward 50 GB keeps the customer-facing limit understandable while ES sizing remains a platform operations concern ([`docs/stack-analysis-arm-cloud.md`](../docs/stack-analysis-arm-cloud.md)).

The codebase already uploads acquisitions to org storage in some paths ([`persist_and_upload_acquisition`](../backend/processor/storage_backends/upload.py)); this spec **generalizes** that model to offline collections and makes it the **default** pilot path. Web upload to the customer's bucket matches enterprises that require data residency in their own account; platform bucket lowers friction for smaller clients.

Ephemeral scratch avoids rewriting all parsers for streaming-from-S3 while still removing long-term `MEDIA_ROOT` dependency.

## 8. Dependencies & External Integrations

### External systems

- **EXT-001**: **S3-compatible object storage** — canonical raw store (platform and/or customer).
- **EXT-002**: **Elasticsearch 8.x** — parsed artifact search index.
- **EXT-003**: **PostgreSQL 15+** — metadata, quota fields, ingest state.

### Third-party services

- **SVC-001**: **AWS S3** or **Oracle Object Storage** — phase 1 providers.
- **SVC-002**: Optional **MinIO** — local dev parity.

### Infrastructure dependencies

- **INF-001**: Pilot VM with enough **scratch disk** for largest expected single-collection extract (not full 50 GB × N).
- **INF-002**: Celery workers per [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md).
- **INF-003**: IAM policies: platform worker read/write on org prefixes; customer credentials scoped to their bucket prefix.

### Data dependencies

- **DAT-001**: Raw collection binaries in object storage.
- **DAT-002**: Parser YAML scanner configs (unchanged).

### Technology platform dependencies

- **PLT-001**: **boto3** / botocore — S3-compatible client (already used).
- **PLT-002**: **Celery** — ingest task orchestration.

### Compliance dependencies

- **COM-001**: Customer BYOB: data processing agreement clarifies who operates the bucket and deletion responsibilities (**REQ-QOT-004**).

## 9. Examples & Edge Cases

### 9.1 Platform bucket client

1. Org created; no `OrganizationStorageBackend`.
2. Analyst uploads `triage.zip` (500 MB) via web → platform bucket key `find-evil/org_5/system_2/raw/triage.zip`.
3. Celery downloads to `/tmp/fe-ingest/abc/raw/`, parses, indexes ES, deletes scratch.
4. `storage_used_bytes` += 500 MB.

### 9.2 BYOB client

1. Admin configures AWS S3 credentials via [`views_storage.py`](../backend/processor/views_storage.py).
2. Web upload uses customer bucket; platform IAM not used for storage bytes.
3. Quota still computed via list/size API on customer prefix (or trust uploaded metadata + periodic reconcile).

### 9.3 Upload interrupted

Presigned upload incomplete → no `upload/complete` call → no ingest task → quota unchanged.

### 9.4 Worker crash mid-extract

Canonical ZIP remains in object storage; Celery reliability spec handles redelivery; scratch cleaned on retry.

### 9.5 Legacy `MEDIA_ROOT` data

Orgs with pre-migration local files: one-time migration script (optional **FUT-002**) uploads to object storage and updates keys.

## 10. Validation Criteria

- All **REQ-STR-***, **REQ-UPL-***, **REQ-ING-***, **REQ-QOT-***, **REQ-DEP-*** implemented or explicitly deferred with PM approval.
- All **AC-STR-*** verified.
- Security review for presigned URLs and BYOB credentials.
- `docs/` pilot onboarding updated.
- `./scripts/verify.sh` passes.

## 11. Related Specifications / Further Reading

- [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md) — parse task durability
- [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md) — org-scoped access
- [`spec-migration-sqlite-to-postgresql.md`](spec-migration-sqlite-to-postgresql.md)
- [`docs/stack-analysis-arm-cloud.md`](../docs/stack-analysis-arm-cloud.md)
- [`docs/docker.md`](../docs/docker.md)
