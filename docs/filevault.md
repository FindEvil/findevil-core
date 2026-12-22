# FileVault

Organization-scoped, **opt-in** storage for recovered forensic file content (v1: MFT resident DATA streams). Bytes live in object storage with malware-safe handling; the UI lists, previews, and downloads files without executing them on the server.

**Contracts:** [`spec/spec-architecture-filevault.md`](../spec/spec-architecture-filevault.md), [`spec/spec-api-filevault.openapi.yaml`](../spec/spec-api-filevault.openapi.yaml)

## When to use FileVault

| Use FileVault for | Do not use FileVault for |
|-------------------|--------------------------|
| MFT resident streams (small files stored inline in `$MFT`) | Full-disk imaging or large non-resident files |
| Reassembled PowerShell 4104 script blocks (`.ps1.dontrun`) | Path-based Falcon RTR into FileVault (still phase 2) |
| SentinelOne threat files (`source=sentinelone`, `.dontrun`) | Containment / response actions in the EDR |
| Cross-host browsing of recovered bytes in one org view | Server-side malware scanning or execution |
| Safe analyst download of potentially malicious content | |

FileVault is **disabled by default** per organization. Enabling triggers storage and Celery work; large MFT volumes can produce thousands of resident streams.

## Architecture (v1)

```mermaid
flowchart LR
  subgraph enable [Opt-in]
    UI[Org FileVault page] -->|PATCH filevault_enabled=true| API
    API --> Scan[filevault_scan_mft_task]
  end
  Scan --> Extract[filevault_extract_mft_resident_task per MFT]
  Extract --> fe_mft[fe-mft --extract-resident-streams]
  fe_mft --> Scratch[worker scratch .dontrun]
  Scratch --> S3[object storage]
  S3 --> DB[FileVaultFile rows]
  Parse[process_parser_task mft2es] --> ES[Elasticsearch MFT index]
```

- **Standard MFT parse** (`mft2es`) indexes metadata to Elasticsearch only; it does **not** extract resident streams.
- When FileVault is enabled, a new MFT parse also queues `filevault_extract_mft_resident_task` for that artifact.
- Canonical bytes use object keys under `find-evil/{org}/{system}/filevault/mft/{id}/{name}.dontrun` (see [`filevault.py`](../backend/processor/storage_backends/filevault.py)).
- Resident extracts preserve the host path as nested scratch dirs; the leaf is
  `{basename}__{entry}-{seq}__{random}_{stream}_{name}.dontrun` so FileVault stores a real
  `original_path` (e.g. `Windows\System32\...\ngrok.yml`) and can deep-link Search by
  `reference_number` (not basename).
- Search / NTFS timeline show a **Resident data available** badge when a host +
  `reference_number` match an available FileVault MFT file (`POST .../resident-presence/`).
- FileVault bytes **count toward** `Organization.storage_limit_bytes` (same 50 GiB pilot quota as raw uploads).

## UI routes

| Route | Purpose |
|-------|---------|
| `/organization/{orgId}/filevault` | Primary table, enable toggle, scan status, storage usage |
| System page → FileVault tab | Deep-links to org FileVault with `?system_id={systemId}` filter |

Clicking a row opens a **detail sheet** with metadata, capped hex/text preview, and download. A malware warning is shown on the page.

## REST API (organization-scoped)

All endpoints require authentication and org membership (`check_org_access`).

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `GET` | `/api/organizations/{org_id}/filevault/` | Settings: `filevault_enabled`, `scan_status`, `scan_progress`, quota |
| `PATCH` | `/api/organizations/{org_id}/filevault/` | Enable/disable; enabling queues initial MFT scan |
| `POST` | `/api/organizations/{org_id}/filevault/scan/` | Re-scan MFTs (`202`); `409` if scan already running |
| `GET` | `/api/organizations/{org_id}/filevault/files/` | Paginated list; filters: `system_id`, `source`, `q`, `page`, `page_size` |
| `GET` | `/api/organizations/{org_id}/filevault/files/{id}/` | Detail including `metadata`, `cloud_object_key`, `storage_provider` |
| `GET` | `/api/organizations/{org_id}/filevault/files/{id}/preview/` | Capped hex/text preview (see below) |
| `GET` | `/api/organizations/{org_id}/filevault/files/{id}/download/` | `application/octet-stream`, `Content-Disposition: attachment` |

**Deprecated (system-scoped):** `GET /api/systems/{system_id}/filevault/files/` and `.../download/` — migrate to org routes with `?system_id=`.

**SentinelOne threat file fetch:** `POST /api/systems/{system_id}/filevault/acquire/` with
`{"source":"sentinelone","threat_id":"…","confirmed":true}` — staff-only; stores
`source=sentinelone` with `.dontrun` naming. Other EDR sources still return **501**.

**4104 recovery (v1):** `POST /api/systems/{system_id}/filevault/recover-4104/` — queues Celery recovery when FileVault is enabled.

### Preview constraints

Preview reads only the **first N bytes** from object storage (S3 range GET). It never executes file content.

| Setting | Default | Meaning |
|---------|---------|---------|
| `FILEVAULT_PREVIEW_MAX_FILE_BYTES` | 256 KiB | Files larger than this return `preview_available: false` |
| `FILEVAULT_PREVIEW_DEFAULT_LIMIT` | 4096 | Bytes read when `limit` query param omitted |
| `FILEVAULT_PREVIEW_MAX_LIMIT` | 16384 | Maximum `limit` query param |

Response includes `hex_lines`, optional `text_preview` (when ≥85% printable), and `truncated` when the object is larger than the preview window.

### Example: enable and list

```bash
# Enable (queues scan)
curl -X PATCH -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"filevault_enabled": true}' \
  "https://api.example/api/organizations/5/filevault/"

# List files for one host
curl -H "Authorization: Bearer $TOKEN" \
  "https://api.example/api/organizations/5/filevault/files/?system_id=3&page_size=50"
```

## Celery tasks

| Task | Module | When it runs |
|------|--------|--------------|
| `filevault_scan_mft_task` | [`filevault_tasks.py`](../backend/processor/filevault_tasks.py) | On enable, manual scan POST, or operator re-scan |
| `filevault_extract_mft_resident_task` | same | Per discovered `$MFT`; also after MFT parse when FileVault enabled |
| `filevault_recover_4104_task` | same | Per system on enable/scan; after high-signal EVTX parse; `POST .../recover-4104/` |

Both use `acks_late=True` and retry transient S3 errors (see [Pilot Celery reliability](docker.md#pilot-celery-reliability)).

**Per-MFT limits** (env overrides in [`settings.py`](../backend/file_processor/settings.py)):

| Variable | Default | Behavior when exceeded |
|----------|---------|------------------------|
| `FILEVAULT_MAX_FILES_PER_MFT` | 10000 | Skip remaining streams; scan may end `partial` |
| `FILEVAULT_MAX_BYTES_PER_MFT` | 5 GiB | Same |
| `FILEVAULT_MAX_SCRIPTS_PER_4104_RUN` | 5000 | Skip remaining ScriptBlockIds |
| `FILEVAULT_MAX_BYTES_PER_4104_SCRIPT` | 5 MiB | Skip that script |

**Scan progress** (`scan_progress` on settings GET): `mfts_discovered`, `mfts_processed`, `files_extracted`, `files_uploaded`, `errors[]`. `scan_status`: `idle`, `scanning`, `completed`, `partial`, `failed`.

## Security

- Stored and downloaded names use `.dontrun` or neutralized extensions (no `.exe`, `.ps1`, etc.).
- Downloads are always `attachment`; the platform does not open, render, or execute vault bytes.
- Worker scratch directories are removed in `finally` blocks after extract/upload.
- Tenant isolation: org A cannot list or download org B files (`403`).

Analysts download at their own risk on a controlled workstation.

## Operations

### Prerequisites

- Object storage configured ([Pilot object storage ingest](docker.md#pilot-object-storage-ingest)).
- Celery worker running with `fe-mft` binary (production Docker image).
- Sufficient worker scratch (`INGEST_SCRATCH_ROOT`; prod ingest worker uses disk-backed `ingest_scratch`; parse worker tmpfs remains 2 GiB — size each for peak extract × concurrency).

### Enable for a pilot org

1. Set `storage_limit_bytes` on the organization (Django admin or API).
2. Analyst opens **FileVault** under the org nav → enable toggle (or PATCH API).
3. Wait for scan progress to reach `completed` or `partial`; check `errors` in settings response.
4. Confirm `storage_used_bytes` increases as files upload.

### Troubleshooting

| Symptom | Likely cause | What to check |
|---------|--------------|---------------|
| No files after enable | No `$MFT` under `raw/` or parse not complete | Upload collection; confirm MFT parse `COMPLETED` |
| Scan stuck `scanning` | Worker down or extract tasks failing | `docker compose logs celery-dev`; `scan_progress.errors` |
| `quota_rejected` / upload stops | Org at `storage_limit_bytes` | Settings storage card; raise limit or delete systems |
| Preview `file_exceeds_preview_max_bytes` | Object > 256 KiB | Expected; use download for full content |
| `fe-mft not found` | Worker image missing Rust binary | Rebuild backend/celery image |
| Duplicate files skipped | Same `hash_sha256` on system | Expected idempotency (REQ-FV-014) |

### Deletion and quota

Deleting a **system** or **organization** via API removes cloud objects under that prefix (including `filevault/` keys) before DB cascade — see [`_delete_cloud_storage_prefix`](../backend/processor/views.py). Local `MEDIA_ROOT` folders are removed in a background thread.

`FileVaultFile` rows cascade with their `System`; quota is incremented on upload but is **not** automatically decremented on delete in v1 — treat org delete as the full reset for pilot ops.

## Code map

| Layer | Path |
|-------|------|
| API views | [`backend/processor/views_filevault.py`](../backend/processor/views_filevault.py) |
| Celery tasks | [`backend/processor/filevault_tasks.py`](../backend/processor/filevault_tasks.py) |
| Storage helpers | [`backend/processor/storage_backends/filevault.py`](../backend/processor/storage_backends/filevault.py) |
| Model | `FileVaultFile`, `Organization.filevault_*` in [`models.py`](../backend/processor/models.py) |
| MFT hook (post-parse) | [`tasks.py`](../backend/processor/tasks.py) (`process_parser_task`) |
| Frontend table | [`components/FileVault.tsx`](../frontend/findevilanalyzer/components/FileVault.tsx) |
| Detail / preview UI | [`components/FileVaultFileDetailPanel.tsx`](../frontend/findevilanalyzer/components/FileVaultFileDetailPanel.tsx) |

## Related docs

- [Docker / pilot stack](docker.md) — Celery, scratch disk, object storage, tenant provisioning
- [Pilot storage spec](../spec/spec-infrastructure-pilot-storage-ingest.md) — quota and ingest
- [Celery reliability spec](../spec/spec-infrastructure-pilot-celery-reliability.md) — `acks_late`, retry command
