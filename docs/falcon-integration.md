# CrowdStrike Falcon integration

Find Evil can connect an organization to CrowdStrike Falcon to import host
inventory and acquire files from online endpoints with Real Time Response (RTR).
The integration is organization-scoped: credentials, sync timestamps,
capability snapshots, systems, and acquisition records are tied to one
`Organization`.

Use this runbook when configuring Falcon in the UI, calling the API directly, or
debugging host sync and file acquisition.

## What It Does

- Stores Falcon API client credentials for one organization.
- Verifies OAuth plus Hosts API read access before save.
- Probes and caches API capabilities because Falcon does not expose the API
  client's configured scope list.
- Syncs Falcon hosts into `System` rows and stores Falcon metadata in
  `system.system_metadata`.
- Acquires remote files via RTR into each system's local `acquisitions/` folder.
- Optionally uploads the acquired `.7z` archive to organization object storage
  when storage is configured. See [Oracle Object Storage setup](oci-object-storage-setup.md)
  for the current OCI-backed flow.

## Falcon API Permissions

Create a Falcon API client in the Falcon console and note the customer's Falcon
cloud region. Find Evil exposes a region dropdown (US-1, US-2, EU-1, US-GOV-1,
US-GOV-2, or Custom). Testing or saving credentials auto-detects the correct
cloud when Falcon redirects OAuth or returns `X-Cs-Region`.

Minimum scopes:

| Capability | Required Falcon access | Used for |
|------------|------------------------|----------|
| Host inventory sync | Hosts - Read | Query devices, fetch device details, read online state |
| File acquisition | Real Time Response - Read and Write | Start RTR session, run `get`, list/download RTR files, clean up session/files |
| Future alert ingestion | Alerts - Read | Capability probe only today |
| Future incident ingestion | Incidents - Read | Capability probe only today |

Hosts - Read is required for saving the integration. RTR scopes are not required
to save credentials, but acquisition will be unavailable or fail without RTR
read/write access.

## UI Workflow

1. Create or open an organization.
2. In the guided setup wizard or organization settings, open
   **CrowdStrike Falcon**.
3. Select the Falcon cloud region (or Custom with an https crowdstrike.com /
   crowdstrike.mil API URL). Use **Open API clients and keys** in the setup
   tip to open the Falcon console page for that cloud
   (`/api-clients-and-keys/clients`), then enter client ID and client secret.
4. Select **Test connection**. This runs OAuth and a minimal Hosts API query
   without persisting credentials. If Falcon redirects to another cloud, the UI
   switches to the detected region.
5. Select **Save integration**. Save repeats the live check, persists the
   detected region, encrypts the secret, queues host sync, and refreshes the
   capability snapshot.
6. Use **Verify** to re-check saved credentials later.
7. Use **Sync** to manually import or refresh hosts.

The settings panel shows inferred permission checks and available features. A
cached capability payload is returned by default; refreshing capabilities runs
live probes again.

## Backend API

All endpoints require `Authorization: Bearer <access>` and return JSON unless
noted. The `/api/cases/...` aliases still route to the same handlers for
compatibility, but new clients should use `/api/organizations/...`.

### Integration Status And Credentials

```http
GET /api/organizations/{organization_id}/integrations/crowdstrike/
```

Returns `{"configured": false}` when absent. When configured, returns status
fields such as `api_base_url`, `client_id_masked`, `connected_at`,
`last_sync_at`, and `last_error`. Raw secrets are never returned.

```http
POST /api/organizations/{organization_id}/integrations/crowdstrike/test/
Content-Type: application/json

{
  "api_region": "us-2",
  "client_id": "abc...",
  "client_secret": "secret..."
}
```

Tests credentials without persisting them. For an existing integration,
omitting `client_secret` reuses the saved encrypted secret. The response includes
`api_region`, `api_base_url`, and `region_switched` when auto-detect changes the
cloud. `api_base_url` alone is still accepted and mapped to a region.

```http
PUT /api/organizations/{organization_id}/integrations/crowdstrike/
Content-Type: application/json

{
  "api_region": "us-2",
  "client_id": "abc...",
  "client_secret": "secret..."
}
```

Saves credentials after a live OAuth and Hosts - Read check. On success it
returns `configured: true`, verification details, and `host_sync_queued: true`.
For updates, a blank or omitted `client_secret` keeps the saved secret.

```http
DELETE /api/organizations/{organization_id}/integrations/crowdstrike/
```

Deletes stored Falcon credentials for the organization.

### Verify, Sync, And Capabilities

```http
POST /api/organizations/{organization_id}/integrations/crowdstrike/verify/
```

Decrypts saved credentials, confirms OAuth and Hosts - Read, and refreshes the
capability snapshot.

```http
POST /api/organizations/{organization_id}/integrations/crowdstrike/sync/
```

Runs host sync synchronously in the API request. The response includes
`created`, `updated`, `total`, and `last_sync_at`.

```http
GET /api/organizations/{organization_id}/integrations/crowdstrike/capabilities/
GET /api/organizations/{organization_id}/integrations/crowdstrike/capabilities/?refresh=1
```

Returns OAuth status, masked client ID, host sync count, inferred permission
rows, capability rows, limitations, and probe timestamp. Without `refresh=1`,
the backend returns a cached snapshot when available.

## Host Sync Behavior

Host sync lives in `backend/processor/crowdstrike_sync.py` and is also queued by
Celery tasks in `backend/processor/tasks.py`.

During sync, the connector:

- Authenticates with Falcon OAuth.
- Pages through `devices/queries/devices/v1`.
- Fetches device details from `devices/entities/devices/v1`.
- Fetches current online state from `devices/entities/online-state/v1`.
- Upserts one `System` per Falcon device ID, falling back to hostname matching
  for existing systems.

Synced systems receive:

- `system_info_source = "edr_api"`.
- Hostname, OS, OS version/display name, IPs, and domain from Falcon.
- `system_metadata.edr_platform = "CrowdStrike"`.
- `system_metadata.edr_system_id` with the Falcon device ID.
- `system_metadata.edr_online_state` as `online`, `offline`, or `unknown`.
- `system_metadata.edr_sensor_status` with Falcon host-record status.

Analyst-facing connectivity labels and the 24h sync staleness rule are documented in
[`edr-connectivity.md`](edr-connectivity.md).

If the system has no uploaded evidence yet, `system.status` is set to
`Online`, `Offline`, or `Unknown` based on Falcon online state. Once evidence is
present, the processing status is not overwritten by idle connectivity sync.

New synced systems get on-disk folders under:

```text
MEDIA_ROOT/{organization.folder_path}/{system.folder_path}/
```

with `raw/` and `acquisitions/` subdirectories.

## Periodic Sync

`backend/file_processor/celery.py` schedules
`processor.tasks.sync_all_falcon_integrations` every 1800 seconds. That task
queues `sync_falcon_hosts_for_case` for every configured organization.

Run both a Celery worker and Celery beat process if you expect automatic Falcon
host refreshes. Docker Compose includes `celery` and `celery-beat` services for
the `prod` profile and `celery-dev` and `celery-beat-dev` for the `dev`
profile.

## RTR File Acquisition

**Preferred path:** Multi-artifact collections use the Host **Acquire** wizard and
`POST /api/systems/{id}/acquisition-jobs/` with a `profile_id` or `remote_paths`
list. That flow runs through the EDR collection translation layer (provider
capability matrix, `AcquisitionJob`, sidebar KPIs). See
[EDR collection](edr-collection.md).

The endpoints in this section remain for **single-file** Falcon RTR without an
`AcquisitionJob` (legacy dialog and direct API use).

Acquisition is system-scoped and requires:

- The system belongs to an organization with Falcon configured.
- `system.system_metadata.edr_system_id` is present from host sync.
- `system.system_metadata.edr_online_state` is empty or `online`.
- `system.folder_path` exists.
- The requested remote path is non-empty, shorter than 4096 characters, and does
  not contain `..`.

Start acquisition:

```http
POST /api/systems/{system_id}/acquire/
Content-Type: application/json

{
  "file_path": "C:\\Windows\\System32\\drivers\\etc\\hosts"
}
```

In production, the response is usually:

```json
{
  "task_id": "celery-task-id",
  "status": "queued",
  "message": "Acquisition started."
}
```

Poll status:

```http
GET /api/systems/{system_id}/acquire/{task_id}/
```

Status values include `queued`, `connecting`, `uploading`, `downloading`,
`extracting`, `cloud_upload`, `complete`, and `failed`.

List acquisition archives:

```http
GET /api/systems/{system_id}/acquisitions/
```

Each tracked acquisition includes the local filename, original remote path,
size, optional cloud object key, cloud upload status, and acquisition ID.

### Local Files

Falcon RTR wraps acquired files in a password-protected 7z archive. The backend
saves the archive locally and also extracts it under `acquisitions/`.

```text
MEDIA_ROOT/{organization.folder_path}/{system.folder_path}/acquisitions/
```

The Falcon archive password is:

```text
infected
```

Open archives with 7-Zip compatible tooling. macOS Archive Utility and ZIP-only
tools may report misleading errors because Falcon returns 7z archives, not ZIP
files.

### Cloud Upload

After a successful local acquisition, `persist_and_upload_acquisition` creates a
`SystemAcquisition` row. If organization storage is configured, the local `.7z`
archive is uploaded using the S3-compatible storage adapter.

Cloud object key:

```text
find-evil/{org.folder_path}/{system.folder_path}/acquisitions/falcon/{filename}.7z
```

Cloud upload failures are non-blocking. The acquisition remains locally saved,
and the task payload plus `SystemAcquisition.cloud_upload_error` record the
upload error.

## Troubleshooting

### Save Or Test Fails With Hosts API 403

OAuth succeeded but the API client cannot call the Hosts API. Enable Hosts -
Read for the Falcon API client and try **Test connection** again.

### Capabilities Show Unknown Or Denied Scopes

The capability panel is based on endpoint probes, not on the Falcon console
scope list. Use `?refresh=1` or the UI refresh action to re-run live probes
after changing scopes.

### Hosts Do Not Appear

Check:

- The integration exists for the same organization.
- `last_error` on the Falcon integration status.
- Celery worker logs for queued sync failures.
- Celery beat is running if relying on automatic sync.
- The API client has Hosts - Read and the API base URL matches the Falcon cloud.

### Acquire Button Fails Immediately

Common precondition failures:

- Host sync has not populated `edr_system_id`.
- Falcon online state is `offline` or `unknown`.
- The system has no `folder_path`.
- The remote path is blank, too long, or contains `..`.
- Falcon is not configured for the organization.

### Acquire Task Fails After Queueing

Check:

- The Celery worker has been restarted after code changes. A `NotRegistered`
  failure means the worker does not have `processor.tasks.acquire_falcon_file`
  loaded.
- The API client has Real Time Response - Read and Write.
- The endpoint is still online.
- The requested path exists on the endpoint.
- The archive validator did not receive JSON, text, or ZIP content instead of a
  Falcon 7z archive.

### Cloud Upload Warning

The file was acquired locally, but storage upload failed. Re-test organization
storage credentials and bucket permissions. For OCI, the bucket policy must
allow object writes, not just bucket read/list.
