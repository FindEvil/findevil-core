# Unified organization cloud buckets (storage + intake)

Supersedes [0023-cloud-bucket-intake-separate-model.md](0023-cloud-bucket-intake-separate-model.md).

Organization Settings previously showed two bucket areas: **Cloud storage** (`OrganizationStorageBackend`, OneToOne, write destination) and **Cloud-bucket intake** (`OrganizationIntakeBucket`, many, read-only pull). That split confused admins and blocked multiple buckets per provider.

## Decision

- Introduce `OrganizationCloudBucket` (FK to Organization, many per org) with:
  - `allow_storage` — credentials must pass a write probe; objects land under `find-evil/…` like today.
  - `allow_intake` — Acquire import uses list/head/get only via `ReadOnlyS3Client`.
  - `is_active_storage` — at most one per org; when set and verified, new collections use this bucket instead of platform storage.
- Providers: AWS S3, OCI Object Storage, GCS (HMAC / S3 interop), Azure Blob (native `azure-storage-blob`). Endpoints are server-built; user `endpoint_url` is stripped.
- Data migration copies existing `OrganizationStorageBackend` rows (active storage) and `OrganizationIntakeBucket` rows (import) into `OrganizationCloudBucket`. `IntakePull` references `cloud_bucket`.
- Legacy `/storage/` and `/intake-buckets/` APIs remain as adapters; the settings UI uses `/cloud-buckets/`.

## Security

- Import-only buckets never call write APIs in code; storage buckets use full upload helpers.
- Credentials are `integration_crypto`-encrypted, write-only on the API, never logged.
- Tests mock boto3 clients; no live bucket access in CI.