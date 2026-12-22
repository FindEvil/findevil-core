# Cloud-bucket intake uses a separate read-only model

**Superseded by [0024-unified-organization-cloud-buckets.md](0024-unified-organization-cloud-buckets.md).**

Issue #481 needs org-scoped credentials to **pull** client collections (and disk images) from OCI Object Storage, AWS S3, or GCP Cloud Storage. We store those as `OrganizationIntakeBucket`, not by reusing `OrganizationStorageBackend`.

`OrganizationStorageBackend` is a OneToOne BYOB **write** home for Find Evil objects under `find-evil/…` (presign upload, acquisition dual-write). Intake is the opposite direction: the client uploads to **their** bucket; Find Evil only list/head/get. An org may need several intake buckets, and credentials must be documented and tested as read-only. Overloading BYOB would mix write probes, fixed key prefixes, and OneToOne cardinality with a multi-bucket read path.

**Decision:** `OrganizationIntakeBucket` (FK to Organization, many per org) holds provider, sanitized config (bucket, region, optional OCI namespace, optional object prefix), and `integration_crypto`-encrypted credentials. Endpoints are built server-side; user `endpoint_url` is stripped via `sanitize_user_storage_config`.

**Primary UX:** Acquire → Import from cloud bucket → browse → select object(s) → one System per object → download → triage archive extract **or** disk-image ingest (file listing + host hives when readable) → Confirm details → Parse. Optional API mode still supports `manifest.json` + `.zip` prefix pulls into a chosen System.

## Security note

- Credentials are write-only on the API, never logged, and land only under the dedicated `INTEGRATION_CREDENTIALS_KEY` path (#480).
- Intake code uses list / head / get only; no put, delete, copy, or multipart. Least-privilege policy examples live in `docs/cloud-bucket-intake.md`.
- Bucket contents are untrusted: per-object and per-pull size caps (settings) apply before download and while streaming; optional sibling `manifest.json` SHA-256 is checked when present; zip extraction reuses the existing offline/Parse archive safety path. Disk images also pass disk-image ingest size, quota, and scratch checks.
- Logs and task results carry only internal ids, counts, sizes, and hashes — never object keys, file names, host names, or bucket contents.
