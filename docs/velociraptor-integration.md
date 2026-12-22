# Velociraptor integration

Find Evil can connect an organization to a customer-operated Velociraptor server
to import agents, alerts, and raw files from collections that were already run
in Velociraptor. The connector is **read-only unless** the API client has
investigator rights **and** a person or an enabled rule starts a collection.
Find Evil Core never starts hunts and never sends free-form VQL.

Credentials, size caps, capability snapshots, and sync timestamps are scoped to
one `Organization`. Imported evidence stays with the case when the connection is
deleted.

Use this runbook when configuring Velociraptor on the server side, connecting
from Find Evil Core, or debugging API client setup.

## What It Does

- Stores an encrypted `api_client.yaml` (mutual TLS client certificate and key)
  for one organization.
- Verifies connectivity with allowlisted read-only VQL (`info`, `clients`,
  alerts `source`, `flows`) before save. Collection import also uses
  allowlisted `uploads` and the `VFSGetBuffer` RPC.
- Probes and caches whether agents, alerts, and existing collections can be
  read.
- Stores per-organization size caps for collection import (defaults
  4 GiB per file / 20 GiB per collection).
- Imports raw files from existing collections for one System at a time into
  the organization's evidence bucket (or local storage when the bucket is
  unverified or unsupported).
- Audits connect, replace, delete, limit changes, manual agent sync, alert
  import, and collection import (no secrets in audit rows).
- After Save, queues the first agent sync into organization Systems and the
  first alert import. Agent sync runs on a 15-minute Celery beat schedule and
  from the Agents table Sync button. Alert import runs on a 5-minute beat and
  from the Alerts table Import button (initial window default 30 days, then
  incremental with an overlap cursor). Matching uses Velociraptor `client_id` in
  `system_metadata["velociraptor"]` (hostname fallback only when that block has
  no `client_id` yet). Systems are never deleted by sync.

Collection import runs in two ways:

1. **Manual import** — Analyst clicks import for one System's finished collection
   in the Velociraptor collections UI (unchanged).
2. **Started from Find Evil Core** — When a profile collection started on
   Velociraptor reaches **FINISHED**, the **same** `AcquisitionJob` row runs the
   #424 import path automatically (size caps, idempotency, parse). See
   [Velociraptor live collection runbook](agents/velociraptor-live-collection-runbook.md)
   for the first lab proof on the test VM after Ryan Vital's yes.

## Velociraptor Server Setup

1. Set `API.bind_address` so the API port is reachable from the Find Evil Core backend
   (default bind is loopback only). Example: `0.0.0.0` with a firewall that
   allows only Find Evil Core, or a private interface for self-hosted LAN installs.
2. Restart Velociraptor after changing `API.bind_address`.
3. Create an API client (and restart again if the user is new).

   **Read-only import** (agents, alerts, existing collections):

   ```bash
   velociraptor --config server.config.yaml config api_client \
     --name findevil --role reader,api api_client.yaml
   ```

   **Start / cancel collections from Find Evil Core** needs `investigator,api` instead:

   ```bash
   velociraptor --config server.config.yaml config api_client \
     --name findevil --role investigator,api api_client.yaml
   ```

   The `investigator` role also grants `LABEL_CLIENT` and `PREPARE_RESULTS`,
   which Find Evil Core never uses. Prefer least privilege when you only need import.

4. Confirm `api_connection_string` in the generated file points at a host and
   port Find Evil Core can reach. First connect needs only that `api_client.yaml`
   (upload or paste). Find Evil Core reads the host and port from
   `api_connection_string` and dials that target. A missing port uses **8001**.
   An optional form address or port overrides the file when staff replace a
   connection. The dialed host still goes through the address policy below.
5. Set `INTEGRATION_CREDENTIALS_KEY` on the Find Evil Core API (Fernet key) before saving
   any integration. Production refuses to encrypt without it. Generate one with:

   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

### Docker / `host.docker.internal`

If Find Evil Core runs in Docker on the same machine as Velociraptor, do **not** use
`127.0.0.1` from inside the container (that is the container itself). Use
`host.docker.internal` (Docker Desktop / compose extra hosts) or the host's LAN
address, and ensure `VELOCIRAPTOR_BLOCK_PRIVATE_NETWORKS=false` for local
compose (see `.env.example` and `docker-compose.yml`).

### Connecting from hosted Find Evil Core over the internet

Hosted Find Evil Core reaches customer Velociraptor servers the same way it reaches
SentinelOne and Falcon: over the public internet with mutual TLS.

1. The Velociraptor **API port** (default 8001) must be reachable from the
   internet (or via a reverse proxy that terminates nothing — gRPC mutual TLS
   must reach Velociraptor).
2. Restrict the API port with a firewall to Find Evil Core's outbound addresses when
   hosted Find Evil Core has fixed egress IPs. The current outbound address list comes
   from deployment config (not hard-coded in this repo). If there are no fixed
   outbound addresses yet, say so in the deployment notes and rely on mutual
   TLS plus least-privilege `reader,api` roles.
3. Mutual TLS (the CA, client certificate, and private key inside
   `api_client.yaml`) is the authentication. There is no API key string and no
   option to skip certificate verification.
4. `VELOCIRAPTOR_BLOCK_PRIVATE_NETWORKS`:
   - **Hosted / production:** defaults to `true` when unset. Private ranges
     (RFC 1918, CGNAT, ULA) are refused so the test/save endpoints cannot be
     used to probe internal networks.
   - **Self-hosted / local compose:** set to `false` explicitly so LAN servers
     and `host.docker.internal` work.

## Permissions in Find Evil Core

| Action | Who |
|--------|-----|
| First connect (save) | Any organization member |
| Test / verify / read status / read limits / capabilities | Organization member |
| Re-check permissions (start_collections probe) | Organization member (1/min) |
| Replace YAML or host/port, delete connection, change size limits | Find Evil staff (`is_staff`) only |

There is no customer org-admin role in v1. One Velociraptor connection per
organization; a second save is refused until staff replace or delete.

## Backend API

All endpoints require `Authorization: Bearer <access>`. Raw YAML, keys, and
certificates are never returned.

```http
GET /api/organizations/{organization_id}/integrations/velociraptor/
```

Status when configured; `{"configured": false}` otherwise. Includes
`delete_confirmation_message` explaining that evidence is kept.

```http
POST /api/organizations/{organization_id}/integrations/velociraptor/test/
POST /api/organizations/{organization_id}/integrations/velociraptor/save/
PUT  /api/organizations/{organization_id}/integrations/velociraptor/replace/
POST /api/organizations/{organization_id}/integrations/velociraptor/verify/
DELETE /api/organizations/{organization_id}/integrations/velociraptor/
GET  /api/organizations/{organization_id}/integrations/velociraptor/capabilities/?refresh=1
POST /api/organizations/{organization_id}/integrations/velociraptor/permissions/recheck/
GET|PATCH /api/organizations/{organization_id}/integrations/velociraptor/limits/
GET  /api/organizations/{organization_id}/integrations/velociraptor/agents/
POST /api/organizations/{organization_id}/integrations/velociraptor/agents/sync/
GET  /api/organizations/{organization_id}/integrations/velociraptor/alerts/?system_id=
POST /api/organizations/{organization_id}/integrations/velociraptor/alerts/import/
GET  /api/organizations/{organization_id}/integrations/velociraptor/systems/{system_id}/collections/
POST /api/organizations/{organization_id}/integrations/velociraptor/systems/{system_id}/collections/{flow_id}/import/
```

Imported alerts remain listed after the connection is deleted (no foreign key to
the integration row).

Test and save accept a pasted `api_client_yaml` field or a multipart upload of
the YAML file. Host and port come from `api_connection_string` unless the
request also sends `server_address` or `api_port`. Test and save are rate
limited. Celery tasks that use the integration must carry only the integration
id, never the YAML.

`GET .../agents/` returns hostname, OS, last seen, recently seen (within 10
minutes), labels, linked System, and last sync. An empty server returns a plain
empty message. `POST .../agents/sync/` queues a background sync (audited as
manual sync).

`GET .../systems/{system_id}/collections/` lists finished collections with
uploads for that System only (never all clients at once). If a collection's
listed size is over the org cap, Import is disabled with a limit message.
`POST .../collections/{flow_id}/import/` queues a one-shot raw-file import into
the org evidence bucket (or local storage per the destination notice). Import
is never scheduled. Downloads of stored files use the bucket recorded at
upload time.

## Delete keeps evidence

Deleting the connection hard-deletes the integration row (config, credentials,
schedules, caps). It does **not** delete Systems, alerts, acquisition jobs,
files in the bucket or on local disk, or parse results. Those stay with the
case and remain viewable and downloadable.

## Troubleshooting

| Symptom | Check |
|---------|--------|
| Cannot reach server/port | Firewall, `API.bind_address`, `api_connection_string` host/port, Docker networking |
| Could not read a server address | `api_connection_string` in the YAML is missing or not `host:port` |
| Certificate rejected | CA in the YAML must match the server; do not skip verification |
| Permission denied (reads) | API client needs `--role reader,api`; restart after creating a new user |
| Read-only when starting collections | Upgrade path A: `velociraptor --config server.config.yaml acl grant <api-client-name> --role investigator,api` (replaces that user's roles — keep `api` in the list), restart Velociraptor, press **Re-check permissions** in Find Evil Core. The key file stays the same. Upgrade path B: generate a new key with `--role investigator,api` and use staff **Replace**. Note: `investigator` also grants `LABEL_CLIENT` and `PREPARE_RESULTS`, which Find Evil Core never uses. |
| Certificate expired | API client certs are valid about one year; create a new client and replace |
| Address refused | Hosted blocking of private ranges; or blocked classes (loopback, link-local, metadata) |
| Encryption / storage error | Set `INTEGRATION_CREDENTIALS_KEY` |

Missing write permission does **not** pause agent or alert sync.

## Related

- Parent issue and approved spec: GitHub `#425` (Spec v3); write gate ADR [0019](adr/0019-velociraptor-write-gate.md)
- Foundation (deps, address policy, query client, fake server): `#421`
- CrowdStrike reference pattern: [falcon-integration.md](falcon-integration.md)
- EDR connector checklist: [agents/edr-connectors.md](agents/edr-connectors.md)
