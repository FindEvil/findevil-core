# Docker (Find Evil Core stack)

## One-command install

Release deploy without cloning this repository (Docker + Compose v2 on macOS or Linux):

```bash
curl -fsSL https://raw.githubusercontent.com/FindEvil/findevil-core/main/install.sh | sh
```

The script verifies Docker and Compose v2, fetches `docker-compose.core.yml` and `VERSION`, writes a `.env` with strong generated secrets when none exists (never overwrites an existing `.env`), pulls `v0.1.0` images, and starts the stack at **http://127.0.0.1/**.

Optional environment variables:

- `FINDEVIL_DIR` — install directory (default: `./findevil-core`, or `.` when `docker-compose.core.yml` is already present)
- `FINDEVIL_VERSION` — image tag (default: `v` + `VERSION`, e.g. `v0.1.0`)

## Install from source

From the repository folder:

```bash
./scripts/install.sh
```

That is the public install. It checks that Docker is installed and running, picks Intel/AMD or Apple Silicon (`TARGETARCH=arm64` on Apple Silicon), and warns if the computer has under 16 GB of memory. On Linux it checks `vm.max_map_count` and prints the exact command if Elasticsearch cannot start. It writes `.env` with a generated Postgres password, Django secret key, and `INTEGRATION_CREDENTIALS_KEY` (never the example placeholders), starts the app, waits until the API health check answers, prints http://127.0.0.1/setup and opens a browser.

The setup page creates the first admin account and organization. It is available only while no accounts exist. After that it returns 404 and cannot be opened again, including if every account is later deleted. Developers who already have a database can still use `createsuperuser` below.

On a computer with under 16 GB of memory, the script warns. Demo-only small mode lowers Elasticsearch to about 1 GB of heap and a 2 GB memory cap. It is not for a real investigation. The normal install, and the private pilot deploy, keep the 2 GB heap and 6 GB cap unless `ES_JAVA_OPTS` or `ELASTICSEARCH_MEM_LIMIT` is set.

```bash
./scripts/install.sh --small
```

The script prints `DEMO ONLY` when small mode is on. Running `./scripts/install.sh` again without `--small` turns it off.

While `FE_SMALL=1`, every page shows a demo banner. The API reports that on `GET /api/health` as `demo_mode`, read when the request arrives so a prebuilt image picks up the flag from the container environment. The banner's Exit demo mode button only shows the command to run. The browser does not restart containers.

Optional fake case, so search, timeline, and detections are not empty. It is synthetic: organization Contoso, host WS-01, domain contoso, users alice and bob. No real evidence.

```bash
./scripts/install.sh --demo
```

On a terminal, the script also asks before loading that case. `--no-demo` skips the question. After the app is already running:

```bash
docker compose --env-file .env --profile prod exec backend python manage.py load_demo_case
```

The first start compiles the app and can take a long time. Later starts reuse what Docker already built.

Only nginx is published, on **127.0.0.1** ports **80** and **443**. Postgres, Redis, and Elasticsearch stay on the Docker network.

The private pilot deploy is a different command and is unchanged. [`scripts/deploy-pilot.sh`](../scripts/deploy-pilot.sh) still runs `docker compose --env-file .env --profile prod up --build -d`.

## First run

From the repo root, run these as **separate** commands (do not paste the comment on the same line as `cp`):

```bash
cp .env.example .env
```

Optional: edit `POSTGRES_PASSWORD` in `.env` (compose uses `change-me-in-production` by default for local dev). If port **5432** is already in use on your Mac, add `POSTGRES_HOST_PORT=15432` to `.env` before starting.

```bash
COMPOSE_PROFILES=dev docker compose -f docker-compose.yml -f docker-compose.dev-host-ports.yml up --build
```

You can also skip creating `.env` for a quick local dev start — compose supplies dev defaults for `POSTGRES_*`. For **prod**, always use `cp .env.example .env` and set a strong `POSTGRES_PASSWORD` before `COMPOSE_PROFILES=prod docker compose --env-file .env up`.

PostgreSQL is required for all runtime profiles. The `postgres` service starts with the stack; `backend-dev` runs migrations on container start via `docker-entrypoint.sh`.

Create an admin user on a fresh database:

```bash
docker compose exec backend-dev python manage.py createsuperuser
```

### Pilot tenant provisioning

For each paying pilot client (~10 orgs), provision via Django admin (`/admin/`):

1. Create an **Organization** and set a stable `folder_path` (used for media paths and Elasticsearch `case_name`).
2. Create a **User** for the client (`is_staff` and `is_superuser` must remain **unchecked**).
3. Open **User profiles** and set `organization` on the user's profile (or create the profile row if missing).
4. Set `storage_limit_bytes` on the organization when using cloud ingest (see storage spec).
5. Optionally enable **FileVault** for the org when analysts need MFT resident stream recovery ([filevault.md](filevault.md)); this is opt-in and increases object storage usage.
6. Optionally add the user's email to Cloudflare Access allowlist ([cloudflare-access.md](cloudflare-access.md)).

Staff/superuser accounts retain access to all organizations for support. Tenant users only see their assigned organization in `/api/organizations/`.

The base [`docker-compose.yml`](../docker-compose.yml) does **not** publish Redis, Elasticsearch, or PostgreSQL on the host (they stay on the Docker network only). [`docker-compose.dev-host-ports.yml`](../docker-compose.dev-host-ports.yml) adds **127.0.0.1** mappings so tools and the browser can use **localhost:6379** / **localhost:9200** / **localhost:5432** during development.

**Shorter alternative** — set in `.env`:

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.dev-host-ports.yml
```

Then: `COMPOSE_PROFILES=dev docker compose up --build`

If you get `address already in use` on **6379** (often another Redis), **9200**, or **5432**, set **`REDIS_HOST_PORT`**, **`ELASTICSEARCH_HOST_PORT`**, and/or **`POSTGRES_HOST_PORT`** in `.env`—see `.env.example`.

### Stale SQLite cleanup

Compose no longer uses `backend/db.sqlite3`. After switching to this branch you may remove local SQLite files if desired:

```bash
rm -f backend/db.sqlite3 backend/db.sqlite3-wal backend/db.sqlite3-shm
```

For a clean PostgreSQL database: `COMPOSE_PROFILES=dev docker compose down -v` (removes `postgres_data` volume; **do not** use `-v` in production without a backup).

## Public demo (prod profile)

1. Copy `.env.example` to `.env` and set `POSTGRES_PASSWORD`, `DJANGO_SECRET_KEY`, `INTEGRATION_CREDENTIALS_KEY`, `PUBLIC_DEMO_HOSTS`, `CORS_ALLOWED_ORIGINS`, and `CSRF_TRUSTED_ORIGINS` to your real demo hostname (HTTPS).
2. Build for your CPU architecture (e.g. `export TARGETARCH=arm64` on Ampere).
3. Run:

```bash
COMPOSE_PROFILES=prod docker compose --env-file .env up --build -d
```

Only **nginx** publishes **80** and **443** on **127.0.0.1** (loopback) so **cloudflared** on the same VM can forward to `http://127.0.0.1:80` without opening HTTP(S) on the public NIC. Redis, Elasticsearch, and PostgreSQL have **no** host port mappings in prod. See [cloudflare-access.md](cloudflare-access.md) and [cloudflare-tunnel.md](cloudflare-tunnel.md).

Optional: point at managed PostgreSQL by setting `DATABASE_URL` in `.env` (overrides `POSTGRES_*`); use `sslmode=require` for TLS.

## Integration credentials encryption

Org-scoped secrets (CrowdStrike Falcon client secret, VirusTotal API key, BYOB storage credentials, and future EDR connectors such as SentinelOne) are Fernet-encrypted via `INTEGRATION_CREDENTIALS_KEY`.

**Production (`DEBUG=False`):** saving any of those secrets fails with a clear error naming `INTEGRATION_CREDENTIALS_KEY` unless the dedicated key is set. The Django `SECRET_KEY`-derived fallback is never used at runtime in production. The legacy env name `FALCON_CREDENTIALS_KEY` still counts as the dedicated key (with a deprecation warning); prefer `INTEGRATION_CREDENTIALS_KEY`.

**Local dev (`DEBUG=True`):** if the dedicated key is unset, secrets continue to use the `SECRET_KEY`-derived fallback (unchanged).

**Generate a key:**

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Put the value in `.env` as `INTEGRATION_CREDENTIALS_KEY=...`. `scripts/install.sh` writes a generated key for new installs next to `DJANGO_SECRET_KEY`.

Back up `INTEGRATION_CREDENTIALS_KEY` with the same care as `DJANGO_SECRET_KEY`. Losing it means existing ciphertext cannot be opened — operators must re-enter every saved integration secret (or restore the key from backup).

**Migrate existing installs** that already saved secrets under the old fallback: set `INTEGRATION_CREDENTIALS_KEY`, then re-encrypt:

```bash
docker compose --env-file .env exec backend python manage.py reencrypt_integration_secrets --dry-run
docker compose --env-file .env exec backend python manage.py reencrypt_integration_secrets
```

(Use `backend-dev` instead of `backend` on the `dev` profile.) The command reports counts only (no secrets, no organization names), skips rows already under the dedicated key, and leaves undecryptable rows untouched. Until migrated, an affected integration shows **re-encrypt needed or re-enter the token**.

## Pilot object storage ingest

Canonical forensic ZIPs are stored in **S3-compatible object storage** (platform bucket or customer BYOB). Celery workers download to ephemeral scratch (`INGEST_SCRATCH_ROOT`, default `/tmp/fe-ingest`), extract/parse, index to Elasticsearch, then delete scratch data.

### Platform bucket (prod)

Set in `.env` (see `.env.example`):

- `PLATFORM_STORAGE_PROVIDER` — `aws_s3` or `oracle_oss`
- `PLATFORM_STORAGE_BUCKET`
- `PLATFORM_STORAGE_REGION`
- `PLATFORM_STORAGE_ACCESS_KEY_ID` / `PLATFORM_STORAGE_SECRET_ACCESS_KEY`
- Optional `PLATFORM_STORAGE_ENDPOINT_URL` (MinIO, OCI)

IAM should allow read/write on the `find-evil/{org_folder_path}/` prefix.

### BYOB (customer bucket)

Configure per organization via the setup wizard or `PUT /api/organizations/{id}/storage/`. When verified, web uploads target the **customer** bucket instead of the platform bucket.

### Quota

Pilot tier default: **50 GiB** raw object bytes per organization (`storage_limit_bytes`). Elasticsearch index size is **not** counted. Upload APIs return **413** with `storage_quota_exceeded` when over limit. **FileVault** recovered files also count toward the same quota ([filevault.md](filevault.md)).

### Upload limits

| Size | Flow |
|------|------|
| ≤ 2 GiB | `POST /api/systems/{id}/upload/` (direct to Django → object storage) |
| > 2 GiB | Presigned PUT: `uploads/presign` → browser → S3 → `uploads/complete` |

nginx `client_max_body_size` is **2g**; presigned uploads bypass Django/nginx body limits.

### Scratch disk

Size ingest scratch for **peak single-collection extract × concurrency**, not `N × 50 GB`.

- Prod **`celery-ingest`** uses **disk-backed** scratch at `/tmp/fe-ingest`. Default `docker-compose.yml` uses the `ingest_scratch` named volume; production compose overlays bind a host path such as `${FE_DATA_ROOT}/ingest-scratch` when they replace the base volume list (same pattern as `memory-scratch`). Large archive downloads must not use tmpfs inside a 2 GiB `mem_limit` container — tmpfs pages share the memory cgroup and caused OOM SIGKILL plus Celery requeue loops on Acquire upload.
- Prod **`celery`** (parse queue) still mounts a **2 GiB tmpfs** at `/tmp/fe-ingest` for FileVault MFT resident extraction and other short-lived parser scratch. Size that tmpfs for peak MFT extract × parse concurrency.
- Ensure the host has enough **free disk** for `ingest_scratch` (default Docker volume on the VM root disk). To bind a dedicated filesystem, replace the named volume in `docker-compose.yml` with a host path, for example `${INGEST_SCRATCH_HOST_PATH}:/tmp/fe-ingest`.

### Cloud object cleanup on delete

`DELETE /api/systems/{id}/` and `DELETE /api/organizations/{id}/` (staff) remove S3-compatible objects under the org or system prefix **before** database rows are deleted. This includes raw uploads, acquisition artifacts, and FileVault `filevault/` keys. Cleanup is best-effort when storage is not configured; failures are logged and do not block the HTTP response.

## URLs (dev profile)

| Service   | URL |
|-----------|-----|
| Next.js   | http://localhost:3000 |
| Django API | http://localhost:8000 |
| Elasticsearch | http://127.0.0.1:9200 |
| Redis | 127.0.0.1:6379 |
| PostgreSQL | 127.0.0.1:5432 (with dev-host-ports overlay) |

## Daily development

- Edit code on disk; dev profile **bind-mounts** `backend/` and `frontend/findevilanalyzer/`.
- `node_modules` and `.next` use named Docker volumes so host caches do not fight container deps.
- After `docker compose up` once (with the same `-f` files or `COMPOSE_FILE`), you usually run without `--build` until dependencies change.
- Rebuild after **`requirements.txt`**, **`package.json`**, or **Dockerfile** changes:

  `docker compose build backend-dev` or `docker compose build frontend-dev` (use the same `-f` / `COMPOSE_FILE` as when you run `up`).

## Background Workers

Both dev and prod profiles run a Django API container, a Celery worker, and a
Celery beat scheduler:

| Profile | API service | Parse worker | Extra workers | Beat service |
|---------|-------------|--------------|---------------|--------------|
| `dev` | `backend-dev` | `celery-dev` (`-Q celery`) | `celery-ingest-dev`, `celery-detections-dev`, `celery-ai-triage-dev` | `celery-beat-dev` |
| `prod` | `backend` | `celery` (`-Q celery`) | `celery-ingest`, `celery-detections`, `celery-ai-triage` | `celery-beat` |

The parse worker executes parser tasks and Falcon RTR acquisition tasks such as
`processor.tasks.acquire_falcon_file`. Offline collection unzip and object-storage
download run on `-Q ingest` (`celery-ingest` / `celery-ingest-dev`, default
concurrency 1) so EVTX parse backlog cannot stall the Acquire wizard.
Detection autoruns and Investigation AI triage each have their own queue so
long MFT jobs cannot leave AI triage stuck on "Waiting for worker". Restart
workers after adding or renaming tasks; otherwise polling an acquisition can
return a `NotRegistered` style failure because the worker has stale code loaded.

Celery beat schedules `processor.tasks.sync_all_falcon_integrations` every 1800
seconds. Keep beat running when you expect CrowdStrike Falcon host inventory and
online-state to refresh automatically. Manual sync from the UI/API still works
without beat, but queued background syncs and acquisitions require the worker.

See [CrowdStrike Falcon integration](falcon-integration.md) for the acquisition
API, capability checks, and Falcon-specific failure modes.

Useful checks:

```bash
docker compose ps
docker compose logs celery-dev
docker compose logs celery-beat-dev
docker compose exec backend-dev python manage.py check --database default
```

Use `celery` / `celery-beat` instead of the `-dev` service names for the prod
profile.

## Pilot Celery reliability

Prod and dev stacks use Celery settings tuned for single-VM pilot deployments:

| Setting | Value | Purpose |
|---------|-------|---------|
| `CELERY_TASK_ACKS_LATE` | `True` | Re-deliver in-flight tasks after worker crash |
| `CELERY_TASK_REJECT_ON_WORKER_LOST` | `True` | Return unacked messages to the broker |
| `CELERY_WORKER_PREFETCH_MULTIPLIER` | `1` | One long parser task per worker slot |
| `visibility_timeout` | 3600 s | Must exceed task hard time limit (1800 s) |
| Parse worker concurrency | `2` (override via `CELERY_WORKER_CONCURRENCY`) | Limits OOM risk on small VMs |
| Ingest worker concurrency | `1` (override via `INGEST_WORKER_CONCURRENCY`) | One unzip at a time; does not share parse slots |
| Redis AOF | `--appendonly yes` + `redis_data` volume | Broker messages survive Redis restart |
| Beat reconcile | every **60 s** | Re-queues quiet `PENDING`/`PARSING` parses (heartbeat), poisons exhausted retries, updates `System.status` |

All Compose services use `restart: unless-stopped`. **`celery-beat` must be running** in prod so stranded parses are reclaimed on schedule. Progress and system-detail HTTP GETs roll up parse status in Postgres only (no reclaim enqueue); see [parse-pipeline.md](parse-pipeline.md#parse-reclaim-heartbeat-and-celery-reliability).

### Kill-worker smoke test

While a parse is in progress on prod:

```bash
docker compose ps celery
docker compose kill celery
```

After the worker restarts (`unless-stopped`), the task should redeliver via late ack, or beat should **re-queue** the parse once the heartbeat is quiet (~2 minutes), or mark `FAILED` only after the stranded reclaim budget is exhausted.

### Redis restart smoke test

With AOF enabled, queued tasks should survive a Redis container restart:

```bash
docker compose restart redis
docker compose ps redis   # wait for healthy
docker compose logs celery --tail 50
```

### Operator retry command

Re-queue failed parse tasks for a system (management command only — requires shell access to the backend container):

```bash
# Prod
docker compose exec backend python manage.py retry_failed_parses --system-id 42 --dry-run
docker compose exec backend python manage.py retry_failed_parses --system-id 42

# Dev
docker compose exec backend-dev python manage.py retry_failed_parses --system-id 42
```

Options: `--no-include-stale-parsing` to skip stale reconcile; `--include-completed` to force re-parse of completed rows.

For parse state machine, acquisition KPIs, and stuck-parser diagnosis, see [parse-pipeline.md](parse-pipeline.md).

### Next.js `vendor-chunks` / stale `.next` cache

If the UI shows `Cannot find module './vendor-chunks/@opentelemetry.js'`, the
host `.next` folder is out of sync with container `node_modules`. Dev compose
keeps `.next` in the `frontend_next_cache` volume; recreate the frontend
container (or run `docker compose down` then `up` again). For native `npm run
dev` outside Docker, delete `frontend/findevilanalyzer/.next` and restart.

## PostgreSQL troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Compose fails at startup with `POSTGRES_PASSWORD must be set` | Missing `.env` | `cp .env.example .env` and set `POSTGRES_PASSWORD` |
| `connection refused` from backend/celery | Postgres not healthy yet | `docker compose ps`; wait for `postgres` healthy; check `docker compose logs postgres` |
| `password authentication failed` | `.env` password mismatch | Ensure `POSTGRES_PASSWORD` matches what the `postgres_data` volume was initialized with, or reset with `compose down -v` (dev only) |
| Port 5432 already in use | Local Postgres or other service | Set `POSTGRES_HOST_PORT` in `.env` and use dev-host-ports overlay |
| Django `ImproperlyConfigured` (no DB config) | Native dev without env | Set `POSTGRES_HOST` / `POSTGRES_PASSWORD` or use `start-dev.sh` |

Migrations run only on API containers (`backend` / `backend-dev`). Celery services set `SKIP_DB_MIGRATE=1`.

## Backup and restore

**Development:** `docker compose down -v` resets the `postgres_data` volume. Acceptable for local/demo resets.

**Production:** back up before cutover or schema changes:

```bash
# Logical backup (recommended)
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > findevil-backup.sql

# Restore to a fresh volume (after migrate on empty DB)
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < findevil-backup.sql
```

For migrating existing SQLite control-plane data to PostgreSQL, see [spec/spec-migration-sqlite-to-postgresql.md](../spec/spec-migration-sqlite-to-postgresql.md) §9 (`dumpdata`/`loaddata` or pgloader). Elasticsearch evidence backups remain separate.

Orphaned `backend_sqlite` volumes from pre-Postgres deployments may be removed manually: `docker volume rm <project>_backend_sqlite` (name may vary).

## Prod-style smoke test

```bash
COMPOSE_PROFILES=prod docker compose --env-file .env up --build
```

App code comes from built images (no bind mounts). The UI is at `https://<your-host>` (nginx); ensure `.env` sets demo hostnames, `POSTGRES_PASSWORD`, and a strong `DJANGO_SECRET_KEY`.

## CI / releases

CI builds and pushes images from the repo; production pulls tagged images and injects secrets via the environment—never bake secrets into images. Unit tests use in-memory SQLite via `DJANGO_USE_SQLITE_TESTS=1` in [`scripts/verify.sh`](../scripts/verify.sh).

## Create admin user

```bash
docker compose exec backend-dev python manage.py createsuperuser
```

(Use `backend` instead of `backend-dev` when running the `prod` profile.)

## Native macOS dev (`start-dev.sh`)

[`start-dev.sh`](../start-dev.sh) runs Django, Celery, and Next.js in Terminal tabs without Docker for app processes. It starts the compose `postgres` service and exports `POSTGRES_*` for `127.0.0.1`. Merge `docker-compose.dev-host-ports.yml` (or set `COMPOSE_FILE`) so Postgres is reachable on localhost.
