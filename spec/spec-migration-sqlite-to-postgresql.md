---
title: Django ORM Database Migration — SQLite to PostgreSQL (Find Evil Core / file_processor)
version: 1.0
date_created: 2026-06-23
last_updated: 2026-06-23
owner: Platform / Backend + DevOps
tags: [infrastructure, process, architecture, data]
---

# Introduction

This specification defines the migration of the Find Evil Core / `file_processor` Django control-plane database from **SQLite** to **PostgreSQL** as the default `DATABASES["default"]` engine for development, CI verification, and production. The goal is to eliminate single-writer lock contention between the API (Daphne), multiple Celery workers, and Celery beat under concurrent parsing and acquisition workloads, and to provide a path to organization-scale deployments (~1k tenants, many systems, concurrent `ProcessedFile` updates).

Elasticsearch remains the evidence search store; this migration affects **Django ORM data only**.

## 1. Purpose & Scope

**Purpose:** Replace SQLite with PostgreSQL across all runtime environments (Docker Compose `dev` and `prod` profiles, optional native `start-dev.sh` path) while preserving a low-friction CI test strategy and documenting data migration, security, rollback, and implementation handoff for Backend and DevOps agents.

**In scope:**

- Django `DATABASES["default"]` configuration in [`backend/file_processor/settings.py`](../backend/file_processor/settings.py)
- Environment variables and [`.env.example`](../.env.example) contract (no secrets in repository)
- Docker Compose: new `postgres` service, healthchecks, persistent volume, service wiring in [`docker-compose.yml`](../docker-compose.yml) and optional host port in [`docker-compose.dev-host-ports.yml`](../docker-compose.dev-host-ports.yml)
- Connection pooling guidance (`CONN_MAX_AGE`, worker concurrency vs Postgres `max_connections`, PgBouncer at scale)
- Data migration runbooks: fresh install vs existing SQLite data
- Celery worker and beat shared DSN requirements
- Channels confirmation (Redis-only)
- Security, backup/restore expectations, cost notes, rollback plan
- Implementation handoff checklist and PM decision log

**Environments:**

| Environment | Profile / entrypoint | Target database |
|-------------|----------------------|-----------------|
| Local Docker dev | `COMPOSE_PROFILES=dev` + optional `docker-compose.dev-host-ports.yml` | PostgreSQL (compose `postgres` service) |
| Prod-style / public demo | `COMPOSE_PROFILES=prod` + nginx + cloudflared | PostgreSQL (compose `postgres` service or managed via `DATABASE_URL`) |
| Native macOS dev | [`start-dev.sh`](../start-dev.sh) | PostgreSQL reachable at `localhost` (typically compose `postgres` only) |
| CI / `verify.sh` | [`scripts/verify.sh`](../scripts/verify.sh) | In-memory SQLite when `DJANGO_USE_SQLITE_TESTS=1` |
| Django unit tests | `manage.py test` | In-memory SQLite when `DJANGO_USE_SQLITE_TESTS=1` |

**Audience:** Backend implementers (`ai-backend-django`), DevOps (`ai-devops`), QA (`ai-qa`), Security (`ai-security`), and human operators.

**Assumptions:**

- Primary branch is `master`; implementation follows SDD per [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md).
- Canonical Python dependencies live at repo-root [`requirements.txt`](../requirements.txt).
- Migrations run via [`backend/docker-entrypoint.sh`](../backend/docker-entrypoint.sh) on API containers only; workers set `SKIP_DB_MIGRATE=1`.
- Celery beat schedule is in-code ([`backend/file_processor/celery.py`](../backend/file_processor/celery.py)); no `django-celery-beat` database scheduler.

**Out of scope:**

- Elasticsearch index migration or reindexing
- Parser retry / idempotency improvements
- Read replicas (**FUT-001**: document as future scaling option)
- Application code in this specification phase

## 2. Definitions

| Term | Definition |
|------|------------|
| **DSN** | Database connection string (e.g. `postgres://user:pass@host:5432/dbname`). |
| **Control-plane DB** | Django ORM relational data: organizations, systems, users, `ProcessedFile` metadata, integrations config, Celery result tables (if enabled later). |
| **Evidence store** | Elasticsearch indices holding parsed artifact documents; unchanged by this spec. |
| **`ProcessedFile`** | Django model tracking per-file parse state; high write concurrency during offline collection parsing. |
| **`backend_sqlite`** | Deprecated Docker named volume (`backend_sqlite:/data`) currently shared by prod `backend`, `celery`, and `celery-beat` for `db.sqlite3`. |
| **`SQLITE_PATH`** | Environment variable pointing SQLite file path (e.g. `/data/db.sqlite3` in prod compose). Deprecated for runtime after migration. |
| **`SKIP_DB_MIGRATE`** | When `1`, [`docker-entrypoint.sh`](../backend/docker-entrypoint.sh) skips `manage.py migrate` (used by Celery services). |
| **`CONN_MAX_AGE`** | Django setting (seconds) for persistent DB connections per process; `0` closes after each request/task. |
| **PgBouncer** | Connection pooler placed between app processes and PostgreSQL to multiplex many clients onto fewer server connections. |
| **Hard cutover** | All runtime environments use PostgreSQL; no SQLite fallback in compose or native dev. |
| **WAL** | SQLite Write-Ahead Logging; enabled in [`backend/processor/apps.py`](../backend/processor/apps.py) as prior lock-contention mitigation. |

## 3. Requirements, Constraints & Guidelines

### PM sign-off decisions

| ID | Decision | Recommendation |
|----|----------|----------------|
| **DEC-001** | Dual-backend SQLite runtime fallback? | **No.** Hard cutover for dev compose, prod compose, and native dev. Reduces config drift and silent misconfiguration. |
| **DEC-002** | SQLite for tests only? | **Yes.** In-memory SQLite when `DJANGO_USE_SQLITE_TESTS=1`; keeps CI friction low without Postgres service in phase 1. |
| **DEC-003** | Prod database hosting | **Default:** PostgreSQL 15+ container on the same VM as the Find Evil Core stack (dev/prod parity). **Optional upgrade:** managed Postgres (RDS, OCI Autonomous, Cloud SQL, Neon, Supabase) via `DATABASE_URL`. |
| **DEC-004** | Data migration strictness | Dev/demo: volume reset acceptable. Prod: documented runbook required before cutover; no ad-hoc production migration. |
| **DEC-005** | Connection limits at ~1k-org scale | Default `max_connections=100` adequate for single-VM compose (1 API + modest Celery fleet). PgBouncer when horizontally scaling API replicas or worker count. |

### Functional requirements

- **REQ-001**: PostgreSQL **15+** MUST be the default database engine for `COMPOSE_PROFILES=dev` and `COMPOSE_PROFILES=prod`.
- **REQ-002**: All database-touching services (`backend`, `backend-dev`, `celery`, `celery-dev`, `celery-beat`, `celery-beat-dev`) MUST receive identical database environment variables (same host, port, database name, credentials).
- **REQ-003**: A `postgres` Compose service MUST define a healthcheck; app services MUST `depends_on` postgres with `condition: service_healthy` before starting.
- **REQ-004**: Schema migrations MUST run only on the API container entrypoint ([`docker-entrypoint.sh`](../backend/docker-entrypoint.sh)); Celery and beat services MUST keep `SKIP_DB_MIGRATE=1`.
- **REQ-005**: The prod `backend_sqlite` volume mount MUST be removed for application relational data; `SQLITE_PATH` MUST be removed from compose environment anchors.
- **REQ-006**: A PostgreSQL driver (`psycopg[binary]` v3 recommended for Django 5.1, or `psycopg2-binary`) MUST be added to [`requirements.txt`](../requirements.txt) during implementation.
- **REQ-007**: Settings MUST fail fast (`ImproperlyConfigured`) when neither `DATABASE_URL` nor `POSTGRES_HOST` is set and `DJANGO_USE_SQLITE_TESTS` is not enabled — no silent fallback to file SQLite in compose or native dev.
- **REQ-008**: Fresh installs on PostgreSQL MUST succeed via `python manage.py migrate` without SQLite-specific manual steps.

### Security requirements

- **SEC-001**: `POSTGRES_PASSWORD`, `DATABASE_URL`, and any database credentials MUST be supplied only via environment variables or secrets injection; MUST NOT be committed to the repository.
- **SEC-002**: In prod profile, PostgreSQL MUST NOT be exposed on public network interfaces; it MUST remain on the internal Docker network. Optional `127.0.0.1` host port mapping is permitted for local dev debugging only (via `docker-compose.dev-host-ports.yml`).
- **SEC-003**: A backup and restore runbook MUST be documented and tested before production cutover.
- **SEC-004**: Connections to managed PostgreSQL in production SHOULD use TLS (`sslmode=require` or provider equivalent).

### Constraints

- **CON-001**: Elasticsearch configuration and indices MUST remain unchanged.
- **CON-002**: Channels / WebSocket layer MUST remain Redis-only ([`CHANNEL_LAYERS`](../backend/file_processor/settings.py) uses `channels_redis`); no SQLite dependency exists today and none may be introduced.
- **CON-003**: Celery broker and result backend MUST remain Redis unless explicitly changed in a separate spec (`CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` default to Redis).
- **CON-004**: Spec engineer agents MUST NOT edit application code during this specification phase.

### Guidelines

- **GUD-001**: Prefer discrete `POSTGRES_*` environment variables in Compose for clarity; support optional `DATABASE_URL` override for managed database providers.
- **GUD-002**: Set `CONN_MAX_AGE=60` for the API (Daphne) process; use `CONN_MAX_AGE=0` for Celery prefork workers unless connection churn is measured as a problem.
- **GUD-003**: CI MAY continue using in-memory SQLite for Django tests in phase 1; adding a Postgres service to [`.github/workflows/sdd-validation.yml`](../.github/workflows/sdd-validation.yml) is optional phase 2.
- **GUD-004**: Use image `postgres:15-alpine` (or `postgres:16-alpine`) for dev/prod parity unless ARM constraints require a specific tag.
- **GUD-005**: Preserve the existing SQLite WAL hook in [`apps.py`](../backend/processor/apps.py) (no-op on PostgreSQL) or remove in a follow-up cleanup; not blocking for migration.

### Patterns

- **PAT-001**: Extend existing `x-backend-env`, `x-backend-env-dev`, and `x-backend-env-prod` YAML anchors in [`docker-compose.yml`](../docker-compose.yml) with `POSTGRES_*` variables rather than duplicating per service.
- **PAT-002**: Mirror the Redis/Elasticsearch host-port override pattern in [`docker-compose.dev-host-ports.yml`](../docker-compose.dev-host-ports.yml) for optional `POSTGRES_HOST_PORT`.

### Rollback plan

To roll back after a failed or problematic cutover: pin deployment to the prior git tag (pre-Postgres settings and compose); restore the `backend_sqlite` volume from a snapshot taken immediately before migration (if production data must be preserved on SQLite); redeploy previous container images. The `postgres_data` volume may remain on disk but unused until a forward migration is retried. **Warning:** any ORM data written only to PostgreSQL after cutover is lost if rolling back without a PostgreSQL backup (`pg_dump` or volume snapshot). Rollback is a last resort; prefer fixing forward with Postgres backups.

## 4. Interfaces & Data Contracts

### Current state (baseline)

```mermaid
flowchart LR
  subgraph prod [prod profile today]
    API[backend]
    W[celery]
    B[celery-beat]
    SQL[(backend_sqlite volume)]
    API --> SQL
    W --> SQL
    B --> SQL
  end
  subgraph dev [dev profile today]
    APIdev[backend-dev]
    Wdev[celery-dev]
    Bdev[celery-beat-dev]
    HostDB["bind mount ./backend/db.sqlite3"]
    APIdev --> HostDB
    Wdev --> HostDB
    Bdev --> HostDB
  end
```

| Component | Current behavior | Problem |
|-----------|------------------|---------|
| [`settings.py`](../backend/file_processor/settings.py) | `django.db.backends.sqlite3`; 30s busy timeout | Single writer; API + Celery contend |
| Prod compose | `backend_sqlite:/data`; `SQLITE_PATH=/data/db.sqlite3` | Multi-container writers on one file |
| Dev compose | No `SQLITE_PATH`; shared host `db.sqlite3` via bind mount | Same contention during large parses |
| [`apps.py`](../backend/processor/apps.py) | `PRAGMA journal_mode=WAL` on SQLite connect | Mitigation only, not a long-term fix |

Historical migrations contain SQLite-specific branches (`0035`, `0045`) and `sqlite_master` references (`0038`). New PostgreSQL installs apply the normal Django migration graph; no new migration is required solely for engine cutover.

### Target state

```mermaid
flowchart TB
  postgres[(postgres 15+)]
  API["backend / backend-dev"]
  W["celery / celery-dev"]
  B["celery-beat / celery-beat-dev"]
  Redis[(redis)]
  ES[(elasticsearch)]
  API -->|"migrate on start"| postgres
  W --> postgres
  B --> postgres
  API --> Redis
  W --> Redis
  B --> Redis
  API --> ES
  W --> ES
```

### Environment variables

| Variable | Required | Default (compose) | Consumed by | Notes |
|----------|----------|-------------------|-------------|-------|
| `POSTGRES_HOST` | Yes* | `postgres` | All backend services | *Not required if `DATABASE_URL` set |
| `POSTGRES_PORT` | No | `5432` | All backend services | |
| `POSTGRES_DB` | No | `findevil` | All backend services | Database name |
| `POSTGRES_USER` | No | `findevil` | All backend services | |
| `POSTGRES_PASSWORD` | Yes (prod) | dev default in compose anchor | All backend services | MUST be set in `.env` for prod |
| `DATABASE_URL` | No | — | All backend services | Optional override; `postgres://user:pass@host:5432/dbname` |
| `DJANGO_USE_SQLITE_TESTS` | No | unset | `verify.sh`, tests | When `1`, use in-memory SQLite |
| `CONN_MAX_AGE` | No | `60` (API), `0` (workers) | Per-service via env | Implementation may hardcode per role |
| `SQLITE_PATH` | Deprecated | — | — | Remove from compose after migration |
| `SKIP_DB_MIGRATE` | Workers only | `1` on celery* | Celery, beat | Unchanged |

### Settings resolution (implementation contract)

```text
1. If DJANGO_USE_SQLITE_TESTS=1:
     ENGINE = sqlite3, NAME = :memory:
2. Else if DATABASE_URL is set:
     Parse URL → DATABASES["default"] (postgresql backend)
3. Else if POSTGRES_HOST is set:
     ENGINE = postgresql, HOST/PORT/NAME/USER/PASSWORD from POSTGRES_*
4. Else:
     Raise ImproperlyConfigured (no silent SQLite)
```

Example discrete configuration (documentation only):

```python
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": os.environ["POSTGRES_HOST"],
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        "NAME": os.environ.get("POSTGRES_DB", "findevil"),
        "USER": os.environ.get("POSTGRES_USER", "findevil"),
        "PASSWORD": os.environ["POSTGRES_PASSWORD"],
        "CONN_MAX_AGE": int(os.environ.get("CONN_MAX_AGE", "60")),
        "OPTIONS": {
            # Managed DB: "sslmode": "require"
        },
    }
}
```

### Docker Compose contract

**New `postgres` service (required fields):**

| Field | Value |
|-------|-------|
| Image | `postgres:15-alpine` (or 16) |
| Environment | `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` |
| Volume | `postgres_data:/var/lib/postgresql/data` |
| Healthcheck | `pg_isready -U $POSTGRES_USER -d $POSTGRES_DB` |
| Networks | Default compose network (internal) |
| Profiles | None (always started with stack) |

**Service dependency updates:**

| Service | Add `depends_on: postgres: service_healthy` | Remove `backend_sqlite` mount |
|---------|---------------------------------------------|-------------------------------|
| `backend` | Yes | Yes |
| `backend-dev` | Yes | N/A (never had volume) |
| `celery` | Yes | Yes |
| `celery-dev` | Yes | N/A |
| `celery-beat` | Yes | Yes |
| `celery-beat-dev` | Yes | N/A |

**Volumes:**

| Volume | Action |
|--------|--------|
| `postgres_data` | **Add** — persistent PostgreSQL data |
| `backend_sqlite` | **Remove** from compose definition after migration; document manual cleanup of orphaned volumes |

**Optional dev host port** ([`docker-compose.dev-host-ports.yml`](../docker-compose.dev-host-ports.yml)):

```yaml
postgres:
  ports:
    - "127.0.0.1:${POSTGRES_HOST_PORT:-5432}:5432"
```

### Connection pooling and limits

**Connection estimate formula:**

```text
total_connections ≈ api_processes × api_conn_per_process
                  + sum(worker_concurrency × worker_replicas)
                  + beat_processes
                  + admin_margin (5–10)
```

**Example single-VM prod deployment:**

| Component | Count | Concurrency / CONN_MAX_AGE | Est. connections |
|-----------|-------|----------------------------|------------------|
| API (Daphne) | 1 | `CONN_MAX_AGE=60` | 1–10 |
| Celery worker | 2 replicas | concurrency=4 each | up to 8 |
| Celery beat | 1 | minimal | 1–2 |
| **Total** | | | **~10–20** |

Postgres default `max_connections=100` is sufficient for this baseline. At ~1k organizations with multiple systems and concurrent parsing, row-level locking replaces SQLite database-level locks; connection pressure grows with **horizontal scaling** (multiple API replicas or many Celery workers), not primarily with tenant count.

**When to add PgBouncer (FUT-001 related):**

- API replicas > 1 with high `CONN_MAX_AGE`
- Celery worker replicas × concurrency approaches 50+ connections
- Managed Postgres connection limits on free/small tiers

**Celery / beat implications:**

- All workers MUST use the same DSN as the API; task code uses Django ORM against `default`.
- Beat schedule is in-memory (`celery.py`); beat does not require a separate database scheduler tables.
- `django_celery_results` is installed but `CELERY_RESULT_BACKEND` defaults to Redis; no change required unless a future spec enables DB-backed results.

**Channels:**

- `CHANNEL_LAYERS` uses `channels_redis.core.RedisChannelLayer` with `REDIS_HOST` / `REDIS_PORT`.
- WebSocket consumers use `@database_sync_to_async` for ORM access; they use the same `DATABASES["default"]` as HTTP — PostgreSQL after migration.
- **No Channels configuration change** beyond shared DSN with the rest of Django.

### `.env.example` additions (implementation)

```bash
# --- PostgreSQL (required for dev/prod compose) ---
POSTGRES_HOST=postgres
POSTGRES_PORT=5432
POSTGRES_DB=findevil
POSTGRES_USER=findevil
POSTGRES_PASSWORD=change-me-in-production

# Optional: managed PostgreSQL (overrides POSTGRES_* when set)
# DATABASE_URL=postgres://user:pass@host.example.com:5432/findevil?sslmode=require

# Optional: host port when using docker-compose.dev-host-ports.yml
# POSTGRES_HOST_PORT=5432
```

## 5. Acceptance Criteria

- **AC-001**: Given `COMPOSE_PROFILES=dev` and a valid `.env` with `POSTGRES_PASSWORD`, When `docker compose up --build` is run, Then the `postgres` service becomes healthy, migrations apply on `backend-dev` start, the app loads organization and system pages, and Celery parses evidence without SQLite lock errors.
- **AC-002**: Given the implementation branch, When `./scripts/verify.sh` runs with `DJANGO_USE_SQLITE_TESTS=1`, Then all gates pass including Django unit tests without a Postgres service.
- **AC-003**: Given `COMPOSE_PROFILES=prod` with `backend`, N `celery` workers, and `celery-beat` sharing one Postgres instance, When a documented load test performs N concurrent `ProcessedFile` status updates, Then no database lock errors occur and updates commit successfully.
- **AC-004**: Given a fresh repository clone, When a developer follows the documented first-run steps (`cp .env.example .env`, set password, `compose up`, `createsuperuser`), Then a superuser can authenticate and access the API.
- **AC-005**: Given the migrated stack, When a client uses WebSocket progress channels during parsing, Then progress events are delivered (Redis / Channels unchanged).
- **AC-006**: Given prod profile, When `docker compose ps` is inspected, Then PostgreSQL is not published on `0.0.0.0` (internal network only unless dev host-ports overlay is explicitly used).
- **AC-007**: Given `POSTGRES_HOST` is unset and `DJANGO_USE_SQLITE_TESTS` is unset, When Django starts, Then it raises `ImproperlyConfigured` rather than silently using file SQLite.

## 6. Test Automation Strategy

- **Test levels**: Unit (Django `manage.py test`), integration (compose smoke), load (concurrent `ProcessedFile` updates), manual operator runbooks (backup/restore).
- **Frameworks**: Django test runner, `./scripts/verify.sh`, optional future `pytest-django` if adopted.
- **Phase 1 CI strategy**: Keep [`.github/workflows/sdd-validation.yml`](../.github/workflows/sdd-validation.yml) Redis-only; export `DJANGO_USE_SQLITE_TESTS=1` in [`scripts/verify.sh`](../scripts/verify.sh) during implementation.
- **Phase 2 (optional)**: Add `postgres:15-alpine` GitHub Actions service and run a subset of integration tests against PostgreSQL.
- **Compose smoke** (manual or scripted):

  ```bash
  COMPOSE_PROFILES=dev docker compose exec backend-dev python manage.py check --database default
  COMPOSE_PROFILES=dev docker compose exec backend-dev python manage.py showmigrations --plan | tail -5
  ```

- **Load test** (implementation phase): Management command or script that spawns N threads/tasks each updating distinct `ProcessedFile` rows; success = zero `OperationalError` / lock messages in worker logs.
- **Coverage requirements**: No new global threshold; existing Django suite MUST pass.
- **Performance testing**: Document baseline API latency during concurrent parsing before/after migration; formal SLA out of scope for v1.0.

## 7. Rationale & Context

SQLite is embedded and single-writer. The Find Evil Core stack runs **one API process and multiple Celery processes** (worker + beat) that concurrently update `ProcessedFile` and related control-plane rows during offline collection parsing (hundreds of parsers, many files). WAL mode ([`apps.py`](../backend/processor/apps.py)) and a 30-second busy timeout ([`settings.py`](../backend/file_processor/settings.py)) reduced but did not eliminate UI stalls and task failures under load.

[`docs/stack-analysis-arm-cloud.md`](../docs/stack-analysis-arm-cloud.md) recommends PostgreSQL before horizontal scaling of API or Celery replicas. Target scale (~1k organizations, multiple systems each, concurrent acquisition and parsing) requires a server-grade database with row-level locking and concurrent connections even on a single VM.

PostgreSQL 15+ in Docker provides **dev/prod parity** with minimal operational overhead for small deployments. Managed PostgreSQL remains an upgrade path for HA, automated backups, and compliance without changing application code (via `DATABASE_URL`).

**Cost note:** PostgreSQL is open source. Development may use the compose `postgres` service (free aside from disk) or hosted free tiers (Neon, Supabase). Production may use containerized Postgres on the same VM (disk cost only) or managed offerings (~$15–50/month entry tier) for backups and failover.

## 8. Dependencies & External Integrations

### External systems

- **EXT-001**: PostgreSQL 15+ — primary relational store for Django ORM.

### Third-party services

- **SVC-001**: Neon / Supabase (optional) — free-tier hosted Postgres for individual developer machines without full compose stack.
- **SVC-002**: AWS RDS / OCI Autonomous / GCP Cloud SQL / Azure Database (optional) — managed Postgres for production HA.

### Infrastructure dependencies

- **INF-001**: Docker Compose — `dev` and `prod` profiles per [`docker-compose.yml`](../docker-compose.yml).
- **INF-002**: Redis 7 — unchanged; Celery broker, Channels, optional result backend.
- **INF-003**: Elasticsearch 8.x — unchanged; evidence search.
- **INF-004**: nginx + cloudflared (prod) — unchanged; terminates HTTP(S) only.

### Data dependencies

- **DAT-001**: Existing `backend_sqlite` volume or `backend/db.sqlite3` file — source for one-time migration only; not a runtime dependency after cutover.

### Technology platform dependencies

- **PLT-001**: Django 5.1.x with `django.db.backends.postgresql` and `psycopg` (v3) or `psycopg2` driver.
- **PLT-002**: Python 3.12 — per existing [`backend/Dockerfile`](../backend/Dockerfile) and CI.

### Compliance dependencies

- **COM-001**: Forensic evidence integrity — backup/restore procedures for control-plane metadata MUST be documented; Elasticsearch evidence backups remain separate.

### Future dependencies (out of scope)

- **FUT-001**: Read replicas — for read-heavy reporting at scale; not required for initial migration.
- **FUT-002**: PgBouncer sidecar — when connection count exceeds provider limits or multi-replica deployment.

## 9. Examples & Edge Cases

### Fresh dev install (post-migration)

```bash
cp .env.example .env
# Edit POSTGRES_PASSWORD if desired
COMPOSE_PROFILES=dev docker compose -f docker-compose.yml -f docker-compose.dev-host-ports.yml up --build
docker compose exec backend-dev python manage.py createsuperuser
```

### Developer switching branches (existing SQLite data on disk)

```bash
git pull
cp .env.example .env   # if first time on Postgres branch
# Optional: remove stale SQLite file (no longer used by compose)
rm -f backend/db.sqlite3 backend/db.sqlite3-wal backend/db.sqlite3-shm
COMPOSE_PROFILES=dev docker compose down -v   # -v resets postgres_data for clean slate
COMPOSE_PROFILES=dev docker compose up --build
./scripts/verify.sh
```

### Native `start-dev.sh` path

`start-dev.sh` launches runserver, Celery, and Next.js in Terminal tabs without Docker for the app processes. After migration:

1. Start Postgres only: `docker compose up postgres -d` (or install local Postgres).
2. Set env vars: `export POSTGRES_HOST=127.0.0.1 POSTGRES_PASSWORD=...` (and other `POSTGRES_*`).
3. Run `python manage.py migrate` in `backend/` before starting tabs.
4. Optionally update `start-dev.sh` to export vars and ensure Postgres is running.

### Data migration: dev / demo (reset acceptable)

```bash
COMPOSE_PROFILES=prod docker compose down
docker volume rm <project>_backend_sqlite   # if orphaned; name may vary
COMPOSE_PROFILES=prod docker compose up -d
docker compose exec backend python manage.py migrate
docker compose exec backend python manage.py createsuperuser
```

### Data migration: small production (dumpdata / loaddata)

```bash
# On old SQLite deployment (pre-cutover):
python manage.py dumpdata --natural-foreign --natural-primary \
  -e contenttypes -e auth.Permission -o backup.json

# On new Postgres deployment (post-cutover, after migrate):
python manage.py loaddata backup.json
```

Validate record counts for organizations, systems, and `ProcessedFile` before DNS cutover.

### Data migration: larger production (pgloader)

Use [pgloader](https://pgloader.io/) for direct SQLite → PostgreSQL transfer when dump size or downtime constraints favor bulk load. Run against a staging Postgres instance first; verify Django migrations state with `showmigrations`; test application read/write before production cutover.

### Edge case: migration `0038` and SQLite-specific history

Migration `0038_rename_case_to_organization` references `sqlite_master`. It applied on existing SQLite deployments. Fresh PostgreSQL installs use the current migration graph from empty database; Django creates PostgreSQL-native schema. No retroactive change to `0038` is required for this spec.

### Edge case: concurrent migrate from multiple containers

Only the API entrypoint runs `migrate`. Workers with `SKIP_DB_MIGRATE=1` MUST NOT race migrations. If multiple API replicas are introduced later, use a migrate init container or leader-elected job — out of scope for single-API prod compose v1.0.

```bash
# Verify only one migrator
docker compose exec backend-dev env | grep SKIP_DB_MIGRATE
# celery-dev should show SKIP_DB_MIGRATE=1
```

## 10. Validation Criteria

Compliance with this specification is satisfied when:

1. All **REQ-*** and **SEC-*** items in §3 are implemented and verifiable.
2. All **AC-*** items in §5 pass on a clean dev compose stack and documented prod load test.
3. `./scripts/verify.sh` exits 0 with documented test DB strategy.
4. Security review (`ai-security`) confirms: no credentials in git, Postgres not publicly exposed in prod, backup runbook exists.
5. [`docs/docker.md`](../docs/docker.md) reflects PostgreSQL first-run and troubleshooting (implementation follow-up).
6. `.env.example` documents all new variables without real secrets.

## 11. Related Specifications / Further Reading

- [`spec/spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) — SDD gates and agent orchestration
- [`spec/README.md`](README.md) — Specification naming and workflow
- [`docs/docker.md`](../docs/docker.md) — Compose profiles, daily development (to be updated on implementation)
- [`docs/stack-analysis-arm-cloud.md`](../docs/stack-analysis-arm-cloud.md) — Database scaling note and ARM deployment context
- [`docs/ai-agents.md`](../docs/ai-agents.md) — Spec engineer → Backend → DevOps → QA routing
- [Django PostgreSQL notes](https://docs.djangoproject.com/en/5.1/ref/databases/#postgresql-notes)
- [Django `CONN_MAX_AGE`](https://docs.djangoproject.com/en/5.1/ref/settings/#conn-max-age)

---

## Appendix A — Implementation handoff checklist

**Agent order:** Backend (`ai-backend-django`) → DevOps (`ai-devops`) → Security (`ai-security`) → QA (`ai-qa`).

### Files to modify

| File | Changes |
|------|---------|
| [`backend/file_processor/settings.py`](../backend/file_processor/settings.py) | Postgres config; `DATABASE_URL` parsing; `DJANGO_USE_SQLITE_TESTS` gate; remove runtime SQLite default |
| [`docker-compose.yml`](../docker-compose.yml) | Add `postgres` service; update env anchors; `depends_on`; remove `backend_sqlite` mounts and volume |
| [`docker-compose.dev-host-ports.yml`](../docker-compose.dev-host-ports.yml) | Optional `POSTGRES_HOST_PORT` |
| [`.env.example`](../.env.example) | `POSTGRES_*`, `DATABASE_URL` documentation |
| [`docs/docker.md`](../docs/docker.md) | First-run, Postgres troubleshooting, backup pointer |
| [`start-dev.sh`](../start-dev.sh) | Export `POSTGRES_*` or start compose `postgres` |
| [`requirements.txt`](../requirements.txt) | Add `psycopg[binary]` (or `psycopg2-binary`) |
| [`scripts/verify.sh`](../scripts/verify.sh) | `export DJANGO_USE_SQLITE_TESTS=1` before Django tests |
| [`backend/processor/apps.py`](../backend/processor/apps.py) | Optional: keep WAL hook (no-op on Postgres) |
| [`.github/workflows/sdd-validation.yml`](../.github/workflows/sdd-validation.yml) | Optional phase 2: Postgres service |

### Order of operations (developers)

1. Pull implementation branch.
2. `cp .env.example .env` and set `POSTGRES_PASSWORD`.
3. `COMPOSE_PROFILES=dev docker compose down` (add `-v` for clean database reset).
4. `COMPOSE_PROFILES=dev docker compose up --build`.
5. Confirm migrations applied; run `createsuperuser` if fresh database.
6. Run `./scripts/verify.sh`.
7. Remove obsolete `backend/db.sqlite3` from workstation if desired (no longer used by compose).

### Operator order of operations (production cutover)

1. Announce maintenance window if data migration required.
2. `pg_dump` or snapshot `backend_sqlite` volume (SQLite) and `backend_media` volume.
3. Deploy Postgres-enabled compose stack to staging; run migration runbook (§9).
4. Run AC-003 load test on staging.
5. Cut over production; monitor Celery and API logs for database errors.
6. Retain SQLite snapshot until PostgreSQL backups are verified.

### Risks

| Risk | Mitigation |
|------|------------|
| Developer confusion after pull (missing Postgres) | Fail-fast settings; update `docs/docker.md`; clear `.env.example` |
| Prod data loss on dev-style `compose down -v` | Document prod backup; never use `-v` in prod without backup |
| Connection exhaustion when scaling workers | Monitor `pg_stat_activity`; add PgBouncer per §4 |
| Managed DB SSL misconfiguration | Document `OPTIONS: sslmode=require` for `DATABASE_URL` |
| Long-running tasks hold connections | `CONN_MAX_AGE=0` on Celery workers |
