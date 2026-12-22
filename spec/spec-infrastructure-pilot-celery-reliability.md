---
title: Pilot Infrastructure — Celery Parsing Reliability & Compose Hardening
version: 1.3
date_created: 2026-06-24
last_updated: 2026-09-17
owner: Platform / DevOps + Backend (Celery)
tags: [infrastructure, process, architecture, celery, pilot]
---

# Introduction

This specification defines reliability and efficiency improvements for the Find Evil Core / `file_processor` **pilot deployment**: a single virtual machine (VM) running Docker Compose with Django (Daphne), Celery worker and beat, Redis, PostgreSQL, Elasticsearch, and Next.js. The goal is to reduce **lost**, **stuck**, and **silently failed** forensic parsing jobs during pilot demos and the first ~10 customers, without migrating to a multi-host orchestrator or managed cloud services.

The design uses three layers: **container restart policy**, **Celery broker/worker durability settings**, and **application-level reconciliation** (`ProcessedFile` as the source of truth).

**Pilot program context (PM sign-off 2026-06-24):** Target ~**10 clients** at **$200/month** with **50 GB raw forensic data** per client (quota applies to **object storage bytes only**, not Elasticsearch index size). Canonical evidence storage moves to **object storage** (customer-owned bucket or platform-operated bucket); see [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md). Tenant isolation is specified separately in [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md). Celery workers MAY use **ephemeral VM scratch disk** during extract/parse; long-term `MEDIA_ROOT` volume storage is deprecated for pilot ingest.

## 1. Purpose & Scope

**Purpose:** Make offline evidence extraction and parser dispatch (`extract_files_task`, `scan_and_parse_system_task`, `process_parser_task`, and related acquisition tasks) recover from worker crashes, transient infrastructure errors, and VM resource pressure on a single free-tier or small pilot VM.

**In scope:**

- Docker Compose service policies in [`docker-compose.yml`](../docker-compose.yml) (`restart`, Redis persistence, Celery worker concurrency, optional log driver limits)
- Celery configuration in [`backend/file_processor/settings.py`](../backend/file_processor/settings.py)
- Celery beat schedule additions in [`backend/file_processor/celery.py`](../backend/file_processor/celery.py)
- Task behavior changes in [`backend/processor/tasks.py`](../backend/processor/tasks.py) (`process_parser_task` idempotency and selective retries)
- Reuse and extension of [`reconcile_stale_parsing_files_for_system`](../backend/processor/acquisition_parse_summary.py) and system terminal-state logic
- New Django management command `retry_failed_parses` under `backend/processor/management/commands/`
- Invocation of stale reconciliation from parsing progress API paths (e.g. [`parsing_progress`](../backend/processor/views.py), system status endpoints used by the offline wizard)
- Documentation updates in [`docs/docker.md`](../docs/docker.md) (operator runbook: retry command, Flower optional, failure modes)
- Automated tests in `backend/processor/test_*` for reconciliation, retry command, and task idempotency

**Environments:**

| Environment | Profile | Applies |
|-------------|---------|---------|
| Pilot / public demo | `COMPOSE_PROFILES=prod` | **Primary target** |
| Local Docker dev | `COMPOSE_PROFILES=dev` | Same Celery settings; dev may keep higher concurrency behind an env override |
| CI / `verify.sh` | No Compose stack | Unit tests only; no Redis AOF or Compose changes required in CI job |
| Future multi-host | ECS / K8s | Out of scope; this spec MUST NOT block later `acks_late` + idempotent tasks |

**Audience:** DevOps (`ai-devops`), Celery workflow (`ai-celery-workflow`), Backend (`ai-backend-django`), QA (`ai-qa`), Security (`ai-security`).

**Assumptions:**

- PostgreSQL is the control-plane database (per [`spec-migration-sqlite-to-postgresql.md`](spec-migration-sqlite-to-postgresql.md)).
- Celery broker and result backend remain Redis unless changed in a separate spec.
- Evidence **canonical** storage is object storage per [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md); Celery tasks MAY download to ephemeral scratch paths on the worker. Legacy `MEDIA_ROOT` / `backend_media` MAY remain during transition but MUST NOT be the long-term store for pilot uploads.
- Parse, ingest, detection, and AI-triage each have their own Celery worker container; beat runs as a separate container.
- Existing stale job logic for acquisition jobs ([`reconcile_stale_acquisition_job`](../backend/processor/acquisition_job_service.py)) remains unchanged except where referenced for consistency.

**Out of scope:**

- Managed Redis, managed PostgreSQL, Elasticsearch cluster scaling
- Kubernetes, ECS, autoscaling worker fleets
- Full parser idempotency in Elasticsearch (index deduplication / alias rollover) — only task-level skip-if-completed and manual retry semantics are in scope
- Flower deployment as a hard requirement (optional guideline only)
- Replacing Redis result backend with `django_celery_results` database backend
- Object storage ingest, presigned uploads, storage quotas, and tenant isolation (separate specs)

## 2. Definitions

| Term | Definition |
|------|------------|
| **Pilot VM** | Single host running `COMPOSE_PROFILES=prod docker compose up` for demos and first customers. |
| **Parsing job** | A Celery execution of `process_parser_task` tied to one `ProcessedFile` row. |
| **Pipeline job** | Upstream tasks: `extract_files_task`, `extract_and_enrich_system_task`, `scan_and_parse_system_task`, `finalize_offline_evidence_task`. |
| **`ProcessedFile`** | Django model (`status`: `PENDING`, `PARSING`, `COMPLETED`, `FAILED`) tracking per-artifact parse state in PostgreSQL. |
| **Stale `PARSING`** | A `ProcessedFile` row in `PARSING` longer than `CELERY_TASK_SOFT_TIME_LIMIT` without reaching a terminal status. |
| **`acks_late`** | Celery setting `task_acks_late=True`: broker acknowledges message removal only after task success, enabling redelivery on worker loss. |
| **Visibility timeout** | Redis broker setting: seconds before an unacknowledged message becomes visible again for another worker. |
| **Terminal parse status** | `COMPLETED` or `FAILED` for a `ProcessedFile` row. |
| **Transient error** | Failure likely to succeed on retry (e.g. connection reset, broker timeout, Elasticsearch `ConnectionError`); excludes validation and corrupt-artifact errors. |
| **Reconcile** | Application logic that updates DB rows to reflect reality when Celery state and `ProcessedFile` diverge. |
| **Idempotent task** | A task that safely no-ops or produces the same outcome when executed more than once for the same `ProcessedFile`. |

## 3. Requirements, Constraints & Guidelines

### PM sign-off decisions

| ID | Decision | Recommendation |
|----|----------|----------------|
| **DEC-001** | Enable `task_acks_late` for pilot? | **Yes.** Required to survive worker OOM/kill without losing in-flight messages. |
| **DEC-002** | Auto-retry all parser failures? | **No.** Retry only transient exceptions; permanent failures stay `FAILED`. |
| **DEC-003** | Prod parse Celery concurrency | **Default 2** on the `-Q celery` worker; override via `CELERY_WORKER_CONCURRENCY` env var. |
| **DEC-006** | Dedicated ingest worker | **Yes.** Offline unzip / object-storage download MUST NOT share parse slots. Default `INGEST_WORKER_CONCURRENCY=1` (matches the global `offline_unzip_lock`). |
| **DEC-004** | Flower in pilot compose? | **Optional** (`profiles: ["ops"]` or documented manual run); not required for acceptance. |
| **DEC-005** | Re-parse `COMPLETED` on manual retry? | **No** by default; `retry_failed_parses` targets `FAILED` and stale `PARSING` only unless `--include-completed` flag is explicitly passed. |

### Infrastructure requirements (Docker Compose)

- **REQ-001**: The following Compose services MUST define `restart: unless-stopped`: `postgres`, `redis`, `elasticsearch`, `backend`, `celery`, `celery-beat`, `frontend`, `nginx`.
- **REQ-002**: The `redis` service MUST enable append-only file (AOF) persistence and mount a named volume (e.g. `redis_data:/data`) so broker messages survive Redis container restarts.
- **REQ-003**: The prod `celery` service command MUST set worker concurrency to `${CELERY_WORKER_CONCURRENCY:-2}` unless a documented env override is set for larger VMs. That service MUST consume **only** `-Q celery` (parse / Falcon acquire / beat tasks that are not ingest).
- **REQ-003a**: Compose MUST run a dedicated ingest worker (`celery-ingest` / `celery-ingest-dev`) with `-Q ingest` and concurrency `${INGEST_WORKER_CONCURRENCY:-1}`. Prod **`celery-ingest`** MUST mount **disk-backed** scratch at `/tmp/fe-ingest` (named volume `ingest_scratch` or operator-provided host path). Prod **`celery`** MAY keep a smaller tmpfs at `/tmp/fe-ingest` for parser/FileVault scratch; ingest downloads and collection unzip MUST NOT run on that tmpfs when a dedicated ingest worker is deployed.
- **REQ-004**: Compose SHOULD configure Docker log rotation for long-running services (e.g. `logging.options.max-size: 10m`, `max-file: 3`) on `celery`, `backend`, and `elasticsearch` to prevent disk exhaustion on the pilot VM.
- **REQ-005**: Celery and `celery-beat` containers SHOULD define a healthcheck that verifies the process is running (e.g. `celery -A file_processor inspect ping` with timeout); unhealthy containers restart per **REQ-001**.

### Celery broker and worker requirements

- **REQ-006**: `CELERY_TASK_ACKS_LATE` MUST be `True` in Django settings.
- **REQ-007**: `CELERY_TASK_REJECT_ON_WORKER_LOST` MUST be `True`.
- **REQ-008**: `CELERY_WORKER_PREFETCH_MULTIPLIER` MUST be `1` (long-running parser tasks).
- **REQ-009**: `CELERY_BROKER_TRANSPORT_OPTIONS` MUST include `visibility_timeout` ≥ **3600** seconds (greater than `CELERY_TASK_TIME_LIMIT` of 1800 seconds).
- **REQ-010**: `CELERY_TASK_TRACK_STARTED` MUST remain `True` (already set).
- **REQ-011**: Existing global limits MUST remain unless measured otherwise: `CELERY_TASK_SOFT_TIME_LIMIT = 1500` (25 min), `CELERY_TASK_TIME_LIMIT = 1800` (30 min).

### Task behavior requirements

- **REQ-012**: `process_parser_task` MUST check `ProcessedFile.status` at task start; if `COMPLETED`, the task MUST return without re-parsing (idempotent no-op).
- **REQ-013**: `process_parser_task` MUST use `autoretry_for` for a defined tuple of transient exceptions (minimum: `ConnectionError`, `TimeoutError`, and Elasticsearch transport connection errors exposed by the client library in use).
- **REQ-014**: `process_parser_task` retries MUST use `max_retries=3`, `retry_backoff=True`, and `retry_backoff_max=300` (seconds).
- **REQ-015**: On non-retryable exception, `ProcessedFile` MUST be set to `FAILED` with `error_message` populated (existing behavior preserved).
- **REQ-016**: `registry_supplemental_task` existing retry behavior (`max_retries=120`, `default_retry_delay=15`) MUST NOT be regressed.
- **REQ-016a**: `ingest_from_cloud_task`, `extract_and_enrich_system_task`, and `extract_files_task` MUST publish to the `ingest` queue (`queue="ingest"` and `CELERY_TASK_ROUTES`). Parser dispatch from those tasks (`process_parser_task`) MUST remain on `celery`.

### Reconciliation requirements

- **REQ-017**: Celery beat task `reconcile_stale_parsing_all_systems` MUST run every **60** seconds and call `reconcile_parsing_state_for_system(system_id, reclaim=True)` for each `System` with incomplete parses or in a processing status (reclaim quiet rows, poison exhausted retries, then terminal state).
- **REQ-018**: The beat task MUST invoke `reconcile_system_parsing_terminal_state(system_id)` that sets `System.status` to `Ready for Analysis` when no `ProcessedFile` rows remain in **`PARSING` or `PENDING`** (`INCOMPLETE_PARSE_STATUSES`) and at least one row exists in a terminal state (`COMPLETED` or `FAILED`); if all terminal rows are `FAILED`, `System.status` SHOULD be `Parsing Failed`. Queued `PENDING` parsers MUST block readiness until dispatched and completed or failed.
- **REQ-019**: HTTP endpoints that return parsing progress or system parse status (including [`parsing_progress`](../backend/processor/views.py) and offline wizard system detail) MUST call `reconcile_parsing_state_for_read` so Postgres status is fresh without enqueueing reclaim (see [`docs/adr/0002-parse-reclaim.md`](../docs/adr/0002-parse-reclaim.md)).
- **REQ-020**: Stale `PARSING` rows MUST use the existing message constant `STALE_PARSING_MESSAGE` from [`acquisition_parse_summary.py`](../backend/processor/acquisition_parse_summary.py).

### Operator tooling requirements

- **REQ-021**: A management command `retry_failed_parses` MUST exist with arguments:
  - `--system-id` (required): integer `System.id`
  - `--dry-run` (optional): list rows that would be re-queued without dispatching
  - `--include-stale-parsing` (optional, default **true**): re-queue stale `PARSING` rows after marking them `FAILED` or reset to `PARSING` and dispatch
  - `--include-completed` (optional, default **false**): allow re-queue of `COMPLETED` rows
- **REQ-022**: For each targeted `ProcessedFile`, the command MUST enqueue `process_parser_task` with the same arguments used in [`_dispatch_parser_task`](../backend/processor/tasks.py) (file path, parser name, params, system id, registry options when applicable).
- **REQ-023**: The command MUST print a summary: count re-queued, skipped (already running), skipped (completed).

### Security requirements

- **SEC-001**: `retry_failed_parses` MUST require Django staff/superuser when invoked via future API; as a management command it is operator-only (shell access). No new public unauthenticated endpoint.
- **SEC-002**: Redis MUST NOT expose host ports in prod profile (unchanged); AOF volume MUST not be world-readable on the host beyond Docker volume permissions.
- **SEC-003**: Error messages stored on `ProcessedFile.error_message` MUST NOT include secrets (API keys, Falcon credentials).

### Constraints

- **CON-001**: No new infrastructure services required for acceptance (no mandatory Flower, no second Redis).
- **CON-002**: Changes MUST pass [`scripts/verify.sh`](../scripts/verify.sh).
- **CON-003**: Beat schedule MUST remain in-code in [`celery.py`](../backend/file_processor/celery.py) (no `django-celery-beat` DB scheduler).
- **CON-004**: CI MUST continue to run without a full Compose stack; Celery settings apply in tests but broker need not be live.

### Guidelines

- **GUD-001**: Remove debug `print` statements from [`celery.py`](../backend/file_processor/celery.py) (`cwd` / `PYTHONPATH`) during implementation — they add noise in restarted containers.
- **GUD-002**: Document in `docs/docker.md` how to verify reliability: kill celery mid-parse, observe redelivery or stale reconcile, run `retry_failed_parses`.
- **GUD-003**: Optional Flower service: `flower` image, `profiles: ["ops"]`, port `127.0.0.1:5555:5555`, broker URL from env.
- **GUD-004**: Prefer consolidating “last parser finished” logic into `reconcile_system_parsing_terminal_state` rather than expanding the race-prone `active_parsers <= 1` check in `process_parser_task`; the per-task check MAY remain as an optimization but MUST NOT be the sole terminal-state mechanism.
- **GUD-005**: Log Celery retry attempts at `WARNING` with `processed_file_id` and `task_id` for operator visibility.

### Patterns

- **PAT-001**: **Database as source of truth** — `ProcessedFile.status` drives UI and retry; Celery task state is auxiliary.
- **PAT-002**: **Fail visible** — stale jobs become `FAILED` with explicit `STALE_PARSING_MESSAGE`, not infinite `PARSING`.
- **PAT-003**: **Pilot-first** — optimize for single-VM reliability before horizontal scaling.

## 4. Interfaces & Data Contracts

### 4.1 Django settings (new / changed keys)

| Setting | Type | Value | Notes |
|---------|------|-------|-------|
| `CELERY_TASK_ACKS_LATE` | bool | `True` | |
| `CELERY_TASK_REJECT_ON_WORKER_LOST` | bool | `True` | |
| `CELERY_WORKER_PREFETCH_MULTIPLIER` | int | `1` | |
| `CELERY_BROKER_TRANSPORT_OPTIONS` | dict | `{"visibility_timeout": 3600}` | May merge with existing options |
| `CELERY_WORKER_CONCURRENCY` | int | from env, default `2` | Parse worker compose command (`-Q celery`) |
| `INGEST_WORKER_CONCURRENCY` | int | from env, default `1` | Ingest worker compose command (`-Q ingest`) |

### 4.2 Environment variables

| Variable | Required | Default | Consumer |
|----------|----------|---------|----------|
| `CELERY_WORKER_CONCURRENCY` | No | `2` | `celery` / `celery-dev` compose command |
| `INGEST_WORKER_CONCURRENCY` | No | `1` | `celery-ingest` / `celery-ingest-dev` compose command |
| `CELERY_BROKER_URL` | No | `redis://redis:6379/0` | Unchanged |
| `CELERY_TASK_SOFT_TIME_LIMIT` | No | `1500` | Stale cutoff in reconcile (via settings) |

### 4.3 Beat schedule entry (additive)

```python
"reconcile-stale-parsing-periodic": {
    "task": "processor.tasks.reconcile_stale_parsing_all_systems",
    "schedule": 60.0,
},
```

### 4.4 Management command interface

```bash
python manage.py retry_failed_parses --system-id <id> [--dry-run] [--no-include-stale-parsing] [--include-completed]
```

**Stdout contract (example):**

```text
System 42 (HOSTNAME): re-queued=3 skipped_completed=10 skipped_parsing_active=1
```

### 4.5 HTTP — parsing progress (behavioral contract)

**Endpoint:** `GET` parsing progress for `system_id` (existing route).

**Additional server-side behavior:** Before computing response, call `reconcile_parsing_state_for_read(system_id)` (Postgres rollup only; no reclaim enqueue).

**Response shape:** Unchanged unless implementation adds optional `stale_reconciled_count` in a backward-compatible field (optional, not required for AC).

### 4.6 `ProcessedFile` state machine (unchanged enums, clarified transitions)

| From | Event | To |
|------|-------|-----|
| — | `_dispatch_parser_task` creates row | `PARSING` |
| `PARSING` | Parser success | `COMPLETED` |
| `PARSING` | Parser failure (final) | `FAILED` |
| `PARSING` | Heartbeat quiet + beat reclaim | Re-queued (`parse_attempts` incremented) |
| `PARSING` | Heartbeat quiet + reclaim budget exhausted | `FAILED` (`STALE_PARSING_MESSAGE`) |
| `FAILED` | Beat reclaim (retryable) or `retry_failed_parses` | `PARSING` (new task dispatched) |
| `COMPLETED` | `retry_failed_parses --include-completed` | `PARSING` |

### 4.7 Compose — Redis service (illustrative)

```yaml
redis:
  image: redis:7-alpine
  restart: unless-stopped
  command: redis-server --appendonly yes
  volumes:
    - redis_data:/data
  healthcheck:
    test: ["CMD", "redis-cli", "ping"]
```

## 5. Acceptance Criteria

- **AC-001**: Given prod Compose is up and a parse is in progress, When the `celery` container is killed (`docker kill`) and restarts via `unless-stopped`, Then the task is either redelivered and completes OR beat reclaim re-queues the quiet row within ~3 minutes OR the row is marked `FAILED` after the stranded reclaim budget is exhausted.
- **AC-002**: Given a `ProcessedFile` in `COMPLETED`, When `process_parser_task` is delivered again for the same row, Then the task returns without re-running the parser or changing `records_processed`.
- **AC-003**: Given Elasticsearch is temporarily unreachable, When `process_parser_task` runs, Then Celery retries up to 3 times with backoff before final `FAILED`.
- **AC-004**: Given a corrupt or unknown parser input, When `process_parser_task` raises a non-transient error, Then the row is `FAILED` with no further automatic retries.
- **AC-005**: Given multiple `FAILED` rows for a system, When an operator runs `retry_failed_parses --system-id N`, Then each failed row is re-queued and enters `PARSING`.
- **AC-006**: Given `celery-beat` is running, When a `ProcessedFile` remains `PARSING` with a quiet heartbeat, Then beat reclaim re-queues or poisons the row within one beat interval (≤60 s) after the 120 s quiet window.
- **AC-007**: Given all `ProcessedFile` rows for a system are terminal and none are `PARSING`, When reconcile runs, Then `System.status` becomes `Ready for Analysis` (or documented partial-failure status if all `FAILED`).
- **AC-008**: Given Redis container restarts with AOF enabled, When tasks were queued before restart, Then queued messages are still delivered after Redis is healthy (broker persistence smoke test).
- **AC-009**: Given `CELERY_WORKER_CONCURRENCY=2`, When many parser tasks are dispatched, Then at most two run concurrently in the parse worker container (inspect active tasks or logs).
- **AC-010**: `./scripts/verify.sh` passes after implementation.
- **AC-011**: Given an offline collection confirm/upload, When `ingest_from_cloud_task` is published, Then it is delivered on the `ingest` queue and a busy `celery` parse worker does not execute it.

## 6. Test Automation Strategy

- **Test levels**
  - **Unit:** `reconcile_stale_parsing_files_for_system`, `reconcile_system_parsing_terminal_state`, idempotent early-return in `process_parser_task` (mock parser).
  - **Integration:** `retry_failed_parses` command with `ProcessedFile` fixtures; beat task registration in `celery.py` (assert schedule key exists).
  - **End-to-end:** Manual pilot smoke per **GUD-002**; not required in CI.

- **Frameworks:** Django `TestCase`, `unittest.mock`, existing patterns in [`test_acquisition_parse_summary.py`](../backend/processor/test_acquisition_parse_summary.py).

- **Test data:** Create `System` + `ProcessedFile` rows in transactions; no live Elasticsearch required for reconcile/idempotency tests (patch parser import).

- **CI/CD:** Existing [`sdd-validation.yml`](../.github/workflows/sdd-validation.yml) runs `verify.sh`; new tests run under `DJANGO_USE_SQLITE_TESTS=1`.

- **Coverage:** No new global coverage threshold; all **REQ-*** items MUST have at least one automated test except **REQ-001**–**REQ-005** (documented manual Compose verification).

- **Performance:** Not in scope for pilot; concurrency cap is a stability measure, not a throughput target.

## 7. Rationale & Context

The current pilot stack runs all services on one VM with Celery default acknowledgment (`acks_late=False`). If a worker is OOM-killed during `process_parser_task`, the broker message can be lost while `ProcessedFile` remains `PARSING`, leaving the UI stuck and operators without a re-queue path. [`reconcile_stale_parsing_files_for_system`](../backend/processor/acquisition_parse_summary.py) exists but is only invoked on acquisition API paths, not all offline parsing progress polls.

PostgreSQL migration removed SQLite single-writer risk but did not address Celery durability. Redis without AOF loses queued tasks on container restart. Prod Celery uses default concurrency (higher than dev's `--concurrency=2`), increasing OOM risk on free-tier RAM.

This spec prioritizes **visible failure**, **automatic stale detection**, and **operator retry** over perfect Elasticsearch idempotency — acceptable for pilot stage per [`docs/stack-analysis-arm-cloud.md`](../docs/stack-analysis-arm-cloud.md) scale assumptions (&lt;20 concurrent systems, single region).

## 8. Dependencies & External Integrations

### External systems

- **EXT-001**: **Redis 7** — Celery broker (and result backend); MUST support AOF persistence in Compose.
- **EXT-002**: **PostgreSQL 15+** — `ProcessedFile` and `System` state; unchanged from SQLite migration spec.
- **EXT-003**: **Elasticsearch 8.x** — Parser indexing target; transient connection failures drive retry policy.

### Third-party services

- **SVC-001**: None required for acceptance. Optional Flower UI for task inspection.

### Infrastructure dependencies

- **INF-001**: **Docker Compose** (`COMPOSE_PROFILES=prod`) — service `restart` policies and Redis volume.
- **INF-002**: **Pilot VM** — sufficient disk for AOF, log rotation, and **ephemeral parse scratch** (not long-term evidence); RAM constrained (Elasticsearch remains dominant consumer).
- **INF-003**: **Object storage** — canonical raw forensic archives; Celery ingest tasks download from object keys before parse (see storage ingest spec).

### Data dependencies

- **DAT-001**: **`ProcessedFile` rows** — created before `process_parser_task.delay` in [`_dispatch_parser_task`](../backend/processor/tasks.py); retry command MUST read `file_path`, `parser_name`, and related fields from these rows.

### Technology platform dependencies

- **PLT-001**: **Celery 5.x** (via project `requirements.txt`) — `autoretry_for`, `acks_late`, Redis transport.
- **PLT-002**: **Django 5.1** — management commands, beat task as `@shared_task`.

### Compliance dependencies

- **COM-001**: Operator retry command MUST comply with organization-scoped authorization per [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md) when exposed via API.

## 9. Examples & Edge Cases

### 9.1 Worker OOM during MFT parse

1. `ProcessedFile` id=99 status `PARSING`.
2. Linux OOM killer terminates Celery child mid-task.
3. With `acks_late=True`, message reappears after visibility timeout; new worker picks up task.
4. If worker repeatedly dies, after soft limit beat marks id=99 `FAILED` with `STALE_PARSING_MESSAGE`.
5. Operator: `python manage.py retry_failed_parses --system-id 7`.

### 9.2 Duplicate delivery after success

1. Task completes; `ProcessedFile` → `COMPLETED`.
2. Broker redelivers duplicate message (at-least-once semantics).
3. Task start sees `COMPLETED` → returns immediately (**REQ-012**).

### 9.3 Beat not running

Stale rows are NOT reconciled on schedule; progress endpoints still reconcile on poll (**REQ-019**). Document that `celery-beat` MUST be running in prod (already in compose).

### 9.4 `retry_failed_parses` during active parse

Command MUST skip rows already `PARSING` with `started_at` newer than stale cutoff, or use `--dry-run` first; implementation MUST NOT dispatch duplicate concurrent tasks for the same `ProcessedFile` id.

### 9.5 Registry supplemental chain

`registry_supplemental_task` waits for primary hive; reliability changes MUST NOT shorten or break its 120-retry wait loop.

```python
# Illustrative idempotent guard (implementation reference)
if processed_file.status == "COMPLETED":
    logger.info("Skipping already completed ProcessedFile id=%s", processed_file.id)
    return {"skipped": True, "reason": "already_completed"}
```

## 10. Validation Criteria

- All **REQ-*** items implemented and traceable in PR description.
- All **AC-*** items verified (automated or manual checklist in PR).
- `docs/docker.md` updated with pilot reliability section and operator commands.
- Security skill review for **SEC-*** (no new public attack surface).
- `./scripts/verify.sh` exit code 0.

## 11. Related Specifications / Further Reading

- [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md) — object storage canonical raw, ingest → parse → ES, 50 GB quota
- [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md) — org-scoped auth for ~10 pilot clients
- [`spec-migration-sqlite-to-postgresql.md`](spec-migration-sqlite-to-postgresql.md) — control-plane DB prerequisite
- [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) — implementation and merge gates
- [`docs/stack-analysis-arm-cloud.md`](../docs/stack-analysis-arm-cloud.md) — pilot scale and cost drivers
- [`docs/docker.md`](../docs/docker.md) — Compose profiles, Celery services, backup runbook
- [`docs/ai-agents.md`](../docs/ai-agents.md) — DevOps and Celery agent routing
