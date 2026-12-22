# Parse pipeline (extract → identify → parse → index)

Operator and developer guide for how Find Evil Core turns uploaded evidence into Elasticsearch documents and when a system becomes **Ready for Analysis**.

Normative contracts: [`spec/spec-design-acquisition-parse-kpis.md`](../spec/spec-design-acquisition-parse-kpis.md), [`spec/spec-infrastructure-pilot-celery-reliability.md`](../spec/spec-infrastructure-pilot-celery-reliability.md).

## Pipeline overview

```text
Upload / acquisition finalize
  → Celery: extract archive (scratch under INGEST_SCRATCH_ROOT)
  → (disk image only) extracting_image: open container, NTFS listing + $MFT → MFT parse
  → scanner_discovery: signature-first routing (+ YAML name hints) → ProcessedFile rows
  → Celery: per-file parse tasks (parser → JSONL → *2es bulk index)
  → reconcile_system_parsing_terminal_state → System.status
```

Parser selection rules (signature vs name) are documented in [`parser-routing.md`](parser-routing.md).

**Memory images** use parser `memory2es` on the dedicated **`memory`** Celery queue (MemProcFS worker image). They do not block Host **Ready for Analysis** while still `PARSING`. See [`docs/memory/operator.md`](memory/operator.md).

Key modules:

| Module | Role |
|--------|------|
| [`backend/processor/tasks.py`](../backend/processor/tasks.py) | Extract, enqueue parsers, WebSocket progress |
| [`backend/processor/file_type_detector.py`](../backend/processor/file_type_detector.py) | Magic-byte detection and routing decisions |
| [`backend/processor/scanner_discovery.py`](../backend/processor/scanner_discovery.py) | Walks evidence; signature + YAML matches |
| [`backend/processor/file_identification.py`](../backend/processor/file_identification.py) | Per-scanner YAML name/hex/regex match helper |
| [`backend/processor/acquisition_parse_summary.py`](../backend/processor/acquisition_parse_summary.py) | KPI rollups, stale reconcile, system terminal state |
| [`backend/processor/views_acquire.py`](../backend/processor/views_acquire.py) | Acquisition job APIs and progress polling |
| [`backend/processor/edr_collection/`](../backend/processor/edr_collection/) | Profile → plan translation, provider registry, job dispatch ([runbook](edr-collection.md)) |
| [`backend/processor/offline_ingest.py`](../backend/processor/offline_ingest.py) | Offline package phases, `ingest_progress`, unzip lock |

## Offline evidence ingest (before parsers)

Offline Collection uploads run extract/unzip on the dedicated `ingest` queue (`celery-ingest` / `celery-ingest-dev`) **before** `ProcessedFile` rows exist. Progress is stored on `System.ingest_progress` and exposed on system detail GET (`ingest_progress.phase`, `bytes_done`, `bytes_total`). Parser tasks stay on `celery`.

| Phase | Meaning |
|-------|---------|
| `stored` / `queued` | Upload finished; waiting for or starting extract task |
| `preparing_archive` | Validating or staging the archive under scratch |
| `unzipping` | Expanding the package (byte progress when known) |
| `extracting_image` | Disk-image ingest: open E01/raw/VHD/VMDK, walk NTFS, extract `$MFT`, enqueue MFT parser (#512) |
| `reading_host_details` | Host metadata read before discovery enqueues parsers |
| `ready` | Ingest complete; parse pipeline owns further progress |
| `failed` | Ingest error (see worker logs and `System.status`) |

The offline wizard maps these phases onto a single progress bar (upload ≈ first 40%, then preparing/unzip/**extracting_image**/reading). Only one offline unzip runs per deployment at a time (`offline_unzip_lock` in Redis; default 30 min TTL — size it for multi-GB Collection packages).

## Disk images (`extracting_image`)

When the uploaded object (or sole artifact inside a Collection zip) is a disk image, ingest runs **`extracting_image`** before `scanner_discovery`. Implementation: [`backend/processor/disk_images/`](../backend/processor/disk_images/).

| Topic | v1 behavior |
| --- | --- |
| Formats | E01/Ex01 (libewf), raw/split raw, VHD/VHDX (libvhdi), VMDK (libvmdk) — read-only |
| File system | **NTFS only**; other partitions are skipped with a clear error |
| Listing | Directory index + `$MFT` walk; **deleted** MFT entries appear in the listing with a deleted flag (no content recovery in v1) |
| CSV export | **Not in v1** — UI browse/filter only; bulk export deferred to shared timeline export (issue #505) |
| Max size | Default **200 GB** (`DISK_IMAGE_MAX_BYTES`); org quota and scratch checks apply |
| Locks | Per-System disk extract lock (`disk_image_extract_lock`) separate from the global offline unzip lock |
| Errors | Stable `ingest_progress.error_code` values: `bitlocker`, `corrupt`, `missing_piece`, `unsupported`, `no_ntfs`, `no_listing`, `too_large`, `quota_exceeded`, `not_enough_scratch`, `timeout`, `worker_crash` |
| NTFS reader | **dfir-ntfs** on a seekable stream (not pyfsntfs / The Sleuth Kit) |
| Out of scope | pytsk3, dfVFS, pyfsntfs in the image or `requirements.txt` |

Dedicated disk-image uploads skip Collection unzip when the archive is only the image. A Collection zip that contains **only** a multi-piece image set follows the same extract path after unzip staging.

Roadmap beyond NTFS v1: [`roadmap/disk-images.md`](roadmap/disk-images.md).

HTTP polls call `reconcile_parsing_state_for_read` so Host sidebar data stays available even when Redis/Celery is slow; ingest phases do not trigger parse reclaim.

### Disk images and Veeam backups (`extracting_image`)

Top-level disk images (E01, raw, VHD/VHDX, VMDK) and **Veeam full backups** (`.vbk`) skip the Collection unzip path when the upload is a single object. Ingest runs the `extracting_image` phase on the `ingest` queue: size/quota/scratch checks, a per-System lock, and an isolated subprocess with timeout and optional memory cap.

| Input | Container | Hand-off |
|-------|-----------|----------|
| Disk image | libyal readers (`processor.disk_images`) | NTFS partitions → `$MFT` → listing store |
| `.vbk` | `dissect.archive` (`processor.veeam_backups`) | Inner disk as a **read-only stream** into the same disk-image stack (no whole-disk scratch copy) |

**Veeam pre-checks** (fail before extraction): metadata checksums, encryption, increment/patch items in the directory, exactly one machine folder, and allowed compression (Plain/LZ4 only). Increments (`.vib`/`.vrb`), encrypted backups, multi-machine files, and a `.vbk` inside a Collection zip are refused with explicit `ingest_progress` errors.

Modules: [`backend/processor/disk_images/`](../backend/processor/disk_images/), [`backend/processor/veeam_backups/`](../backend/processor/veeam_backups/).

## ProcessedFile status machine

| Status | Meaning |
|--------|---------|
| `PENDING` | Parser task queued in Celery; worker has not started |
| `PARSING` | Worker is running the parser |
| `COMPLETED` | Parser finished; ES bulk succeeded (may include partial `failed_records`) |
| `FAILED` | Parser error or stale timeout |

**Incomplete** statuses (block system readiness): `PENDING`, `PARSING` — see `INCOMPLETE_PARSE_STATUSES` in `acquisition_parse_summary.py`.

**Terminal** statuses (count toward progress): `COMPLETED`, `FAILED`.

A system is **not** marked **Ready for Analysis** while any `ProcessedFile` for that system remains `PENDING` or `PARSING`. When all rows reach a terminal state and at least one `COMPLETED` exists, `reconcile_system_parsing_terminal_state` sets `System.status` to **Ready for Analysis**. If every terminal row is `FAILED`, status becomes **Parsing Failed**.

## Acquisition parse KPIs

Phase 1 KPIs are exposed on existing acquisition job GET endpoints (see OpenAPI [`spec/spec-api-acquisition-parse-kpis.openapi.yaml`](../spec/spec-api-acquisition-parse-kpis.openapi.yaml)).

| Field | Source |
|-------|--------|
| `ProcessedFile.size_bytes` | `os.path.getsize` at worker start |
| `ProcessedFile.duration_ms` | `completed_at - started_at` (worker time, not queue wait) |
| `records_processed` / `failed_records` | Elasticsearch bulk success/fail counts |
| Job `parse_by_type[]` | Server rollup via `ARTIFACT_AREA_ALIASES` (includes `logfile`) |

**Unknown metrics** render as `—` in the UI (JSON `null`). A `PENDING` row with no measured size is excluded from size rollups until parsing starts.

## Parse reclaim, heartbeat, and Celery reliability

Postgres is the source of truth for parse state ([ADR 0002](adr/0002-parse-reclaim.md)). While `process_parser_task` runs, a background thread updates `ProcessedFile.heartbeat_at` every **30 s**. A row is **quiet** when `heartbeat_at` (or `started_at`) is older than **120 s** (`PARSE_HEARTBEAT_QUIET_SECONDS`).

| Mechanism | Interval / trigger | Behavior |
|-----------|-------------------|----------|
| Celery beat `reconcile_stale_parsing_all_systems` | **60 s** | `reconcile_parsing_state_for_system(reclaim=True)`: re-queue quiet `PENDING`/`PARSING` (and retryable `FAILED`), poison rows that hit **15** stranded reclaim attempts, then roll up `System.status` |
| HTTP GET (system detail, parsing progress, acquisition jobs) | Each poll | `reconcile_parsing_state_for_read`: DB rollup only — **never** enqueues reclaim (avoids blocking on a dead broker) |
| Operator `retry_failed_parses` | Manual | Same reclaim path as beat when not `--dry-run` |

After worker crash or OOM, expect automatic re-queue within roughly **quiet window + one beat tick** (~3 minutes), not a 15-minute wait. Large artifacts (`$MFT`, EVTX) keep heartbeats during long bulk indexing so live jobs are not mistaken for stranded work.

**Large log streaming:** EVTX indexes via Elasticsearch `streaming_bulk` generators so multi-gigabyte inputs do not materialize the full bulk action list in worker memory. MFT’s default FE path (`fe-mft -o ocsf-bulk`) builds bounded NDJSON chunks and posts them with `Elasticsearch.bulk` (#434); set `FE_MFT_BULK_TRANSPORT=helpers` to restore per-action `streaming_bulk`, or `FE_MFT_INTERCHANGE=csv` for the CSV interchange path. EVTX document `_id` values are deterministic (`compute_evtx_document_id`) so reclaim retries upsert instead of duplicating events.

Pilot Celery settings (late ack, prefetch 1, Redis AOF) are documented in [docker.md](docker.md#pilot-celery-reliability).

## Operator troubleshooting

| Symptom | Likely cause | Action |
|---------|--------------|--------|
| System stuck in **Processing** with parsers queued | Celery worker down or backlog | `docker compose ps`; `docker compose logs celery-dev`; restart worker |
| `ProcessedFile` stuck `PARSING` with stale heartbeat | Worker crash / OOM | Wait ~2 min quiet + beat; row should re-queue or eventually `FAILED` after reclaim budget; check worker logs |
| Upload at 100% but UI idle | Offline ingest still in unzip/reading | Poll system detail `ingest_progress.phase`; not parse KPIs yet |
| KPIs show `—` for size/time | Parse not started or `PENDING` | Normal until worker picks up task; refresh after `PARSING` → terminal |
| All parsers `FAILED` | Bad evidence, missing deps, ES down | Inspect `error_message` on `ProcessedFile`; check ES and worker logs |
| Need to re-run failed parsers | Operator recovery | `retry_failed_parses` (see below) |

### Re-queue failed parses

```bash
# Dev
docker compose exec backend-dev python manage.py retry_failed_parses --system-id 42 --dry-run
docker compose exec backend-dev python manage.py retry_failed_parses --system-id 42

# Prod
docker compose exec backend python manage.py retry_failed_parses --system-id 42
```

| Flag | Behavior |
|------|----------|
| `--dry-run` | List rows that would be re-queued |
| `--no-include-stale-parsing` | Skip stale `PARSING` reconcile before retry |
| `--include-completed` | Force re-parse of `COMPLETED` rows (off by default) |

Active `PENDING` / in-window `PARSING` rows are skipped so concurrent work is not duplicated.

## Adding a parser to the pipeline

Follow [`instructions/adding_new_parsers.md`](../instructions/adding_new_parsers.md). Register the artifact area in `ARTIFACT_AREA_ALIASES` inside `acquisition_parse_summary.py` so acquisition KPI rollups include the new type.

## Related docs

- [adr/0002-parse-reclaim.md](adr/0002-parse-reclaim.md) — reclaim vs Celery inspect, HTTP read boundaries
- [docker.md](docker.md) — Compose services, Celery beat, `retry_failed_parses`
- [search-tenant-isolation.md](search-tenant-isolation.md) — ES query scoping after index
- [`spec/spec-architecture-windows-logfile-parser.md`](../spec/spec-architecture-windows-logfile-parser.md) — example of a recently added parser
