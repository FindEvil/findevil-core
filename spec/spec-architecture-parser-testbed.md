# Architecture: local parser testbed

## 1. Purpose

Mass-test every Find Evil Core artifact parser against a **private** artifact library that lives only on the maintainer's machine (Docker Desktop on macOS). Track success rate and speed per parser over time, and feed failures into an agent fix loop **without ever exposing evidence content**.

Issue: issue #320. Status vocabulary matches PR #315 / `parse_file_status.py`: `COMPLETED`, `PARTIAL`, `FAILED`, `UNSUPPORTED`.

## 2. Hard privacy rules

- Corpus is mounted **read-only** into a container with **`network_mode: none`**.
- Output identifies files only by **HMAC-SHA256** (`file_id`) using a local salt that never leaves the results directory.
- Reports MUST NOT contain file names, paths, evidence strings, parsed values, or Python tracebacks.
- A **leak check** fails the run if the JSON is not schema-valid or if string values look like paths/tracebacks.

## 3. Deliverables (normative)

| ID | Requirement |
|----|-------------|
| REQ-TB-001 | `testbed` CLI (host wrapper + `manage.py testbed`) inventories the corpus with the same magic-byte routing as `file_type_detector.route_file`. |
| REQ-TB-002 | Docker Compose profile `testbed` reuses the backend/parser image; corpus RO; network disabled; `SKIP_DB_MIGRATE=1`. |
| REQ-TB-003 | Write schema-validated `testbed-results.json` per [`spec-schema-testbed-results.schema.json`](spec-schema-testbed-results.schema.json) and a Markdown scorecard under each run folder (`runs/<timestamp>_<sink>_<sha>/` from `scripts/testbed`, or flat at the results root when `--run-dir` is unset). Shared salt stays at the results root. |
| REQ-TB-004 | Per type/parser/**cores**: file count, completed/partial/failed/unsupported, throughput MiB/s, p50/p95 wall time, peak RSS, records out, top error classes, parallel mode. |
| REQ-TB-005 | Diff against a **pinned baseline** for corpus fingerprint + sink when present, else the **last successful** run from `index.jsonl` history (matching sink + `corpus_fp`, skipping unsuccessful rows), with fallback to flat `testbed-results.json` / `testbed-results.previous.json`; keyed by (type, parser, cores). Never use failed/partial runs (any parser with failures or 0 records) as a comparison point; say when one was skipped. Scorecard names the reference **date** and **git sha**. Optional `--compare-previous` also diffs the previous successful run with the same matching rules. Mark a **speed regression** when current p50 wall time exceeds reference p50 × `SPEED_REGRESSION_THRESHOLD` (**1.20**, i.e. 20% slower). This matches the parse-KPI intent to watch throughput over time (`spec-design-acquisition-parse-kpis.md` §12). |
| REQ-TB-018 | `--save-baseline` pins the current successful run; optional `--save-baseline-from runs/<name>` pins an existing run folder without re-running (confined to `runs/`, rejects `..` and absolute paths). Pinned file `testbed-baseline-<sink>-<corpus_fp>.json` lives at the results root only; records optional `baseline_source` (`run_folder`, `generated_at`, `git_sha`). `--clear-baseline` removes the pin; re-pinning updates it. Baselines stay content-free and are never committed. |
| REQ-TB-006 | Cluster failures by parser + error class + structural signature; emit content-free cluster descriptions. |
| REQ-TB-007 | Agent-loop docs + issue template: cluster → synthetic reproducer (from description only) → issue → fix PR with fixture under `tests/fixtures/synthetic/` → local rerun. |
| REQ-TB-008 | Tests use synthetic fixtures only; never commit real evidence. |
| REQ-TB-009 | `--cores` (default `1,all`) measures each capable parser at each core count with fair caps: per-pass Compose override + env-interpolated `TESTBED_DOCKER_CPUS` (`cpus:` / `cpuset:` / `deploy.resources.limits.cpus` on the `testbed` service — **not** `compose run --cpus`, which Compose v5.x e.g. v5.8.1 rejects) plus parser thread env (`FE_PARSER_THREADS`); warm-up discarded; median of `--repeats` (default 3). Parsers without multi-core support run once at 1 core and are marked `single_core_only` (never invent N-core timings). Scorecard shows machine cores, a Cores column, and per-parser speedup vs 1 core. Unsupported CPU limits fail with a clear message. |
| REQ-TB-010 | MFT files are measured **twice** on the same bytes: logical parser `mft` (Find Evil Rust `fe-mft -o ocsf-bulk`, multi-core via `--threads`) and `mft-csv` (`fe-mft -o csv`, multi-core). Scorecard includes an MFT head-to-head section. |
| REQ-TB-011 | Failure clusters record sanitized `failure_detail`, optional `process_exit_code`, and `sanitized_stderr_tail` (paths/filenames redacted; salted `file_id` only). |
| REQ-TB-012 | CI dual-MFT smoke asserts both backends produce `records_out > 0` on the public sample `$MFT` fixture. |
| REQ-TB-013 | Dry ES sink is a complete counting client: unimplemented methods raise a clear harness error; scorecard records sink mode (`dry` / `es-local`). |
| REQ-TB-014 | Optional `--sink es-local` runs parsers against Elasticsearch on an **internal-only** compose network (`internal: true`, no published ports / no internet egress). |
| REQ-TB-015 | Scorecard lists explicit `skipped (single-core only)` rows for core counts a parser does not measure. |
| REQ-TB-016 | Live progress: one short line per warm-up/repeat (cores, FE/legacy, file N of M with salted id only, records, seconds), running summary with ETA, sanitized fail line; mirrored to `testbed-run-<timestamp>.log` in the active run folder (or results root when flat). `--quiet` suppresses per-step lines. |
| REQ-TB-017 | `scripts/testbed` builds the testbed image before passes (cache-friendly) and recovers once from stale-image `--sink` CLI errors. |
| REQ-TB-019 | Synthetic edge-case MFTs generated via an NTFS-spec clean-room builder (not `fe-mft --generate`) verify `fe-mft` parsing across fixtures and threads (`--threads` 1 vs 4) (#348). |
| REQ-TB-020 | Per-stage timings (dump / map / bulk / other + child CPU) for every registered parser: `STAGE_MODELS` coverage, runner median-low capture, summary aggregation (COMPLETED/PARTIAL only; optional/nullable stages; `small_sample` under 200 ms wall), scorecard section, console `stages [` lines, progress `d/m/b` token (#361). |
| REQ-TB-021 | Run history (#427): each host run uses `runs/<local-timestamp>_<sink>_<sha>/` (collision suffixes), `latest` / `latest.txt`, append-only `index.jsonl` at the results root, no automatic deletion of pass JSON, host EXIT trap printing paths, and history-aware comparison as in REQ-TB-005 / REQ-TB-018. |
| REQ-TB-022 | Content-free MFT parity tool (`manage.py mft_parity` / `scripts/mft-parity`) verifies `fe-mft --threads` 1 vs 4 identity at CSV and OCSF layers (counts/categories only); scorecard shows FE skip counters (#347). |

## 4. Offline parse (no Elasticsearch)

With network disabled, parsers must not contact Elasticsearch. The runner installs a dry-run index shim that counts records without network I/O and forces synthetic `media/contoso/WS-01/` path context so alias helpers stay content-free. The shim must cover subclass overrides of `create_index_if_not_exists` (e.g. `MFTParser`) including `put_mapping`, or every MFT parse fails with 0 records.

## 5. Acceptance criteria

- **AC-TB-001**: Schema validates a golden synthetic results document; leak check passes.
- **AC-TB-002**: Injecting a path or traceback into results makes the leak check fail.
- **AC-TB-003**: Diff marks a 25% p50 slowdown as `speed_regression=true` / verdict `worse`.
- **AC-TB-004**: Clustering groups two FAILED files with the same parser, error class, and structural signature into one cluster.
- **AC-TB-005**: Host docs give a single copy-paste Docker Desktop command for macOS.
