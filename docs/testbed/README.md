# Parser testbed (plain English)

This tool runs **every Find Evil Core artifact parser** against a folder of forensic files that stay on **your Mac**. It tells you, for each kind of file, how many parsed cleanly, how many failed, and how fast the parsers were — including a fair **single-core vs multi-core** comparison. It never sends file names, paths, or file contents anywhere.

Use this when you want a private “scoreboard” for parsers against your own artifact library.

## What you need

1. A Mac with **Docker Desktop** installed and running  
   (Apple menu → search “Docker”, or install from [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop/)).
2. This **Find Evil Core** repository cloned somewhere you can open in Terminal.
3. A folder on your Mac that holds the artifact library (any nesting is fine).  
   Example: `~/Documents/fe-artifact-library`

You do **not** need to start the normal Find Evil Core app (Postgres, Elasticsearch, etc.). The testbed container has **no network**. It sets `DJANGO_USE_SQLITE_TESTS=1` itself so Django can load settings offline — you do not need to export a database URL.

## One-time setup

1. Open **Terminal**.
2. Go to the Find Evil Core folder, for example:

```bash
cd ~/src/findevil
```

3. Point Docker at your library folder (change the path if yours is different):

```bash
export TESTBED_CORPUS="$HOME/Documents/fe-artifact-library"
```

Optional: choose where scorecards are written (default is `./testbed-results` inside the repo — that folder is gitignored):

```bash
export TESTBED_RESULTS_DIR="$HOME/Documents/fe-testbed-results"
```

## The exact command to run

With Docker Desktop running and `TESTBED_CORPUS` set:

```bash
./scripts/testbed
# same as:
./scripts/testbed --sink dry --cores 1,all
```

That builds the same backend/parser image Find Evil Core already uses (so your image stays current), mounts your library **read-only**, turns **network off**, runs every routed parser against the **dry** (fake ES) sink, and writes results. While it runs you get short progress lines (cores, FE/legacy, file N of M with a salted id only, warm-up/repeat, records, seconds) plus a running summary. Everything is also written to `testbed-run-<timestamp>.log` in the results folder (kept after success).

To include **real Elasticsearch ingest** in timings (internal Docker network only — no internet egress):

```bash
./scripts/testbed --sink es-local --cores 1,4
```

The scorecard’s **Sink:** line says which mode was used.

**Dry byte counting (#433):** for FE `ocsf-bulk` actions the dry sink counts `len(_source)` (string body already serialized) plus action metadata, instead of `json.dumps` on every action. Bytes-indexed totals may differ slightly from older dry runs — do not compare bytes indexed across that cut without saying so. Record counts are unchanged.

**ocsf-bulk transport (#434):** production defaults to raw NDJSON → `Elasticsearch.bulk`. For scorecards that compare the old consumer, set `FE_MFT_BULK_TRANSPORT=helpers` (or leave unset for raw). The dry sink counts NDJSON `client.bulk` bodies so offline runs do not report zero records.

Default core plan is **`1,all`** (measure at 1 CPU, then at every logical core on the machine).

### Folder of MFT files (FE / FE-CSV, single- vs multi-core)

Point `TESTBED_CORPUS` at a folder that holds MFT artifacts, then measure at 1 and 4 cores. Every MFT file is measured **two** ways on the same bytes:

| Label | Backend | Cores |
| --- | --- | --- |
| `mft` | Find Evil Rust `fe-mft -o ocsf-bulk` (final `_source` stream; default FE path after #354) | multi |
| `mft-csv` | Same `fe-mft` forced to **CSV interchange** (Python OCSF / `search_blob` oracle path) | multi |

```bash
export TESTBED_CORPUS="$HOME/Documents/fe-artifact-library/mft"
./scripts/testbed --cores 1,4
```

The scorecard’s **MFT head-to-head** and **MFT skip / stderr counters** sections cover both labels (skip counters never include stderr text).

#### How to read the MFT head-to-head

Same file bytes, two labels — compare them like this:

1. **`mft` vs `mft-csv` (same `fe-mft` binary)** — this is the stream vs CSV speedup for #339. Record counts should match (parity). Wall time / MiB/s / peak RSS: `mft` should be faster and not hungrier than `mft-csv` at the same core count.
2. **Sinks** — `--sink dry` is a sanity check (no real ES). Prefer `--sink es-local` when judging whether the stream is actually faster end-to-end. Use public / amplified fixtures (`contoso` / `WS-01` placeholders) or a private corpus on your Mac; never paste client paths or names into a PR.

For design A vs B measurement on an amplified public `$MFT` (content-free JSON), see the next section and ADR [`0013-ocsf-mapping-for-mft-lives-in-rust.md`](../adr/0013-ocsf-mapping-for-mft-lives-in-rust.md).

### Amplified public `$MFT` (design A vs B / large-file timings)

The checked-in e2e `$MFT` is only ~200 KiB. For speed / memory work, build deterministic ~50 MiB and ~200 MiB images at run time from that public sample (output is **never** committed):

```bash
# Amplify + measure Rust final-_source (A) vs CSV→Python mapper (B); content-free JSON:
PYTHONPATH=backend FE_MFT_PATH=experiments/rust-parsers/target/release/fe-mft \
  python -m processor.testbed.mft_design_measure --target-bytes $((50*1024*1024)) --repeats 3
```

Amplified files land under `.cache/mft-amplified/` (gitignored).

### Stage-split MFT speed check (#437 / parent #432)

Reports **content-free** MiB/s (input `$MFT` bytes ÷ median wall seconds) for the amplified public e2e sample:

| Stage | Meaning |
| --- | --- |
| `rust_only` | FE `fe-mft -o ocsf-bulk` → `/dev/null` (Rust decode + OCSF serialize) |
| `pipe` | Rust → OS pipe → Python line read / count (no body `json.loads`) |
| `full_dry` | Production `MFTParser` FE path through the dry ES sink |

FE stages run at **1 / 2 / 4** cores. Each timing is the **median of repeats**; JSON also records min / max / stdev / relative stdev so a second run on the same commit should look stable.

```bash
# Local (needs fe-mft):
./scripts/mft-stage-speed --markdown
./scripts/mft-stage-speed --target-bytes $((200*1024*1024)) --repeats 3

# CI smoke only (8 MiB amplify, 2 repeats — not a stability claim; JSON still
# reports rel_stdev, no threshold enforced):
./scripts/mft-stage-speed-ci
```

**How to read the split:** if `rust_only` scales nearly linearly (1→2→4) but `full_dry` flattens, the ceiling is the Python consumer / dry sink — same shape as the #432 profiling loop. If `rust_only` itself regresses, look at fe-mft. `pipe` sitting just under `rust_only` means the OS pipe + line read is cheap; a large `rust_only`→`pipe` gap means the reader is the bottleneck. MACB still emits **one OCSF record per timestamp** (3–6 per entry); this check does not merge them.

**Samples:** amplified public e2e `$MFT` (`.cache/mft-amplified/`). Never commit sample bytes. Placeholders `contoso` / `WS-01` only.

**Dated results vs #427:** each run writes

```text
testbed-results/runs/<YYYY-MM-DD_HHMMSS>_mft-stage-speed_<short-git-sha>/
  mft-stage-speed.json
  mft-stage-speed.md
testbed-results/latest          # relative symlink (or latest.txt)
testbed-results/index.jsonl     # append-only, content-free
```

Timestamp is **local host time**. On-disk JSON keeps **basenames only** for dump binaries (no absolute host paths). `index.jsonl` rows use the #427 column set so a future compare consumer can read them directly:

| Column | Stage-speed value |
| --- | --- |
| `timestamp_local` | local ISO timestamp with offset |
| `sink` | always `dry` |
| `cores` / `repeats` | as run |
| `limit` | `null` (no `--limit` for this harness) |
| `git_sha` | short sha |
| `corpus_fingerprint` | first 16 hex of sha256 over `label:sha256` of public fixtures used |
| `files` | fixture count |
| `failed` | incomplete stage rows / unexpected skips |
| `pass_fail` | `pass` or `fail`; CLI exits non-zero on `fail` |
| `folder` | relative run dir |
| `kind` | `mft-stage-speed` (distinguishes from full testbed rows) |

When #427 lands, these folders stay under the shared `runs/` tree; this ticket does **not** change #427’s testbed wrapper scope.

**CI workflow:** `.github/workflows/mft-stage-speed.yml` is **path-filtered**. Do **not** mark it a required status check without a companion always-green / no-op job for PRs that skip those paths — otherwise unrelated PRs stay blocked. The workflow installs full `requirements.txt` and proves `processor.testbed.mft_stage_speed` imports before measuring.

**vs #412 parser-bench:** this is the MFT stage-split companion for the future perf gate. It does **not** implement Elasticsearch heap / query gates, Contoso multi-artifact seeds, or `bench-results.json` from #412 — only public MFT stage MiB/s next to that job when #412 ships.

### Content-free MFT thread parity diff (#347)

Compare `fe-mft --threads 1` vs `--threads 4` on one `$MFT` (CSV + OCSF layers). Default output is **counts and categories only** — safe to paste from a local client file. `--examples N` prints entry numbers only and is for **public samples only** (never client files).

```bash
# Inside the backend container / Django env:
python manage.py mft_parity /path/to/\$MFT --mode fe-threads

# Host wrapper (uses local Django if available, else docker compose):
./scripts/mft-parity /path/to/\$MFT --mode fe-threads
```

Synthetic edge-case `$MFT` fixture builders (`backend/processor/testbed/mft_fixtures/builder.py`, NTFS-spec clean-room builder — not `fe-mft --generate`) verify behavior across `fe-mft` runs (`test_mft_fixtures`, `test_mft_action_parity`).

Counted skips and how to run safely on a client file (never `--examples`): [`backend/processor/parsers/mft/PARITY.md`](../../backend/processor/parsers/mft/PARITY.md).

Other useful forms:

```bash
./scripts/testbed --cores 1,all
./scripts/testbed --cores 1,4 --repeats 3
./scripts/testbed --limit 25
```

### Pin a baseline (recommended)

By default the scorecard compares each run to a **pinned baseline** for this corpus + sink when you have one; otherwise it falls back to the **last successful** run in **`index.jsonl`** (same sink and corpus fingerprint), with a fallback to legacy flat `testbed-results.json` / `testbed-results.previous.json` when no history row matches. Failed or partial runs (any parser with failures or 0 records) are never used as a comparison point — the scorecard says when one was skipped.

After a clean run you trust:

```bash
./scripts/testbed --save-baseline
# pins testbed-baseline-<sink>-<corpus-fp>.json at the results root and records baseline_source
```

The pin file may include optional `baseline_source` (`run_folder`, `generated_at`, `git_sha`) pointing at the run folder that was pinned. Older pins without that field still load.

To pin an **earlier** successful run without re-parsing the corpus (path must stay under `runs/`):

```bash
export TESTBED_CORPUS_FP="<same 16-char hex as when that run was indexed>"  # if needed
python manage.py testbed --results-dir /results --save-baseline-from runs/2026-12-13_120000_dry_abc1234deadb
```

Update the pin by running with `--save-baseline` again after another clean run, or with `--save-baseline-from` on a different folder. Clear it without parsing:

```bash
./scripts/testbed --clear-baseline
```

While iterating on a change, also show the previous successful run next to the pin:

```bash
./scripts/testbed --compare-previous
```

If the previous successful run is the same snapshot as the pin (common right after `--save-baseline`), the second section is omitted so the scorecard does not repeat the same table.

Baselines and `testbed-hash.salt` live only at the **top** of `TESTBED_RESULTS_DIR` (gitignored). Per-run JSON and scorecards live under `runs/`. Nothing is committed. The scorecard names the comparison point with its **date** and **git sha**.

### How fair core timing works

For each core count in `--cores`:

1. The host starts a **separate** container for that pass and caps CPUs with a **temporary Compose override** (`cpus:` / `cpuset:` / `deploy.resources.limits.cpus` on the `testbed` service) plus env-interpolated `TESTBED_DOCKER_CPUS`. This works on Docker Desktop for Mac with **Compose v5.x** (e.g. v5.8.1) — `docker compose run --cpus` is **not** used (`unknown flag: --cpus` on those builds).
2. Inside, `FE_PARSER_THREADS=N` (and `RAYON_NUM_THREADS`) caps the parser’s own thread pool when it supports one (today: **evtx** / `fe-evtx --threads`, and Rust FE **`mft`** / **`mft-csv`** / `fe-mft --threads`).
3. Each file gets an **unmeasured warm-up** parse, then **N timed repeats** (default 3); the scorecard uses the **median** wall time.
4. Parsers with **no multi-core mode** (e.g. prefetch) run **once at 1 core** and are marked **single-core only** — they are not given fake N-core timings.
5. Every MFT file is measured **twice** on the same bytes: Rust FE stream (`mft`, multi-core) and FE CSV (`mft-csv`, multi-core). The scorecard’s **MFT head-to-head** section compares completed/failed, records, MiB/s, p50/p95, and peak RSS.

If your Compose cannot apply `cpus:` at all, the script exits with a clear error (not a raw `unknown flag: --cpus`).

## Where the answers appear

Inside `TESTBED_RESULTS_DIR` (or `./testbed-results`):

| Path | What it is |
|------|------------|
| `runs/<YYYY-MM-DD_HHMMSS>_<sink>_<sha>/` | One folder per `./scripts/testbed` run (local timestamp, short git sha or `nogit`). Holds that run's scorecard, JSON, pass files, per-pass logs, and `testbed-run-*.log`. |
| `latest` or `latest.txt` | Pointer to the newest run folder (`runs/<name>`). Prefer **`latest/testbed-scorecard.md`** when browsing. |
| `index.jsonl` | Append-only, content-free index: timestamp, sink, cores, repeats, limit, git sha, corpus fingerprint, file count, failed count, successful flag, folder. |
| `testbed-baseline-<sink>-<fp>.json` | Optional pinned baseline (results root only; may include `baseline_source`) |
| `testbed-hash.salt` | Shared local secret so file ids stay stable across runs — do not share |
| `testbed-results.json` / `testbed-scorecard.md` (root) | **Legacy flat layout** from older runs or tools that still write the root. These are **not** updated when you use run folders — anything reading only the flat files will see **stale** results. Use `latest/` or pick a folder under `runs/`. |
| `testbed-results.previous.json` | Legacy flat “previous successful” copy; history-aware diffs prefer `index.jsonl` |

Files in the JSON are named only as long **salted hashes**. There are no original file names or paths.

### Manual cleanup (optional, never automatic)

Runs accumulate under `runs/`; nothing deletes them for you. To inspect and remove old folders by hand:

```bash
RESULTS="${TESTBED_RESULTS_DIR:-./testbed-results}"
# List run folders older than 30 days (macOS find):
find "$RESULTS/runs" -mindepth 1 -maxdepth 1 -type d -mtime +30 -print
# After reviewing the list, remove only folders you no longer need, for example:
# rm -rf "$RESULTS/runs/2026-11-01_120000_dry_deadbeef0001"
```

Do not delete `testbed-hash.salt` or pinned baselines unless you intend to reset comparisons. No script in this repo runs the `rm` step for you.

## Public samples for stage-split proof (#361 / #387)

To measure dump / map / bulk on **public** files only (no client corpus), from the repo root:

```bash
git checkout cursor/public-sample-stage-split-bc91
docker compose up -d --build
./scripts/testbed-stage-split-checks
```

That one command fetches pinned plaso (`34d63da`) and DFIR Artifact Museum (`b26e860`) samples into `.cache/testbed-public-samples/` (gitignored), verifies SHA-256, and stages a Docker-safe corpus (hardlink/copy — never absolute symlinks into `blobs/`, which yield **0 file-steps** inside the container). It then runs the dry stage-split table as **separate** finalized passes for cores `1` and `all`, es-local on plaso MFT and SYSTEM (with finalize repair if only pass files exist), interleaved overhead A/B (9 off/on pairs; paired-median overhead; **each** of `mft` / `mft-csv` / `registry` PASS if ≤ 2% **or** within the measured off-side MAD noise of 2% — the 2% gate itself is not raised), the MFT dump oracle (`mft-csv` dump vs standalone `fe-mft -o csv`; default `mft` ocsf-bulk dump is informational only), the sink oracle, and the capture exceptions. It prints one Markdown block and saves `testbed-results/stage-split-checks.md`. Missing steps and 0-file passes are named loudly. It mounts only that public corpus. It does not run `docker compose down -v` and it does not delete volumes. Docker Desktop needs at least **2 CPUs** so `cores 1 and all` are distinct.

Manifest: `backend/processor/testbed/public_samples/manifest.json`.

Parsers the inventory cannot route yet (USN / `$LogFile` / ConsoleHost / MPLog) stay **synthetic only** for stage-split tables even when a public blob is cached.

## Stage split (dump / map / bulk)

Every timed parse can record how long the parent process spent waiting on a native dump, mapping records to OCSF in Python, and sending bulk actions to Elasticsearch (or the dry count sink). These appear in `testbed-results.json`, the scorecard’s **Stage split** table, a short `stages [Nc] …` console line per summary, and an optional `d/m/b` token on live progress lines.

| Model | Meaning of Dump |
| --- | --- |
| `stream_child` | Parent blocked reading native stdout (e.g. FE/legacy MFT, EVTX). |
| `stream_child_ocsf` | Parent blocked on a child that already emits OCSF JSONL — child-side mapping counts as dump. |
| `child_file` | Wall time of a child that writes a temp file (includes child-side OCSF). |
| `in_process` | No separable dump; Dump shows — and read+map land in Map. |

For FE MFT CSV (`mft-csv`): exclusive nesting means **dump** is only the timed stdout wait on `fe-mft -o csv`; Python CSV parse, OCSF mapping, and MACB explode run under **map** (they are not folded into dump). Default `mft` (`-o ocsf-bulk`) still times Rust OCSF+MACB emit as dump by design (ADR 0013). The owner dump oracle therefore compares `mft-csv` dump to standalone `fe-mft -o csv`.

- **Other** is wall − dump − map − bulk (spawn, index create, imports). Never hidden.
- **Child CPU** is `RUSAGE_CHILDREN` user+sys around the parse; at N cores it can exceed wall time.
- Both `--sink dry` and `--sink es-local` use the same map/bulk boundaries. Bulk ms differs (dry = serialize/count; es-local = real HTTP).
- Groups whose summed wall is under **200 ms** are marked `(small)` — percentages there are noise.
- Set `TESTBED_STAGE_TIMING=0` to disable recording (overhead A/B). Default is on.
- **EVTX stage detail** is separate and off unless `FE_EVTX_STAGES=1` (legacy alias `TESTBED_EVTX_STAGES=1`). That flag splits the EVTX Python path into `loads` (`json.loads`), `map` (OCSF converter, baseline, sanitize, timestamps, document id), and `blob` (`search_blob`), and reports them with `dump`, `bulk`, and parent Python CPU share on the scorecard. Unset, the timers are not installed. See **EVTX stage detail** in the scorecard.
- **Which repeat:** `wall_time_ms` on the file row stays the **median** of the timed repeats (unchanged for speed-regression diffs). The `stages` object comes from the **median-low** repeat (the lower of the two middle walls when the repeat count is even), so `stages.wall_ms` can differ from `wall_time_ms` on even repeats; within that object, dump + map + bulk + other always equals `stages.wall_ms`.

## How to read the scorecard

Open `testbed-scorecard.md` in any text editor.

- **Machine cores** — logical CPUs on the host (used when you pass `all`).
- **Type / Parser / Cores** — artifact kind, which parser ran, and the CPU/thread cap for that row.
- **Mode** — `multi` (parser honors thread/CPU caps) or `single-core only`.
- **Completed / Partial / Failed / Unsupported** — same meanings as in the product parse status (#315):
  - **Completed** — parsed cleanly  
  - **Partial** — some records failed  
  - **Failed** — parser error  
  - **Unsupported** — recognized format or name, but no parser (or no route)
- **MiB/s** — rough throughput for that group.
- **p50 / p95 ms** — typical and slow wall times (median of timed repeats).
- **Peak RSS** — highest memory seen while parsing that group.
- **Stage split** — dump / map / bulk ms and % per type / parser / cores (see above).
- **Speedup vs 1 core** — for multi-core parsers, how much faster p50 was at N cores vs 1 core.
- **Failure clusters** — groups of similar failures (for filing fix issues — see [agent-loop.md](agent-loop.md)).
- **Diff vs pinned baseline** (or **last successful run**) — better/worse vs the pin, **per core count**. The section names the baseline **date** and **git sha**. A **speed regression** means p50 got more than **20% slower** than that reference for that parser **at that core count**. Use `--compare-previous` to also show a diff against the previous successful run.

## Privacy (please keep this)

- The library stays on your disk; the container cannot reach the internet.
- Do not paste `testbed-results.json` into chat or a PR if you are unsure — it should be content-free, but the salt file is local-only.
- Never commit real evidence into this git repository. Tests use **synthetic** fixtures only.

## Agent fix loop

When a cluster looks like a real parser bug, follow [agent-loop.md](agent-loop.md): invent a **synthetic** reproducer from the cluster description only, open an issue, fix with a regression fixture under `tests/fixtures/synthetic/`, then re-run `./scripts/testbed`.
