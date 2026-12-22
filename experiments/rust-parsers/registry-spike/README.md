# Registry hive reader spike workspace

Separate Cargo workspace for the registry spike (#358 / #388–#391). Kept out of the
parent `experiments/rust-parsers` workspace (`exclude`) so the backend Docker
image and root `Cargo.lock` stay untouched.

## Layout

| Path | Role |
| --- | --- |
| `fe-registry/` | AGPL-3.0-or-later clean-room REGF reader (`publish = false`) |
| `registry-compare/` | AGPL-3.0-or-later harness: `fe-registry` + `notatin = "=1.0.1"` |
| `samples/manifest.json` | Public sample URLs, commits, licenses, SHA-256 |
| `scripts/fetch-samples.sh` | Download + SHA-256 verify into gitignored `cache/` |
| `scripts/truncate-samples.sh` | Synthetic 25/50/75% truncations under `cache/truncated/` |
| `scripts/yarp_baseline.py` | YARP/RegistryParser-path JSONL emitter (no ES) |
| `scripts/compare_jsonl.py` | Record-level comparison + Markdown tables |
| `scripts/run-harness.sh` | On-demand fetch → three readers → compare + bench |
| `scripts/test_harness_failures.sh` | Offline failure-path checks (no sample download) |
| `output/` | Default harness/run output (**gitignored**) |
| `rust-toolchain.toml` | Pinned to Rust 1.88.0 |

### Dependency licenses (harness readers)

- **notatin** `=1.0.1` — Apache-2.0
- **nom** (pinned 7.1.3 in this workspace lockfile) — MIT
- **yarp** git `1.0.33` — GPL-3.0
- **fe-registry** / **registry-compare** (this spike) — AGPL-3.0-or-later

### `fe-registry` CLI

```bash
cargo run -p fe-registry -- /path/to/hive
cargo run -p fe-registry -- /path/to/hive /path/to/hive.LOG1 /path/to/hive.LOG2
# optional: --meta prints truncated / recovered_from_logs / old_format_log_skipped on stderr
```

Each stdout line is one JSON object: `key_path`, `value_name`, `type`, `sha256`,
`data_size`, `last_write_time`, `is_deleted`, `deleted_kind` (`unallocated` /
`slack` when recovered), `recovered_from_logs` (true after HvLE replay).

Old-format (`DIRT`) transaction logs are detected but not replayed in this spike
(stretch goal left for a follow-up); `--meta` reports `old_format_log_skipped`.

### Comparison harness (`registry-compare`)

```bash
cargo run -p registry-compare -- \
  --reader both --hive /path/to/hive [--log1 L1] [--log2 L2] \
  --out-dir output --group SampleGroup
```

Calls `fe-registry` and `notatin = "=1.0.1"` (public API only). **nom is pinned to
7.1.3 in this workspace `Cargo.lock`** (open `nom >=6` resolves to nom 8 and fails
to build). After regenerating the lockfile, re-pin with:

```bash
cargo update -p nom@8.0.0 --precise 7.1.3
```

notatin key/value *versions* are counted in `*.meta.json` and are **not** mixed
into the primary JSONL used for record-level comparison.

### YARP baseline (own process)

```bash
# From repo root, with backend on PYTHONPATH (Django offline like the testbed):
PYTHONPATH=backend DJANGO_SETTINGS_MODULE=file_processor.settings \
  python3 experiments/rust-parsers/registry-spike/scripts/yarp_baseline.py \
  /path/to/hive -o output/group.yarp.jsonl
```

Uses `open_hive_with_recovery` (same path as `RegistryParser`) with **no
Elasticsearch**. Hashes `value.data_raw()`. Maps `remnant_values` →
`deleted_kind=slack` and `RegistryRecover.Scanner` → `unallocated`.

### On-demand full run

```bash
./scripts/fetch-samples.sh
./scripts/run-harness.sh          # writes gitignored output/pr_tables.md
# or: ./scripts/run-harness.sh --skip-fetch --repeats 5
# Partial reader failures abort unless: ./scripts/run-harness.sh --keep-going
```

Benchmarks (must match `scripts/run-harness.sh`):

- **Cold:** N≥5 *independent* trials. Each trial is a new process start reading a
  **freshly copied** hive path (new inode) with sibling logs, then best-effort
  `os.posix_fadvise(..., POSIX_FADV_DONTNEED)` on that copy before timing. Full
  OS page-cache drop still requires root; fresh copy + fadvise is the documented
  unprivileged cold measurement.
- **Warm:** discard one warm-up, then median of N on the staged hive path.
- **Peak RSS:** `/usr/bin/time -v` (`Maximum resident set size`); wall via
  `time.perf_counter` around the reader process.
- Any non-zero reader exit code fails the harness (cold and warm).

Synthetic 25/50/75% truncations from `truncate-samples.sh` are staged as their own
`synthetic-trunc-*` groups (harness fails if they are missing).

Output-work note: all three readers emit comparable JSONL only (YARP skips ES /
firewall / identity enrichment).

`recovered_from_logs` is hive-level for all three readers (YARP
`open_hive_with_recovery` recovered flag; fe-registry HvLE `applied`; notatin
parse-log “Applied transaction log(s)” / transaction-log cell state — not merely
that log paths were supplied).
## Public samples only

Samples come from YARP `hives_for_tests/` (GPL-3.0 data) and notatin
`test_data/` (Apache-2.0). Binaries are never committed. XP-era plain `.LOG`
companions: **no public sample** (see `unavailable` in the manifest).

```bash
./scripts/fetch-samples.sh
./scripts/truncate-samples.sh
```

## Tests

```bash
cargo test --offline
./scripts/test_harness_failures.sh   # offline; no sample download
python3 -m unittest scripts.test_compare_jsonl -v
```

`scripts/check` runs `cargo test --offline` plus the offline harness failure script
from the repo root (skips with a one-line notice if `cargo` is missing). Do not
download samples as part of `make check`.
