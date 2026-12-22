# Registry hive reader spike (notatin vs `fe-registry`)

Spike for issue #358 / issue #392. Compares today's YARP path, `notatin` 1.0.1, and a clean-room Find Evil crate (`fe-registry`) on **public sample hives only**. Production registry parsing is unchanged.

**Numbers** below come from ticket 4/5 harness runs published in [PR #443](PR #443) (public samples from YARP `hives_for_tests/` and notatin `test_data/`, SHA-256 pinned fetch into a gitignored cache). Where a figure was not published in that PR's tables, it is marked **not measured** — no invented values.

Companion license write-up: [`experiments/rust-parsers/LICENSE_REVIEW.md`](../../experiments/rust-parsers/LICENSE_REVIEW.md).

## Method

| Piece | Detail |
| --- | --- |
| Workspace | `experiments/rust-parsers/registry-spike/` (own `Cargo.lock`, Rust 1.88.0; parent workspace `exclude`) |
| Baseline | YARP git `1.0.33` via `scripts/yarp_baseline.py` — `RegistryParser`-equivalent `open_hive_with_recovery`, **no Elasticsearch** |
| Readers | `fe-registry` (AGPL-3.0-or-later); `notatin = "=1.0.1"` with **nom pinned to 7.1.3** in the spike lockfile (open `nom >=6` resolves to nom 8 and fails to build) |
| Compare key | `(key_path, value_name, type, sha256, is_deleted, deleted_kind)` |
| Deleted kinds | `unallocated` vs `slack` reported separately; YARP maps `RegistryRecover.Scanner` → unallocated and `remnant_values` → slack |
| Log replay flag | Hive-level `recovered_from_logs` for all three (not merely “log paths were supplied”) |
| notatin versions | Key/value *versions* counted in meta only — not mixed into primary JSONL |
| Speed | Wall via `time.perf_counter` around each reader process; peak RSS via `/usr/bin/time -v`; cold = N≥5 independent process starts on a freshly copied hive; warm = discard one warm-up then median of N |
| Output work | All three emit comparable JSONL only (YARP skips ES / firewall / identity enrichment) |
| Harness output | Defaults to gitignored `output/` (e.g. `pr_tables.md`) |

On-demand reproduction (not part of `make check`):

```bash
cd experiments/rust-parsers/registry-spike
./scripts/fetch-samples.sh
./scripts/truncate-samples.sh
./scripts/run-harness.sh
```

## Manifest summary

Source of truth: `experiments/rust-parsers/registry-spike/samples/manifest.json`. Binaries are **never committed**.

| Source | License | Commit | Role |
| --- | --- | --- | --- |
| [msuhanov/yarp](https://github.com/msuhanov/yarp) `hives_for_tests/` | GPL-3.0 | `125729d78cc1a72cda47e8e5d8ead260ee46a46c` | Dirty / deleted / truncated / big-data / slack synthetics + Windows-recovered references |
| [strozfriedberg/notatin](https://github.com/strozfriedberg/notatin) `test_data/` | Apache-2.0 | `ae3a70611bc37b2ca04637671ceb14ccab9d5a87` | `system` + `.log1`/`.log2`, `NTUSER.DAT`, `win7_ntuser.dat` |

| Group | Hive type | Logs | Deletions | Notes |
| --- | --- | --- | --- | --- |
| NewDirtyHive1 | synthetic | HvLE `.LOG1`/`.LOG2` | no | Windows10 recovered reference |
| OldDirtyHive | synthetic | old-format (`DIRT`) logs | no | Windows7 recovered reference; old-format replay stretch **not** done in `fe-registry` |
| DeletedDataHive | synthetic | no | yes | |
| DeletedTreeHive | synthetic | no | yes | |
| TruncatedHive | synthetic | no | no | Upstream truncated sample |
| TruncatedDirtyHive | synthetic | no | no | Upstream truncated dirty sample |
| BigDataHive | synthetic | no | no | `db` big-data values |
| SlackHive | synthetic | no | yes | Slack remnants |
| system | SYSTEM | HvLE | (live unallocated/slack present) | notatin `test_data` |
| NTUSER | NTUSER | no | (small deleted counts) | notatin `test_data` (`NTUSER.DAT` used in harness counts) |
| synthetic-trunc-* | cut from a public hive | — | — | 25/50/75% cuts via `truncate-samples.sh` |

**XP-era plain `.LOG`:** **no public sample** (manifest `unavailable` / `xp-era-plain-log`).

## Correctness

### Active / deleted counts (public samples; PR #443)

| Group | Reader | Active | Deleted | Unallocated | Slack | Active ≤1% vs YARP |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| BigDataHive | fe-registry | 2 | 0 | 0 | 0 | yes |
| BigDataHive | notatin | 2 | 0 | 0 | 0 | yes |
| BigDataHive | yarp | 2 | 0 | 0 | 0 | baseline |
| DeletedDataHive | fe-registry | 1 | 3 | 3 | 0 | yes |
| DeletedDataHive | notatin | 1 | 0 | 0 | 0 | yes |
| DeletedDataHive | yarp | 1 | 4 | 3 | 1 | baseline |
| DeletedTreeHive | fe-registry | 0 | 4 | 4 | 0 | yes |
| DeletedTreeHive | notatin | 0 | 0 | 0 | 0 | yes |
| DeletedTreeHive | yarp | 0 | 0 | 0 | 0 | baseline |
| NTUSER | fe-registry | 5523 | 1 | 1 | 0 | yes |
| NTUSER | notatin | 5523 | 2 | 1 | 1 | yes |
| NTUSER | yarp | 5523 | 3 | 2 | 1 | baseline |
| NewDirtyHive1 | fe-registry | 1 | 3 | 3 | 0 | yes |
| NewDirtyHive1 | notatin | 1 | 0 | 0 | 0 | yes |
| NewDirtyHive1 | yarp | 1 | 1 | 1 | 0 | baseline |
| OldDirtyHive | fe-registry | 0 | 1 | 1 | 0 | **NO** (see note) |
| OldDirtyHive | notatin | 0 | 0 | 0 | 0 | **NO** (see note) |
| OldDirtyHive | yarp | 1 | 0 | 0 | 0 | baseline |
| SlackHive | fe-registry | 0 | 1 | 1 | 0 | yes |
| SlackHive | notatin | 0 | 0 | 0 | 0 | yes |
| SlackHive | yarp | 0 | 0 | 0 | 0 | baseline |
| TruncatedDirtyHive | fe-registry | 0 | 0 | 0 | 0 | yes |
| TruncatedDirtyHive | notatin | 0 | 0 | 0 | 0 | yes |
| TruncatedDirtyHive | yarp | 0 | 0 | 0 | 0 | baseline |
| TruncatedHive | fe-registry | 0 | 0 | 0 | 0 | yes |
| TruncatedHive | notatin | 0 | 0 | 0 | 0 | yes |
| TruncatedHive | yarp | 0 | 0 | 0 | 0 | baseline |
| system | fe-registry | 108178 | 174 | 174 | 0 | yes |
| system | notatin | 108178 | 245 | 21 | 224 | yes |
| system | yarp | 108178 | 208 | 207 | 1 | baseline |

**OldDirtyHive:** Old-format (`DIRT`) log replay is a capped stretch and was **not** implemented in `fe-registry` (ticket #390). YARP recovers the live value; fe-registry/notatin report `old_format_log_skipped` / no applied pages. The active-count gap vs YARP is expected.

### Log replay vs Windows-recovered references

| Group | Reference | fe-registry | notatin | yarp |
| --- | --- | --- | --- | --- |
| NewDirtyHive1 | `RecoveredHive_Windows10` | **pass** (active intersection 1) | **pass** (active intersection 1) | active count matches but path/sha key differs from Windows reference (listed as fail on intersection in harness) |
| OldDirtyHive | `RecoveredHive_Windows7` | **fail** (old-format stretch not implemented) | **fail** (no old-format apply in this harness pin) | **fail** intersection for this stretch comparison |

### Deleted recovery differences (examples; public paths only)

Any deleted-count or replay disagreement is in scope even when active counts agree within 1%.

| Sample | Observation |
| --- | --- |
| DeletedDataHive | fe-registry recovers unallocated deleted keys/values (3 unallocated); notatin reports 0 deleted; YARP reports 3 unallocated + 1 slack. Example public GUID-style paths from the harness include keys under `\{d4dfedc6-…}` and `[unallocated]` placeholders (synthetic YARP fixture). |
| DeletedTreeHive | fe-registry: 4 unallocated deleted; notatin and YARP: 0 deleted on this sample. |
| NewDirtyHive1 | After HvLE replay, deleted residual counts differ (fe-registry 3 unallocated vs YARP 1); active live value agrees. |
| SlackHive | fe-registry labels 1 unallocated deleted; YARP/notatin report 0 (YARP's slack remnant mapping may not surface the same cell as a JSONL row on this tiny fixture). |
| NTUSER / system | Active counts match within 1%. Deleted totals differ: fe-registry leans unallocated-only; notatin reports more slack on `system` (224 slack vs YARP 1); YARP mixes scanner hits + remnants. Treat as **agreement on live tree, disagreement on forensic recovery policy** — not as absolute ground truth. |

### Truncated hives and robustness

| Check | Result |
| --- | --- |
| Upstream TruncatedHive / TruncatedDirtyHive | All three readers: 0 active / 0 deleted in PR #443 counts; fe-registry sets `truncated` and returns partial/empty without panic |
| Synthetic 25/50/75% cuts | Produced by `truncate-samples.sh`, staged as `synthetic-trunc-*` groups in the harness. **Per-reader count/RSS tables for those cuts: not measured** in the published PR #443 summary (full local `output/pr_tables.md` is gitignored) |
| Property / bit-flip tests | `fe-registry`: `bit_flip_and_truncation_never_panic`, proptest `random_buffers_do_not_panic` / `bit_flipped_synthetic_hive_does_not_panic` (64 cases). `registry-compare`: empty/truncated prefix tests + panic catch in the binary. Offline `scripts/test_harness_failures.sh` covered by `scripts/check` |
| Fuzz | `fe_registry_fuzz` target in `.github/workflows/rust-parser-fuzz.yml` |

## Speed and peak memory

Method matches `scripts/run-harness.sh` (see Method). Figures from PR #443; median of N≥5.

| Group | Reader | Mode | Median wall (s) | Median peak RSS (bytes) |
| --- | --- | --- | ---: | ---: |
| BigDataHive | yarp | cold | 0.801 | 115216384 |
| BigDataHive | fe-registry | cold | 0.003 | 2801664 |
| BigDataHive | notatin | cold | 0.003 | 3026944 |
| NTUSER | yarp | cold | 1.262 | 116342784 |
| NTUSER | fe-registry | cold | 0.030 | 8564736 |
| NTUSER | notatin | cold | 0.039 | 7094272 |
| system | yarp | cold | 8.838 | 179519488 |
| system | fe-registry | cold | 0.561 | 100945920 |
| system | notatin | cold | 3.481 | 162779136 |
| system | yarp | warm | 8.806 | 179535872 |
| system | fe-registry | warm | 0.623 | 100937728 |
| system | notatin | warm | 3.494 | 162734080 |

**Not measured** in the published PR #443 summary: cold/warm benches for DeletedDataHive, DeletedTreeHive, NewDirtyHive1, OldDirtyHive, SlackHive, Truncated*, and synthetic truncations; warm benches for BigDataHive and NTUSER. Re-run `./scripts/run-harness.sh` locally for the full matrix (output stays gitignored).

On the large public `system` hive, `fe-registry` is ~15× faster cold than YARP and ~6× faster than notatin, with lower peak RSS than notatin (~101 MB vs ~163 MB) while matching the live active count (108178).

## License review (summary)

Full detail: [`LICENSE_REVIEW.md`](../../experiments/rust-parsers/LICENSE_REVIEW.md).

| Component | License | Notes |
| --- | --- | --- |
| `fe-registry`, `registry-compare` | AGPL-3.0-or-later | Aligned with Find Evil Core; generic deps only (`serde_json`, `sha2`, `thiserror`, …) |
| `notatin` 1.0.1 | Apache-2.0 | Direct + transitive tree in this lockfile: MIT / Apache-2.0 / Unlicense / CC0 / MIT-0 / Unicode-3.0 / **Zlib** / **Apache-2.0 WITH LLVM-exception** (and duals) — no GPL/LGPL; AGPL-compatible as libraries (counsel flag for static link into AGPL harness) |
| YARP 1.0.33 | GPL-3.0 | Baseline only; **own process**, never linked into Rust |
| Sample data (YARP hives) | GPL-3.0 | Fetched only, never committed |
| Sample data (notatin) | Apache-2.0 | Fetched only, never committed |
| Metz REGF format doc | GFDL | Spec-only; no GFDL text in repo |
| Existing `fe-compare` | MIT OR Apache-2.0 | Links AGPL `fe-evtx` / `fe-mft` — **flag for counsel** (spike harness itself is AGPL) |

## Maintenance risk (`notatin`)

| Fact | Detail |
| --- | --- |
| crates.io | Last release **1.0.1** (August 2023) |
| GitHub | Commits observed through **October 2025** without a matching crates.io release |
| Build | Fails with fresh resolution unless **nom is pinned to 7.1.3** (this spike lockfile does that; README documents `cargo update -p nom@8.0.0 --precise 7.1.3`) |
| Ownership | Third-party; Find Evil does not control correctness or release cadence |

## Recommendation

**Proceed with `fe-registry` as the production registry reader direction** (finish old-format log replay, harden deleted/slack policy against YARP, then replace the YARP subprocess path behind the existing parser interface). Keep `notatin` only as a comparison oracle in the spike workspace if useful — do not adopt it as the production dependency given the stale crates.io release, nom pin fragility, weaker deleted recovery on the public deletion fixtures, and slower/`RSS`-heavier parse of the large `system` sample.

Rationale in one line: FE-owned AGPL crate already matches live active counts within 1% on every non-stretch sample, recovers more unallocated deletions than notatin on the public deletion hives, passes NewDirtyHive1 HvLE replay against the Windows10 reference, and is materially faster and leaner than YARP/notatin on `system`.

## Proposed follow-up tickets (not filed)

Rough sizes: **S** (~1 focused PR), **M** (multi-day / multi-module), **L** (cross-layer).

| # | Title | Size | Notes |
| --- | --- | --- | --- |
| 1 | `fe-registry`: old-format (`DIRT`) `.LOG`/`.LOG1`/`.LOG2` replay | M | Closes OldDirtyHive gap vs YARP / Windows7 reference |
| 2 | Align deleted/slack policy + golden fixtures vs YARP public hives | M | Record-level diffs on DeletedDataHive / system slack |
| 3 | Production adapter: replace YARP open+recover behind `RegistryParser` (feature-flagged) | L | Keep JSONL/ES shape; no OCSF yet |
| 4 | Backend image: build/install `fe-registry` dump binary (like `fe-evtx`/`fe-mft`) | M | Touches Dockerfile — explicitly deferred from this spike |
| 5 | Testbed hookup for registry scorecard (image + schema if needed) | M | Spec v2 deferred; needs image change |
| 6 | OCSF mapping for registry keys/values | M | Blocked on stable reader output |
| 7 | Amcache / ShimCache / ShellBags on `fe-registry` | L | Downstream consumers of the same hive reader |
| 8 | ~~Retire dual ShellBags hive path once FE reader covers bags~~ | M | Done early via YARP `hive_reader` (#367 / #407); FE swap still follows (7) |
| 9 | Counsel review of LICENSE_REVIEW.md (GFDL spec-only; `fe-compare` MIT+AGPL link) | S | Process, not code |

---

*Spike code: `experiments/rust-parsers/registry-spike/`. Production `registry_recovery.py`, ES mappings, OCSF, testbed schema, backend Dockerfile, and root `experiments/rust-parsers/Cargo.lock` were not modified by this report ticket.*
