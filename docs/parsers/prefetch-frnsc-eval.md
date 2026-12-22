# Prefetch: `frnsc-prefetch` (MIT) vs libscca evaluation

Evaluation for issue #399 (ticket B of approved parent issue #365). **Comparison only** — production still uses `libscca-python` / `pyscca` via `prefetch.py`. Harness lives under `experiments/rust-parsers/prefetch-spike/` and is **not** part of `make check` / `make verify`.

Numbers below come from a harness run on machine `cursor` (`Linux-6.12.115+-x86_64-with-glibc2.39`), `libscca-python==20260527` (production pin), `frnsc-prefetch` **0.13.4**, Rust **1.88.0**. Re-run with `./scripts/run-harness.sh` to refresh gitignored `output/` dumps; the field tables in this write-up are the committed record required by #399.

## Method

| Piece | Detail |
| --- | --- |
| Baseline | `pyscca` from `libscca-python==20260527`, field shape aligned with `backend/processor/parsers/prefetch/prefetch.py` / `record_to_ocsf` |
| Candidate | `frnsc-prefetch` 0.13.4 via `prefetch-compare` CLI (`forensic-rs` VFS open) |
| Fields | executable name, prefetch hash, format version, run count, all last-run times (raw FILETIME + second-truncated + sub-second display), loaded files / file-metrics filenames, volumes (device path, serial, creation time) |
| OCSF identity | Identical to what production emits **today** at **second** precision (`%Y-%m-%d %H:%M:%S`); sub-second FILETIME precision flagged separately |
| Win7 / format 23 | Production `prefetch.py` loops `range(8)` with **no** `try`/`except`. libscca 20260527 raises `OSError` for out-of-bounds last-run indices on format 23, so production `parse_file` aborts. The harness catches that only to dump informational fields — **Win7 is excluded from the OCSF-identical switch gate** |
| MAM on Linux | If frnsc cannot decompress MAM → record **unsupported** (blocking for a switch), not a harness crash |
| Speed | Median of **N=7** runs, same machine; single-file (new process per file) and batch (all manifest samples in one timed scope) |

## Samples (public only)

Source of truth: `experiments/rust-parsers/prefetch-spike/samples/manifest.json`. Binaries are fetched into a gitignored cache and **never committed**. `routing_golden/prefetch_*.bin` fixtures do **not** count.

| Sample id | Format | MAM | Upstream | Licence | URL (pinned) |
| --- | ---: | --- | --- | --- | --- |
| `win7-cmd-format23` | 23 | no | Eric Zimmerman Prefetch test set via [Sootmark/prefetch](https://github.com/Sootmark/prefetch) `tests/fixtures/pf/ez/Win7/CMD.EXE-4A81B364.pf` @ `11db25c…` | **MIT** | raw.githubusercontent.com/Sootmark/prefetch/11db25c…/…/CMD.EXE-4A81B364.pf |
| `win10-cmd-format30-mam` | 30 | yes | Same tree `…/ez/Win10/CMD.EXE-D269B812.pf` | **MIT** | …/CMD.EXE-D269B812.pf |
| `win11-am-delta-format31-mam` | 31 | yes | plaso test data via Sootmark `…/plaso/AM_DELTA_PATCH_1.443.990.0.EX-7037CF86.pf` (PECmd oracle: Version=Windows 11) | **Apache-2.0** | …/AM_DELTA_PATCH_1.443.990.0.EX-7037CF86.pf |

**Unavailable substitutes:** none. Public redistributable Win7 (23), Win10 MAM (30), and Win11 (31) samples were found; no engagement files were used.

SHA-256 pins are in the manifest.

## Field-by-field results

Per #399, each sample has a committed match / mismatch / unsupported table. Run times are shown as raw FILETIME integers, second-truncated OCSF/production strings, and sub-second display (precision gap).

### Summary

| Sample | Overall | OCSF-identical (switch gate) | Notes |
| --- | --- | --- | --- |
| `win7-cmd-format23` | **revisit** | **no** (excluded) | Production last-run `range(8)` raises `OSError` on indices 1–7. Harness pads those slots for an informational dump; readers match after padding, but that is **not** production behaviour. |
| `win10-cmd-format30-mam` | **match** | **yes** | MAM decompresses on Linux in frnsc. All gated fields match. **Informational:** `forensic-rs` `Filetime` calendar helpers disagree with correct UTC by one day for some late-December 2015 run times; raw FILETIME integers still match. |
| `win11-am-delta-format31-mam` | **match** | **yes** | MAM + format 31 OK on both readers with production libscca pin. |

### Sample `win7-cmd-format23` — **revisit** (excluded from switch gate)

OCSF-identical at production second precision: **no**.

Production behaviour: `prefetch.py` `for x in range(8): scca.get_last_run_time_as_integer(x)` raises `OSError` for indices **1–7** on this format-23 file (`invalid last run time index value out of bounds`). The table below uses harness-padded `N/A` for those slots so field values can still be compared between readers — **informational only**, not a claim that production emits this record.

| Field | libscca (harness) | frnsc-prefetch | Result | Note |
| --- | --- | --- | --- | --- |
| `executable_name` | `CMD.EXE` | `CMD.EXE` | match | |
| `prefetch_hash` | `4A81B364` | `4A81B364` | match | |
| `format_version` | `23` | `23` | match | |
| `run_count` | `2` | `2` | match | |
| `last_run_filetimes` | `[130974496025151093]` | `[130974496025151093]` | match | exact 100 ns FILETIME integers |
| `last_run_times_seconds` (OCSF / production shape) | `["2016-01-16 20:26:42", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A"]` | same (UTC-from-FILETIME) | match | harness-padded; production raises before emitting |
| `last_run_times_raw` (sub-second) | `["2016-01-16 20:26:42.515", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A"]` | same | match | precision gap vs production seconds |
| `last_run_times_seconds` (forensic-rs `Filetime`) | (libscca seconds) | `["2016-01-16 20:26:42", "N/A", …]` | match | informational |
| `loaded_files` | 16 filenames, order-sensitive | identical list | match | e.g. `\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32\NTDLL.DLL`, … |
| `file_metrics_filenames` | 16 entries | identical | match | same paths as loaded files on this sample |
| `volumes.count` | `1` | `1` | match | |
| `volumes[0].device_path` | `\DEVICE\HARDDISKVOLUME2` | `\DEVICE\HARDDISKVOLUME2` | match | |
| `volumes[0].serial_number` | `88008C2F` | `88008C2F` | match | |
| `volumes[0].creation_filetime` | `130974525181093750` | `130974525181093750` | match | |
| `volumes[0].creation_time_seconds` | `2016-01-16 21:15:18` | `2016-01-16 21:15:18` | match | |

### Sample `win10-cmd-format30-mam` — **match**

OCSF-identical at production second precision: **yes**.

| Field | libscca | frnsc-prefetch | Result | Note |
| --- | --- | --- | --- | --- |
| `executable_name` | `CMD.EXE` | `CMD.EXE` | match | |
| `prefetch_hash` | `D269B812` | `D269B812` | match | |
| `format_version` | `30` | `30` | match | |
| `run_count` | `55` | `55` | match | |
| `last_run_filetimes` | `[130971028239810694, 130968665427887265, 130964236484058698, 130964236487268912, 130964062909356554, 130964062913441634, 130960717496670183, 130948652615798615]` | identical | match | exact 100 ns FILETIME integers |
| `last_run_times_seconds` (OCSF / production) | `["2016-01-12 20:07:03", "2016-01-10 02:29:02", "2016-01-04 23:27:28", "2016-01-04 23:27:28", "2016-01-04 18:38:10", "2016-01-04 18:38:11", "2015-12-31 21:42:29", "2015-12-17 22:34:21"]` | identical (UTC-from-FILETIME) | match | production `strftime` seconds |
| `last_run_times_raw` (sub-second) | `["2016-01-12 20:07:03.981", "2016-01-10 02:29:02.788", "2016-01-04 23:27:28.405", "2016-01-04 23:27:28.726", "2016-01-04 18:38:10.935", "2016-01-04 18:38:11.344", "2015-12-31 21:42:29.667", "2015-12-17 22:34:21.579"]` | identical | match | precision gap vs OCSF seconds |
| `last_run_times_seconds` (forensic-rs `Filetime`) | (libscca seconds above) | `["2016-01-12 20:07:03", "2016-01-10 02:29:02", "2016-01-04 23:27:28", "2016-01-04 23:27:28", "2016-01-04 18:38:10", "2016-01-04 18:38:11", "2015-12-30 21:42:29", "2015-12-16 22:34:21"]` | **mismatch** | informational; off-by-one day on last two slots — **not** part of OCSF gate |
| `loaded_files` | 62 filenames, order-sensitive | identical list | match | |
| `file_metrics_filenames` | 62 entries | identical | match | frnsc `metrics[].file` |
| `volumes.count` | `2` | `2` | match | |
| `volumes[0].device_path` | `\VOLUME{01d12173f395296c-66f451bc}` | same | match | |
| `volumes[0].serial_number` | `66F451BC` | `66F451BC` | match | |
| `volumes[0].creation_filetime` | `130922646062049644` | same | match | |
| `volumes[0].creation_time_seconds` | `2015-11-17 20:10:06` | same | match | |
| `volumes[1].device_path` | `\VOLUME{01d1217a9c4c6779-8c9f49ec}` | same | match | |
| `volumes[1].serial_number` | `8C9F49EC` | `8C9F49EC` | match | |
| `volumes[1].creation_filetime` | `130922674662434681` | same | match | |
| `volumes[1].creation_time_seconds` | `2015-11-17 20:57:46` | same | match | |

### Sample `win11-am-delta-format31-mam` — **match**

OCSF-identical at production second precision: **yes**.

| Field | libscca | frnsc-prefetch | Result | Note |
| --- | --- | --- | --- | --- |
| `executable_name` | `AM_DELTA_PATCH_1.443.990.0.EX` | `AM_DELTA_PATCH_1.443.990.0.EX` | match | |
| `prefetch_hash` | `7037CF86` | `7037CF86` | match | |
| `format_version` | `31` | `31` | match | |
| `run_count` | `1` | `1` | match | |
| `last_run_filetimes` | `[134146862246686325]` | `[134146862246686325]` | match | exact 100 ns FILETIME integers |
| `last_run_times_seconds` (OCSF / production) | `["2026-02-04 13:43:44", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A"]` | identical (UTC-from-FILETIME) | match | |
| `last_run_times_raw` (sub-second) | `["2026-02-04 13:43:44.668", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A"]` | identical | match | precision gap vs OCSF seconds |
| `last_run_times_seconds` (forensic-rs `Filetime`) | (libscca seconds) | identical | match | informational |
| `loaded_files` | 18 filenames, order-sensitive | identical list | match | |
| `file_metrics_filenames` | 18 entries | identical | match | |
| `volumes.count` | `1` | `1` | match | |
| `volumes[0].device_path` | `\VOLUME{01dc94cf1f08c4a4-bc1f1bfc}` | same | match | |
| `volumes[0].serial_number` | `BC1F1BFC` | `BC1F1BFC` | match | |
| `volumes[0].creation_filetime` | `134145706214081700` | same | match | |
| `volumes[0].creation_time_seconds` | `2026-02-03 05:37:01` | same | match | |

### Precision gap (flagged separately)

- Production truncates run times to whole seconds before OCSF `time` (unix ms).
- frnsc / forensic-rs retain 100 ns FILETIME precision (`last_run_times_raw` above).
- **OCSF-identical** in this report means second-truncated equality after converting frnsc FILETIMEs with a correct UTC formula (same as libscca’s FILETIME integer → UTC), **not** via `forensic-rs` `Display` / `Filetime::{year,month,day,…}` on every value.

### MAM on Linux

**Not unsupported.** `frnsc-prefetch` 0.13.4 decompressed both MAM samples (formats 30 and 31) on this Linux host.

## Speed (median of 7)

| Mode | Label | libscca median (s) | frnsc-prefetch median (s) |
| --- | --- | ---: | ---: |
| single | `win7-cmd-format23` | 0.038683 | 0.000807 |
| single | `win10-cmd-format30-mam` | 0.030756 | 0.001438 |
| single | `win11-am-delta-format31-mam` | 0.039161 | 0.001132 |
| batch | all three samples | 0.001472 | 0.003133 |

Single-file timings include process start (Python+pyscca vs small Rust binary). Batch libscca keeps one interpreter; batch frnsc still starts one process per file in this harness, so batch favour libscca here. Cold/warm page-cache nuance was not the focus — wall medians on one machine only.

## Licence review (transitive)

Aligned with `experiments/rust-parsers/LICENSE_REVIEW.md` style. Find Evil Core remains AGPL-3.0-or-later.

| Component | Role | Licence |
| --- | --- | --- |
| `libscca-python` / libscca (production today) | Baseline | **LGPL-3.0-or-later** |
| `frnsc-prefetch` 0.13.4 | Candidate parser | **MIT** |
| `forensic-rs` 0.13.1 | frnsc dependency (VFS, `Filetime`) | **MIT** |
| `prefetch-compare` (this spike) | Harness CLI | **AGPL-3.0-or-later**, `publish = false` |
| `serde_json` (+ `serde`, `itoa`, `zmij`, …) | Harness JSON dump | **MIT OR Apache-2.0** (and MIT for `zmij`) |
| `memchr` | Via `serde_json` | **Unlicense OR MIT** |

`prefetch-compare` resolve tree (from this spike’s `Cargo.lock` / `cargo metadata`): MIT, MIT OR Apache-2.0, Unlicense OR MIT (`memchr`), and `(MIT OR Apache-2.0) AND Unicode-3.0` (`unicode-ident`). **No GPL/LGPL crates** in that tree. Sample binaries: MIT / Apache-2.0 as above; fetched only.

Counsel should still confirm shipping a future production binary that statically links MIT `frnsc-prefetch` + `forensic-rs` next to AGPL Find Evil Core (same class of question as other Rust experiment notices).

## Recommendation

**revisit** — #399 allows **switch** only when OCSF Process Activity output is identical on **every** sample. That bar is not met:

| Format / sample | Recommendation | Reason |
| --- | --- | --- |
| Win7 / format 23 (`win7-cmd-format23`) | **revisit / stay** | Production `prefetch.py` last-run `range(8)` raises `OSError` on out-of-bounds slots with libscca 20260527. Harness padding is informational only; Win7 is **excluded** from the OCSF-identical switch gate until production last-run handling is fixed and re-compared without a baseline patch. |
| Win10 MAM / format 30 | fields **match** (gated) | Would support a switch *if* every sample cleared the gate. |
| Win11 / format 31 | fields **match** (gated) | Same. |

Until Win7 production parity is established (or production’s format-23 failure is accepted as out of scope with an explicit lead decision), do **not** switch. Production stays on libscca.

If a later follow-up revisits a partial or full switch, it must still:

1. Convert FILETIME with a correct UTC path (do **not** rely on `forensic-rs` `Filetime` calendar/`Display` for OCSF timestamps — off-by-one day observed on some values).
2. Source `prefetch_hash` from the SCCA header or the conventional `NAME-HHHHHHHH.pf` filename (`PrefetchFile` does not expose the hash).
3. Keep second truncation so OCSF `time` matches today’s emitter.
4. Fix production format-23 last-run index bounds (or document the abort) before claiming Win7 OCSF identity.

## Reproduce

```bash
cd experiments/rust-parsers/prefetch-spike
python3 -m venv .venv && .venv/bin/pip install 'libscca-python==20260527'
export LIBSCCA_PYTHON="$PWD/.venv/bin/python"
./scripts/run-harness.sh
```
