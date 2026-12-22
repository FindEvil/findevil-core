# Parser CSV audit and in-house parser candidates

Tracking: issue #345. Parent: issue #320. Related: PR #337, issue #339.

Public sample files and repo fixtures only. No client or pilot evidence.

---

## Plain-English summary

- **Only one live Elasticsearch path still uses CSV (behind kill switch / fallback):** `$MFT`. The Rust `fe-mft` tool can emit CSV rows (`-o csv`), while default production ingest uses `-o ocsf-bulk`.
- **That CSV hop is the bottleneck.** On the dual-MFT testbed (#337 / #339), dumping the file was ~**4%** of the time; Python CSV→OCSF (including `json.dumps` / `json.loads`) was ~**96%**. Shipping bulk to a dry Elasticsearch sink was under 1%.
- **Every other registered parser already avoids CSV on the way to Elasticsearch.** Most speak JSON lines (JSONL/NDJSON) or stay in Python memory. ShellBags and USN still *can* print CSV from their CLI, but the product path forces OCSF JSONL.
- **We never use pandas for these parsers.** Conversion is `csv.DictReader` (MFT only), hand-built dicts, and `json.dumps` / `json.loads`.
- **Biggest speed win next:** make the Find Evil MFT dump emit OCSF NDJSON (or an equally lean structured stream) and skip CSV/`dumps`/`loads` (#339).
- **Biggest product gap next:** reserved indices for **Amcache**, **ShimCache**, and **SRUM** still need dedicated ingest. Amcache.hve is only dumped as raw registry cells; ShimCache/SRUM have no full parser yet. Jump Lists ingest via `jumplist2es` (custom + automatic + AppID name table).
- **Ryan’s registry ask fits:** we already recover `.LOG` / `.LOG1` / `.LOG2` and deleted keys with YARP (GPL-3.0). An in-house Rust hive reader (evaluate Apache-2.0 `notatin`, or a clean-room FE crate) would own speed, correctness, and licensing long-term.
- **EVTX dump is already past the CSV problem** (JSONL from `fe-evtx`); remaining cost is Python OCSF mapping. FE Rust EVTX/MFT dumps ship as the only image binaries.

---

## 1. Inventory (grep-backed)

Canonical dispatch: `backend/processor/parser_registry.py` (`PARSER_MODULE_PATHS` / `PARSER_CLASSES`).  
Repo-wide: **no** `import pandas` / `read_csv` under `backend/processor/`.  
CSV module usage on the **Elasticsearch path:** **MFT only** (`mft.py` → `csv.DictReader`).

### 1.1 Uses CSV on the Elasticsearch path

| Artifact | Tool / binary | Code path | Temp file vs stream | Python conversion | OCSF in Python? | Cost |
|---|---|---|---|---|---|---|
| **`$MFT`** → index `mft` | Find Evil `fe-mft` (`-o ocsf-bulk` default; `-o csv` fallback) | `MFTParser.parse` → `process_csv_stream_to_elasticsearch` (`mft2es.py`); `csv_to_ocsf_jsonl` (`mft.py`) | **Stdout stream** (`Popen` stdout pipe). Err goes to a temp `*.fe-mft.err` file only — **no temp CSV** | `csv.DictReader` → `_row_to_ocsf_events` → `json.dumps` JSONL lines → `json.loads` when building bulk actions | **Yes** (`mft.py`) | **Measured** (#337/#339): dump ~4%, Python CSV→OCSF→actions ~96%, dry bulk &lt;1% on amplified public `$MFT` (~50 MiB, dry sink). Repo e2e `$MFT` in `frontend/findevilanalyzer/e2e/fixtures/public-evtx-mft.zip` is only ~200 KiB — too small to re-split % here |

**Evidence**

- `mft2es.py`: `cmd = [..., "-o", "csv", ...]`; `process_csv_stream_to_elasticsearch(proc.stdout, ...)`.
- `mft.py`: `reader = csv.DictReader(f)` then `json.dumps(event, ...)`.
- `mft2es.py` `_iter_actions_from_csv`: `json.loads(line)` on those dumps.
- Deprecated leftover (not registered): `mft/csv2json2es.py` also uses `csv.DictReader`.

### 1.2 Registered parsers that do **not** use CSV to Elasticsearch

| Artifact | Index | Tool / library | Code path | Interchange | OCSF in Python? | Cost note |
|---|---|---|---|---|---|---|
| EVTX | `evtx` → physical `evtx-v2` | `fe-evtx -o jsonl` | `EVTXParser.parse` (`evtx/evtx.py`) → `evtx_to_ocsf` | JSONL **stdout stream** | Yes (`evtx_ocsf.py`) | **Estimate:** dump is fast (see `experiments/rust-parsers/REPORT.md`); Python OCSF mapping is the larger share on busy channels — same *shape* as MFT’s problem, but interchange is already JSONL not CSV |
| Prefetch | `prefetch` | `pyscca` (libscca-python) | `PrefetchParser.parse` → `prefetch.py --ocsf` (`prefetch2es.py`) | Temp **JSONL** file | Yes | **Estimate:** small files; CSV not on path. `import csv` in `prefetch.py` is unused (no `csv.*` calls) |
| USN `$UsnJrnl` | `usnjrnl` | In-house Python (`usnjrnl.py`) | `USNParser.parse` (`usn.py`) | Temp **JSONL**; CLI `--csv` exists but ES path uses `--ocsf` | Yes | **Estimate:** parse + OCSF in one process; no CSV tax on ES path |
| Registry hives (incl. Amcache.hve as hive type) | `registry` | **yarp** | `RegistryParser.parse` (`registry/registry.py`) + `registry_recovery.py` | In-process dicts → ES (no CSV/JSONL hop) | **No** (flat key/value schema) | **Estimate:** dominated by hive walk + recovery, not serialization format |
| UAL (`Current.mdb` etc.) | `useraccesslogging` | **pyesedb** | `UALParser.parse` → `ual.py --ocsf` (`ual2es.py`) | JSONL **stdout** (`iter_process_stdout`) | Yes | **Estimate:** ESE walk cost; default CLI without `--ocsf` is `\|\|`-delimited text, **not** used by ES |
| ShellBags | `shellbags` | **yarp** via `hive_reader` + local shell items | `ShellBagsParser.parse` → `shellbags.py -o jsonl` | JSONL **stdout** | Yes | CLI **default** is JSONL (`choices=["csv","json","jsonl"]`, default `"jsonl"`); CSV is opt-in only (`-o csv`) for analysts. **ES** still passes `-o jsonl` |
| LNK | `lnk` | In-house MS-SHLLINK (`lnk.py`) | `LnkParser.parse` → `lnk.py -o jsonl` | Temp **JSONL** | Yes | **Estimate:** small files; no CSV |
| `$LogFile` | `logfile` | **dfir_ntfs** | `LogFileParser.parse` → `logfile.py --ocsf` | Temp **JSONL** | Yes | **Estimate:** redo-op filtering in Python after library parse |
| Browser activity | `browser_activity` | sqlite3 + pyesedb (WebCache) | `BrowserActivityParser.parse` in-process | In-memory JSONL string join | Yes | **Estimate:** DB I/O bound |
| ActivitiesCache | `activities_cache` | sqlite3 | `ActivitiesCacheParser.parse` in-process | In-memory JSONL | Yes | **Estimate:** small DBs |
| Defender MPLog | `defender` | Pure Python regex | `MPLogParser.parse` (`mplog.py`) | In-memory OCSF list | Yes | **Estimate:** line-scan bound |
| PowerShell ConsoleHistory | `powershell` | Pure Python text | `ConsoleHistoryParser.parse` | Temp **JSONL** | Yes | **Estimate:** trivial |

### 1.3 Present under `parsers/` but not a registered ES artifact path

| Path | Notes |
|---|---|
| `mft/csv2json2es.py` | Deprecated CSV→JSONL→ES; **not** in `parser_registry.py` |
| `shellitems/jump_lists/` (and recycle_bin, thumbcache, mtp_devices, recent_docs, control_panel README stubs) | Jump lists: `jumplist2es` for automatic + custom destinations; other stubs still planned |
| `detection/*` | Sigma / findings into `findings` — not scanner artifact CSV |

### 1.4 Product indices reserved but without a dedicated parser

From `tenant_es.py` / detection log-source maps / investigation tools: **`amcache`**, **`shimcache`**, **`srum`**, **`jumplist`**.

| Index name | What happens today |
|---|---|
| `amcache` | `Amcache.hve` matches `registry.yaml` / `file_type_detector.py` and is ingested as hive_type `AMCACHE` into **`registry`**, not a structured Amcache document model |
| `shimcache` | No parser / YAML scanner; AppCompatCache blob in SYSTEM is not decoded |
| `srum` | Collection hints exist; no `PARSER_MODULE_PATHS` entry |
| `jumplist` | `jumplist2es` ingests automatic + custom destinations |

---

## 2. Cost detail

### 2.1 Measured: MFT (authoritative)

Source: dual-MFT testbed work in **#337** (merged) and follow-up **#339**, on an amplified **public** `$MFT` (~50 MiB) with `--sink dry`:

| Stage | Share of wall time |
|---|---|
| `fe-mft -o csv` (Rust parse + CSV text) | ~**4%** |
| Python CSV → OCSF → bulk actions (`csv.DictReader`, mapping, `json.dumps` / `json.loads`) | ~**96%** |
| Dry bulk send | **&lt;1%** |

Pipeline shape for CSV mode: `fe-mft -o csv` → stdout → Python → `streaming_bulk`. Already streamed (no temp CSV file).

### 2.2 Per-parser splits (scorecard)

Per-parser dump / map / bulk splits now come from the parser testbed scorecard’s **Stage split (dump / map / bulk)** section (`./scripts/testbed`, see [`docs/testbed/README.md`](../testbed/README.md) and issue #361). Run against the pinned public-sample corpus (`./scripts/fetch-testbed-public-samples`) for reproducible numbers; paste counts and percentages only.

Historical note from this audit (kept for context):

- Public e2e fixture `$MFT` (~200 KiB) is too small for a meaningful percentage split.
- No `fe-mft` binary was present in this cloud agent image at audit time; the §2.1 MFT split was taken from the landed testbed write-up rather than re-run here.
- Other parsers were marked **estimate** in the tables above before stage timing landed.

### 2.3 EVTX dump vs map (context, not CSV)

`experiments/rust-parsers/REPORT.md` shows FE `fe-evtx` / `fe-mft` library dumps are already fast vs prior crates. That is **dump** cost. Product latency for EVTX still includes large Python OCSF work in `evtx_ocsf.py` — worth tracking separately from CSV elimination.

---

## 3. Elimination plan (ranked)

Ranked by **payoff × feasibility**. Effort: **S** small, **M** medium, **L** large.

| Rank | Parser | Problem | Preferred elimination | Payoff | Effort |
|---|---|---|---|---|---|
| 1 | **MFT** | CSV + Python OCSF + dumps/loads | FE `fe-mft` emits **OCSF NDJSON** (`-o ocsf-bulk`) → thin Python bulk; keep parity tests vs public `$MFT` (#339) | **Very high** | **M** |
| 2 | **EVTX** | Heavy Python OCSF after JSONL dump | Move hot-path field mapping into FE Rust (or emit closer-to-final NDJSON); keep Hayabusa aliases as a thin layer | High on large channels | **L** |
| 3 | **Prefetch / USN / LogFile / LNK / ConsoleHistory** | Temp JSONL + subprocess + loads | In-process library API or NDJSON stdout without temp files; optional native/Rust later | Medium (I/O & process overhead) | **S–M** |
| 4 | **UAL / ShellBags** | Already stdout JSONL | Keep; avoid reintroducing CSV defaults on product paths; optionally in-process | Low (format already good) | **S** |
| 5 | **Browser / ActivitiesCache / MPLog / Registry** | No CSV | No CSV work; registry is a correctness/ownership candidate (below), not a CSV candidate | — | — |
| 6 | **CLI-only CSV** (ShellBags `-o csv` opt-in — default is now jsonl; USN `--csv`; jump-list README plans) | Confusion / future regressions | Document “ES path = JSONL only” (see [README.md](./README.md)); change CLI defaults to jsonl where safe; never wire new parsers through CSV | Hygiene | **S** |

**Do not** invest in “faster CSV.” Invest in **structured streaming** and **moving mapping next to the binary reader**.

---

## 4. In-house parser candidates

Find Evil Core is **AGPL-3.0-or-later**. Third-party notes: `THIRD_PARTY_NOTICES.md`. License notes below are from crates.io / project pages as of this audit — **not legal advice**; counsel should confirm before adopting.

Compatibility shorthand used here:

- **OK as dependency of AGPL-3:** MIT, Apache-2.0, BSD, ISC, LGPL-3.0-or-later, GPL-3.0 (combinable with AGPL-3 via GPL §13 — already how we ship yarp / dfir-ntfs).
- **Flag:** GPL-2.0-**only** (no “or later”), proprietary, unclear (e.g. WTFPL), or “looks abandoned / single unpublished crate.”

### 4.1 Windows registry hives (priority — Ryan)

| | |
|---|---|
| **Today** | YARP (`yarp` git pin 1.0.33, **GPL-3.0**). Open + recover via `registry_recovery.py`: case-insensitive sibling `.LOG` / `.LOG1` / `.LOG2`, `recover_auto`, deleted/remnant values (`is_deleted`), truncated-hive fallback. ShellBags uses the same hive reader seam (`hive_reader` / YARP). |
| **Weaknesses** | No OCSF for registry; Amcache.hve collapsed into generic cells; GPL-3.0 (combinable but not permissive); speed/ownership of a core artifact not under FE control. |
| **Candidate crates** | **`notatin` 1.0.1 — Apache-2.0** (transaction logs, deleted/versioned recovery, JSONL export) — **AGPL-friendly**. **`nt-hive` — GPL-2.0-or-later** — generally combinable via “or later,” still copyleft. Prefer evaluate `notatin` or a **clean-room FE hive crate** (same pattern as `fe-evtx` / `fe-mft`). |
| **Effort** | **L** for production parity (logs + deleted + path filters + identity extractors + firewall rules). **M** for a spike that proves LOG recovery + deleted keys on public hives. |

### 4.2 EVTX

| | |
|---|---|
| **Today** | FE `fe-evtx` (AGPL) only; legacy EVTX fallback purged. Native Rust `ocsf-bulk` opt-in. |
| **Weaknesses** | Dump is solved; mapping cost and Sysmon/generic stubs remain; timestamp string precision diffs vs legacy documented in REPORT.md. |
| **Crates** | Already own FE path; comparison-only `evtx` MIT/Apache-2.0. |
| **Effort** | **M–L** to push OCSF (or near-final NDJSON) into Rust. |

### 4.3 Prefetch

| | |
|---|---|
| **Today** | `libscca-python` / `pyscca` (**LGPL-3.0-or-later**). |
| **Weaknesses** | Native dependency / bindings; single-core; unused `import csv`. |
| **Crates** | **`frnsc-prefetch` — MIT** (ForensicRS) — OK. |
| **Effort** | **M** to replace libscca with Rust or pure Python while matching OCSF Process Activity. |

### 4.4 Amcache

| | |
|---|---|
| **Today** | Collected; parsed only as registry hive → `registry` index. Product expects index `amcache`. |
| **Weaknesses** | No InventoryApplication / FileIdHash / SHA-1 oriented schema; hunt tools search an index that ingest does not fill. |
| **Crates** | **`frnsc-amcache` — MIT** — OK. Alternatively specialize on top of FE/notatin hive reader. |
| **Effort** | **M** (schema + parser + route Amcache.hve away from generic registry-only docs). |

### 4.5 ShimCache / AppCompatCache

| | |
|---|---|
| **Today** | Index name reserved; **no decoder**. |
| **Weaknesses** | Complete product gap for a top execution artifact; Win10+ “existence vs execution” semantics must be documented in OCSF/unmapped carefully. |
| **Crates** | No strong, clearly licensed standalone crate found on crates.io under `shimcache` / `appcompatcache` at audit time. Options: implement from published layout docs on top of hive reader; or carefully evaluate community parsers after license review. **Do not** ship undocumented / no-license code. |
| **Effort** | **M**. |

### 4.6 SRUM

| | |
|---|---|
| **Today** | Collection hint for `SRUDB.dat`; no parser. Closest ESE experience: UAL + `pyesedb` (**LGPL-3.0-or-later**). |
| **Weaknesses** | Large ESE; many tables; no FE ownership. |
| **Crates** | No confirmed crates.io `srum` package with a clear SPDX field in this audit (`srum-forensic` lookup did not establish a license). Prefer **pyesedb** first for a Python MVP, or a future FE ESE reader — license-check any Rust ESE crate before use. |
| **Effort** | **L**. |

### 4.7 LNK / Jump lists

| | |
|---|---|
| **Today** | LNK: in-house Python (not LnkParse3). Jump lists: `jumplist2es` for custom + automatic destinations (`olefile` CFB + DestList v1–v4 + embedded `parse_lnk_bytes`) with static AppID→name table (#379). |
| **Weaknesses** | LNK shell-item TODOs; AppID name coverage limited to the cited static table. |
| **Crates** | Python path chosen: reuse in-house LNK; **`olefile` — BSD-2-Clause** (not the WTFPL `ole` crate). Rust **`lnk`/`cfb`** not used. |
| **Effort** | LNK hardening **S–M**; Jump lists ingest done (tickets #376/#377/#379). |

### 4.8 Browser history

| | |
|---|---|
| **Today** | sqlite3 + pyesedb WebCache; custom SNSS/cookies handlers. |
| **Weaknesses** | WebCache skipped without pyesedb; not a full browser suite; ESE name-routing vs UAL. |
| **Crates** | Prefer staying on stdlib SQLite; any Rust browser crate needs license + schema churn review. |
| **Effort** | **M** for gaps; **L** for “complete” coverage. |

### 4.9 `$UsnJrnl`

| | |
|---|---|
| **Today** | In-house Python (Adam Witt lineage, **Apache-2.0**). |
| **Weaknesses** | Path is basename only; join to MFT via reference number; CLI CSV unused on ES path. |
| **Crates** | FE owns `fe-mft` (AGPL-3.0-or-later) and could grow a native USN mode if needed. |
| **Effort** | **M** for Rust/FE port + full path enrichment. |

### 4.10 `$LogFile`

| | |
|---|---|
| **Today** | `dfir_ntfs` (**GPL-3.0**), allow-listed redo ops, OCSF in Python. Spec locked for v1. |
| **Weaknesses** | GPL dependency; incomplete op coverage; circular buffer semantics; no full path at parse. |
| **Crates** | No FE logfile crate yet; any replacement must stay behind the existing OCSF contract. |
| **Effort** | **L**. |

### 4.11 Already in-house (Rust experiments)

`experiments/rust-parsers/`: **`fe-evtx`**, **`fe-mft`** (AGPL-3.0-or-later), comparison harness `fe-compare`. Default Docker `/usr/local/bin/fe-evtx` and `/usr/local/bin/fe-mft`. See `LICENSE_REVIEW.md` and `REPORT.md`.

---

## 5. Proposed follow-up tickets

Do **not** file these in this audit; titles + one line each for PM triage.

1. **MFT: emit OCSF NDJSON from FE `fe-mft` and drop CSV on the ES path** — Implements #339; prove parity on public `$MFT` and show testbed speedup.
2. **Testbed: stage timings (dump vs map vs bulk) for every registered parser** — Same scorecard clarity #337 gave MFT, without guessing.
3. **Registry: spike FE/notatin hive reader with .LOG1/.LOG2 + deleted-key recovery** — Answer Ryan’s in-house ask with a public-hive correctness report.
4. **Amcache: dedicated parser + `amcache` index documents (not raw registry cells)** — Fill the reserved index hunters already query.
5. **ShimCache: decode AppCompatCache from SYSTEM into `shimcache`** — Close the execution-artifact gap; document Win10+ semantics.
6. **SRUM: MVP parser for `SRUDB.dat` into `srum`** — Start with pyesedb tables analysts need most; license-check before Rust.
7. **Jump lists: parse Automatic/Custom Destinations into `jumplist`** — Reuse LNK/shell-item code; MIT `cfb`/`lnk` candidates.
8. **EVTX: move hot OCSF mapping next to FE `fe-evtx`** — Attack Python share after MFT CSV is gone.
9. **Prefetch: remove dead `import csv`; evaluate `frnsc-prefetch` (MIT) vs libscca** — Hygiene + optional native path.
10. **CLI hygiene: default ShellBags/USN CLIs to jsonl; ban new CSV ES interchanges** — Prevent regressions.
11. ~~**Unify hive stacks: shellbags on same reader as registry**~~ — Done (#367 / #404–#407): ShellBags uses `hive_reader` (YARP today); retired dual hive stacks.
12. **USN: full path enrichment via MFT join (FE or Python)** — Fix basename-only analyst pain.

---

## Appendix A — Grep anchors (how this was verified)

```text
rg -n 'import csv|csv\.DictReader|-o",\s*"csv"|OutputFormat::CSV' backend/processor/parsers
rg -n 'pandas|read_csv' backend/processor --glob '*.py'   # no hits
rg -n 'PARSER_MODULE_PATHS|PARSER_CLASSES' backend/processor/parser_registry.py
rg -n 'amcache|shimcache|srum|jumplist' backend/processor/tenant_es.py backend/processor/parser_registry.py
```

Registered names at audit time: `mft`/`mft2es`, `evtx`, `usn`, `registry`, `mplog`, `console_history`, `prefetch2es`, `ual2es`, `shellbags2es`, `lnk2es`, `logfile`/`logfile2es`, `browser_activity`/`browser_activity2es`, `activities_cache`/`activities_cache2es`.

## Appendix B — License quick reference (candidates)

| Crate / library | License (reported) | Notes |
|---|---|---|
| FE `fe-mft` / `fe-evtx` | AGPL-3.0-or-later | Already ours |
| Legacy `evtx` crate | Removed | Purged; `fe-evtx` is used unconditionally |
| `notatin` | Apache-2.0 | Strong registry candidate |
| `nt-hive` | GPL-2.0-or-later | Copyleft; “or later” helps vs GPL-2-only |
| `frnsc-prefetch` / `frnsc-amcache` | MIT | ForensicRS |
| `lnk`, `cfb` | MIT | Shortcuts / compound files |
| `ole` (crates.io) | WTFPL | **Flag** |
| yarp, dfir-ntfs | GPL-3.0 | In use today (registry + ShellBags via `hive_reader`) |
| libscca-python, libesedb-python | LGPL-3.0-or-later | In use today |
| usnjrnl.py (Witt) | Apache-2.0 | Header in file |

---

*End of audit.*
