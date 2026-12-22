# USN full path via MFT join — design decision

Decision note for issue #552 (ticket 1/4 of parent issue #368). **Comparison only** — no production behavior change in this ticket.

Source of truth: the approved [spec](#368#issuecomment-7624767637) plus [skeptic amendments](#368#issuecomment-7624768565) (amendments win). Gate 1 approved by Ryan on Dec 12, 2026.

Numbers below come from `experiments/usn-full-path-spike/scripts/run_bench.py` on machine `cursor` (`Linux` / glibc), FE `fe-mft` from `experiments/rust-parsers/fe-mft` (release), Python 3.12. Re-run the script to refresh gitignored `experiments/usn-full-path-spike/output/`.

## Choice

**Pick design (a): post-parse enrichment that joins USN parent refs to indexed `mft` docs with a bounded LRU cache of parent ref → path.**

Why:

- Reuses paths FE `fe-mft` already emits into the `mft` index (including directories and root entry 5).
- Needs no Rust USN mode and does not conflict with issue #339.
- Peak memory for the join is bounded by the LRU capacity (plus normal ES/query batching in later tickets), not by holding a second full path graph.
- On the public pair, join status counts match design (b); (a) is faster for the join phase because path rebuild is already done at MFT parse.

## Public sample pair

Committed under `backend/processor/parsers/usnjrnl/samples/public_mft_usn_pair/` (small enough to commit).

| Artifact | Role | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `MFT` | `$MFT` | 594944 | `f0e29fb287cd41ae832bfcafdb180a2393ee74d118236f4cdd57657d9b07d385` |
| `UsnJrnl_J` | `$UsnJrnl:$J` | 10992 | `877a74a10c2bedcd1a89fb27730f3594a1cfc98d8151180cbd81655e81e6e780` |

**Volume source:** [zeroscience/Kokino](https://github.com/zeroscience/Kokino) `tests/fixtures/testfs1-win` @ `f3a9c8afa7c2edd586dca288c94373861168e8a1`  
**Volume SHA-256:** `e10540e4373f95b665b7e9ee56a22e38628bf6f6a964806450ee690873b746b1` (2 MiB raw NTFS)  
**License:** Apache-2.0 (Kokino). Base `testfs1` is MIT OR Apache-2.0 (Colin Finck `ntfs` crate testdata). Synthetic LAB fixture only — not engagement evidence.

Extraction (sleuthkit): `icat testfs1-win 0` → `MFT`; `icat testfs1-win 138-128-4` → `UsnJrnl_J`. Details in the sample `manifest.json` / `README.md`.

**Same volume:** yes (both streams from one NTFS image).

USN records on this pair: **86**. Unique parent refs: `(72,1)` ×81, `(900,2)` ×4, `(137,1)` ×1.

## Method

| Piece | Detail |
| --- | --- |
| (a) | Load FE `fe-mft -o ocsf-bulk` docs as a stand-in for the `mft` index; join each USN parent `(entry, seq)` through an LRU (capacity 256) to `file.path`; statuses per spec/amendments |
| (b) | Pure-Python scan of raw `$MFT` → SQLite `ref→(seq, parent, name, is_directory)`; rebuild parent path from the index; same status rules |
| (c) | Add `$UsnJrnl:$J` support directly inside Rust (out of scope for #552) |
| Speed | `time.perf_counter`; median of N=5 fresh processes where noted |
| Peak RSS | `resource.ru_maxrss` (KiB) in the measuring process |

Harness (not in `make check`):

```bash
# requires a built fe-mft binary (or FE_MFT_PATH)
python3 experiments/usn-full-path-spike/scripts/run_bench.py
```

## Measured results (public pair)

### Directory / root docs in `mft` index (amendment 6)

From FE `fe-mft -o ocsf-bulk` on the sample `$MFT`:

| Check | Result |
| --- | --- |
| Unique `reference_number` docs | 544 |
| Directory docs (`file.type_id == 2`) | 479 |
| Root entry `5-5` present | **yes** (`file.path` = `.`, `type_id` = 2) |
| Design (a) viable? | **yes** — directories and root are indexed |

Amendment 6 gate passes; design (a) stays in.

### Design (c) — Rust USN reader out of scope

Adding `$UsnJrnl:$J` parsing directly to FE Rust (`fe-mft` or a new crate) is deferred outside #552 to avoid blocking the enrichment pipeline.

### Designs (a) / (b) on the pair

Join status counts (identical for a and b on this sample):

| Status | Count | Notes |
| --- | ---: | --- |
| `resolved` | 82 | Parent entry+seq present in MFT with a usable directory path |
| `stale` | 0 | No sequence mismatches on this fixture |
| `parent_not_found` | 4 | Parent entry **900** (`Exfil`) appears in `$J` but is **not** in `$MFT` (volume MFT only has entries 0…580) |
| `no_mft` | 0 | Pair present |

| Design | Join / index wall time (median) | Process peak RSS (median) | Notes |
| --- | ---: | ---: | --- |
| (a) join with LRU 256 | **0.000078 s** | ~19.7 MiB | Includes loading all MFT docs in-process for the harness; production enrichment will query ES + LRU, not load the whole index. LRU hits/misses on this pair: **83 / 3** |
| (b) build SQLite index + resolve | **0.010 s** | ~17.8 MiB | On-disk index ~20 KiB; duplicates path rebuild already done by FE MFT |
| (c) FE Rust USN reader | n/a | n/a | Out of scope for #552 |

Related one-shot tool cost (not charged to the join): FE `fe-mft -o ocsf-bulk` median **~4.4 ms**, peak RSS **~11.7 MiB**; production `usnjrnl.py` parse median **~31 ms**, peak RSS **~13.0 MiB**.

## Volume pairing rule (amendment 2)

Concrete rule for later tickets (and for this sample):

1. **Exactly one `$MFT` and one `$UsnJrnl:$J` on a system** → pair them.
2. **Several of either** → pair only when they share an evidence folder or volume prefix (same collector volume path / mount hint). Example: `…/C/$MFT` with `…/C/$Extend/$UsnJrnl_$J`.
3. **Ambiguous** (multiple MFTs/Js without a shared folder or volume prefix) → do **not** join; enrichment sets `unmapped.path_status = no_mft`.
4. **Never cross-join volumes** (no pairing `D:$MFT` with `C:$J`).

This public pair is case (1): one MFT + one `$J` from `testfs1-win`.

## Recommendation summary

| Design | Verdict |
| --- | --- |
| **(a) post-parse LRU join to indexed `mft`** | **Chosen** |
| (b) Python on-disk ref index from raw `$MFT` | Viable fallback if indexed directory paths ever disappear; denser RAM for raw parse but duplicates FE path work |
| (c) FE Rust USN reader | **Deferred** (out of scope for #552) |

## Out of scope here

Enrichment task, mapping/`put_mapping`, trigger wiring, and UI marker are tickets 2–4 of #368. No production parser/ES/UI changes in #552.

## Follow-up (ticket 2/4)

Implemented in `backend/processor/parsers/usnjrnl/path_enrichment.py` (#553): idempotent `enrich_usn_full_paths`, bounded LRU, additive `put_mapping`, OCSF catalog/schema updates. Trigger wiring (`enrich_usn_full_paths_task`, MFT/USN parse success hooks) is #554; UI marker is #555.
