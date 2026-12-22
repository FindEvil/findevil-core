# OCSF mapping for MFT lives in Rust

When Find Evil indexes a `$MFT`, the expensive work is not the Rust parse — it is the Python CSV → OCSF → `search_blob` → serialize path. We compared two designs on the same public amplified fixture and chose **design A**: FE `fe-mft` emits each final Elasticsearch `_source` (and `_id`) on stdout, and Python stays a thin pipe into Elasticsearch.

**Ingest transport (#434):** the default production path assembles bounded NDJSON bulk chunks from that stream and posts them with `Elasticsearch.bulk` (no per-action `helpers.streaming_bulk` / `expand_action` on the hot path). Set `FE_MFT_BULK_TRANSPORT=helpers` to restore the older per-action consumer for incident rollback. `FE_MFT_INTERCHANGE=csv` remains the deeper CSV interchange kill switch.

We rejected Grill Q1 **design B** (Rust emits a raw OCSF record; a thin Python mapper still runs `json.loads`, adds case/system fields, builds `search_blob`, and dumps again). That keeps per-document Python CPU on the hot path. This ticket did **not** add a raw-OCSF dump mode; the measured “B” row below is a **heavier proxy** — today’s CSV → Python OCSF / `search_blob` mapper — so the comparison is conservative for A (A still wins).

## Measurement (content-free; public fixture only)

- **Source:** `WS-PARSER/$MFT` from `frontend/findevilanalyzer/e2e/fixtures/public-evtx-mft.zip` (placeholders `contoso` / `WS-01`).
- **Amplifier:** deterministic tile of FILE records (`processor.testbed.mft_amplifier`); target **50 MiB** (`52428800` bytes). Amplified bytes are **not** committed.
- **Harness:** `python -m processor.testbed.mft_design_measure` (warmup + median of 3 timed repeats, `--threads 1`).
- **Host:** Grok Build cloud agent VM (single-threaded headline; production today also defaults to 1 thread).

| Design | What ran | Records | Wall median (s) | Dump median (s) | Map/forward median (s) | MiB/s (wall) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **A** | `fe-mft -o ocsf-bulk` + string forward (no body `loads`; default bulk transport is raw `client.bulk` after #434) | 100608 | **3.176** | 2.728 | 0.433 | 15.7 |
| **B (proxy)** | `fe-mft -o csv` + Python OCSF / `search_blob` mapper (heavier than Grill Q1-B) | 100608 | **6.680** | 0.169 | 6.481 | 7.5 |

**Wall speedup B÷A ≈ 2.10×** in favor of A on this dry, in-process harness. Mapping/forward alone is ~15× cheaper for A; A’s dump is heavier because Rust already builds the final document. That trade is the point: move OCSF work into Rust so ingest Python stays a thin pipe.

Re-run (same public zip, same amplifier, content-free JSON only):

```bash
PYTHONPATH=backend FE_MFT_PATH=/path/to/fe-mft \
  python -m processor.testbed.mft_design_measure --target-bytes $((50*1024*1024)) --repeats 3
```

## Consequences

- T5 wires `MFTParser` to `ocsf-bulk` with an up-front capability probe and `FE_MFT_INTERCHANGE=csv` kill switch; CSV remains the parity oracle and FileVault resident-stream path.
- #434 makes raw NDJSON → `Elasticsearch.bulk` the default ocsf-bulk transport; `FE_MFT_BULK_TRANSPORT=helpers` restores per-action `streaming_bulk`.
- The testbed keeps **`mft-csv`** (FE + CSV) beside **`mft`** (`ocsf-bulk`) so scorecards can show stream vs CSV on the same machine.
- Quirks listed in the #339 Grill stay copied in Rust for v1; fixing them is a follow-up that changes both paths together.
