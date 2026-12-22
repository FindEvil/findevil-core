# Prefetch evaluation spike (`frnsc-prefetch` vs libscca)

Comparison-only harness for issue #399 / parent issue #365. Does **not** change production Prefetch parsing and is **not** wired into `make check` or `make verify`.

Written report: [`docs/parsers/prefetch-frnsc-eval.md`](../../../docs/parsers/prefetch-frnsc-eval.md).

## Layout

| Path | Role |
| --- | --- |
| `prefetch-compare/` | Small Rust CLI dumping `frnsc-prefetch` 0.13.4 fields |
| `scripts/libscca_baseline.py` | Production-shaped `pyscca` / libscca dump (`libscca-python==20260527`) |
| `scripts/compare_fields.py` | Field-by-field match / mismatch / unsupported + recommendation |
| `scripts/fetch-samples.sh` | SHA-256-pinned public sample fetch into gitignored `cache/` |
| `scripts/run-harness.sh` | Fetch → both readers → compare + median timings |
| `samples/manifest.json` | Sample URLs, licences, format versions |

Parent workspace `experiments/rust-parsers/Cargo.toml` **excludes** this tree (same pattern as `registry-spike/`).

## Run

```bash
cd experiments/rust-parsers/prefetch-spike
# Production-matching baseline (recommended):
python3 -m venv .venv && .venv/bin/pip install 'libscca-python==20260527'
export LIBSCCA_PYTHON="$PWD/.venv/bin/python"
./scripts/run-harness.sh
```

Outputs land in gitignored `output/` (`compare_tables.md`, `compare_report.json`, `benchmarks.json`).

## Samples

Public redistributable `.pf` files only (MIT Eric Zimmerman Prefetch fixtures; Apache-2.0 plaso fixture), mirrored via [Sootmark/prefetch](https://github.com/Sootmark/prefetch) `tests/fixtures/pf/`:

| Id | Format | Compression | Licence |
| --- | ---: | --- | --- |
| `win7-cmd-format23` | 23 | none | MIT |
| `win10-cmd-format30-mam` | 30 | MAM | MIT |
| `win11-am-delta-format31-mam` | 31 | MAM | Apache-2.0 |

Binaries are never committed. `routing_golden/prefetch_*.bin` fixtures do not count.
