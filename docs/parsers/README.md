# Parsers

## Elasticsearch path = structured stream (JSONL/NDJSON) only

Product ingest into Elasticsearch must use a **structured stream** (JSONL/NDJSON), not CSV as an interchange format between the dump tool and Python.

- Prefer stdout or temp **JSONL/NDJSON** (or an in-process dict stream).
- Do **not** wire new parsers through `csv.DictReader` / `csv.reader` / `pandas.read_csv`, or ask a tool for CSV output (`-o csv`, `--csv`) on the Elasticsearch path.
- Analyst-facing CLI opt-in CSV (`csv.writer` / `-o csv` when explicitly requested) may remain for human review; nothing on the product path may read it back.
- The only remaining CSV interchange on the Elasticsearch path is the MFT legacy path until issue #339. A CI guard (`processor.test_csv_interchange_guard`) enforces this under `backend/processor/` (#400 / #366).

Related: [csv-audit.md](./csv-audit.md) (inventory and elimination plan).

## Decision notes

- [usn-full-path-decision.md](./usn-full-path-decision.md) — USN full path via MFT join (#552 / #368); design (a) chosen; public `$MFT`+`$J` pair recorded. Enrichment core + additive mapping: `backend/processor/parsers/usnjrnl/path_enrichment.py` (#553).
- [mpenginedb.md](./mpenginedb.md) — Defender `mpenginedb.db` routing, hardened reader, and the first two tables (`mpenginedb` index).
