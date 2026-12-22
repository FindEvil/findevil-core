# MpEngineDb

Turns an encrypted `mpenginedb.db` (plus WAL) into OCSF records for all eight v1 tables and the `mpenginedb` index. Container decrypt is the ticket 1 library; routing, the hardened reader, provenance join, and table extractors ship across tickets 2–3. Derived-key fallback and Search-row polish are later tickets.

## Layout

| Path | Role |
| --- | --- |
| `container.py` | Decrypt, WAL validate/replay, read-only evidence handling |
| `known_keys.json` | RC4 key registry with provenance and MIT notice |
| `reader.py` | Immutable SQLite open, authorizer, caps |
| `mpenginedb.py` | OCSF records for two tables |
| `mpenginedb2es.py` | Elasticsearch uploader |
| `mpenginedb.yaml` | Scanner name rule |
| `synthetic.py` | **Test-only** fixture builder (independent RC4; not used by the parser) |
| `test_container.py` | AC-2 / AC-3 (container) / AC-4 / AC-8 / AC-14 |
| `test_mpenginedb.py` | Routing neighbors, reader, two tables, registry behavior |

## Keys and notices (AC-15)

The RC4 key constant is **not** inlined in code. It lives only in `known_keys.json`, with:

- provenance (engine build, RVA, publishing MIT projects)
- an MIT notice that Find Evil Core does not port third-party source (clean-room format implementation)
- a counsel note that shipping the interoperability constant in an AGPL tree remains on the pre-open-source-release review list

See also the summary row in [`THIRD_PARTY_NOTICES.md`](../../../../../../THIRD_PARTY_NOTICES.md).

## Evidence rules

- Reads are strictly read-only; SHA-256 is taken before and after.
- Plaintext is written to a private temp file (mode `0600`) and deleted on success and failure.
- Nothing is written into the evidence directory.

## Synthetic fixtures

Optional tiny golden binaries may live under `tests/fixtures/synthetic/mpenginedb/` (see that README). Prefer generating fixtures at test time via `synthetic.py`. Never commit real MpEngineDb files or mpdbx / Plaso-PR fixtures.
