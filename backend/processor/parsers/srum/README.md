# SRUM parser (`srum2es`)

Clean-room Python parser for Windows **System Resource Usage Monitor**
(`C:\Windows\System32\sru\SRUDB.dat`). It streams rows into the `srum`
Elasticsearch index via `pyesedb` only (same LGPL-3.0-or-later dependency
already used by UAL / WebCache — **no new dependency**).

**Timing caveats (read before trusting a timeline):**

- **The row time is when SRUM recorded the hour's totals, not an exact app start time.**
- **SRUM keeps roughly 30 days of history.**
- **SRUM may lag up to about an hour** before a usage window appears in `SRUDB.dat`.

## License / clean-room

This parser is written from public format notes only. **No community SRUM
parser code** (including GPL tools or the Mark Baggett / Mark McKinnon
scripts credited elsewhere for UAL/ESE background) was copied or ported.
Column and table meanings come from published documentation (see
[References](#references)). An independent tool may be used only as an
outside oracle for row counts — never as a source of code.

## Sources

| Path | Role |
| ---- | ---- |
| `C:\Windows\System32\sru\SRUDB.dat` | Primary ESE database (collector may rename; basename still matches) |
| `SruDbIdMapTable` | Lookup only — maps numeric AppId / UserId to path/package or SID |

Routing: ESE magic + basename `SRUDB.dat` (any case, including collector
renames) → `srum2es`. UAL and WebCache ESE routing is unchanged. See
`docs/parser-routing.md`.

## Tables in scope (MVP)

Provider tables are found by GUID table name (libyal esedb-kb). Other tables
are counted as `skipped_table` and not emitted.

| GUID / name | `srum_table` label | Meaning |
| ----------- | ------------------ | ------- |
| `{973F5D5C-1D90-4944-BE8E-24B94231A174}` | `network_usage` | Per-app bytes sent/received on a network interface for the hour |
| `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}` | `app_resource_usage` | Per-app foreground/background CPU cycles, I/O, face time |
| `{DD6636C4-8929-4683-974E-22C046A43763}` | `network_connectivity` | Connection sessions (`connected_time`, `connect_start_time`) |
| `SruDbIdMapTable` | _(lookup)_ | Resolves AppId → app path/package; UserId (IdType 3) → SID |

Out of scope for this MVP: Energy Usage and other SRUM providers; esentutl
repair; SOFTWARE-hive flush recovery; resolving `l2_profile_id` to Wi-Fi
names.

## Record fields

One Search document per provider-table row. Shared fields:

| Field | Meaning |
| ----- | ------- |
| `srum_table` | Which provider table the row came from |
| `timestamp` | Row `TimeStamp` (OLE date → UTC). **Hour bucket write time**, not process start |
| `app_id` / `app_name` | Raw IdMap index + resolved path or package (null if unresolved) |
| `user_id` / `user_sid` | Raw IdMap index + resolved `S-1-…` SID (null if unresolved) |
| `db_state` | ESE header state: `clean` or `dirty` |
| `system_name` / `source_path` | Collection host and evidence path |

**Network Data Usage** also: `interface_luid`, `l2_profile_id`, `bytes_sent`,
`bytes_received`.

**Application Resource Usage** also: `foreground_cycle_time`,
`background_cycle_time`, `face_time`, foreground/background bytes read/written
and read/write operation counts (missing columns on older builds stay null).

**Network Connectivity** also: `interface_luid`, `l2_profile_id`,
`connected_time`, `connect_start_time` (FILETIME → UTC).

Indexed shape is OCSF Process Activity Other (`class_uid` 1007,
`activity_id` 99) with SRUM counters under `unmapped.srum.*` — see
`OCSF_SCHEMA.md` and [ADR 0014](../../../../docs/adr/0014-srum-ocsf-process-activity.md).

## Failure handling

| Condition | Behavior |
| --------- | -------- |
| Empty / truncated / non-ESE / unopenable | Parse fails with a clear reason; worker continues |
| Dirty shutdown DB that `pyesedb` can still read | Parsed; every record marked `db_state: dirty` |
| Corrupt row / unreadable table | Counted (`corrupt_rows` / `unreadable_tables`); other tables still index |
| Unknown IdMap entry | Raw ID kept; resolved field null; `unresolved_id` increments |

## Pipeline

- Scanner: `srum.yaml` → `srum2es`
- Core: `srum.py` (ID map, time helpers, table mappers)
- ESE seam: `table_reader.py` (only module that imports `pyesedb`)
- Uploader: `srum2es.py` (`INDEX_NAME = "srum"`)
- UI family: `frontend/findevilanalyzer/lib/artifacts.tsx` entry **SRUM**

## Tests

Synthetic / hand-built rows only in-repo (no client data; no download-at-test-time
SRUDB.dat until a public sample with a clear redistribution license is
available — see #384).

```bash
# From repo root (or via make check)
python -m pytest backend/processor/parsers/srum/test_srum.py -q
cd backend/processor/parsers/srum && python validate_srum_ocsf.py --no-api
```

## References

- [libyal esedb-kb — SRUM](https://github.com/libyal/esedb-kb/blob/main/documentation/System%20Resource%20Usage%20Monitor%20(SRUM).asciidoc) (table GUIDs and column names)
- [libyal libesedb](https://github.com/libyal/libesedb) / `pyesedb` (ESE reader; LGPL-3.0-or-later)
- Microsoft docs on System Resource Usage Monitor / Diagnostic Data Viewer (behavior: hourly aggregation, retention)
- ADR 0014 — OCSF Process Activity mapping for SRUM
