---
title: Detection editor, Test preview, and ES|QL pack run
version: 1.1
date_created: 2026-09-17
last_updated: 2026-09-17
owner: Platform / Frontend + Backend + Elasticsearch
tags: [design, detections, esql, sigma]
---

# Introduction

Staff author Sigma Detections in the shared Detection library, compile them to ES|QL, Test against an Organization Host without writing Findings, and open the same query in ES|QL search. A Host-page control runs the platform pack and upserts Findings. Hayabusa Classic-search autorun is unchanged.

v1.1: every canonical Artifact family is a Detection Log source (not EVTX-only). Dialect, onboarding, and Classic incompatibility are ADR-0009–0012.

## 1. Purpose & Scope

**Purpose:** Replace paste-only import with an in-app Sigma editor (live ES|QL preview), validation, Test, and Open in ES|QL search — plus a Host-scoped ES|QL pack run that writes Findings. v1.1 maps compile, Test, and pack run onto every indexed Artifact family.

**Audience:** Frontend, Backend, Elasticsearch, Security, QA, Forensic parser.

**Assumptions:** Elasticsearch 8.15 on the operator cluster already executes ES|QL. Detection list remains metadata-only (ADR-0006). Sigma YAML is the saved Detection body (ADR-0007). Platform-pack Save is the Detection row (ADR-0008). Sigma `category` is the Artifact index except leftover Windows categories stay EVTX (ADR-0009). Non-EVTX fields are OCSF paths (ADR-0010). Log sources must cover every indexed Artifact family (ADR-0011). Hayabusa stays Classic EVTX (ADR-0012). Do not relitigate the v1.0 editor ship (#192).

## 2. Definitions

Use `CONTEXT.md`. Short restatements for this spec:

| Term | Meaning here |
|------|----------------|
| Detection | Shared-catalog rule. For this pack, Sigma YAML is stored; ES|QL is compiled. |
| Detection library | `/detections` catalog, not Organization Findings. |
| Artifact family | One kind of parsed Artifact and its Search index (`mft`, `evtx`, `usnjrnl`, …). |
| Log source | That family as chosen in the editor. In-app Sigma: `product: windows` plus `category` equal to the canonical index. `product: windows` without an Artifact-family category is EVTX. |
| Finding | Organization-scoped match persisted from a pack run, not from Test. |
| Host | Machine whose Search records Test and pack run query (`system_name`). |
| ES|QL search | Existing org Search mode (`ql=esql`). Staff-only today. |

## 3. Requirements, Constraints & Guidelines

- **REQ-ED-001**: Create Detection opens `/detections/new`. Library list click and View open the rule preview dialog. Sigma preview includes Edit, which opens `/detections/{id}`. YARA/Suricata stay in the preview. Library list MUST NOT embed rule bodies (ADR-0006).
- **REQ-ED-002**: The editor is Sigma-only. Imported Hayabusa/ZIP Sigma MAY be edited in a scratchpad for compile and Test. Save/PUT remains platform-pack only (403 otherwise). YARA/Suricata remain upload. No new hunting app. Organization `/detections` remains Findings.
- **REQ-ED-003**: Left pane is Sigma YAML. Right pane is a live read-only ES|QL preview from compile. The preview MUST NOT be persisted.
- **REQ-ED-004**: Log source is a dropdown of every canonical Artifact index the server can compile to (labels A–Z, Windows event logs / `evtx` last). Choosing a value writes Sigma logsource. On `/detections/new`, choosing a value also replaces the Sigma body with a starter Detection for that family (stable random UUID). Test queries that resolved index only.
- **REQ-ED-005**: Live validation (as-you-type, debounced) is parse + compile + Log source mapping. It MUST NOT query Elasticsearch.
- **REQ-ED-006**: Staff may Save invalid YAML. Test and pack run MUST refuse or skip a Detection that does not compile.
- **REQ-ED-007**: Save writes the shared Detection row, `type=sigma`, `is_enabled=true`, platform-pack `source_repo` / `source_path`. No git write.
- **REQ-ED-008**: Create/Save use the same staff gate as Import Rules. GET library, compile, and Test are available to authenticated users (Test additionally requires assignment to the chosen Organization).
- **REQ-ED-009**: Test requires Organization. Host is optional; All hosts Tests every Host in that Organization (tenant `case_name` only). Preview is a capped table of Search records. Time is human-readable UTC. Evidence is a script/command/path snippet with Sigma match highlight, not epoch milliseconds or a raw `search_blob` JSON dump. Test MUST NOT create Findings. Elasticsearch query failures MUST return HTTP 400 with `error` / `errors` (not 500).
- **REQ-ED-010**: Open in ES|QL search opens a new tab to that Organization’s Search with `ql=esql`, compiled query in `q`, Host in `hs`, Log source index in `index`. This uses today’s ES|QL search API (staff-only). Non-staff still have in-editor Test.
- **REQ-ED-011**: Pack run lives on the Host page. It compiles every enabled platform-pack Sigma Detection, skips compile failures, queries only mapped indexes that have data on that Host, upserts Findings tagged `engine=esql`, and records a Detection run for progress. Classic Hayabusa autorun MUST NOT select platform-pack rows.
- **REQ-ED-012**: Tenant scope (`case_name`, `system_name`) for Test and pack run is injected server-side. Clients MUST NOT be trusted to supply those filters.
- **REQ-ED-013**: Sigma 2 correlation YAML is valid pack content. ES|QL correlations use clock-aligned buckets (accepted limitation). A Detection still compiles to one FROM index; correlations that do not resolve to a single allowed index fail compile and are skipped on pack run.
- **REQ-ED-014**: In-app Sigma identifies the Artifact family as `logsource.product: windows` plus `logsource.category` equal to the canonical index (`mft`, `useraccesslogging`, `evtx`, …). All current families use `product: windows`. An unknown product fails compile. Linux/macOS artifacts are out of scope.
- **REQ-ED-015**: Compile maps logsource to index as follows: if `category` (case-insensitive) is a canonical Artifact index, use that index; if it is a Search alias (`ual` → `useraccesslogging`, `eventlog` → `evtx`), use the canonical index; else if `product` is empty or `windows`, use `evtx`. SigmaHQ event-type categories (`ps_script`, `file_event`, `process_creation`, …) therefore stay EVTX. `file_event` never means MFT.
- **REQ-ED-016**: Dropdown id and persisted `category` are the canonical index, not the alias. Compile MAY accept aliases; the dropdown MUST NOT use `ual` or `eventlog` as ids.
- **REQ-ED-017**: Non-EVTX Detection fields are that index’s OCSF paths (`file.path`, `unmapped.is_ads`, `class_uid`). EVTX keeps Hayabusa / Windows field aliases. Those aliases MUST apply only when the resolved compile index is `evtx`, not merely because `product` is `windows`. Do not add per-family alias pipelines or a shared mega-map.
- **REQ-ED-018**: When the editor (or compile/Test/Save `log_source` body field) chooses a Log source, the server merges `product: windows` and `category: <id>` onto existing logsource. Other keys (`definition`, `service`) stay. Choosing EVTX writes `category: evtx` so a leftover `category: mft` cannot keep compiling to MFT. Omitting `log_source` leaves YAML logsource unchanged (so `category: ps_script` still compiles to EVTX).
- **REQ-ED-019**: GET Log sources MUST return one row per canonical Artifact index (the investigation-AI product Artifact index set). Rows are sorted by label; `evtx` is last. Labels MUST disambiguate families whose id sounds like EVTX: `powershell` = PowerShell console history, `defender` = Defender MPLog, `registry` = Registry hives.
- **REQ-ED-020**: CI MUST fail if any canonical Artifact index lacks a Log source row whose id equals that index. Each family MUST have a compile fixture: Sigma with `category: <index>` compiles to ES|QL `FROM <index>` and MUST NOT contain `from *` or `from _all`. A parser PR that adds a new indexed Artifact family MUST add the Log source row, label, mapping, and compile fixture in the same change (in addition to existing OCSF catalog / schema checklist items). Do not generate Log sources from `ocsf_catalog.yaml`.
- **REQ-ED-021**: Hayabusa and other non-platform imported Sigma stay Classic Lucene on EVTX. Do not map SigmaHQ `file_event` (or other event-types) onto a non-EVTX family. Classic autorun MUST treat a non-`evtx` Artifact-index `category` as incompatible (skip; do not query EVTX). `category: evtx` and SigmaHQ categories remain EVTX-compatible. Platform-pack rows remain excluded from Classic.
- **CON-ED-001**: Do not store ES|QL as the Detection body. Do not author a parallel index field outside Sigma logsource.
- **CON-ED-002**: Do not open the existing ES|QL search API to non-staff in this spec.
- **CON-ED-003**: Do not run Test through the staff-only ES|QL search API; Test is its own Detection API.
- **GUD-ED-001**: Reuse Detection run progress UI for pack run. Reuse Search-record column patterns for Test preview, not raw ES|QL JSON.
- **SEC-ED-001**: PUT/PATCH of a non-platform-pack Detection is forbidden. Test may only query Organizations the user is assigned to.
- **SEC-ED-002**: Compiled ES|QL executed for Test/pack run MUST be constrained to the mapped index plus tenant fields; reject queries that target `_all` or cross-cluster patterns.
- **CON-ED-004**: Do not cookiecutter a custom pySigma backend. Keep official pysigma + pysigma-backend-elasticsearch ESQLBackend. OCSF field mapping stays a pipeline; tenant `case_name` / Host inject and FROM safety stay in the adapter.
- **CON-ED-005**: Do not generate the Log source catalog from `ocsf_catalog.yaml` (catalog `artifact_type` already drifts from indexes, and some indexed families have no catalog).
- **CON-ED-006**: Do not add native parser/CSV name aliases or SigmaHQ Windows names as the Detection language for non-EVTX families.
- **CON-ED-007**: Do not allow one Detection to target multiple Artifact families (`FROM mft, evtx` or two logsources).
- **GUD-ED-002**: Parser onboarding copy MUST state that shipping Search records without a Detection Log source is incomplete.

## 4. Interfaces & Data Contracts

Normative HTTP: [`spec-api-detection-editor.openapi.yaml`](spec-api-detection-editor.openapi.yaml).

List/detail remain [`spec-api-detection-library.openapi.yaml`](spec-api-detection-library.openapi.yaml).

Open in ES|QL search is a frontend deep-link, not a new API.

## 5. Acceptance Criteria

- **AC-001**: Given staff on the Detection library, When they click Create Detection, Then `/detections/new` shows Sigma editor, Log source dropdown, ES|QL preview, Test, and Save.
- **AC-002**: Given invalid Sigma, When staff Save, Then the Detection row is stored and Test returns a compile error without querying. Pack run skips it.
- **AC-003**: Given valid Sigma and mapped Log source, When compile runs, Then ES|QL preview updates and Save succeeds.
- **AC-004**: Given an analyst assigned to Organization Acme and Host `WS-01`, When they Test, Then they see capped Search records for that Host and no new Finding documents.
- **AC-019**: Given compiled Sigma whose ES|QL Elasticsearch rejects (for example Lucene `RLIKE` `invalid character class`), When they Test, Then the API is 400 with `error`/`errors` containing the query reason, and no Findings are written.
- **AC-005**: Given an analyst not assigned to that Organization, When they Test it, Then the API is 403 and no query runs.
- **AC-006**: Given staff and a compiled query, When they Open in ES|QL search, Then the new tab is `/organization/{id}/search?ql=esql&q=...` with Host and index params.
- **AC-007**: Given Hayabusa catalog rows, When the analyst opens the library preview and clicks Edit, Then `/detections/{id}` loads an editable Sigma scratchpad, Test uses the buffer, and PUT to those ids is 403.
- **AC-008**: Given a platform-pack Detection, When Classic Hayabusa autorun runs, Then that Detection is not executed as a Lucene `query_string` search.
- **AC-009**: Given two pack runs on the same Host and Detection, When both complete, Then Findings are upserted (no duplicate rows for the same Detection + source record).
- **AC-010**: Given the library list, When it loads, Then responses omit `content` (ADR-0006) and platform-pack rows are distinguishable via `source_repo` / `source_path`.
- **AC-011**: Given GET Log sources, When an authenticated user calls it, Then the id set equals the canonical Artifact index set, `evtx` is last, remaining rows are sorted by label, each row’s `index` equals `id`, and `powershell` / `defender` / `registry` labels name Console History, MPLog, and hive parser respectively.
- **AC-012**: Given Sigma with `product: windows` and `category: mft` and OCSF field `file.path`, When compile runs, Then `index` is `mft`, ES|QL contains `from mft` (case-insensitive) and does not contain `from *` / `from _all`, and Hayabusa EventID/Channel aliases are not applied.
- **AC-013**: Given Sigma with `product: windows` and `category: ps_script` (or `file_event`, or empty category), When compile runs without a dropdown `log_source`, Then `index` is `evtx`.
- **AC-014**: Given Sigma with `category: ual`, When compile runs, Then `index` is `useraccesslogging` and ES|QL is `FROM useraccesslogging`.
- **AC-015**: Given compile/Test/Save with `log_source: mft`, When the server injects logsource, Then YAML has `product: windows` and `category: mft` and other logsource keys are preserved. Given `log_source: evtx` on YAML that had `category: mft` or `ps_script`, Then persisted/compiled logsource has `category: evtx`.
- **AC-016**: Given `product: linux` (or any non-windows product), When compile runs, Then the result is invalid and ES|QL is null.
- **AC-017**: Given a Host with no Search records in `mft`, When an assigned analyst Tests an MFT Detection, Then the API queries and returns an empty capped table (no Findings). When pack run sees that Host, Then that Detection is skipped (no Findings from it).
- **AC-018**: Given non-platform Sigma with `product: windows` and `category: mft`, When Classic autorun evaluates it, Then it is skipped as incompatible and EVTX is not queried. Given `category: ps_script` or `category: evtx`, When Classic evaluates it, Then it remains EVTX-compatible (platform-pack rows still excluded).
- **AC-020**: Given Sigma 2 `event_count` correlation YAML (two documents, base `category: mft` using `file.name`), When compile runs, Then `index` is `mft`, ES|QL contains `from mft`, `last_ext`, `first_seen`, `last_seen`, and does not contain `from *`. Test maps first/last times and the suffix into the preview table.

## 6. Test Automation Strategy

- **Test levels**: Django API tests for compile/create/update/Test authz, Log source completeness, dialect mapping, dropdown inject, “no Findings on Test”; Classic autorun logsource gate; frontend tests for routes remain as in v1.0. No ES cluster required for compile-only tests; Test-with-hits may mock the ES|QL executor. No new per-family pack-run ES tests.
- **Seams (v1.1)**: (1) Detection editor HTTP — compile, log-sources, Test. (2) Classic autorun EVTX-compatible logsource gate. Completeness is GET log-sources vs the canonical Artifact index set (same pattern as investigation Artifact-index coverage tests).
- **Prior art**: `test_detection_editor_api.py`, `test_detection_autorun.py`, `test_investigation_artifact_coverage.py`, `test_detection_library_api.py`.
- **CI**: `scripts/verify.sh` (pytest + frontend unit tests). The Log source completeness assert is the onboarding CI gate.

## 7. Rationale & Context

Find Evil is not a multi-backend SIEM; Sigma is still the saved language so Log source and Sigma 2 correlations stay portable (ADR-0007). Git remains Hayabusa/import; in-app Save is the database (ADR-0008). ES|QL search stays staff-only; Test is a separate tenant-scoped API so analysts can preview without opening hunt ES|QL.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Elasticsearch 8.15 ES|QL `POST /_query` for Test and pack run.

### Technology Platform Dependencies

- **PLT-001**: Official pySigma Elasticsearch ES|QL backend plus the existing OCSF field pipeline. Hayabusa field aliases in that pipeline apply only when the resolved compile index is `evtx`.
- **PLT-002**: Existing Detection / Detection run models; platform pack identity via reserved `source_repo` URL (Detection.`source_repo` is a URL field).

### Data Dependencies

- **DAT-001**: Log source → index map owned by the server. The id set MUST equal the canonical Artifact index set used by investigation search (`mft`, `evtx`, `usnjrnl`, `registry`, `defender`, `powershell`, `useraccesslogging`, `prefetch`, `shellbags`, `lnk`, `logfile`, `browser_activity`, `activities_cache`, `amcache`, `shimcache`, `srum`, `jumplist`). Search aliases `ual` and `eventlog` are accepted at compile only. `network`, `identity`, and Findings indexes are not Detection Log sources.

## 9. Examples & Edge Cases

EVTX (SigmaHQ category still valid when the dropdown is not applied):

```yaml
title: Suspicious PowerShell Script Block
id: 11111111-2222-3333-4444-555555555555
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: 'Invoke-WMIExec'
  condition: selection
level: high
```

MFT (Artifact-family category; OCSF paths):

```yaml
title: ADS in Downloads
id: 33333333-4444-5555-6666-777777777777
logsource:
  product: windows
  category: mft
detection:
  selection:
    file.path|contains: '\Downloads\'
    unmapped.is_ads: true
  condition: selection
level: high
```

- Empty Host picker: Test is disabled; compile still runs.
- `category: mft` (and every other canonical index) MUST appear in the dropdown and MUST compile.
- Correlation YAML: compile may succeed with DATE_TRUNC bucket semantics if it resolves to one allowed index; otherwise invalid. Test still must not write Findings.
- Unsaved `/detections/new`: Test and compile send `content` in the body (no id).
- Dropdown EVTX on a rule that still has `category: ps_script`: inject writes `category: evtx`; compile without `log_source` keeps `ps_script` and still maps to EVTX.

## 10. Validation Criteria

- Compile never writes Findings or Search records.
- Test never writes Findings.
- Pack run is the only new writer of `engine=esql` Findings.
- Staff gate on create/update matches Import Rules.
- Tenant injection cannot be stripped by a client-supplied ES|QL `WHERE`.

## 11. Related Specifications / Further Reading

- [spec-api-detection-editor.openapi.yaml](spec-api-detection-editor.openapi.yaml)
- [spec-api-detection-library.openapi.yaml](spec-api-detection-library.openapi.yaml)
- [spec-architecture-detection-autoruns.md](spec-architecture-detection-autoruns.md)
- [docs/adr/0006-detection-library-list-metadata.md](../docs/adr/0006-detection-library-list-metadata.md)
- [docs/adr/0007-sigma-canonical-esql-compiled.md](../docs/adr/0007-sigma-canonical-esql-compiled.md)
- [docs/adr/0008-in-app-sigma-pack-is-database.md](../docs/adr/0008-in-app-sigma-pack-is-database.md)
- [docs/adr/0009-sigma-category-is-artifact-index.md](../docs/adr/0009-sigma-category-is-artifact-index.md)
- [docs/adr/0010-non-evtx-sigma-fields-are-ocsf.md](../docs/adr/0010-non-evtx-sigma-fields-are-ocsf.md)
- [docs/adr/0011-detection-log-sources-cover-indexes.md](../docs/adr/0011-detection-log-sources-cover-indexes.md)
- [docs/adr/0012-hayabusa-stays-evtx-classic.md](../docs/adr/0012-hayabusa-stays-evtx-classic.md)
- [CONTEXT.md](../CONTEXT.md)
