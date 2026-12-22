# Detection editor (platform ES|QL pack)

Operator and analyst guide for the in-app Sigma editor, **Test** preview (no Findings), and **ES|QL pack run** on a Host. Normative contracts: [`spec/spec-design-detection-editor.md`](../spec/spec-design-detection-editor.md), [`spec/spec-api-detection-editor.openapi.yaml`](../spec/spec-api-detection-editor.openapi.yaml).

Hayabusa **Classic** EVTX autorun is unchanged. See [detections-as-code.md](detections-as-code.md) for git sync and post-parse autorun.

## Two ways rules become Findings

| Path | When it runs | Engine | Artifact scope |
|------|----------------|--------|----------------|
| **Classic autorun** | After each successful EVTX parse (`run_detection_autorun`, `-Q detections`) | Lucene `query_string` on EVTX (Hayabusa/imported Sigma) | EVTX only; skips platform-pack rows |
| **ES|QL pack run** | Staff starts it on a Host page | Compiled ES|QL (`engine=esql` on Findings) | Every enabled **platform-pack** Sigma whose Log source has data on that Host |

Platform-pack Detections are rows with `source_repo` = `https://find-evil.app/pack/platform`. They are authored in `/detections/new` or `/detections/{id}`, not in `detections/sigma/core/` git.

## UI routes

| Route | Who | Purpose |
|-------|-----|---------|
| `/detections` | Authenticated | Metadata-only library list (no rule bodies in list API) |
| `/detections/new` | Staff | Create platform-pack Sigma |
| `/detections/{id}` | Staff (Save); anyone (preview Test for assigned orgs) | Edit platform-pack or scratchpad Hayabusa/imported Sigma |
| Organization **Host** page | Staff | **Run ES|QL pack** card — queues `run_esql_pack` on the `detections` queue |

Non-platform rules (Hayabusa ZIP, SigmaHQ clone, git sync) open in the editor as a **scratchpad**: compile and Test work; **Save/PUT returns 403**.

## Log source (Artifact family)

The **Log source** dropdown lists every canonical Search index the server can compile to (`GET /api/detections/log-sources/`). Labels are alphabetical, with `evtx` last. Choosing a value writes Sigma:

```yaml
logsource:
  product: windows
  category: mft   # canonical index id, not SigmaHQ ps_script / file_event
```

| Rule | Compile target |
|------|------------------|
| `category` is a canonical index (`mft`, `registry`, `evtx`, …) | `FROM` that index; OCSF field paths |
| `category` omitted or SigmaHQ event type (`ps_script`, `file_event`, …) | `FROM evtx`; Hayabusa/EventID aliases when index is `evtx` |
| `category: ual` / `eventlog` | Resolved to `useraccesslogging` / `evtx` |
| `product` set and not `windows` | Compile error (`Log source is not mapped to a compile index`) |

`file_event` in pasted Hayabusa YAML still means **EVTX**, not MFT. To hunt MFT, set Log source to **MFT** so `category: mft` is injected.

On a new rule, while the body is still the generated starter, changing Log source replaces it with a starter for that source. The page keeps the same rule id. After the YAML is edited, and when editing a saved rule, changing Log source merges `product`/`category` onto the existing logsource and keeps other keys (`service`, `definition`).

## Editor panes and actions

- **Left:** Sigma YAML (multi-document YAML supported — separate documents with `---`; used for Sigma 2 correlations).
- **Right:** Live ES|QL preview from `POST /api/detections/compile/` (debounced; no Elasticsearch call).
- **Test:** `POST /api/detections/test/` — requires Organization; Host optional. `host` empty, `all`, `*`, or `__all__` (the editor's All hosts value) tests every Host in the org. Returns capped Search rows with evidence snippets and match highlights. **Does not write Findings.**
- **Open in ES|QL search:** Staff deep-link to `/organization/{id}/search?ql=esql&q=…` with Host and index query params.
- **Save:** Staff only; creates/updates the platform-pack row (`is_enabled=true`). Invalid YAML may be saved; Test and pack run refuse until compile succeeds.

## HTTP APIs (summary)

| Method | Path | Auth |
|--------|------|------|
| GET | `/api/detections/log-sources/` | Authenticated |
| POST | `/api/detections/compile/` | Authenticated |
| POST | `/api/detections/` | Staff (same gate as Import Rules) |
| PUT | `/api/detections/{id}/` | Staff; platform-pack only |
| POST | `/api/detections/test/` | Assigned to `organization_id` |
| POST | `/api/organizations/{org_id}/systems/{system_id}/esql-pack-run/` | Staff + org assignment |

Test injects `case_name` and `system_name` server-side. Clients must not rely on supplying tenant filters in compiled ES|QL.

Elasticsearch rejects invalid ES|QL (for example bad `RLIKE` classes) with **HTTP 400** and an `error` / `errors` body — not 500.

## ES|QL pack run behavior

1. Staff clicks **Run ES|QL pack** on the Host page.
2. API creates a `DetectionRun` (`processed_file` null) and enqueues `processor.tasks.run_esql_pack` on **`-Q detections`**.
3. Worker loads every enabled platform-pack Sigma, compiles, skips compile failures and indexes with zero rows for that Host, runs scoped ES|QL, upserts Findings with `rule_engine` / `engine` = `esql`.
4. Progress fields match other detection runs: `rules_total`, `rules_completed`, `findings_emitted`, `status`.

Classic autorun does **not** execute platform-pack rules as Lucene searches. Imported Sigma with `category: mft` is skipped by Classic (incompatible) but can run via pack if saved as platform-pack.

## Dev / pilot workers

From [docker.md](docker.md) and [detections-as-code.md](detections-as-code.md):

- **Parse:** `-Q celery` only.
- **Ingest:** `-Q ingest` — offline unzip must not share parse workers.
- **Detections:** `-Q detections` — autorun **and** ES|QL pack run.

If pack run stays `queued`, check `celery-detections` / `celery-detections-dev` is up and Elasticsearch is reachable.

## Troubleshooting

| Symptom | Likely cause |
|---------|----------------|
| Compile OK in UI, Test 400 with ES\|QL message | Query illegal in cluster ES\|QL; fix rule or correlation STATS |
| Test 403 | User not assigned to the Organization |
| Test 400 Unknown Host | `host` does not match system `name`, `hostname`, or `folder_path` |
| Save 403 on Hayabusa id | Expected — only platform-pack rows are writable |
| Pack run completes, zero new Findings | No enabled platform-pack rules, all compile failures, or no Search data on that Host for mapped indexes |
| MFT rule hits EVTX in Classic | Rule is not platform-pack or logsource still `ps_script` / empty category — set Log source to MFT |
| Preview shows wrong index | Log source dropdown not applied — use compile with `log_source` or fix YAML `category` |
| Correlation rule fails compile | Must resolve to a single `FROM` index; cross-index correlations are not supported |

## Tests and CI

- API: `backend/processor/test_detection_editor_api.py` (log-source completeness, compile, Test authz, pack selection).
- Frontend: `frontend/findevilanalyzer/lib/detection-editor.test.ts`.
- Gate: `./scripts/verify.sh`.

## Related ADRs

- [0007](adr/0007-sigma-canonical-esql-compiled.md) — Sigma saved, ES|QL compiled.
- [0008](adr/0008-in-app-sigma-pack-is-database.md) — Platform pack lives in DB, not git.
- [0009](adr/0009-sigma-category-is-artifact-index.md) — `category` is Artifact index for in-app Sigma.
- [0010](adr/0010-non-evtx-sigma-fields-are-ocsf.md) — Non-EVTX fields are OCSF paths.
- [0011](adr/0011-detection-log-sources-cover-indexes.md) — Log sources cover all indexed families.
- [0012](adr/0012-hayabusa-stays-evtx-classic.md) — Hayabusa stays Classic EVTX.
