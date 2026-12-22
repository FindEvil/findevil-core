# Detections as Code

Author detection rules as **Sigma YAML in git**, sync them into the platform library, and they **run automatically** after EVTX ingest — no collections or manual rule selection.

For the **in-app platform ES|QL pack** (editor, Test without Findings, Host pack run), see [detection-editor.md](detection-editor.md). That path does not replace git Hayabusa sync; Classic autorun and the platform pack are separate engines.

Runtime execution is **data-driven**: every Classic rule uses the same generic `SigmaRuleEngine` pipeline — you never add Python handlers per detection.

## Concepts

| Term | Meaning |
|------|---------|
| **Detection rule** | Sigma YAML stored in `Detection` rows (`type=sigma`, `is_enabled=True`) |
| **Detection collection** | Optional org-scoped `DetectionGroup` for UI browsing only (not required for autorun) |
| **Detection run** | Celery job (`run_detection_autorun`) after EVTX parse completes |
| **Detection finding** | OCSF `class_uid` 2004 document in the `findings` index |

## 1. Create a detection as code

1. Add a `.yml` file under [`detections/sigma/core/`](../detections/sigma/core/) (category subfolders encouraged):

```yaml
title: Suspicious PowerShell Script Block
id: 11111111-2222-3333-4444-555555555555   # UUID required
status: test
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: 'Invoke-WMIExec'
  condition: selection
level: high
```

2. **Validate locally** (no Django DB write):

```bash
cd backend
PYTHONPATH=. python manage.py validate_detection_rule \
  ../detections/sigma/core/powershell/example_ps_script.yml
```

3. **Test against a golden OCSF fixture**:

```bash
PYTHONPATH=. python manage.py validate_detection_rule \
  ../detections/sigma/core/powershell/example_ps_script.yml \
  --fixture processor/parsers/evtx/event_dossiers/4104/sample_powershell_4104_ocsf.json \
  --expect-match
```

Field mappings must align with [`ocsf_field_mappings.py`](../backend/processor/parsers/ocsf_field_mappings.py) and [`evtx/OCSF_SCHEMA.md`](../backend/processor/parsers/evtx/OCSF_SCHEMA.md).

## 2. Add detections to the platform

### Sync from repo (recommended)

```bash
cd backend
DJANGO_USE_SQLITE_TESTS=1 PYTHONPATH=. python manage.py sync_detection_pack \
  --path ../detections/sigma/core
```

That is all that is required for autorun. Every synced **Windows-compatible** Sigma rule with `is_enabled=True` runs automatically after each successful EVTX parse.

**Logsource gate:** EVTX autorun only executes rules whose `logsource.product` is `windows` or omitted. Linux/macOS/cloud/network product rules are skipped so keyword-only rules (e.g. “Modifying Crontab”) cannot match Windows PowerShell/Security logs. Stale findings from prior incompatible runs are purged at the start of each autorun (or via `purge_incompatible_detection_findings`).

## Hayabusa rules (recommended for Windows EVTX)

[Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules) are curated Sigma rules that already include `Channel` / `EventID` (and Security 4688 process_creation conversions). Use them instead of (or in addition to) abstract SigmaHQ for EVTX hunting.

```bash
# One-time vendor clone (gitignored)
git clone --depth 1 --filter=blob:none --sparse \
  https://github.com/Yamato-Security/hayabusa-rules.git detections/vendor/hayabusa-rules
(cd detections/vendor/hayabusa-rules && git sparse-checkout set sigma)

cd backend
PYTHONPATH=. python manage.py sync_detection_pack \
  --path ../detections/vendor/hayabusa-rules/sigma/builtin \
  --source-repo hayabusa \
  --exclude-dir unsupported --exclude-dir deprecated --exclude-dir placeholder \
  --group Hayabusa --organization-id 1

# Optional: Sysmon Operational EVTX only
PYTHONPATH=. python manage.py sync_detection_pack \
  --path ../detections/vendor/hayabusa-rules/sigma/sysmon \
  --source-repo hayabusa \
  --exclude-dir unsupported --exclude-dir deprecated --exclude-dir placeholder \
  --group "Hayabusa Sysmon" --organization-id 1
```
**EVTX compatibility notes:**

| Need | Behavior |
|------|----------|
| `Channel` / `EventID` | Mapped to `unmapped.channel` / `metadata.event_code` |
| Bare EventData fields (`SubjectUserName`, …) | Mapped to flattened `event_data.<Field>` (index mapping **v2.2**) |
| Sysmon-only pack (`sigma/sysmon`) | Only useful when Sysmon Operational EVTX is ingested |
| Existing evidence | Reparse EVTX after v2.2 so `event_data` is populated; Channel/EventID rules work without reparse |

Prefer Hayabusa **builtin** over full SigmaHQ for Windows EVTX noise and accuracy. Sysmon rules can be synced separately when needed.

Optional flags:

- `--reset-enabled` — re-enable rules that were disabled in the UI
- `--group` / `--organization-id` — attach rules to a UI collection for browsing (does not affect autorun)

### Other import paths

- **UI:** `/detections` — ZIP upload, single rule, SigmaHQ clone (staff)
- **API:** `POST /api/detections/upload-rule/` (authenticated staff)

Imported rules with `type=sigma`, `is_enabled=True`, and a Windows-compatible logsource are in the autorun catalog immediately.

## 3. Review what is in service

### CLI

```bash
cd backend
PYTHONPATH=. python manage.py list_autorun_rules
```

### API

```http
GET /api/detections/
```

Lists all rules in the library. Autorun executes rows where `type=sigma`, `is_enabled=True`, and `logsource.product` is Windows-compatible.

### When rules run

Autorun fires once per successful EVTX parse (Celery `detections` queue). Check run history:

```http
GET /api/organizations/{org_id}/detection-runs/
GET /api/organizations/{org_id}/detection-runs/{run_id}/
```

Each run records `rules_total`, `rules_completed`, `findings_emitted`, and `status` (`completed`, `skipped`, `partial`, `failed`).

## 4. Hunt and verify detections work

### In the analyst UI

1. Open **Organization → Overview** for the case — Detection findings preview card.
2. Click a finding or **View all detection findings** → `/organization/{id}/detections` (**Findings** tab).
3. Click a row to open the detail panel: matched log (with literal Sigma highlights), rule YAML from the catalog, and source index/doc id.
4. **Collections** tab remains available for optional group browsing (does not gate autorun).

### End-to-end (production path)

1. Upload EVTX evidence to a system in the case.
2. Wait for parse + autorun (Celery `detections` queue worker).
3. List findings (overview card, Findings tab, or API):

```http
GET /api/organizations/{org_id}/detection-findings/?page_size=50&sort=-time
```

4. Open finding detail (includes `rule_id`, truncated `details`, optional catalog `rule`, and source link):

```http
GET /api/organizations/{org_id}/detection-findings/{finding_id}/
```

Response includes `source.index`, `source.doc_id`, `source.original_event_uid`. The UI loads the source EVTX via `POST /api/search/dsl` (`ids` query).

### Filters

| Query param | Purpose |
|-------------|---------|
| `system_name` | Limit to one host folder |
| `severity_id_min` | e.g. `3` for medium+ |
| `rule_id` | Sigma YAML `id` |
| `since` / `until` | Time range on `@timestamp` |

### Local / CI testing

- **Unit:** `backend/processor/test_detection_autorun.py`
- **Scenarios:** `backend/processor/parsers/evtx/test_detection_autorun_scenarios.py`
- **API authz:** `backend/processor/test_detection_findings_api.py`
- **Sigma parity regression:** `test_sigma_evtx_parity.py`

```bash
./scripts/verify.sh
```

### Troubleshooting

| Symptom | Likely cause |
|---------|----------------|
| Run `skipped` | Zero Windows-compatible enabled sigma rules in the catalog |
| Rule `skipped_unsupported` | Logsource/fields not mapped in OCSF pipeline |
| Linux/macOS rule hit Windows EVTX (e.g. Crontab on 4104) | Fixed by logsource gate + `purge_incompatible_detection_findings`; reparse or wait for next autorun |
| Zero hits on 4104 phrase rules | Incomplete multipart reassembly — check `unmapped.reassembly_status` |
| `detection_rule_hit_cap_exceeded` in logs | >500 hits for one rule (by design) |
| Duplicate findings on re-parse | Should not occur — finding `_id` is deterministic upsert |
| No findings after adding rules | Reparse EVTX — autorun is idempotent per `ProcessedFile` (schema bump re-runs) |

## Worked example

```bash
# 1. Author + validate
vim detections/sigma/core/powershell/my_rule.yml
cd backend && PYTHONPATH=. python manage.py validate_detection_rule ../detections/sigma/core/powershell/my_rule.yml

# 2. Sync (autorun is automatic)
PYTHONPATH=. python manage.py sync_detection_pack --path ../detections/sigma/core/powershell

# 3. Confirm catalog
PYTHONPATH=. python manage.py list_autorun_rules

# 4. Upload EVTX via UI, then:
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/organizations/1/detection-findings/?page_size=10"
```

## Signal-only rules and correlation

Low-signal **artifact** hunts (MFT/USN rename bursts, ransom-note filenames, staging prefetch strings) should not create standalone Findings. Tag the primary Sigma document:

```yaml
tags:
  - signal_only
```

During **non-EVTX post-parse autorun**, hits go to the `signals` index (`signals-v1` physical). They do not appear in the default Findings list. Analysts can opt in via `GET /api/organizations/{id}/detection-signals/` or the UI **Show raw signals** / host Signals drawer.

To roll up related Signals into one analytic, add a declarative rule under [`detections/correlation/rules/`](../detections/correlation/rules/) (see [`detections/correlation/README.md`](../detections/correlation/README.md)). Correlated results are normal Findings with `finding_kind: correlated`, `signal_ids`, and hydrated `contributing_signals` on detail.

| `finding_kind` | Meaning | Default Findings UI |
| --- | --- | --- |
| `standalone` | Direct rule hit (EVTX, high-signal Sigma) | Shown |
| `correlated` | Promotion from Signals | Shown |
| (Signals index) | `signal_only` tier | Hidden unless opt-in |

Architecture: [ADR 0025](adr/0025-signal-correlated-finding-detection-model.md). Implementation: `sigma_rule_tier.py`, `signal_emission.py`, `signal_correlation.py`.

Starter `signal_only` packs: non-EVTX files under `detections/sigma/core/baseline/` (sync with the same `sync_detection_pack` path as other core rules).

## Dev stack notes

- **Parse** Celery workers must use `-Q celery` only (`celery` / `celery-dev`).
- **Ingest** workers must use `-Q ingest` (`celery-ingest` / `celery-ingest-dev`).
  Do not share the parse worker — EVTX/MFT parse backlog stalls offline unzip and bucket download.
- **Detection** Celery workers must use `-Q detections` (`celery-detections` / `celery-detections-dev`).
  Do not share one worker across both queues — detection autoruns starve EVTX parse.
- **AI triage** workers must use `-Q ai-triage`
  (`celery-ai-triage` / `celery-ai-triage-dev`). Do not share the parse
  worker — MFT/FileVault jobs leave triage stuck on "Waiting for worker".
- After deploy, if parse backlog is large, let `celery` drain; optionally purge stale
  Redis `detections` jobs that predate schema v4 coalesce (`redis-cli DEL` / Celery purge)
  once you understand impact.
- Autorun defaults to **Hayabusa** rules (`DETECTION_AUTORUN_SOURCE_REPO_SUBSTRING=hayabusa`).
  High-signal EVTX channels only; Sysmon pack rules enable when Sysmon EVTX is seen.
- Elasticsearch must be reachable (`ELASTICSEARCH_HOSTS`).
- EVTX mapping v2.2 (flattened searchable `event_data` + Hayabusa field aliases) is applied automatically before autoruns.

See also:

- [`spec/spec-architecture-detection-autoruns.md`](../spec/spec-architecture-detection-autoruns.md) — Classic autorun
- [detection-editor.md](detection-editor.md) — platform ES|QL pack (editor Save + Host pack run)
