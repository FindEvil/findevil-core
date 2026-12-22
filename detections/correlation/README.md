# Signal correlation rules (SC-3 / SC-6)

Declarative YAML under `rules/` promotes groups of **Signals** (Sigma tier `signal_only`) into a single **Correlated Finding** in the `findings` index. Rules load from git at runtime (`processor.parsers.detection.correlation_rules`) and are evaluated in **filename order** before the default multi-signal threshold (`SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD`).

Architecture context: [ADR 0025](../../docs/adr/0025-signal-correlated-finding-detection-model.md).

## When to author a correlation rule vs a Finding rule

| Goal | Author |
| --- | --- |
| Single high-signal match (EVTX, EDR, clear malicious intent) | Normal Sigma rule (default **Finding** tier) |
| Weak/contextual artifact hit (one file rename, staging string, run key) | Sigma rule with tag `signal_only` → **Signal** index |
| Story that requires **two or more distinct signal rules** on the same entity | Declarative YAML in `rules/` |

## `signal_only` Sigma rules

Add the tag to the **primary** rule document (first `---` block in the file):

```yaml
tags:
  - signal_only
  - attack.impact
  - baseline.family.ransomware_notes
logsource:
  product: windows
  category: mft
```

Behavior:

- **Non-EVTX autorun** emits Elasticsearch documents to the `signals` alias (`signals-v1`), not `findings`.
- `signal_only` and `autorun.post_parse:false` are stripped before pySigma compile (`strip_autorun_metadata_tags_for_compile`).
- Tier parsing ignores Sigma **correlation** child documents in the same file; only the primary detection document’s tags matter.

Starter examples: non-EVTX rows under [`detections/sigma/core/baseline/`](../sigma/core/baseline/) (MFT, USN, prefetch, Amcache, registry). EVTX baseline rules in `baseline/evtx/` stay default Finding tier.

Validate compile after adding the tag:

```bash
cd backend
PYTHONPATH=. python manage.py validate_detection_rule \
  ../detections/sigma/core/baseline/mft/win_baseline_ransom_note_spray.yml
```

## Declarative correlation rule schema

Each file is one YAML document:

| Field | Required | Description |
| --- | --- | --- |
| `id` | yes | Stable UUID for the correlation rule (stored on the finding as `correlation_rule_id`) |
| `version` | no | Integer, default `1` |
| `title` | no | Correlated Finding title |
| `description` | no | Documentation only |
| `tags` | no | Free-form labels (e.g. `signal.correlation`, `baseline.family.ntfs`) |
| `match.entity` | yes | Entity field shared across signals: `file_path`, `process_path`, `process_name`, `user_account`, `ip_address`, `file_hash` |
| `match.time_window_minutes` | no | Max span between earliest and latest signal time in the cluster; default `30` |
| `require_rule_ids` | yes | List of **Sigma rule UUIDs** (at least two distinct rules must fire on the same host and entity) |
| `severity_id` | no | OCSF 1–5 override; otherwise max severity from contributing signals |

Example (shipped):

```yaml
id: a1b2c3d4-0001-4000-8000-000000000001
version: 1
title: NTFS mass extension burst with ransom-note spray (MFT + USN)
description: >
  Correlates extension rename burst and ransom-note filename spray on the same path.
match:
  entity: file_path
  time_window_minutes: 30
require_rule_ids:
  - 897b281f-7f2b-5128-b33f-8f68b3305f3a
  - 06843514-d1af-5797-9052-d292d4f71497
tags:
  - baseline.family.ntfs
  - signal.correlation
```

`require_rule_ids` must reference the **`id`** field of deployed Sigma rules (synced via `sync_detection_pack`).

## Correlated Finding shape

Promotion writes OCSF `class_uid` 2004 to `findings` with:

- `unmapped.finding_kind`: `correlated`
- `unmapped.signal_ids`: sorted signal document ids
- `unmapped.correlation_signal_rule_ids`: distinct contributing Sigma rule ids
- `unmapped.correlation_entity` / `correlation_entity_field` / `correlation_entity_value`
- `finding_info.uid`: correlation rule id (declarative) or `multi_signal_threshold`

API list responses use `finding_kind: correlated`. Detail responses hydrate `contributing_signals` from the signals index.

## Fallback threshold

If no declarative rule matches a cluster, promotion still occurs when the cluster has at least `SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD` (default **3**) **distinct** `rule_id` values on the same entity within the global correlation window.

## Settings (Django)

| Setting | Default | Purpose |
| --- | --- | --- |
| `SIGNAL_CORRELATION_WINDOW_MINUTES` | 30 | Entity clustering window for fallback threshold |
| `SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD` | 3 | Minimum distinct rules for fallback promotion |
| `SIGNAL_CORRELATION_DEBOUNCE_SECONDS` | 30 | Debounce before correlation Celery task runs |
| `SIGNAL_RETENTION_PER_HOST_MAX` | 5000 | Prune oldest signals per host when over cap |
| `SIGNAL_RETENTION_MAX_AGE_DAYS` | 30 | Delete signals older than this age per host |

## Tests and fixtures

- Engine unit tests: `backend/processor/test_signal_correlation.py`
- Golden declarative path: `backend/processor/parsers/detection/test_signal_correlation_declarative_golden.py`
- Tier / emission: `backend/processor/test_sigma_rule_tier_and_signals.py`
- Signals retention: `backend/processor/test_signals_storage.py`

```bash
cd backend && PYTHONPATH=. python manage.py test processor.parsers.detection.test_signal_correlation_declarative_golden processor.test_signal_correlation -v1
```