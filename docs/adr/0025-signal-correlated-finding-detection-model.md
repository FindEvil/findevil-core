# Two-tier Signal → Correlated Finding detection model

## Context

Post-parse autorun runs Sigma rules against forensic artifact indices (MFT, prefetch, registry, and similar). Many HM-2b **baseline** hunts are intentionally weak alone: a single renamed file, one ransom-note filename, or a staging prefetch string is contextual evidence, not a standalone analytic conclusion. Shipping each hit as an OCSF **Detection Finding** (`findings` index) flooded the analyst **Findings** tab with noise and competed with high-signal EVTX and EDR hits.

Parent program: GitHub issue #908 (Signal → Finding). Implementation spans SC-1 (tier seam), SC-2 (`signals-v1` storage), SC-3 (correlation engine), SC-4 (API), SC-5 (UI).

## Decision

Adopt a **two-tier** model:

| Tier | Storage | Analyst default |
| --- | --- | --- |
| **Standalone Finding** | `findings` alias (`findings-v1` physical) | Shown in Findings list and overview |
| **Signal** (`signal_only` rules) | `signals` alias (`signals-v1` physical) | Hidden unless the analyst opts in |
| **Correlated Finding** | `findings` with `unmapped.finding_kind: correlated` | Shown in Findings list (rollup of Signals) |

### Signal tier (`signal_only`)

- Sigma rules tagged `signal_only` in YAML (`processor.parsers.detection.sigma_rule_tier`) emit **Signals**, not Findings, during **non-EVTX** post-parse autorun (`non_evtx_autorun.py`).
- Tags `signal_only` and `autorun.post_parse:*` are stripped before pySigma compile so existing ES|QL validation stays unchanged.
- Signal documents carry `case_name`, `system_name`, `rule_id`, severity, source index/doc id, optional MITRE `attack_tags`, and **correlation entities** (`file_path`, `process_path`, `user_account`, etc.) extracted from OCSF-shaped hits (`signal_entity_extraction.py`).
- Signals are **never** listed by the default Findings API query (`must_not` `unmapped.finding_kind: signal` on findings only; Signals live in a separate index).
- **Retention**: per-host cap (`SIGNAL_RETENTION_PER_HOST_MAX`, default 5000) and max age (`SIGNAL_RETENTION_MAX_AGE_DAYS`, default 30) prune the signals index without touching findings (`signals_es.py`).

### Correlated Findings

- After non-EVTX autorun, a debounced Celery task (`run_signal_correlation_for_host`) clusters Signals on the same host that share an entity value within a time window (`SIGNAL_CORRELATION_WINDOW_MINUTES`, default 30).
- **Declarative rules** under `detections/correlation/rules/` promote clusters when at least two distinct `require_rule_ids` match on the configured `match.entity` within `match.time_window_minutes`.
- If no declarative rule matches, a **fallback threshold** (`SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD`, default 3 distinct rules on the same entity) promotes a Correlated Finding.
- Promoted documents are OCSF 2004 findings with `unmapped.finding_kind: correlated`, `unmapped.signal_ids`, and `unmapped.correlation_signal_rule_ids`. Source signals receive `correlated_finding_id` back-links.
- **Tenant isolation**: correlation reads and writes respect `case_name` / org scope the same way as findings (filtered aliases and API org checks).

### API and UI

- Default findings: `GET /api/organizations/{id}/detection-findings/` returns standalone + correlated only.
- Correlated detail hydrates `contributing_signals` from the signals index by `signal_ids`.
- Opt-in raw signals: `GET /api/organizations/{id}/detection-signals/` (optional `system_name`, `rule_id`, `since` / `until`). UI: **Show raw signals** toggle and per-host **Signals** drawer (SC-5).

### Baseline hunts vs autorun tier

Git baseline rules under `detections/sigma/core/baseline/` serve **two** consumers:

1. **Triage HM-2b** — compiled ES|QL families (`baseline_hunt_pack.py`); tier tags do not change compile or golden fixture tests.
2. **Detection library sync** — when synced, non-EVTX artifact baseline row rules are tagged `signal_only` so autorun emits Signals; EVTX baseline rules remain default **Finding** tier.

## Alternatives considered

| Approach | Why not chosen |
| --- | --- |
| Lower severity only | Weak hits still appear in Findings; analysts still triage noise. |
| Suppress in UI only | Findings index and API counts remain polluted; playbooks would still see noise. |
| One index with `finding_kind: signal` on findings | Mixes retention policies and complicates REQ-ES upsert semantics; separate `signals-v1` keeps pruning safe. |
| Enterprise-only correlation | Violates Core/Enterprise boundary; correlation engine lives in Core `processor`. |

## Consequences

- Authors must tag contextual rules `signal_only` and add or extend declarative correlation rules when rollups are desired.
- Operators need Elasticsearch capacity for `signals-v1` and should tune retention env vars on large cases.
- Correlation promotion is host-scoped and debounced; bursts of parses may delay rollup by `SIGNAL_CORRELATION_DEBOUNCE_SECONDS`.

## Related

- Authoring: [detections/correlation/README.md](../../detections/correlation/README.md), [docs/detections-as-code.md](../detections-as-code.md#signal-only-rules-and-correlation)
- Code: `sigma_rule_tier.py`, `signal_emission.py`, `signal_correlation.py`, `correlation_rules.py`, `signals_es.py`, `views_detection.py`