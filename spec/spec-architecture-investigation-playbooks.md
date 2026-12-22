---
title: Investigation Auto-Triage Playbooks — Git Governance & Runtime Pinning
version: 1.0
date_created: 2026-07-19
last_updated: 2026-07-19
owner: Spec Engineer → Security → Backend → QA
tags: [architecture, process, ai, investigation, security]
---

# Introduction

This specification defines **declarative playbooks-as-code** for Phase 5 guardrailed auto-triage. Playbooks parameterize hunt focus, tool subsets, severity thresholds, and budget ceilings. They are **reviewed like detections-as-code** (git + PR/CI), pinned on each auto job, and MUST NOT contain customer evidence or unlock privileged execution paths.

**Normative schema:** [`spec-schema-investigation-playbook.schema.json`](spec-schema-investigation-playbook.schema.json)

**Parent architecture:** [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md) §Phase 5

# 1. Purpose & Scope

**Purpose:** Specify where playbooks live, how they are reviewed and promoted, how runtime pins `playbook_id` + `playbook_version`, and how rollback works — so implementers do not invent ad hoc prompt files or mutable DB-only playbooks.

**Audience:** Security, Backend, Celery, QA.

**In scope:**

- Git repository layout and naming
- PR/CI validation against JSON Schema and allowlist rules
- Platform default vs org override (staff-only)
- Runtime load path on Celery workers (bundled with worker image)
- Pinning semantics on auto triage jobs
- Rollback when a playbook misbehaves

**Out of scope:**

- Application code in `backend/` (implementers follow this spec)
- Model training or BYOM
- Playbooks that invoke shell, parser CLIs, or evidence mutation

# 2. Definitions

| Term | Definition |
|------|------------|
| **Playbook** | JSON document conforming to the investigation playbook schema; declarative hunt configuration. |
| **Platform default playbook** | Playbook used when org has no staff-assigned override. |
| **Pin** | Immutable `playbook_id` + `playbook_version` stored on each auto triage job at enqueue time. |
| **Promotion** | Merging a playbook change to the canonical branch after CI + human review. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Storage (canonical = git)

- **REQ-PB-001**: Canonical playbook source MUST live in a **git-reviewed** directory in this repository (recommended path: `investigation_playbooks/` at repo root or under `backend/processor/investigation_playbooks/` — implementers pick one path and document in Backend README; spec references logical id only).
- **REQ-PB-002**: Each playbook file MUST be named `{playbook_id}.v{semver}.json` or `{playbook_id}/{version}.json` and validate against the JSON Schema in CI.
- **REQ-PB-003**: Playbook files MUST NOT contain customer hostnames, usernames, SIDs, domains, or evidence excerpts from live tenants ([`no-client-data-in-repo.mdc`](../.cursor/rules/no-client-data-in-repo.mdc)).
- **REQ-PB-004**: Runtime workers MUST load playbooks from a **bundled path** on the worker image/filesystem; missing file → `skip_reason=playbook_invalid` (fail closed).

## 3.2 Review and promotion

- **REQ-PB-005**: Playbook changes MUST go through PR review with at least one human approver (same discipline as Sigma rule changes).
- **REQ-PB-006**: CI MUST validate: JSON Schema, `allowed_tools` ⊆ platform allowlist, `budget_ceilings` ≤ platform maxima, `forbidden_actions` includes all mandatory prohibitions.
- **REQ-PB-007**: Promotion updates the **platform default pin** in deployment config (e.g. env `INVESTIGATION_DEFAULT_PLAYBOOK_VERSION=1.2.0`); running jobs retain their enqueue-time pin.

## 3.3 Org override (staff-only)

- **REQ-PB-008**: Staff MAY assign an org-specific playbook pin via auto-triage settings API (`playbook_id`, `playbook_version` read-only on GET for org members; PATCH staff-only fields).
- **REQ-PB-009**: Org override MUST reference a playbook with `org_binding.scope=org_override` and matching `organization_id` OR a staff-approved platform playbook id.

## 3.4 Runtime execution

- **REQ-PB-010**: Auto triage worker MUST intersect requested tool calls with `playbook.allowed_tools` ∩ platform allowlist ∩ org sub-policy (case tools only when enabled).
- **REQ-PB-011**: Model MUST NOT invent new executable playbook steps; server rejects tool names outside intersection.
- **REQ-PB-012**: Job budgets MUST be `min(platform_default, playbook.budget_ceilings)` at enqueue time.

## 3.5 Rollback

- **REQ-PB-013**: Operators MUST be able to rollback platform default pin to a prior git tag/version without redeploying application code (config change only).
- **REQ-PB-014**: In-flight jobs MUST NOT change playbook mid-run; rollback affects **new** enqueues only.

## 3.6 Constraints

- **CON-PB-001**: Playbooks MUST NOT unlock shell, parser CLIs, RTR, evidence acquire/mutate, outbound enrichment, or ES findings indexing.
- **CON-PB-002**: `system_prompt_addendum` MUST NOT include secrets, API keys, or live customer identifiers.

# 4. Interfaces & Data Contracts

## 4.1 Example platform default (synthetic)

```json
{
  "playbook_id": "platform-dfir-hunt",
  "version": "1.0.0",
  "title": "Platform DFIR post-detection hunt",
  "description": "Review new detection findings and correlated EVTX for contoso-style tenants; propose leads with citations.",
  "hunt_focus": {
    "source_filters": ["detection_findings", "evtx_events", "edr_findings_2004"],
    "index_hints": ["evtx", "findings"],
    "severity_floor": "medium"
  },
  "review_severity_threshold": "high",
  "allowed_tools": [
    "search_org",
    "get_document",
    "list_findings",
    "get_finding",
    "list_identities",
    "get_identity",
    "describe_capability",
    "get_timeline_window",
    "pivot_entity",
    "propose_lead"
  ],
  "budget_ceilings": {
    "max_steps": 40,
    "max_wall_clock_seconds": 300,
    "max_docs_fetched": 100,
    "max_propose_lead_per_job": 10
  },
  "forbidden_actions": [
    "shell_exec",
    "parser_cli",
    "evidence_acquire",
    "evidence_mutate",
    "rtr_isolate",
    "outbound_ioc_enrichment",
    "auto_accept_lead",
    "index_es_findings",
    "auto_enable_sigma",
    "malware_detonation"
  ],
  "system_prompt_addendum": "Prioritize OCSF 2004 detection findings from the latest detection run. Correlate with EVTX on WS-01-class hosts using citations only.",
  "org_binding": {
    "scope": "platform_default"
  }
}
```

## 4.2 Pin on auto job

| Field | Source |
|-------|--------|
| `playbook_id` | Effective org/platform pin at enqueue |
| `playbook_version` | Git tag or commit SHA at enqueue |
| `idempotency_key` | Includes both ids in hash (see architecture §Phase 5) |

# 5. Acceptance Criteria

- **AC-PB-001**: Given invalid playbook JSON in PR, When CI runs, Then merge is blocked.
- **AC-PB-002**: Given playbook with `max_steps` > 40, When CI validates, Then check fails.
- **AC-PB-003**: Given auto job enqueued, When job row is read, Then `playbook_id` and `playbook_version` match settings at enqueue time.
- **AC-PB-004**: Given platform default pin rollback to prior version, When new DetectionRun completes, Then new jobs use rolled-back version; in-flight jobs unchanged.
- **AC-PB-005**: Given playbook file containing a live customer hostname, When pre-commit/CI scans, Then change is rejected (synthetic placeholders only).

# 6. Test Automation Strategy

- **Test Levels**: Schema validation unit tests; CI gate on `investigation_playbooks/`; integration test loading playbook in worker.
- **Frameworks**: Existing repo CI + pytest for loader validation.
- **Test Data**: Synthetic playbook fixtures only.

# 7. Rationale & Context

Playbooks-as-code preserves auditability and prevents prompt drift in production. Pinning versions on each auto job supports IR reproducibility (“which hunt logic ran on this case?”). Git review aligns with Sigma-as-code integrity: the model executes within reviewed configuration, not invented runtime logic.

# 8. Dependencies & External Integrations

- **EXT-001**: Git / GitHub PR workflow — playbook promotion
- **INF-001**: Celery worker filesystem or container image — bundled playbook paths
- **DAT-001**: Phase 3 triage job model — stores pin fields

# 9. Examples & Edge Cases

- Playbook removes a tool in v2; jobs pinned to v1 still allow v1 tool set.
- Org override points to non-existent version → hook skips `playbook_invalid`.
- Staff promotes broken schema → CI blocks; production pin unchanged.

# 10. Validation Criteria

- JSON Schema validates example platform playbook.
- CI rules documented and referenced from architecture handoff.
- No live client identifiers in example JSON.

# 11. Related Specifications / Further Reading

- [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- [`spec-schema-investigation-playbook.schema.json`](spec-schema-investigation-playbook.schema.json)
- [`spec-api-investigation-auto-triage-settings.openapi.yaml`](spec-api-investigation-auto-triage-settings.openapi.yaml)
- [`spec-api-investigation-triage-jobs.openapi.yaml`](spec-api-investigation-triage-jobs.openapi.yaml)
