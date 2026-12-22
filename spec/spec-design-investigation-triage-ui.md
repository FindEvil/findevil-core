---
title: Investigation Triage UI — Run AI Triage & Report Panel
version: 1.0
date_created: 2026-07-18
last_updated: 2026-07-18
owner: Spec Engineer → UX → Frontend
tags: [design, frontend, ai, investigation, ux, triage]
---

# Introduction

This specification defines the **Phase 3 Investigation AI triage** user experience: a manual **Run AI triage** action, job progress, and a completed report panel with proposed leads. Phase 1 assistant and Phase 2 leads panels remain intact; this spec adds job trigger and result surfaces in the same org Investigate shell.

Companion contracts:

- Architecture / threat model: [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- Triage job HTTP API: [`spec-api-investigation-triage-jobs.openapi.yaml`](spec-api-investigation-triage-jobs.openapi.yaml)
- Report schema: [`spec-schema-investigation-triage-report.schema.json`](spec-schema-investigation-triage-report.schema.json)
- Leads UI (reuse accept/dismiss): [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- Phase 4 cases (optional attach): [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml), [`spec-design-investigation-cases-ui.md`](spec-design-investigation-cases-ui.md)
- Assistant UI (preserved): [`spec-design-investigation-assistant-ui.md`](spec-design-investigation-assistant-ui.md)
- Org navigation IA: [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)

# 1. Purpose & Scope

**Purpose:** Specify where “Run AI triage” lives, how queued/running/completed/failed/cancelled/quota/inference states render, how the report and proposed leads are shown, and empty/disabled states—so Frontend can implement without inventing product policy.

**Audience:** Frontend (`ai-frontend-next`), UX (`ai-ux-design`), QA.

**In scope (Phase 3):**

- Org-scoped “Run AI triage” entry points and gating via status (`enabled`, `triage_jobs_enabled`, `inference_available`, quotas)
- Job progress UI (polling GET job)
- Completed report panel (summary, top findings, pivots, coverage gaps, citations)
- Proposed leads list with Accept / Dismiss / View in leads (reuse Phase 2 patterns)
- Empty, loading, error, quota exhausted, inference unavailable, cancelled, failed states

**Out of scope (Phase 3):**

- Auto-trigger after detections / parse — Phase 5: [`spec-design-investigation-auto-triage-ui.md`](spec-design-investigation-auto-triage-ui.md)
- Disposition chips (`tp` / `fp` / …)
- Investigation Notes UI
- MCP client UI
- Required WebSocket progress (polling is required; Channels optional)
- Customer BYOM / model picker
- Continuous multi-hour hunt UI
- Redesign of detections findings list (must remain free of lead/report rows)

**Assumptions:**

- Org routes follow `/organization/{orgId}/{moduleId}` per navigation spec.
- Feature gate: same dual flags; UI MUST call `GET .../investigation-assistant/status/` before offering triage CTAs.
- Phase 2 leads panel patterns remain the accept/dismiss surface for proposed leads.

# 2. Definitions

| Term | Definition |
|------|------------|
| **Run AI triage** | Primary CTA that creates a manual triage job (`trigger=manual`) with `Idempotency-Key`. |
| **Triage panel** | Slide-over or docked surface showing job progress and/or completed report; sibling to assistant and leads panels. |
| **Investigation Run** | Durable triage job record (same id as API job). |
| **Quota exhausted** | UI state when `triage_jobs_remaining_today` is 0. |
| **Inference unavailable** | UI state when `inference_available=false` (Ollama/Qwen down). |

# 3. Requirements, Constraints & Guidelines

## 3.1 Placement and entry points

- **REQ-TRIAGE-UI-001**: Triage actions MUST only be available inside `/organization/{orgId}/*`. MUST NOT appear as a global floating control on non-org routes.
- **REQ-TRIAGE-UI-002**: Primary entry points MUST include at least:
  1. Organization **overview**
  2. **detections** (list)
  3. **search-triage**
  4. Control from the **Investigation assistant** and/or **Leads** panel chrome (e.g. “Run AI triage”)
- **REQ-TRIAGE-UI-003**: Entry label SHOULD be “Run AI triage”. MUST NOT use “Auto-detect”, “Create alerts”, or vendor model branding.
- **REQ-TRIAGE-UI-004**: Opening/creating MUST use `organization_id` from the route and optional selection context (findings/events/identities/systems) as job `context` hints only.
- **GUD-TRIAGE-UI-001**: Prefer a right-hand slide-over that does not replace the host Investigate view. No new sidebar module required for Phase 3 MVP.
- **REQ-TRIAGE-UI-005**: If an active job (`queued`\|`running`) exists for the org, entry SHOULD open the progress view for that job rather than offering a second create (API will 409).
- **REQ-TRIAGE-UI-034** (Phase 5): Job list MUST show **Auto** badge when `trigger=after_detections`; manual jobs unchanged.
- **REQ-TRIAGE-UI-035** (Phase 5): Job detail for auto jobs SHOULD display read-only `playbook_id`, `playbook_version`, and `trigger_context.detection_run_ids` when present.

## 3.2 Feature flags, inference, and quotas

- **REQ-TRIAGE-UI-010**: Before enabling “Run AI triage”, the client MUST call status and require `enabled=true` and `triage_jobs_enabled=true`.
- **REQ-TRIAGE-UI-011**: When `inference_available=false`, the CTA MUST be disabled (or confirm blocked) with copy that investigation inference is unavailable—not a vendor fallback prompt.
- **REQ-TRIAGE-UI-012**: When `triage_jobs_remaining_today` is 0, the CTA MUST be disabled with a clear daily quota message.
- **REQ-TRIAGE-UI-013**: When `active_triage_job_id` is set, UI MUST offer “View triage progress” instead of starting a duplicate job.
- **REQ-TRIAGE-UI-014**: Status SHOULD surface optional `inference_model` as ops/debug only; MUST NOT present a customer model picker.

## 3.3 Starting a job

- **REQ-TRIAGE-UI-020**: Create MUST send `Idempotency-Key` (stable per user click/session attempt) and `trigger=manual`.
- **REQ-TRIAGE-UI-021**: Optional confirmation step MAY ask “Start AI triage for this organization?” with a short note that proposed leads require human accept.
- **REQ-TRIAGE-UI-022**: On 202, UI MUST open the triage progress surface and begin polling GET job.
- **REQ-TRIAGE-UI-023**: On 409 `triage_job_active`, UI MUST load the active job and show progress.
- **REQ-TRIAGE-UI-024**: On 429 `triage_quota_exceeded`, UI MUST show quota exhausted state.
- **REQ-TRIAGE-UI-025**: On 503 `inference_unavailable`, UI MUST show inference unavailable state.
- **REQ-TRIAGE-UI-026**: On 403 `investigation_ai_disabled`, UI MUST hide/disable triage CTAs consistently with assistant/leads.

## 3.4 Progress and terminal states

- **REQ-TRIAGE-UI-030**: While `queued` or `running`, UI MUST show phase/message/steps (and percent if present) from GET job; poll at a sensible interval (e.g. 2–5s); stop polling on terminal status.
- **REQ-TRIAGE-UI-031**: Cancel MUST be available for `queued`\|`running` with confirmation; after cancel, show cancelled state.
- **REQ-TRIAGE-UI-032**: On `completed`, UI MUST load the report (`GET .../report/`) and show proposed leads from `proposed_lead_ids` (fetch lead details via leads API).
- **REQ-TRIAGE-UI-033**: On `failed`, UI MUST show `error` / `stop_reason` without inventing a fake report.
- **REQ-TRIAGE-UI-034**: On `cancelled`, UI MUST show cancelled copy; no report required.
- **GUD-TRIAGE-UI-002**: WebSocket progress is optional; do not block MVP on Channels.

## 3.5 Report panel

- **REQ-TRIAGE-UI-040**: Report panel MUST render sections: **Summary**, **Top findings**, **Suggested pivots**, **Coverage gaps**, **Citations**.
- **REQ-TRIAGE-UI-041**: Citation chips MUST navigate using the same rules as Phase 1 assistant citations (finding/document/identity/system).
- **REQ-TRIAGE-UI-042**: Suggested pivots with `search_pivot.query` MUST offer “Open in search” → `/organization/{orgId}/search-triage?q=...` (same as leads deep-link).
- **REQ-TRIAGE-UI-043**: UI MUST NOT present the report as a production detection or merge it into the detections findings list.
- **REQ-TRIAGE-UI-044**: Budget/stop reason MAY show as secondary metadata (e.g. “Stopped: step budget”) without alarming false positives.

## 3.6 Proposed leads from triage

- **REQ-TRIAGE-UI-050**: Proposed leads from the job MUST reuse Phase 2 Accept / Dismiss / View in leads patterns ([`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)).
- **REQ-TRIAGE-UI-051**: UI MUST NOT auto-accept leads when the job completes.
- **REQ-TRIAGE-UI-052**: Empty proposed-leads section is valid (“No leads proposed”); report may still be useful.

## 3.7 Constraints preserved

- **REQ-TRIAGE-UI-060**: Phase 1 assistant and Phase 2 leads requirements remain in force.
- **REQ-TRIAGE-UI-061**: No Notes, disposition chips, “Create detection”, acquire, or RTR actions from the triage panel.
- **CON-TRIAGE-UI-001**: No customer model selection UI.

# 4. Interfaces & Data Contracts

## 4.1 Status fields used by UI

From `GET .../investigation-assistant/status/` (Phase 3 extensions):

| Field | UI use |
|-------|--------|
| `enabled` | Master gate |
| `triage_jobs_enabled` | Show Run AI triage |
| `inference_available` | Block create when false |
| `inference_model` | Optional ops label only |
| `triage_jobs_remaining_today` | Quota messaging |
| `triage_job_budgets` | Optional advanced display |
| `active_triage_job_id` | Resume progress |

## 4.2 Wireframe (informational)

```text
+----------------------------------------------+
| AI triage · Contoso org                      |
| Status: Running · step 12/40                 |
| Searching process activity…          [Cancel]|
+----------------------------------------------+

+----------------------------------------------+
| AI triage report                             |
| Summary: …                                   |
| Top findings: …                              |
| Suggested pivots: [Open in search]           |
| Coverage gaps: …                             |
| Proposed leads (2)                           |
|  · Lateral movement?  [Accept][Dismiss][View]|
+----------------------------------------------+
```

# 5. Acceptance Criteria

- **AC-UI-TRIAGE-001**: Given `triage_jobs_enabled=true` and `inference_available=true` on `/organization/6/detections`, When the analyst starts Run AI triage, Then create uses `organization_id=6`, `trigger=manual`, and an `Idempotency-Key`, and the progress surface opens.
- **AC-UI-TRIAGE-002**: Given `inference_available=false` or quota remaining 0, When the page loads, Then Run AI triage is disabled with the appropriate message.
- **AC-UI-TRIAGE-003**: Given a job in `running`, When the UI polls GET job, Then phase/message/steps update until terminal status.
- **AC-UI-TRIAGE-004**: Given `completed` with `report_available=true`, When the report loads, Then summary, top findings, pivots, gaps, and citations render; pivots with search_pivot deep-link to search-triage.
- **AC-UI-TRIAGE-005**: Given proposed lead ids on the job, When the panel renders, Then Accept/Dismiss appear and completing the job does not auto-accept.
- **AC-UI-TRIAGE-006**: Given 409 `triage_job_active`, When create is attempted, Then UI shows the active job progress instead of a hard failure dead-end.
- **AC-UI-TRIAGE-007**: Given 429 or 503 on create, When received, Then UI shows quota or inference unavailable states respectively.
- **AC-UI-TRIAGE-008**: Given the detections findings list, When a triage report and proposed leads exist, Then neither appear as production findings.
- **AC-UI-TRIAGE-009**: Given Phase 3 UI, When inspecting actions, Then there is no Notes, disposition, create-detection, acquire, RTR, or model-picker control.
- **AC-UI-TRIAGE-010** (Phase 5): Given list includes `trigger=after_detections` job, When rendered, Then **Auto** badge is visible on the row.

# 6. Test Automation Strategy

- **Test Levels**: Component tests for gating, progress, report sections, proposed-lead actions; light E2E smoke with mocked status/job/report APIs.
- **Frameworks**: Existing frontend test stack for `findevilanalyzer`.
- **Test Data**: Mock jobs/reports for Org A only; placeholder hosts (`WS-01`, `contoso`) — no live client identifiers.
- **CI/CD**: Include in [`scripts/verify.sh`](../scripts/verify.sh) when implementation lands.
- **Coverage**: Flag/inference/quota gating, polling stop on terminal, deep-link `q`, and “report/leads ≠ findings” are mandatory.

# 7. Rationale & Context

Manual triage gives analysts a budgeted second opinion without always-on cost or auto-alert risk. Surfacing a structured report plus **proposed** leads keeps humans in control and reuses the Phase 2 leads workspace. Polling keeps MVP independent of extending system-scoped Channels progress.

# 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Investigation Triage Jobs API (Phase 3 OpenAPI).
- **EXT-002**: Investigation Assistant status API (Phase 3 triage fields).
- **EXT-003**: Investigation Leads API for proposed lead detail/accept/dismiss.

### Infrastructure Dependencies

- **INF-001**: Org layout/shell from navigation spec.
- **INF-002**: Existing search-triage `q` query param and citation navigation routes.

### Technology Platform Dependencies

- **PLT-001**: Next.js App Router + existing shadcn/ui patterns in `frontend/findevilanalyzer/`.

# 9. Examples & Edge Cases

```text
# Active job
Analyst clicks Run AI triage while job_01 is running
→ 409 or UI short-circuits via active_triage_job_id → progress for job_01.

# Quota
Remaining today = 0 → CTA disabled: "Daily AI triage quota reached."

# Inference down
inference_available=false → CTA disabled: "Investigation inference unavailable."

# No leads proposed
Completed report with proposed_lead_ids=[] → show report; "No leads proposed."

# Budget stop
stop_reason=budget_steps → report still shown; secondary note "Stopped at step budget."
```

# 10. Validation Criteria

- Entry points and states match §3.
- No global unscoped triage UI.
- Report sections and citation/pivot navigation match §3.5.
- Feature-flag / inference / quota gating uses status fields in §4.1.
- Aligns with architecture Phase 3 write policy (propose ≠ accept; reports ≠ detections).

# 11. Related Specifications / Further Reading

- [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- [`spec-api-investigation-triage-jobs.openapi.yaml`](spec-api-investigation-triage-jobs.openapi.yaml)
- [`spec-schema-investigation-triage-report.schema.json`](spec-schema-investigation-triage-report.schema.json)
- [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- [`spec-design-investigation-auto-triage-ui.md`](spec-design-investigation-auto-triage-ui.md)
- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)
- [`docs/ai-agents.md`](../docs/ai-agents.md)

## Implementer handoff

After Security + Backend + Celery triage APIs are accepted: **Frontend** implements Run AI triage, progress, and report panel; **QA** verifies AC-UI-TRIAGE-* and AC-P3-*. Elasticsearch changes only if tool helpers require them (prefer none).
