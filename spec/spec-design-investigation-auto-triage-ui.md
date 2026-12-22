---
title: Investigation Auto-Triage UI — Policy, Banner & Review Queue
version: 1.0
date_created: 2026-07-19
last_updated: 2026-07-19
owner: Spec Engineer → UX → Frontend
tags: [design, frontend, ai, investigation, ux, auto-triage]
---

# Introduction

This specification defines the **Phase 5 auto-triage** user experience: org settings policy toggle, sub-policies, analyst transparency banner, skip visibility for org admins, and the **Leads Needs review** filter as the primary human review queue. Phase 1–4 surfaces remain intact.

Companion contracts:

- Architecture: [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- Settings API: [`spec-api-investigation-auto-triage-settings.openapi.yaml`](spec-api-investigation-auto-triage-settings.openapi.yaml)
- Status API: [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- Triage jobs: [`spec-api-investigation-triage-jobs.openapi.yaml`](spec-api-investigation-triage-jobs.openapi.yaml)
- Leads UI: [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- Triage UI: [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md)
- Org navigation: [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)

# 1. Purpose & Scope

**Purpose:** Specify org settings controls, analyst banner, skip visibility, and review-queue placement so Frontend implements guardrailed auto-triage without inventing policy semantics.

**Audience:** Frontend, UX, QA.

**In scope:**

- Org settings section for auto-triage toggle and sub-policies
- Analyst-facing banner on org Investigate routes when `auto_triage_effective=true`
- Org admin skip log visibility (quota, concurrency, inference, policy)
- Leads **Needs review** filter (primary review queue)
- Auto job badges in triage job list
- Empty/error/disabled states

**Out of scope:**

- Break-glass quota bypass UI (none in v1)
- Full enum policy UI (`after_parse`, `manual_only`) — reserved
- Auto-accept leads, auto-merge cases
- Playbook authoring UI (git + staff override only)

# 2. Definitions

| Term | Definition |
|------|------------|
| **Auto-triage effective** | Status field true when flags + toggle + inference all allow auto enqueue. |
| **Needs review** | Leads filter for high-severity `ai_proposed` leads from auto triage. |
| **Skip log** | Org admin view of auto-triage-skips API events. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Org settings (policy control plane)

- **REQ-AUTO-UI-001**: Org settings (`/organization/{orgId}/settings`) MUST include an **Investigation AI → Auto-triage** section when Investigation AI is enabled for the org.
- **REQ-AUTO-UI-002**: Primary control MUST be toggle **Enable auto-triage after detections** bound to `ai_auto_triage_enabled` (default off for new orgs).
- **REQ-AUTO-UI-003**: Sub-policy toggles MUST be shown (default off): **Create cases for high-severity leads**, **Allow AI notes**, **Allow disposition labels** — mapped to PATCH fields on auto-triage settings API.
- **REQ-AUTO-UI-004**: Settings PATCH MUST require org admin or staff; read-only members see current state without edit controls.
- **REQ-AUTO-UI-005**: When dual Investigation AI flags are off, settings section MUST show disabled explanation and MUST NOT offer enable toggle that calls PATCH successfully without flags.
- **REQ-AUTO-UI-006**: Effective playbook id/version MUST display read-only (no playbook picker for org users in v1).
- **REQ-AUTO-UI-007**: Last auto job id/time and last skip reason MUST display read-only when present (from settings GET).

## 3.2 Skip visibility (org admin)

- **REQ-AUTO-UI-010**: Org admins and staff MUST be able to open **Auto-triage activity** (skip log) from settings or a linked panel.
- **REQ-AUTO-UI-011**: Skip list MUST show `skip_reason`, timestamp, optional `detection_run_id`, and human-readable detail — scoped to current org only.
- **REQ-AUTO-UI-012**: Copy for common skips MUST be clear: e.g. “Daily quota reached”, “Another triage job is running”, “AI inference unavailable”.
- **REQ-AUTO-UI-013**: Skip log MUST NOT expose other tenants’ events.

## 3.3 Analyst banner (transparency)

- **REQ-AUTO-UI-020**: When `auto_triage_effective=true`, org layout MUST show a non-blocking **info banner** on Investigate routes (overview, detections, search-triage, leads, triage, cases).
- **REQ-AUTO-UI-021**: Banner text MUST come from `auto_triage_banner_message` on status API (server-authored; client MUST NOT invent policy copy).
- **REQ-AUTO-UI-022**: Banner MUST state that AI may **propose** leads after detections and that humans review before action — MUST NOT say “auto-detections enabled” or imply production alerts.
- **REQ-AUTO-UI-023**: Banner MUST be dismissible per session (local UI state only); dismissal MUST NOT disable auto-triage.

## 3.4 Review queue (Leads filter — primary)

- **REQ-AUTO-UI-030**: Leads panel MUST add filter/tab **Needs review** as the primary queue for auto-triage outcomes (see leads UI amend).
- **REQ-AUTO-UI-031**: Needs review MUST list `status=proposed`, `source=ai_proposed`, severity ≥ playbook threshold, from auto triage jobs (`from_auto_triage` metadata or linked job `trigger=after_detections`).
- **REQ-AUTO-UI-032**: Row actions MUST remain Accept / Dismiss / Open in search — never auto-accept.
- **REQ-AUTO-UI-033**: Optional badge on Leads entry when Needs review count > 0.

## 3.5 Triage job list (auto jobs)

- **REQ-AUTO-UI-040**: Triage panel job list MUST show badge **Auto** for `trigger=after_detections`.
- **REQ-AUTO-UI-041**: Auto job detail MAY show pinned playbook id/version and trigger context (detection run ids) read-only.
- **REQ-AUTO-UI-042**: Cancel MUST remain available for running auto jobs (same as manual).

## 3.6 Empty and error states

- **REQ-AUTO-UI-050**: Needs review empty: “No auto-triage items need review.”
- **REQ-AUTO-UI-051**: Skip log empty: “No skipped auto-triage events in this period.”
- **REQ-AUTO-UI-052**: Settings enable blocked when inference down: show status-driven message; toggle save MAY succeed but banner stays off until effective.

## 3.7 Security

- **SEC-AUTO-UI-001**: All fetches use org-scoped APIs; route `orgId` is not overridden by response hints.
- **SEC-AUTO-UI-002**: UI MUST NOT expose staff-only org playbook override controls to non-staff.

# 4. Interfaces & Data Contracts

| UI surface | API |
|------------|-----|
| Settings toggle / sub-policies | GET/PATCH `.../investigation-ai/auto-triage-settings/` |
| Policy audit | GET `.../auto-triage-settings/audit/` |
| Skip log | GET `.../investigation-ai/auto-triage-skips/` |
| Banner / effective | GET `.../investigation-assistant/status/` |
| Needs review leads | GET `.../investigation-leads/?status=proposed&needs_review=true` (or equivalent filter per leads API) |
| Auto jobs | GET `.../triage-jobs/?trigger=after_detections` |

# 5. Acceptance Criteria

- **AC-UI-AUTO-001**: Given org admin on settings, When they enable auto-triage, Then PATCH sends `ai_auto_triage_enabled=true` and audit row is created.
- **AC-UI-AUTO-002**: Given `auto_triage_effective=true`, When analyst opens detections, Then info banner displays server message.
- **AC-UI-AUTO-003**: Given high-severity proposed lead from auto job, When Needs review filter is selected, Then lead appears with Accept/Dismiss.
- **AC-UI-AUTO-004**: Given skip event `quota_exceeded`, When org admin opens skip log, Then event shows with plain-language explanation.
- **AC-UI-AUTO-005**: Given User in Org A, When they open settings/skips for Org B via URL forgery, Then API returns 403/404 and UI shows no Org B data.
- **AC-UI-AUTO-006**: Given auto triage job in list, When rendered, Then **Auto** badge visible and playbook version shown on detail.
- **AC-UI-AUTO-007**: Given no break-glass in v1, When quota is 0, Then settings do not offer “force run” bypass.

# 6. Test Automation Strategy

- Component tests for settings toggle, banner gating, Needs review filter, Auto badge.
- E2E smoke with mocked status/settings/skips APIs; synthetic org id 6 only.

# 7. Rationale & Context

Auto-triage accelerates hunt but must not erode analyst trust. A simple settings toggle, transparent banner, and Leads-based review keep humans accountable without a separate alert stream. Skip visibility helps org admins understand fail-closed behavior (quota, concurrency, inference).

# 8. Dependencies & External Integrations

- Org settings layout per organization navigation spec
- Phase 2 leads panel and Phase 3 triage panel patterns

# 9. Examples & Edge Cases

```text
Banner (effective):
"Auto-triage is on. After detections complete, AI may propose investigation leads for your review."

Skip row:
2026-07-19 11:05 UTC · concurrency_active · Detection run dr_abc · Another triage job was already running.

Settings sub-policy off:
auto_case_on_high_severity=false → UI toggle off; auto jobs do not silently open cases.
```

# 10. Validation Criteria

- All REQ-AUTO-UI-* mapped to components or documented deferral.
- No live client identifiers in examples.

# 11. Related Specifications / Further Reading

- [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md)
- [`spec-api-investigation-auto-triage-settings.openapi.yaml`](spec-api-investigation-auto-triage-settings.openapi.yaml)
