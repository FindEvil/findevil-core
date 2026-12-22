---
title: Investigation Cases UI — Org-Scoped Breach Workbench
version: 1.0
date_created: 2026-07-19
last_updated: 2026-07-19
owner: Spec Engineer → UX → Frontend
tags: [design, frontend, ai, investigation, ux, cases]
---

# Introduction

This specification defines the **Phase 4 Investigation Cases** user experience: an organization-scoped **sidebar module** for durable breach tracking. Cases accumulate evidence references, identity links, typed IOCs, optional malware-family attributions (cited), investigation history, and links to leads and triage jobs. Cases are **not** production detections and are **not** the legacy Organization / ES `case_name` tenant.

Companion contracts:

- Architecture: [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- Cases HTTP API: [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml)
- Agent tools: [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- Leads (related): [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- Triage (related): [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md)
- Org navigation: [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)

# 1. Purpose & Scope

**Purpose:** Specify org sidebar IA, list/detail layouts, member tabs, history timeline, merge review UX, and gating — so Frontend can implement without inventing product policy.

**Audience:** Frontend (`ai-frontend-next`), UX (`ai-ux-design`), QA.

**In scope (Phase 4):**

- Org sidebar module **Cases** (`investigation-cases`) per navigation registry
- List filters (status, severity, source); detail with tabs
- Human create/close; merge proposal review (confirm/dismiss)
- Deep-links from leads/triage/assistant to open or link a case (secondary entry; sidebar is primary)
- Empty, loading, error, disabled, merged-redirect states

**Out of scope (Phase 4):**

- MCP client UI
- Auto-merge without human confirm
- Disposition labels (`tp`/`fp`/…)
- Public IOC enrichment UI
- Malware execution / sandbox UI
- Cross-org case views

**Assumptions:**

- Routes: `/organization/{orgId}/investigation-cases` (list), `/organization/{orgId}/investigation-cases/{caseId}` (detail)
- Feature gate: `GET .../investigation-assistant/status/` with `enabled=true` (same dual flags; `investigation_cases_enabled` field mirrors `enabled` when present — DEC-AI-022)
- Synthetic placeholders only in docs/examples (`contoso`, `WS-01`, `alice`)

# 2. Definitions

| Term | Definition |
|------|------------|
| **Investigation Case** | Durable org-scoped breach workbench (API `investigation-cases`). UI label: **Cases**. |
| **Organization** | Legacy product "case" / tenant container — not an Investigation Case. |
| **Survivor case** | Case that remains after merge; merged cases redirect here. |
| **Merge proposal** | Agent or human suggested join; requires human **Confirm** in Phase 4. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Navigation & placement

- **REQ-CASE-UI-001**: Cases MUST only render under `/organization/{orgId}/*`. MUST NOT appear as a global app route.
- **REQ-CASE-UI-002**: Register org sidebar module id `investigation-cases`, label **Cases**, icon distinct from Leads and Detections.
- **REQ-CASE-UI-003**: Module order SHOULD place Cases in the Investigate group near Leads (after Leads or after Triage per navigation amend).
- **REQ-CASE-UI-004**: Secondary entry points MAY deep-link to a case from:
  - Lead detail / proposed-lead card ("Open case" / "Link to case")
  - Triage report completed view ("Attach to case" / "Create case")
  - Assistant thread after agent creates a case (inline card with link)
- **CON-CASE-UI-001**: Phase 4 does **not** replace Leads panel; leads remain lightweight hypotheses.

## 3.2 Feature flags

- **REQ-CASE-UI-010**: Before rendering Cases module or CTAs, client MUST call status endpoint and require `enabled=true`.
- **REQ-CASE-UI-011**: When disabled, sidebar entry hidden or shows disabled tooltip referencing Investigation AI settings — same as Leads/Triage.

## 3.3 List view

- **REQ-CASE-UI-020**: List columns SHOULD include: title, status, severity, source, updated_at, IOC count (optional), linked lead count (optional).
- **REQ-CASE-UI-021**: Filters: status (`open`, `closed`, `merged`), severity, source (`ai_created`, `human_created`).
- **REQ-CASE-UI-022**: Primary action: **New case** (human create dialog — title, summary, severity, optional seed citations).
- **REQ-CASE-UI-023**: Rows with `status=merged` SHOULD navigate to `merged_into_case_id` with a banner "Merged into …".

## 3.4 Detail view — tabs

- **REQ-CASE-UI-030**: Detail header: title, status badge, severity, created/updated metadata, **Close case** (when open), link to merge proposals queue.
- **REQ-CASE-UI-031**: Tabs (minimum):
  1. **Overview** — summary, key citations, linked leads/jobs
  2. **Evidence** — evidence citations + search pivot links
  3. **Identities** — identity refs with link to Identity module
  4. **IOCs** — typed IOC table (type, value, citations, first seen)
  5. **Malware** — family attributions (free text + citations); empty state when none
  6. **History** — chronological timeline (sequence asc); each entry shows entry_type, summary, actor, trace link when present
  7. **Related** — linked leads, triage jobs, conversations (read-only links)

## 3.5 Merge UX

- **REQ-CASE-UI-040**: Pending merge proposals MUST surface a notification/badge on Cases list and detail.
- **REQ-CASE-UI-041**: Merge review panel MUST show: survivor vs merged cases, rationale, overlap summary (IOCs/identities/leads), **Confirm merge** and **Dismiss** actions.
- **REQ-CASE-UI-042**: Confirm MUST call `POST .../merge-proposals/{id}/confirm/`; on success navigate to survivor case with success toast.
- **REQ-CASE-UI-043**: Agent-proposed merges MUST NOT auto-execute in UI (no silent merge).

## 3.6 Safety & copy

- **REQ-CASE-UI-050**: UI MUST NOT offer "Run malware", "Detonate", or "Lookup IOC on internet" actions.
- **REQ-CASE-UI-051**: Malware tab copy SHOULD state attributions require evidence citations; no execution.
- **REQ-CASE-UI-052**: Cases MUST NOT appear in detections/findings lists (SEC-AI-009 parity).

## 3.7 Empty & error states

- **REQ-CASE-UI-060**: Empty org case list: explain Cases vs Leads; CTA New case + link to Run AI triage.
- **REQ-CASE-UI-061**: 403 disabled: consistent with leads/triage disabled panel.
- **REQ-CASE-UI-062**: 404 case: "Case not found" with back to list.

# 4. Interfaces & Data Contracts

| UI surface | API |
|------------|-----|
| List | `GET .../investigation-cases/` |
| Detail | `GET .../investigation-cases/{case_id}/` |
| Create | `POST .../investigation-cases/` |
| Close | `POST .../investigation-cases/{case_id}/close/` |
| History tab | `GET .../investigation-cases/{case_id}/history/` |
| Merge queue | `GET .../investigation-cases/merge-proposals/?status=proposed` |
| Confirm merge | `POST .../merge-proposals/{id}/confirm/` |
| Link lead | `POST .../investigation-cases/{case_id}/links/leads/{lead_id}/` |

Status gating: `GET .../investigation-assistant/status/`

# 5. Acceptance Criteria

- **AC-UI-CASE-001**: Given Investigation AI enabled, When user opens org sidebar, Then **Cases** module is visible and routes to list.
- **AC-UI-CASE-002**: Given a case with IOCs, When IOC tab opened, Then each row shows type, value, and citation links.
- **AC-UI-CASE-003**: Given agent-proposed merge, When analyst opens review, Then Confirm and Dismiss are available and Confirm calls confirm endpoint.
- **AC-UI-CASE-004**: Given `status=merged`, When user opens old case id, Then UI redirects or banners to survivor case.
- **AC-UI-CASE-005**: Given flags off, When user navigates to Cases URL, Then disabled state — not empty list with broken API errors.
- **AC-UI-CASE-006**: Given detections list loaded, When inspected, Then Investigation Cases are not listed as findings.

# 6. Test Automation Strategy

- Component tests: tab rendering, merge review actions, merged redirect banner.
- E2E smoke: create case → add member via API fixture → history timeline renders.
- Regression: leads/triage panels still function; Phase 1 assistant intact.

# 7. Rationale & Context

Cases need a durable home in org IA distinct from ephemeral leads and job reports. Sidebar module matches user choice (org_sidebar primary); deep-links preserve analyst flow from triage/leads without duplicating full CRUD in panels.

# 8. Dependencies & External Integrations

- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md) — module registry amend
- Identity module routes for identity tab links
- Search-triage for search_pivot citations

# 9. Examples & Edge Cases

- Agent creates case during triage → triage report shows "Case IC-…" link → detail opens Overview tab with linked job id.
- Two open cases, agent proposes merge → analyst confirms → second case shows merged banner pointing to survivor.

# 10. Validation Criteria

- All REQ-CASE-UI-* and AC-UI-CASE-* trace to API operations in cases OpenAPI.
- Navigation spec amended or referenced for `investigation-cases` module id.

# 11. Related Specifications / Further Reading

- [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml)
- [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md)
