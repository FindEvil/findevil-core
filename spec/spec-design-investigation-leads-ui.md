---
title: Investigation Leads UI — Org-Scoped Leads Workspace
version: 1.0
date_created: 2026-07-18
last_updated: 2026-07-18
owner: Spec Engineer → UX → Frontend
tags: [design, frontend, ai, investigation, ux, leads]
---

# Introduction

This specification defines the **Phase 2 Investigation Leads** user experience: an organization-scoped workspace for hypothesis / lead objects that analysts create or accept from the Investigation Assistant. Leads are **not** production detections. Phase 1 copilot panel behavior remains intact; this spec adds leads placement, accept/dismiss, empty/error states, and search-triage deep-links.

Companion contracts:

- Architecture / threat model: [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- Lead HTTP API: [`spec-api-investigation-leads.openapi.yaml`](spec-api-investigation-leads.openapi.yaml)
- Assistant API (`propose_lead` tool): [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- Phase 1 assistant UI (preserved): [`spec-design-investigation-assistant-ui.md`](spec-design-investigation-assistant-ui.md)
- Phase 4 cases (optional link): [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml), [`spec-design-investigation-cases-ui.md`](spec-design-investigation-cases-ui.md)
- Org navigation IA: [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)

# 1. Purpose & Scope

**Purpose:** Specify where leads live in the org Investigate shell, how proposed vs accepted vs dismissed leads render, how accept/dismiss and human create work, how the assistant surfaces proposed leads, and how search pivots deep-link into search-triage—so Frontend can implement without inventing product policy.

**Audience:** Frontend (`ai-frontend-next`), UX (`ai-ux-design`), QA.

**In scope (Phase 2):**

- Org-scoped leads panel / list entry points and gating via `leads_enabled`
- Lead list filters (status/source), detail strip, accept/dismiss CTAs
- Human “New lead” form (title, summary, optional citations/pivot)
- Assistant-thread proposed-lead cards after `propose_lead`
- Search-triage deep-link from `search_pivot`
- Empty, loading, error, disabled, and invalid-state UX

**Out of scope (Phase 2):**

- Investigation Notes UI (deferred follow-on)
- Disposition chips (`tp` / `fp` / `tp_benign` / `needs_more_data`) — deferred past Phase 3 MVP
- “Run AI triage” job UI — covered by [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md) (Phase 3)
- Auto-triage policy, banner, Needs review queue — [`spec-design-investigation-auto-triage-ui.md`](spec-design-investigation-auto-triage-ui.md) (Phase 5)
- MCP client UI
- “Create detection” / acquire evidence / RTR from leads
- Global app-level leads outside an organization
- Redesign of detections findings list (must remain free of lead rows)

**Assumptions:**

- Org routes follow `/organization/{id}/{moduleId}` per navigation spec.
- Feature gate: same dual flags as Phase 1; UI MUST call `GET .../investigation-assistant/status/` and require `enabled=true` and `leads_enabled=true` before offering leads CTAs.
- Search-triage already reads `q` from the URL (`SearchResults`); deep-link uses that contract.
- Phase 1 assistant panel requirements (REQ-UI-001…070) remain in force unless superseded here for leads-only affordances.

# 2. Definitions

| Term | Definition |
|------|------------|
| **Leads panel** | Slide-over or docked panel listing org leads; sibling to the assistant panel, not a global chatbot. |
| **Proposed lead card** | Inline UI in the assistant thread when `propose_lead` succeeds. |
| **Search pivot** | Lead field `{ query, indices? }` used to navigate to search-triage with prefilled `q`. |
| **Terminal lead** | Lead with `status=dismissed`; no reopen in MVP. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Placement and entry points

- **REQ-LEAD-UI-001**: Leads MUST only be available inside `/organization/{orgId}/*`. MUST NOT appear as a global floating list on non-org routes.
- **REQ-LEAD-UI-002**: Primary entry points MUST include at least:
  1. Organization **overview**
  2. **detections** (list) — clearly labeled as investigation leads, not findings
  3. **search-triage**
  4. Control from the **Investigation assistant** panel header or footer (e.g. “Leads”) when `leads_enabled`
- **REQ-LEAD-UI-003**: Entry control label SHOULD be “Leads” or “Investigation leads”. MUST NOT use “Alerts”, “Detections”, or vendor AI branding.
- **REQ-LEAD-UI-004**: Opening the panel MUST use `organization_id` from the route.
- **GUD-LEAD-UI-001**: Prefer a right-hand slide-over (or docked panel) that does not replace the host Investigate view. Analysts may open assistant and leads as sibling surfaces; do not force a new primary sidebar module in Phase 2 MVP.
- **REQ-LEAD-UI-005**: Phase 2 does **not** require a new org sidebar module. If one is added later, follow [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md).

## 3.2 Feature flags and access

- **REQ-LEAD-UI-010**: Before enabling leads entry/CTAs, the client MUST call `GET .../investigation-assistant/status/` and require `enabled=true` **and** `leads_enabled=true`.
- **REQ-LEAD-UI-011**: If `enabled=false` or `leads_enabled=false`, hide leads entry **or** show disabled with a short explanation. Non-staff get generic copy; staff MAY see flag detail.
- **REQ-LEAD-UI-012**: On 403 `investigation_ai_disabled` from lead APIs, switch to disabled error state and stop pending mutations.
- **SEC-LEAD-UI-001**: Rendering the panel MUST NOT bypass org API authz. All fetches use authenticated lead APIs.

## 3.3 Lead list and lifecycle UX

- **REQ-LEAD-UI-020**: List MUST show title, status badge (`proposed` / `accepted` / `dismissed`), source (`AI` vs `Human`), and updated time. Citations MAY show as a count or chips.
- **REQ-LEAD-UI-021**: Default filter SHOULD emphasize actionable work: `proposed` first, then `accepted`. Dismissed MAY be behind a “Show dismissed” toggle or status filter.
- **REQ-LEAD-UI-021a** (Phase 5): Leads panel MUST offer **Needs review** filter/tab as the primary human review queue for auto-triage: `status=proposed`, `source=ai_proposed`, high severity per playbook threshold. See [`spec-design-investigation-auto-triage-ui.md`](spec-design-investigation-auto-triage-ui.md).
- **REQ-LEAD-UI-021b** (Phase 5): Needs review rows MUST show **Auto-triage** source badge when lead originated from `trigger=after_detections` job; actions remain Accept/Dismiss only.
- **REQ-LEAD-UI-022**: For `proposed` leads, primary actions MUST be **Accept** and **Dismiss**.
- **REQ-LEAD-UI-023**: For `accepted` leads, primary actions MUST include **Dismiss** and, when `search_pivot` is present, **Open in search**.
- **REQ-LEAD-UI-024**: For `dismissed` leads, MUST NOT offer Accept; show read-only detail (optional dismiss reason).
- **REQ-LEAD-UI-025**: Accept and dismiss MUST disable the button while the request is in flight; on success, update local list/detail without inventing a second lead.
- **REQ-LEAD-UI-026**: On 409 `invalid_state_transition` or `lead_already_terminal`, show a clear toast/inline error and refresh the lead from the server.
- **REQ-LEAD-UI-027**: Humans MUST be able to create a lead via “New lead” with required title + summary; optional citations and search pivot. Created leads appear as `accepted`.

## 3.4 Assistant integration (proposed leads)

- **REQ-LEAD-UI-030**: When a turn’s `tool_calls` includes `propose_lead` with status `ok`, the assistant message area MUST show a **proposed lead card** with title and Accept / Dismiss / View in leads actions.
- **REQ-LEAD-UI-031**: Accept/Dismiss from the card MUST call the leads accept/dismiss endpoints (not a fake client-only state).
- **REQ-LEAD-UI-032**: After a successful propose or accept/dismiss from the thread, the leads list (if open) MUST refresh or optimistically update.
- **REQ-LEAD-UI-033**: Phase 1 prohibition on “Create detection” and “Acquire evidence” from the assistant remains. Phase 2 MAY show lead actions only when `leads_enabled`.
- **REQ-LEAD-UI-034**: The assistant MUST NOT present a proposed lead as a production alert. Copy SHOULD say “Proposed lead” / “Hypothesis”, never “New detection”.

## 3.5 Citations and search deep-link

- **REQ-LEAD-UI-040**: Lead citations MUST render with the same navigation rules as Phase 1 citation chips (finding → detections detail; document → search-triage when possible; identity/system → their routes; graceful unavailable state).
- **REQ-LEAD-UI-041**: When `search_pivot.query` is present, **Open in search** MUST navigate to:

  ```text
  /organization/{orgId}/search-triage?q={urlEncodedQuery}
  ```

  Optional: if the UI supports index selection and `search_pivot.indices` is non-empty, pass a compatible hint without inventing a second query language.
- **REQ-LEAD-UI-042**: Deep-link MUST stay in the same `orgId`; NEVER switch organization from pivot payload.
- **REQ-LEAD-UI-043**: If pivot query is missing, hide **Open in search** (do not navigate to an empty broken search).

## 3.6 Empty, error, and loading states

- **REQ-LEAD-UI-050**: **Empty (no leads):** One short sentence (“No investigation leads yet”) plus CTA “New lead” and, when assistant is available, hint to ask the assistant to propose a hypothesis.
- **REQ-LEAD-UI-051**: **Loading:** Skeleton or spinner for list; do not flash empty state.
- **REQ-LEAD-UI-052**: **Network / 5xx:** Recoverable error with retry; keep prior list if any.
- **REQ-LEAD-UI-053**: **401:** Existing app auth patterns (re-login).
- **REQ-LEAD-UI-054**: MUST NOT render lead rows inside the production detections findings table.

## 3.7 Phase 1 preservation

- **REQ-LEAD-UI-060**: Phase 1 assistant entry points, citation rules, and read-only conversation UX remain as specified in [`spec-design-investigation-assistant-ui.md`](spec-design-investigation-assistant-ui.md).
- **REQ-LEAD-UI-061**: When `leads_enabled=false`, the assistant panel MUST behave as Phase 1 (no propose-lead cards, no New lead from assistant).

# 4. Interfaces & Data Contracts

## 4.1 Client → API mapping

| UI action | API |
|-----------|-----|
| Gate leads CTAs | `GET /api/organizations/{org_id}/investigation-assistant/status/` → `leads_enabled` |
| List leads | `GET /api/organizations/{org_id}/investigation-leads/?status=&source=` |
| Create lead | `POST /api/organizations/{org_id}/investigation-leads/` |
| Detail | `GET /api/organizations/{org_id}/investigation-leads/{lead_id}/` |
| Edit fields | `PATCH /api/organizations/{org_id}/investigation-leads/{lead_id}/` |
| Accept | `POST .../investigation-leads/{lead_id}/accept/` |
| Dismiss | `POST .../investigation-leads/{lead_id}/dismiss/` |
| Propose (model) | Via assistant message turn → tool `propose_lead` (server-side) |

## 4.2 Panel information architecture

```text
+------------------------------------------+
| Org name              [New lead] [Close] |
| Filters: [Proposed] [Accepted] [Dismissed] [Needs review]|
+------------------------------------------+
| Lead row                                 |
|  Title                    [proposed]     |
|  Source: AI · 2 citations                |
|  [Accept] [Dismiss] [Open in search]     |
+------------------------------------------+
| ...                                      |
+------------------------------------------+
```

## 4.3 Proposed lead card (assistant thread)

```text
+------------------------------------------+
| Proposed lead                            |
| Suspicious PowerShell on WS-01           |
| [Accept] [Dismiss] [View in leads]       |
+------------------------------------------+
```

# 5. Acceptance Criteria

- **AC-UI-LEAD-001**: Given `leads_enabled=true` on `/organization/6/overview`, When the analyst opens Leads, Then requests use `organization_id=6` and the header shows Org 6’s name.
- **AC-UI-LEAD-002**: Given `leads_enabled=false`, When the page loads, Then leads entry/CTAs are hidden or disabled and no lead mutation APIs are offered.
- **AC-UI-LEAD-003**: Given a `proposed` lead, When the analyst clicks Accept, Then the lead shows `accepted` and Accept is no longer a primary CTA.
- **AC-UI-LEAD-004**: Given a lead with `search_pivot.query`, When they click Open in search, Then the app navigates to `/organization/{orgId}/search-triage?q=...` with the query prefilled.
- **AC-UI-LEAD-005**: Given `propose_lead` succeeds in a turn, When the thread renders, Then a Proposed lead card appears with Accept/Dismiss.
- **AC-UI-LEAD-006**: Given the detections findings list, When leads exist for the org, Then lead rows do not appear as findings.
- **AC-UI-LEAD-007**: Given 409 on accept/dismiss, When received, Then the UI shows an error and refreshes lead state.
- **AC-UI-LEAD-008**: Given Phase 2 UI, When inspecting actions, Then there is no “create detection”, “acquire evidence”, or ungated Notes/disposition control on leads.
- **AC-UI-LEAD-009** (Phase 5): Given auto-triage proposed high-severity lead, When Needs review filter is selected, Then lead appears and Accept/Dismiss work without auto-accept.

# 6. Test Automation Strategy

- **Test Levels**: Component tests for status badges, accept/dismiss, empty/disabled, proposed card; light E2E smoke with mocked leads + status APIs.
- **Frameworks**: Existing frontend test stack for `findevilanalyzer`.
- **Test Data**: Mock leads for Org A only; placeholder host/user strings (`WS-01`, `contoso`) — no live client identifiers.
- **CI/CD**: Include in verify path when implementation lands.
- **Coverage**: Feature-flag gating, deep-link `q`, and “leads ≠ findings” are mandatory.

# 7. Rationale & Context

Leads give analysts a durable hypothesis workspace without polluting Sigma-backed detections. Keeping the surface as a panel (not a new alert stream) reinforces that AI proposals require human accept. Reusing search-triage’s `q` param avoids a parallel search UX.

# 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Investigation Leads API (Phase 2 OpenAPI).
- **EXT-002**: Investigation Assistant status + message APIs (Phase 1 + `propose_lead`).

### Infrastructure Dependencies

- **INF-001**: Org layout/shell from navigation spec.
- **INF-002**: Existing search-triage route and `q` query param behavior.
- **INF-003**: Existing finding/identity/system routes for citation targets.

### Technology Platform Dependencies

- **PLT-001**: Next.js App Router + existing shadcn/ui patterns in `frontend/findevilanalyzer/`.

# 9. Examples & Edge Cases

```text
# Cross-org
Analyst on org 6 pastes a lead id from org 99
→ GET returns 404/403; UI shows unavailable; no org switch.

# Propose then accept from card
Assistant proposes lead → card Accept → status accepted → detections list unchanged.

# Dismissed terminal
Analyst opens dismissed lead → no Accept; edit returns 409 if attempted.

# Missing pivot
Accepted lead without search_pivot → no Open in search button.
```

# 10. Validation Criteria

- Entry points and states match §3.
- No global unscoped leads UI.
- Deep-link matches §3.5.
- Feature-flag gating uses status `leads_enabled`.
- Phase 1 assistant constraints preserved (§3.7).
- Aligns with architecture Phase 2 write policy (propose ≠ accept; leads ≠ detections).

# 11. Related Specifications / Further Reading

- [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- [`spec-api-investigation-leads.openapi.yaml`](spec-api-investigation-leads.openapi.yaml)
- [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- [`spec-design-investigation-assistant-ui.md`](spec-design-investigation-assistant-ui.md)
- [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md)
- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)
- [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md)
- [`docs/ai-agents.md`](../docs/ai-agents.md)

## Implementer handoff

After Security + Backend lead APIs and `propose_lead` are accepted: **Frontend** implements this panel and assistant cards; **QA** verifies AC-UI-LEAD-* and AC-P2-*. Celery is not required for Phase 2 UI.
