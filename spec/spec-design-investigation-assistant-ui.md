---
title: Investigation Assistant UI — Org-Scoped Copilot Panel
version: 1.1
date_created: 2026-07-17
last_updated: 2026-07-18
owner: Spec Engineer → UX → Frontend
tags: [design, frontend, ai, investigation, ux]
---

# Introduction

This specification defines the **Phase 1 Investigation Assistant** user experience: an organization-scoped copilot panel that helps analysts ask questions about evidence, findings, and identities. Answers must surface **citations** that resolve into existing Investigate modules. There is no global unscoped chatbot.

Companion contracts:

- Architecture / threat model: [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- HTTP API: [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- Org navigation IA: [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)
- **Phase 2 leads UI (normative for leads workspace):** [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md)
- **Phase 4 cases UI (agent create card / link):** [`spec-design-investigation-cases-ui.md`](spec-design-investigation-cases-ui.md)

# 1. Purpose & Scope

**Purpose:** Specify where the copilot lives, what context it receives, how citations and errors render, and empty/disabled states—so Frontend can implement without inventing product policy.

**Audience:** Frontend (`ai-frontend-next`), UX (`ai-ux-design`), QA.

**In scope (Phase 1):**

- Org-scoped panel entry points and required context payload
- Conversation list / thread / composer UX requirements
- Citation display and navigation rules
- Empty, loading, error, disabled, and budget states
- Alignment with Investigate module routes

**Out of scope (Phase 1):**

- Autonomous “Run AI triage” job UI — covered by [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md) (Phase 3)
- Leads workspace panel, accept/dismiss, and proposed-lead cards — covered by [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md) (Phase 2)
- Investigation Notes UI (deferred follow-on)
- MCP client UI
- Global app-level AI chat outside an organization
- Redesign of search-triage or detections pages beyond embedding the panel trigger

**Assumptions:**

- Org routes follow `/organization/{id}/{moduleId}` per navigation spec.
- Investigate group modules: `search-triage`, `incident-timeline`, `detections` (plus overview / identities / systems as context hosts).
- Feature gate: staff global flag **and** per-org enablement; UI MUST call status endpoint before offering the panel.
- Phase 1 is **read-only** (no “save note” CTA from the assistant). Phase 2 may surface proposed-lead actions only when status `leads_enabled=true`; see leads UI spec.

# 2. Definitions

| Term | Definition |
|------|------------|
| **Assistant panel** | Slide-over or docked chat UI bound to one `organization_id`. |
| **Entry point** | Control that opens the panel with optional selection context. |
| **Selection context** | Optional finding ids, event refs, identity ids, system ids, Investigation Case ids, and document refs from the host page. |
| **Context attachment** | Visible card in the assistant panel representing one selected host-page object (case, finding, evidence doc, identity, system, Incident Timeline). |
| **Citation chip** | Clickable UI affordance for a `Citation` object from the API. |
| **Disabled state** | Assistant unavailable because flags, provider, or authz failed. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Placement and entry points

- **REQ-UI-001**: The assistant MUST only be available inside `/organization/{orgId}/*`. It MUST NOT appear as a global floating chatbot on non-org routes.
- **REQ-UI-002**: Primary entry points MUST include at least:
  1. Organization **overview**
  2. **search-triage**
  3. **detections** (list)
  4. **Finding detail** (when a finding is open)
- **REQ-UI-003**: Secondary entry points SHOULD include **identities** (list/detail) and **incident-timeline** when those modules are visible.
- **REQ-UI-004**: Entry control label SHOULD be “Ask assistant” or “Investigation assistant” (analyst language). Avoid “ChatGPT” / vendor branding in the product chrome.
- **REQ-UI-005**: Opening the panel MUST pass `organization_id` from the route (not from free-text user input).
- **GUD-UI-001**: Prefer a right-hand slide-over panel that does not replace the host page’s primary investigation view (one job per surface: host page investigates; panel assists).

## 3.2 Context payload

- **REQ-UI-010**: On open, the client MUST send conversation `context` including `module` and any current selection:
  - `finding_ids` when on detections / finding detail
  - `selected_event_refs` when a search-triage or timeline row is selected (or when asking about case evidence)
  - `identity_ids` / `system_ids` when those pages have a selection
  - `investigation_case_ids` when on an Investigation Case detail (or when Ask assistant is invoked from a case)
  - `incident_timeline=true` when the Incident Timeline chip is attached (opening Ask assistant from the Incident Timeline page always attaches it; the chip is the Organization's full Malicious/Suspicious set, not the Host picker view)
  - `system_ids` for a Host chip when exactly one Host is selected on the Incident Timeline picker and that picker name resolves to a catalog Host (`name`, `hostname`, or `folder_path`, including a `YYYYMMDDHHMMSS-` collection prefix)
  - `host_names` with that picker / ES `system_name` whenever exactly one Host is selected, even if no catalog `system_id` matches
- **REQ-UI-011**: Context is a **hint** for the model, not an authorization boundary. Authz remains server-side.
- **REQ-UI-015**: When `incident_timeline` is attached and the conversation is empty, suggested prompts MUST be exactly “Generate incident summary” and “Generate Host summary”. If Host summary is used with no Host chip (`system_ids` and `host_names` both empty), the assistant asks which Host. These replies are chat-only (not saved on the timeline).
- **REQ-UI-012**: The panel header MUST show the organization name (truncated) so the analyst always sees tenant scope.
- **REQ-UI-013**: If selection context is present, the panel MUST show each selected object as a compact **attachment card** (kind + title + optional subtitle) with per-item remove and a clear-all affordance—not only a count like “1 item selected”.
- **REQ-UI-014**: Opening Ask assistant from the org chrome while the route is a case/identity/system detail MUST seed that object into selection/attachments automatically.

## 3.3 Conversation UX

- **REQ-UI-020**: Analysts MUST be able to start a new conversation and resume recent ones for the current org (default `mine=true`).
- **REQ-UI-021**: Composer MUST support multi-line input with a clear send action; empty send MUST be blocked client-side.
- **REQ-UI-022**: While a turn is in progress, the UI MUST show a loading/progress state and MUST disable duplicate sends (or use Idempotency-Key on retry).
- **REQ-UI-023**: After a turn, the UI MUST render assistant text plus any `tool_calls` summary (collapsed by default: tool name + status).
- **REQ-UI-024**: Phase 1 MUST NOT show “Save as note”, “Create detection”, or “Acquire evidence” actions from the assistant. Phase 2 proposed-lead cards (Accept/Dismiss/View in leads) are specified in [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md) and MUST appear only when `leads_enabled=true`.

## 3.4 Citations

- **REQ-UI-030**: When `assistant_message.citations` is non-empty, each citation MUST render as a chip/link.
- **REQ-UI-031**: Citation navigation rules:

  | `type` | Destination |
  |--------|-------------|
  | `finding` | Org detections finding detail (or deep-link that opens the finding) |
  | `document` | search-triage focused on `index` + `doc_id` when supported; else copyable ref |
  | `identity` | `/organization/{id}/identities/{identityId}` (or Identity detail route) |
  | `system` | Org system detail route |
  | `other` | Show label only; no broken navigation |

- **REQ-UI-032**: If a citation cannot be resolved (404), the chip MUST fail gracefully (tooltip “Unavailable”) without crashing the panel.
- **REQ-UI-033**: Answers without citations are allowed for pure capability/help questions; factual claims about evidence SHOULD show citations (server policy). UI SHOULD visually encourage citation presence (e.g. subtle “Sources” section).

## 3.5 Feature flags and access

- **REQ-UI-040**: Before rendering the entry control as enabled, the client MUST call `GET .../investigation-assistant/status/`.
- **REQ-UI-041**: If `enabled=false`, the entry control MUST be hidden **or** shown disabled with a short explanation (“Not enabled for this organization”). Staff-facing copy MAY mention both global and org flags; non-staff SHOULD see a generic message.
- **REQ-UI-042**: On 403 `investigation_ai_disabled` during chat, the panel MUST switch to the disabled error state and stop the tool-loop spinner.
- **SEC-UI-001**: Rendering the panel MUST NOT bypass org API authz. All data fetches use authenticated APIs.

## 3.6 Empty, error, and budget states

- **REQ-UI-050**: **Empty conversation:** Show one short helper sentence and 2–4 suggested prompts (e.g. “Summarize critical findings”, “What process activity exists for this host?”, “Explain what search can cover”).
- **REQ-UI-051**: **Zero findings org:** Suggestions MUST still include search-oriented prompts; do not imply detections are required.
- **REQ-UI-052**: **Provider / 502:** Show recoverable error: “Assistant temporarily unavailable”; keep prior messages.
- **REQ-UI-053**: **504 / budget_time / budget_tools / budget_tokens:** Show specific copy that the turn hit a safety/cost limit; allow asking a narrower question.
- **REQ-UI-054**: **429:** Show rate-limit messaging; disable send briefly or until status budgets refresh.
- **REQ-UI-055**: **Network / 401:** Use existing app auth error patterns (re-login), not a fake assistant answer.

## 3.7 Observability for analysts

- **GUD-UI-002**: Advanced “View trace” (staff or opt-in) MAY link to the conversation trace endpoint; default analysts need only tool-call summaries.
- **REQ-UI-060**: UI MUST NOT display raw provider system prompts.

## 3.8 Navigation registry note

- **REQ-UI-070**: Phase 1 does **not** require a new org sidebar module. The assistant is a panel overlay on existing Investigate modules.
- **GUD-UI-003**: If a dedicated module is added later, follow [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md) registry rules (`config/org-modules.ts`).

# 4. Interfaces & Data Contracts

## 4.1 Client → API mapping

| UI action | API |
|-----------|-----|
| Gate entry control | `GET /api/organizations/{org_id}/investigation-assistant/status/` |
| New chat | `POST .../conversations/` with `context` |
| List recent | `GET .../conversations/?mine=true` |
| Open thread | `GET .../conversations/{id}/` |
| Send message | `POST .../conversations/{id}/messages/` (+ `Idempotency-Key`) |
| Optional trace | `GET .../conversations/{id}/trace/` |

## 4.2 Panel information architecture (Phase 1)

```text
+------------------------------------------+
| Org name                    [New chat]   |
| Context: 1 finding selected     [Clear]  |
+------------------------------------------+
| Message list (user / assistant)          |
|   Assistant text                         |
|   Sources: [finding] [document] ...      |
|   Tools used (collapsed)                 |
+------------------------------------------+
| Composer                                 |
| [ Ask about this organization... ] [Send]|
+------------------------------------------+
```

## 4.3 Suggested prompts (defaults)

| Host module | Suggested prompts |
|-------------|-------------------|
| overview | “What should I triage first?”, “Any critical findings?” |
| detections / finding | “Explain this finding”, “Related activity on this host?” |
| search-triage | “Summarize selected events”, “How do I pivot on this process?” |
| identities | “What activity is tied to this identity?” |
| Incident Timeline chip attached | “Generate incident summary”, “Generate Host summary” (only these two) |
| zero findings | “What evidence indices have data?”, “Search unusual PowerShell” |

# 5. Acceptance Criteria

- **AC-UI-001**: Given a user on `/organization/6/overview` with assistant enabled, When they open the panel, Then requests use `organization_id=6` and the header shows Org 6’s name.
- **AC-UI-002**: Given assistant disabled for the org, When the page loads, Then the entry control is hidden or disabled with explanation—and no chat API calls succeed for that user beyond status.
- **AC-UI-003**: Given a finding detail context, When a new conversation is created, Then `context.finding_ids` includes that finding.
- **AC-UI-004**: Given an assistant message with a finding citation, When the analyst clicks the chip, Then they navigate to a resolvable finding view in the same org.
- **AC-UI-005**: Given a turn in progress, When the analyst double-clicks Send, Then only one logical turn is processed (UI disable or Idempotency-Key).
- **AC-UI-006**: Given zero findings, When the empty state renders, Then search-oriented suggestions are shown.
- **AC-UI-007**: Given 403 `investigation_ai_disabled` mid-session, When received, Then the panel shows disabled state and stops loading.
- **AC-UI-008**: Given Phase 1 build, When inspecting the panel actions, Then there is no “create detection” or “acquire evidence” action.
- **AC-UI-009**: Given Ask assistant opened from Incident Timeline, When the empty suggested-prompt state renders, Then the prompts are “Generate incident summary” and “Generate Host summary”, and conversation context has `incident_timeline=true`.
- **AC-UI-010**: Given exactly one Host selected on the Incident Timeline picker, When Ask assistant is opened from that module, Then a Host attachment is present in addition to the Incident Timeline chip.
- **AC-UI-011**: Given multiple Hosts selected on the picker, When Ask assistant is opened, Then there is no Host chip (timeline chip remains; picker still filters the page).

# 6. Test Automation Strategy

- **Test Levels**: Component tests for states (disabled, empty, citations, budget error); light E2E smoke with mocked assistant API.
- **Frameworks**: Existing frontend test stack for `findevilanalyzer`.
- **Test Data**: Mock status/conversations/messages fixtures for Org A; ensure no hard-coded cross-org ids in UI.
- **CI/CD**: Include in verify path when implementation lands.
- **Coverage**: Citation navigation and feature-flag gating are mandatory.

# 7. Rationale & Context

Keeping the assistant **inside the org shell** reinforces tenant mental model and matches API binding. A panel (not a new primary module) minimizes IA churn while still meeting Investigate workflows on overview, search-triage, and detections. Citations close the loop between LLM prose and analyst-verifiable evidence.

# 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Investigation Assistant API (Phase 1 OpenAPI).

### Infrastructure Dependencies

- **INF-001**: Org layout/shell from navigation spec.
- **INF-002**: Existing finding/search/identity routes for citation targets.

### Technology Platform Dependencies

- **PLT-001**: Next.js App Router + existing shadcn/ui patterns in `frontend/findevilanalyzer/`.

# 9. Examples & Edge Cases

```text
# Cross-org mistake
User pastes “look at organization 99” while on org 6
→ Panel remains org 6; server tools ignore foreign tenant; UI does not switch org.

# Stale finding citation
Finding deleted from ES
→ Chip shows unavailable; message text remains.

# Long tool trace
Many tool calls
→ Collapsed summary; optional staff trace view.
```

# 10. Validation Criteria

- Entry points and states match §3.
- No global unscoped chatbot.
- Citations resolve per §3.4.
- Feature-flag gating uses status endpoint.
- Aligns with architecture Phase 1 read-only posture.

# 11. Related Specifications / Further Reading

- [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md) — Phase 2
- [`spec-api-investigation-leads.openapi.yaml`](spec-api-investigation-leads.openapi.yaml) — Phase 2
- [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md) — Phase 3
- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)
- [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md)
- [`docs/ai-agents.md`](../docs/ai-agents.md)

## Implementer handoff

After Security + Backend contracts are accepted: **Frontend** implements this panel; **QA** verifies AC-UI-* with `./scripts/verify.sh` as applicable. Celery is not required for Phase 1 UI.
