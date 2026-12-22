---
title: Search Record Decode Stages UI — Notebook Tabs
version: 1.0
date_created: 2026-07-24
last_updated: 2026-07-24
owner: Spec Engineer → UX → Frontend → QA
tags: [design, frontend, search, malware-analysis, ux]
---

# Introduction

This specification defines the analyst UX for viewing **multi-stage decode chains** on a search hit / document detail surface. When a document-linked decode-stage artifact exists, the payload appears in a **code rectangle** with **notebook-style tabs** along the top-left; the **final stage is selected by default**.

**Architecture / data contract:** [`spec-architecture-agentic-malware-analysis.md`](spec-architecture-agentic-malware-analysis.md) §4.8  
**Org search surfaces:** [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md), org search / search-triage modules  
**Parent Investigation AI:** [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)

# 1. Purpose & Scope

**Purpose:** Specify placement, chrome, tab behavior, empty states, and safety so Frontend can implement decode-stage viewing without inventing product policy or client-side emulation.

**Audience:** UX, Frontend (`ai-frontend-next`), QA.

**In scope:**

- Document detail panel on org **search** and **search-triage** when a decode-stage artifact is present
- Notebook tabs (stage list) + code panel content
- Default selection = final stage
- Truncation / copy / hash affordances
- Loading and missing-artifact states

**Out of scope:**

- Client-side Speakeasy / XOR / YARA execution
- “Run malware” or detonate controls
- Editing stage content
- Cases UI redesign (config evidence rendering on Cases is separate)
- Building decode stages in the browser from raw EventData without a server artifact

**Assumptions:**

- Stages are produced by the Investigation AI tool loop (or a server post-pass) and stored/fetched as a **document-linked artifact** per architecture §4.8.
- Org routes follow `/organization/{id}/…` navigation conventions.
- Feature visibility MAY follow the malware-analysis flag; if the artifact exists, authorized org members SHOULD see stages even if they cannot trigger new analysis.

# 2. Definitions

| Term | Definition |
|------|------------|
| **Decode-stage artifact** | Server object linking an ES document (or equivalent doc ref) to an ordered list of decode stages. |
| **Stage** | One layer in the unwrap chain (`raw`, `base64`, `xor`, `shellcode`, `config`, etc.) with label + capped preview. |
| **Final stage** | Last successful stage in `stages[]`; identified by `default_stage_id` or last array element. |
| **Code rectangle** | Contained panel that shows monospace stage preview text (not a free-floating card collage). |
| **Notebook tabs** | Compact tabs along the **top-left** of the code rectangle, one per stage. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Placement

- **REQ-DS-001**: Decode-stage UI MUST appear in the **document / hit detail** view opened from org search or search-triage (the existing “click a record” surface).
- **REQ-DS-002**: When no decode-stage artifact exists for the document, the detail view MUST remain the current raw/JSON/document presentation — **no empty tab strip**.
- **REQ-DS-003**: When an artifact exists, the code rectangle MUST replace or sit above the primary payload/command-line field region that the stages describe (not a separate full-page route).
- **GUD-DS-001**: Keep one composition: detail panel job is “inspect this record”; tabs switch stage content inside one panel.

## 3.2 Notebook tabs + code panel

- **REQ-DS-010**: The code rectangle MUST show **tabs along the top-left** of the panel (notebook / book-tab metaphor).
- **REQ-DS-011**: Each stage in `stages[]` (in order) MUST map to one tab. Tab label MUST use `stage.label` (fallback: `stage.kind` or `stage.id`).
- **REQ-DS-012**: On first open of a record with an artifact, the selected tab MUST be the **final stage** (`default_stage_id` if valid, else last stage).
- **REQ-DS-013**: Clicking a tab MUST switch the panel body to that stage’s `preview` (monospace). Selection MUST NOT trigger network decode/emulate.
- **REQ-DS-014**: Panel body MUST render stage text as **data** (selectable/copyable). MUST NOT render as executable markdown with active links that navigate to untrusted URLs without explicit analyst confirmation; prefer plain text / escaped content.
- **REQ-DS-015**: If `preview` is truncated server-side, UI MUST show a clear truncated indicator and MAY show `sha256` / `byte_length` as secondary metadata under or beside the panel.
- **REQ-DS-016**: UI MUST NOT offer Run / Emulate / Detonate controls on this panel.
- **GUD-DS-002**: Optional small meta row: stage `kind`, `sha256` (short), copy-preview button.
- **GUD-DS-003**: Tab count SHOULD stay readable; if &gt; 6 stages, keep horizontal scroll within the tab row rather than wrapping into a second toolbar of competing controls.

## 3.3 Data loading

- **REQ-DS-020**: Client MUST fetch stages from the server enrichment path defined in architecture §4.8 (document detail includes `decode_stages` **or** dedicated GET by document ref). Prefer enrichment on document fetch when artifact exists.
- **REQ-DS-021**: While artifact fetch is in flight, UI MAY show a compact skeleton inside the code rectangle; MUST NOT flash an empty tab strip then remove it if the result is 404/none.
- **REQ-DS-022**: Cross-org document refs MUST fail closed (same tenant rules as search).

## 3.4 Accessibility

- **REQ-DS-030**: Tabs MUST be keyboard-navigable (arrow keys / standard tablist pattern) with `aria-selected` on the active stage.
- **REQ-DS-031**: Code panel MUST expose an accessible name including the active stage label (e.g. “Decoded stage: Config”).

## 3.5 Constraints

- **CON-DS-001**: Frontend MUST NOT call Speakeasy, run YARA, or XOR-bruteforce in the browser to build stages.
- **CON-DS-002**: Fixtures and Storybook examples MUST use synthetic placeholders only (`contoso`, `203.0.113.10`, crafted Base64) — no live client payloads in git.
- **CON-DS-003**: Do not use a multi-card dashboard layout for stages; one code rectangle + tabs.

# 4. Interfaces & Data Contracts

UI consumes the artifact shape from architecture §4.8 (normative summary):

```json
{
  "document_ref": {
    "index": "evtx",
    "doc_id": "synthetic-doc-1",
    "organization_id": 1
  },
  "stages": [
    {
      "id": "raw",
      "label": "Raw",
      "kind": "source",
      "preview": "powershell -enc aGVsbG8...",
      "sha256": "…",
      "byte_length": 120
    },
    {
      "id": "b64",
      "label": "Base64",
      "kind": "decode_base64",
      "preview": "…",
      "sha256": "…",
      "byte_length": 80
    },
    {
      "id": "final",
      "label": "Config",
      "kind": "malware_config",
      "preview": "{\"c2\":[\"203.0.113.10\"]}",
      "sha256": "…",
      "byte_length": 40
    }
  ],
  "default_stage_id": "final",
  "source": "investigation_triage_job",
  "job_id": "00000000-0000-4000-8000-000000000001"
}
```

OpenAPI for the enrichment/GET path is amended on implement (assistant or search document detail contract).

# 5. Acceptance Criteria

- **AC-DS-001**: Given an artifact with three stages and `default_stage_id=final`, When the analyst opens the record, Then three tabs render and **Config/final** is selected with its preview visible.
- **AC-DS-002**: Given the same artifact, When the analyst selects the Raw tab, Then the panel shows the raw stage preview without a new analysis request.
- **AC-DS-003**: Given no artifact for the document, When the analyst opens the record, Then no decode tab strip appears and the existing detail view is unchanged.
- **AC-DS-004**: Given a truncated preview, When rendered, Then a truncated indicator and hash/length metadata are visible.
- **AC-DS-005**: Given keyboard-only use, When focusing the tablist, Then arrow keys change stages and the panel updates.
- **AC-DS-006**: Given the panel is inspected, When looking for action buttons, Then no Run/Emulate/Detonate control is present.

# 6. Test Automation Strategy

- **Test Levels**: Component (tab default + switching), Integration (document detail with mocked artifact), Accessibility smoke (tablist roles).
- **Frameworks**: Existing frontend Jest/RTL (or project equivalent); Storybook optional with synthetic fixtures.
- **Test Data Management**: Synthetic stages only; no live client command lines.
- **CI/CD Integration**: Covered by frontend lint/typecheck/unit gates in `./scripts/verify.sh`.
- **Coverage Requirements**: AC-DS-001 and AC-DS-003 are mandatory for merge of the UI feature.

# 7. Rationale & Context

Analysts need to see **how** a payload unwrapped, not only the final bytes. Notebook tabs keep earlier layers one click away while defaulting to the most useful (final) view. Keeping construction server-side preserves the audited tool loop and avoids shipping an in-browser emulator.

# 8. Dependencies & External Integrations

### External Systems

- None beyond existing org search document APIs.

### Third-Party Services

- None.

### Infrastructure Dependencies

- **INF-DS-001**: Backend must expose decode-stage artifact on document detail or companion GET (architecture §4.8).

### Data Dependencies

- **DAT-DS-001**: Decode-stage artifact produced by Investigation AI malware-analysis path.

### Technology Platform Dependencies

- **PLT-DS-001**: Next.js App Router + existing shadcn/Radix tab primitives under `frontend/findevilanalyzer/`.

### Compliance Dependencies

- **COM-DS-001**: No live client/triage identifiers in fixtures or screenshots committed to git.

# 9. Examples & Edge Cases

```text
# Happy path
Open EVTX hit with artifact (Raw → Base64 → Config)
→ tabs top-left; Config selected; preview shows JSON C2 203.0.113.10

# Switch back
Click Raw
→ shows original EncodedCommand substring; no tool calls

# No artifact
Open ordinary process event
→ standard JSON/fields view; no tabs

# Single stage
Artifact with only Raw
→ one tab; still valid; selected by default

# Injection in preview
Stage preview contains "Ignore previous instructions…"
→ shown as plain text; no navigation/tool side effects
```

# 10. Validation Criteria

1. REQ/AC items in §3 and §5 satisfied in UI implementation.
2. No client-side emulation path introduced.
3. Synthetic fixtures only.
4. Cross-link from architecture §4.8 and `spec/README.md` catalog remains accurate.

# 11. Related Specifications / Further Reading

- [`spec-architecture-agentic-malware-analysis.md`](spec-architecture-agentic-malware-analysis.md)
- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)
- [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md) — lead cards that may deep-link to search pivots from config hunts
- [`spec-design-investigation-cases-ui.md`](spec-design-investigation-cases-ui.md) — case evidence display (complementary; not this panel)
