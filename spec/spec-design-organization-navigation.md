---
title: Organization Navigation — Contextual Sidebar and Module Registry
version: 1.0
date_created: 2026-06-23
last_updated: 2026-06-23
owner: Frontend / UX
tags: [design, architecture, app, frontend]
---

# Introduction

This specification defines how the FinDevil Analyzer application manages **two navigation scopes** — global app navigation and organization-scoped module navigation — using a **single contextual sidebar** that switches modes based on route context. It replaces the current horizontal tab bar on the organization hub page, introduces a central module registry, and migrates org modules from `?tab=` query parameters to route segments.

The goal is to provide a scalable, org-first analyst workflow that supports an open-ended number of organization modules without layout breakage or duplicated navigation chrome across org sub-routes.

## 1. Purpose & Scope

**Purpose:** Establish a unified navigation information architecture (IA), component contracts, and migration path so new organization modules can be added via configuration rather than ad-hoc edits to a monolithic page.

**Scope:**

- Global sidebar behavior outside organization routes
- Organization sidebar mode inside `/organization/[id]/*`
- Central org module registry (`config/org-modules.ts`)
- Route structure for org modules and sub-routes
- Active-state rules, grouping taxonomy, and backward-compatible `?tab=` redirects
- Shared org layout shell (`app/organization/[id]/layout.tsx`)

**Audience:** Frontend implementers, UX reviewers, orchestrator agents (`ai-frontend-next`, `ai-ux-design`), and QA.

**Assumptions:**

- Primary frontend app root is `frontend/findevilanalyzer/`.
- Organization context is entered via `/organization/[id]` (legacy `/case/[id]` redirects already exist in `next.config.js`).
- Existing shadcn `Sidebar` primitives (`components/ui/sidebar.tsx`) and `SidebarProvider` in `app/layout.tsx` remain the shell.
- Organization authorization is enforced by existing Django API endpoints; navigation visibility MUST NOT grant access to unauthorized org data.

**Out of scope:**

- System-scoped navigation (`/system/[id]` tabs)
- Right-side contextual panels (`SystemSidebar`, `SystemInfoSidebar`)
- Backend feature-flag service for module gating (registry MAY define optional `featureFlag` field; enforcement is a future spec)
- Implementation code in this document phase (contract only)

## 2. Definitions

| Term | Definition |
|------|------------|
| **Global navigation** | App-wide links: Home, Detections, Parsers, Settings. Defined in `components/app-sidebar.tsx` as `navItems`. |
| **Organization (org)** | A forensic case/workspace entity. Identified by numeric `id` in URL segment `/organization/[id]`. |
| **Org module** | A distinct functional area within an organization (e.g., Search & Triage, Systems). Each module maps to one primary route segment. |
| **Module group** | A labeled section in the org sidebar grouping related modules (Overview, Investigate, Assets, Admin). |
| **Org chrome** | Shared UI surrounding org module content: org header (name, actions), setup banner, and module navigation. |
| **Contextual sidebar mode** | Sidebar rendering state determined by pathname prefix. Global mode vs org mode. |
| **Module registry** | Single configuration file listing all org modules, their routes, icons, groups, and order. |
| **Parent module highlight** | When on a nested org sub-route (e.g., `/identity/[id]`), the sidebar highlights the owning module (e.g., Identity) as active. |
| **App section** | Compact global navigation links shown at the bottom of the sidebar in org mode (icon-only or collapsed group). |

## 3. Requirements, Constraints & Guidelines

### Navigation architecture

- **REQ-001**: The application MUST use a **single physical left sidebar** (`AppSidebar` or composed variant). The sidebar MUST NOT render two stacked vertical navigation rails simultaneously.
- **REQ-002**: Sidebar mode MUST switch automatically when `pathname` matches `/organization/[id]` or any descendant path `/organization/[id]/*`.
- **REQ-003**: In **global mode** (all routes not matching REQ-002), the sidebar MUST render global `navItems` as today: Home, Detections, Parsers, Settings, with Organization switcher in the header.
- **REQ-004**: In **org mode**, the sidebar MUST render org modules from the module registry as the **primary** navigation section, ordered by `order` within groups.
- **REQ-005**: In org mode, global navigation MUST remain reachable via a compact **App** section (collapsed `SidebarGroup` or icon-only links) at the bottom of the sidebar content area, above the theme/profile footer.
- **REQ-006**: Org mode sidebar header MUST retain `OrganizationSwitcher` and SHOULD display the active organization name (truncated) with quick-action icon buttons for Acquire and Settings where applicable.

### Module registry

- **REQ-010**: All org modules MUST be defined in a single registry file: `frontend/findevilanalyzer/config/org-modules.ts`.
- **REQ-011**: Adding a new org module MUST require only: (1) one registry entry, (2) one route page under `app/organization/[id]/[moduleId]/page.tsx` (or nested route), and (3) optional acceptance criteria update. It MUST NOT require editing `grid-cols-N` or duplicating tab trigger markup.
- **REQ-012**: Each registry entry MUST include: `id`, `label`, `icon`, `group`, `order`, and `href(orgId)`.
- **REQ-013**: Module groups MUST use shadcn `SidebarGroup` with a `SidebarGroupLabel` for visual section headers.

### Routing

- **REQ-020**: Org module primary routes MUST use URL segments: `/organization/[id]/{moduleId}`.
- **REQ-021**: Visiting `/organization/[id]` without a module segment MUST redirect to `/organization/[id]/overview`.
- **REQ-022**: `app/organization/[id]/layout.tsx` MUST exist and MUST render org chrome (module nav via sidebar in org mode; content header area for org name and banners) on **all** org sub-routes including `/settings`, `/identity/[id]`, and `/system/[systemId]`.
- **REQ-023**: Active module selection MUST derive from `usePathname()`, NOT from `?tab=` query parameters.
- **REQ-024**: Legacy `?tab={moduleId}` URLs MUST redirect to the corresponding segment route during a documented deprecation window (minimum one release cycle).
- **REQ-025**: Valid legacy tab values (`overview`, `search-triage`, `incident-timeline`, `systems`, `network`, `users`, `identities`, `detections`) MUST map to segment routes; legacy `users` MUST redirect to `identities` for one deprecation cycle.

### Active state

- **REQ-030**: On a primary module route (e.g., `/organization/5/systems`), the matching sidebar item MUST show active styling.
- **REQ-031**: On nested sub-routes, the **parent module** MUST show active styling per the `parentModuleId` mapping in the registry (see Section 4).
- **REQ-032**: In sidebar icon-collapsed mode, every org module link MUST expose an accessible tooltip (`SidebarMenuButton` tooltip or equivalent) with the module `label`.

### Migration and cleanup

- **REQ-040**: After migration, the monolithic horizontal `TabsList` in `app/organization/[id]/page.tsx` MUST be removed; tab content MUST live in per-module route pages.
- **REQ-041**: Duplicate tab UI in `app/case/[id]/page.tsx` MUST be removed or reduced to a redirect stub consistent with existing `next.config.js` redirects.
- **REQ-042**: The global sidebar link to `/search` MUST be removed, redirected to the active organization's `search-triage` module, or replaced with org-context-aware navigation. The placeholder `/search` page MUST NOT remain the primary search entry point.

### Security

- **SEC-001**: Rendering an org module in the sidebar MUST NOT bypass organization-level authorization. Pages MUST continue to fetch org data via authenticated API calls; 403/404 responses MUST render appropriate error states.
- **SEC-002**: Module registry `featureFlag` gating (when implemented) MUST hide nav items only; it MUST NOT be the sole access control mechanism.

### Guidelines

- **GUD-001**: New org modules SHOULD be assigned to an existing group before introducing a new group label.
- **GUD-002**: New org modules SHOULD NOT use horizontal tab bars for primary navigation.
- **GUD-003**: Org module labels SHOULD use analyst-facing language (e.g., "Search & Triage" not "search-triage").
- **GUD-004**: The `IncompleteSetupBanner` SHOULD render in the content area below the org page header, not inside the sidebar.
- **GUD-005**: Implementation SHOULD mirror the config-driven pattern in `app/settings/layout.tsx` (`settingsTabs` array + `usePathname()` active detection).

### Constraints

- **CON-001**: Do not introduce a second `SidebarProvider` nested inside org layout; reuse the root provider from `app/layout.tsx`.
- **CON-002**: Org sidebar mode MUST NOT hide the theme picker or profile menu in the sidebar footer.
- **CON-003**: Right-side detail sidebars (`SystemSidebar`) remain independent overlays and are not part of this navigation model.

## 4. Interfaces & Data Contracts

### Sidebar mode state

```mermaid
flowchart TB
  pathname[usePathname]
  check{matches /organization/id/*}
  globalMode[GlobalSidebarMode]
  orgMode[OrgSidebarMode]

  pathname --> check
  check -->|no| globalMode
  check -->|yes| orgMode

  globalMode --> globalNav[navItems from app-sidebar]
  globalMode --> orgSwitcher[OrganizationSwitcher]

  orgMode --> orgSwitcher2[OrganizationSwitcher]
  orgMode --> orgModules[OrgSidebarNav from registry]
  orgMode --> appSection[Compact App links]
  orgMode --> footer[Theme and Profile]
```

### OrgModule registry schema

```typescript
import type { LucideIcon } from "lucide-react";

export type OrgModuleGroup = "overview" | "investigate" | "assets" | "admin";

export type OrgModuleBadge = "beta" | "new";

export type OrgModule = {
  /** URL segment and registry key, e.g. "search-triage" */
  id: string;
  /** Display label in sidebar */
  label: string;
  icon: LucideIcon;
  /** Sidebar section grouping */
  group: OrgModuleGroup;
  /** Sort order within group (ascending) */
  order: number;
  /** Primary route builder */
  href: (orgId: string) => string;
  /** Optional badge shown next to label */
  badge?: OrgModuleBadge;
  /** Optional feature flag key; when false, item hidden from nav */
  featureFlag?: string;
};

/** Nested routes that highlight a parent module in the sidebar */
export type OrgSubRouteMapping = {
  /** Pathname pattern relative to /organization/[id], e.g. "user/*" */
  pathPattern: string;
  /** Parent module id to highlight */
  parentModuleId: string;
};
```

### Initial module registry (v1.0)

| id | label | group | order | href |
|----|-------|-------|-------|------|
| `overview` | Overview | overview | 10 | `/organization/{id}/overview` |
| `search-triage` | Search & Triage | investigate | 20 | `/organization/{id}/search-triage` |
| `incident-timeline` | Incident Timeline | investigate | 30 | `/organization/{id}/incident-timeline` |
| `detections` | Detections | investigate | 40 | `/organization/{id}/detections` |
| `systems` | Systems | assets | 50 | `/organization/{id}/systems` |
| `network` | Network | assets | 60 | `/organization/{id}/network` |
| `identity` | Identity | assets | 70 | `/organization/{id}/identities` |

### Group labels (display)

| group key | SidebarGroupLabel |
|-----------|-------------------|
| `overview` | Overview |
| `investigate` | Investigate |
| `assets` | Assets |
| `admin` | Admin |

The `admin` group is reserved for org settings and future administrative modules. Org settings (`/organization/[id]/settings`) is accessed via header quick-action icon, not as a primary sidebar module in v1.0.

### Route table — primary modules

| moduleId | Route | Page component (extracted from current tab) |
|----------|-------|---------------------------------------------|
| `overview` | `/organization/[id]/overview` | Overview tab content: `IncidentTimelineView` preview, system summary, `CaseOverviewDetectionFindingsCard` |
| `search-triage` | `/organization/[id]/search-triage` | `SearchResults` (org-wide) |
| `incident-timeline` | `/organization/[id]/incident-timeline` | `IncidentTimelineView` |
| `systems` | `/organization/[id]/systems` | `ActiveAcquisitionJobsPanel`, `SystemManagementTable`, `AddSystemPopup` |
| `network` | `/organization/[id]/network` | `NetworkDiagram` |
| `identity` | `/organization/[id]/identities` | `IdentityInventoryPanel` |
| `detections` | `/organization/[id]/detections` | `CaseDashboard` |

### Route table — nested sub-routes (parent highlight)

| Route pattern | parentModuleId | Notes |
|---------------|----------------|-------|
| `/organization/[id]/overview` | `overview` | exact |
| `/organization/[id]/search-triage` | `search-triage` | exact |
| `/organization/[id]/incident-timeline` | `incident-timeline` | exact |
| `/organization/[id]/incident-timeline/*` | `incident-timeline` | full-page timeline deep links |
| `/organization/[id]/systems` | `systems` | exact |
| `/organization/[id]/network` | `network` | exact |
| `/organization/[id]/identities` | `identity` | exact |
| `/organization/[id]/identity/[id]` | `identity` | identity drill-down |
| `/organization/[id]/users` | `identity` | legacy redirect to identities |
| `/organization/[id]/user/[username]` | `identity` | legacy redirect to identities (?q=) |
| `/organization/[id]/detections` | `detections` | exact |
| `/organization/[id]/system/[systemId]` | `systems` | system drill-down |
| `/organization/[id]/system/[systemId]/*` | `systems` | system sub-tabs |
| `/organization/[id]/settings` | none | settings via header icon; no module highlighted |

### Active module resolution algorithm

```
function resolveActiveModuleId(pathname: string, orgId: string): string | null:
  base = `/organization/${orgId}`
  if pathname === base:
    return "overview"
  if not pathname.startsWith(base + "/"):
    return null

  relative = pathname.slice(base.length + 1)  // strip leading slash

  // 1. Exact match on primary module id
  for module in ORG_MODULES sorted by id length descending:
    if relative === module.id or relative.startsWith(module.id + "/"):
      return module.id

  // 2. Sub-route mappings (user/*, system/*)
  for mapping in ORG_SUB_ROUTE_MAPPINGS:
    if relative matches mapping.pathPattern:
      return mapping.parentModuleId

  return null
```

### Legacy `?tab=` redirect contract

| Request URL | Redirect target | HTTP semantics |
|-------------|-----------------|----------------|
| `/organization/[id]?tab=overview` | `/organization/[id]/overview` | 308 or client `router.replace` |
| `/organization/[id]?tab=search-triage` | `/organization/[id]/search-triage` | same |
| `/organization/[id]?tab=incident-timeline` | `/organization/[id]/incident-timeline` | same |
| `/organization/[id]?tab=systems` | `/organization/[id]/systems` | same |
| `/organization/[id]?tab=network` | `/organization/[id]/network` | same |
| `/organization/[id]?tab=users` | `/organization/[id]/identities` | legacy Users → Identity |
| `/organization/[id]?tab=identities` | `/organization/[id]/identities` | same |
| `/organization/[id]?tab=detections` | `/organization/[id]/detections` | same |
| `/organization/[id]?tab={invalid}` | `/organization/[id]/overview` | same |
| `/organization/[id]` (no tab) | `/organization/[id]/overview` | same |

Implementation MAY use a thin redirect page at `app/organization/[id]/page.tsx` that reads `searchParams.tab` and calls `router.replace`, or `redirect()` in a Server Component, during the transition period.

### Layout contract (`app/organization/[id]/layout.tsx`)

The org layout is responsible for:

1. Reading `params.id` and validating org context
2. Rendering content-area org header (org name, Acquire, Settings actions)
3. Rendering `IncompleteSetupBanner` when org setup is incomplete
4. Rendering `{children}` for the active module or sub-route page
5. Coordinating with `AppSidebar` org mode (via shared pathname detection or `OrganizationNavContext`)

The org layout MUST NOT duplicate the module list inside the content area; module navigation lives in the sidebar only.

### Component file contract

| File | Responsibility |
|------|----------------|
| `config/org-modules.ts` | `ORG_MODULES`, `ORG_SUB_ROUTE_MAPPINGS`, `resolveActiveModuleId`, group label map |
| `components/org-sidebar-nav.tsx` | Renders grouped `SidebarMenu` from registry; accepts `orgId`, `activeModuleId` |
| `components/app-sidebar.tsx` | Detects org mode; renders `OrgSidebarNav` or `NavMain` accordingly |
| `app/organization/[id]/layout.tsx` | Org chrome wrapper for all org routes |
| `app/organization/[id]/page.tsx` | Redirect stub: `/overview` or `?tab=` handler during migration |
| `app/organization/[id]/[module]/page.tsx` | Per-module page content (seven modules) |

### Visual chrome (target)

```text
┌──────────────┬────────────────────────────────────────────┐
│ [Org ▼]      │  Org Name                    [Acquire][⚙]  │
│ Acme Corp    │  ─────────────────────────────────────────  │
│              │  [IncompleteSetupBanner if applicable]      │
│ OVERVIEW     │                                            │
│  ◉ Overview  │         {module page content}              │
│              │                                            │
│ INVESTIGATE  │                                            │
│  ○ Search    │                                            │
│  ○ Timeline  │                                            │
│  ○ Detect... │                                            │
│              │                                            │
│ ASSETS       │                                            │
│  ○ Systems   │                                            │
│  ...         │                                            │
│              │                                            │
│ ── App ──    │                                            │
│  ⌂ ◎ ⚙      │  (icon links to global routes)             │
│              │                                            │
│ [theme][user]│                                            │
└──────────────┴────────────────────────────────────────────┘
```

## 5. Acceptance Criteria

### Sidebar mode

- **AC-001**: Given an authenticated user on `/`, When the sidebar renders, Then global `navItems` are visible and no org module list is shown.
- **AC-002**: Given an authenticated user on `/organization/5/systems`, When the sidebar renders, Then org modules from the registry are visible with Systems highlighted as active.
- **AC-003**: Given an authenticated user on `/organization/5/identity/42`, When the sidebar renders, Then Identity is highlighted as the active parent module.
- **AC-004**: Given an authenticated user on `/organization/5/system/12/timeline`, When the sidebar renders, Then Systems is highlighted as the active parent module.
- **AC-005**: Given the sidebar is in icon-collapsed mode on an org route, When the user hovers or focuses a module icon, Then a tooltip displays the module label.

### Routing and redirects

- **AC-010**: Given a user navigates to `/organization/5`, When the page loads, Then the user is redirected to `/organization/5/overview`.
- **AC-011**: Given a user visits `/organization/5?tab=network`, When the page loads, Then the user is redirected to `/organization/5/network` with no `?tab=` remaining in the URL.
- **AC-012**: Given a user visits `/organization/5?tab=not-a-module`, When the page loads, Then the user is redirected to `/organization/5/overview`.
- **AC-013**: Given a user on `/organization/5/settings`, When the page renders, Then org chrome (header, sidebar with org modules) is visible and no org module is marked active.

### Registry scalability

- **AC-020**: Given a developer adds an eighth module entry to `config/org-modules.ts` and a corresponding route page, When the org sidebar renders, Then all eight modules appear in grouped vertical list without horizontal overflow or `grid-cols-N` layout.
- **AC-021**: Given a developer adds a registry entry, When reviewing `app-sidebar.tsx`, Then no change to global `navItems` is required.

### Global access from org mode

- **AC-030**: Given a user in org mode on `/organization/5/overview`, When they click a Detections icon in the App section, Then they navigate to `/detections` and the sidebar switches to global mode.
- **AC-031**: Given a user navigates from org mode to `/detections` and then selects the same org in OrganizationSwitcher, Then they return to `/organization/{id}` (redirecting to overview) with the org persisted in `localStorage` key `findevil-active-organization`.

### Migration completeness

- **AC-040**: Given the migration is complete, When inspecting `app/organization/[id]/page.tsx`, Then no `TabsList` with `grid-cols-7` org module tabs exists.
- **AC-041**: Given the migration is complete, When visiting any org sub-route (`/settings`, `/identity/[id]`, `/system/[systemId]`), Then the org module sidebar is visible.

### Security

- **AC-050**: Given a user without access to organization 5, When they navigate to `/organization/5/overview`, Then the page shows an authorization or not-found error and does not leak org data.

## 6. Test Automation Strategy

- **Test Levels**: Unit (registry + `resolveActiveModuleId`), component (RTL for `OrgSidebarNav` active states), integration (Next.js routing redirects), optional E2E (Playwright).
- **Frameworks**: Jest/Vitest or existing frontend test runner for pure functions; React Testing Library for sidebar components; Playwright for redirect and mode-switch flows if E2E infrastructure exists.
- **Test Data Management**: Use fixture org `id` with mocked `apiFetch` responses for org layout tests; no live backend required for registry unit tests.
- **CI/CD Integration**: Registry and resolver unit tests SHOULD run in `./scripts/verify.sh` once implemented; until then, manual QA checklist per Phase A–D below.
- **Coverage Requirements**: `resolveActiveModuleId` MUST have unit tests covering all rows in the sub-route mapping table and all legacy `?tab=` values.
- **Performance Testing**: Out of scope; sidebar mode switch is synchronous pathname derivation.

### Recommended test cases

| Test | Type | Assert |
|------|------|--------|
| `resolveActiveModuleId` exact module | Unit | Returns correct id |
| `resolveActiveModuleId` `/identity/42` | Unit | Returns `identity` |
| `resolveActiveModuleId` `/system/3/filevault` | Unit | Returns `systems` |
| Org sidebar renders N modules from registry | Component | `ORG_MODULES.length` menu items |
| `?tab=network` redirect | Integration | URL becomes `/organization/5/network` |
| Global mode on `/detections` | Component | Org modules not in document |

## 7. Rationale & Context

### Org-first workflow

Forensic analysts spend most of their session inside a single organization: triaging events, reviewing systems, and building timelines. Navigation should optimize for **rapid switching between org modules**, not for parallel visibility of global app tools. Global links remain available but de-emphasized via the compact App section.

### Why contextual sidebar (recommended) vs alternatives

#### Rejected: Dual nested sidebars

Two vertical rails (global left + org left inside content) would:

- Consume 400px+ horizontal space on standard laptops, reducing triage table and timeline width
- Create ambiguous focus: which sidebar is "primary"?
- Duplicate scroll and collapse behaviors

The existing shadcn sidebar supports icon mode, grouped sections, and vertical scroll for 15+ items in a single rail.

#### Rejected: Horizontal tabs (current approach)

The current `TabsList` with `grid-cols-7` in `app/organization/[id]/page.tsx`:

- Breaks down beyond 6–8 modules (label truncation, unequal columns)
- Disappears on org sub-routes (`/settings`, `/identity/[id]`) because there is no shared org layout
- Provides no grouping for Investigate vs Assets domains
- Requires `grid-cols-N` edit for every new module

#### Rejected: Top horizontal nav bar for org modules

A second horizontal bar below the global header duplicates the tab scaling problem and competes with org page headers and banners for vertical space.

#### Selected: Contextual single sidebar

One sidebar changes its menu content based on route context. This pattern is used by VS Code (explorer vs search view), Linear (team context), and many enterprise security consoles. It scales vertically, supports grouping, works in icon-collapsed mode, and keeps the Organization switcher anchored in one location.

### Route segments vs query parameters

| Concern | `?tab=` (current) | `/organization/[id]/module` (target) |
|---------|-------------------|--------------------------------------|
| Deep linking | Fragile; tab state separate from path | Stable; shareable URLs |
| Shared layout | Monolithic page only | `layout.tsx` wraps all org routes |
| Browser history | Tab changes may not create history entries users expect | Standard back/forward per module |
| Next.js conventions | Client-only tab state | File-system routes per module |
| Sub-route parent highlight | Not applicable | Natural prefix matching |

### Reference pattern in codebase

`app/settings/layout.tsx` already implements config-driven tabs with `settingsTabs`, `usePathname()` active detection, and `Link`-based navigation. Org modules SHOULD follow the same pattern, adapted for sidebar vertical groups instead of horizontal tabs.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: None — navigation is client-side route and layout concern.

### Third-Party Services

- **SVC-001**: None required for navigation shell.

### Infrastructure Dependencies

- **INF-001**: Next.js App Router (layouts, `redirect`, `usePathname`, `useParams`) — file-based routing under `app/organization/[id]/`.
- **INF-002**: shadcn/ui Sidebar primitives — `Sidebar`, `SidebarGroup`, `SidebarMenu`, `SidebarProvider` in `components/ui/sidebar.tsx`.

### Data Dependencies

- **DAT-001**: Organization metadata API (`/api/organizations/{id}/`) — org name, setup flags for header and `IncompleteSetupBanner`.
- **DAT-002**: `localStorage` key `findevil-active-organization` — active org persistence via `OrganizationContext` and `OrganizationSwitcher`.

### Technology Platform Dependencies

- **PLT-001**: React 18+ / Next.js App Router — client components for sidebar mode detection; server components optional for redirect stub.
- **PLT-002**: lucide-react — icons referenced in module registry.

### Compliance Dependencies

- **COM-001**: None specific to navigation IA.

## 9. Examples & Edge Cases

### Adding module eight: "Reports"

```typescript
// config/org-modules.ts — add one entry
{
  id: "reports",
  label: "Reports",
  icon: FileText,
  group: "investigate",
  order: 45,
  href: (orgId) => `/organization/${orgId}/reports`,
}
```

```text
app/organization/[id]/reports/page.tsx  → new page component
```

No changes to `grid-cols-*`, no new `TabsTrigger` rows.

### Org switcher preserves context

When the user switches from Org A to Org B via `OrganizationSwitcher` while on `/organization/5/search-triage`, navigation SHOULD go to `/organization/{newId}/search-triage` (same module) if that module exists; otherwise fallback to `/organization/{newId}/overview`.

### Global Search link resolution

The current global `/search` route is a placeholder. Recommended behavior:

- If `findevil-active-organization` is set: App section Search icon links to `/organization/{activeId}/search-triage`
- If no active org: link to `/organizations` with a toast or empty state prompting org selection

### Legacy `/case/[id]` routes

`next.config.js` already redirects `/case/:id` to `/organization/:id`. After migration, `/case/:id?tab=network` SHOULD redirect to `/organization/:id/network` (config redirect or client handler).

### Acquire wizard and modals

`AcquireWizard` and `AddSystemPopup` remain modal overlays launched from org header actions; they are not sidebar modules.

### Incident timeline dual routes

`/organization/[id]/incident-timeline` (module) and `/organization/[id]/incident-timeline` full-page variant (if distinct) both highlight `incident-timeline` module. Deep link page at `app/organization/[id]/incident-timeline/page.tsx` may host full-page view; module route may embed preview — implementer chooses split, but parent highlight rules remain.

```typescript
// Example: redirect stub during migration (app/organization/[id]/page.tsx)
"use client";
import { useEffect } from "react";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { VALID_TAB_REDIRECTS } from "@/config/org-modules";

export default function OrganizationIndexRedirect() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const searchParams = useSearchParams();
  const tab = searchParams.get("tab");
  const target = VALID_TAB_REDIRECTS[tab ?? ""] ?? "overview";

  useEffect(() => {
    if (id) router.replace(`/organization/${id}/${target}`);
  }, [id, target, router]);

  return null;
}
```

## 10. Validation Criteria

Compliance with this specification is satisfied when:

1. All acceptance criteria AC-001 through AC-050 pass (or documented waivers for phased delivery per implementation phase).
2. Exactly one module registry file exists at `config/org-modules.ts`.
3. No org module primary navigation uses horizontal `TabsList` with equal-width grid columns on the org hub.
4. `app/organization/[id]/layout.tsx` exists and wraps settings, user, and system sub-routes.
5. `resolveActiveModuleId` has unit test coverage for every row in the sub-route mapping table.
6. Legacy `?tab=` URLs redirect to segment routes.
7. `./scripts/verify.sh` passes after implementation (TypeScript, lint, tests).

### Implementation phasing

| Phase | Deliverable | Validation |
|-------|-------------|------------|
| **A** | `config/org-modules.ts`, `org-sidebar-nav.tsx`, `layout.tsx`, per-module route pages | AC-001, AC-002, AC-010, AC-020 |
| **B** | Contextual mode in `AppSidebar`, App section for global links | AC-030, AC-031 |
| **C** | `?tab=` redirects, remove monolithic tabs, deprecate `case/[id]` duplicate | AC-011, AC-040, AC-041 |
| **D** | Resolve `/search` global link, remove legacy `Navbar` double-chrome on affected pages | AC-021, GUD-005 |

## 11. Related Specifications / Further Reading

- [spec-process-sdd-pipeline.md](spec-process-sdd-pipeline.md) — SDD workflow, verify gate, and agent orchestration
- [spec/README.md](README.md) — specification naming and authoring workflow
- [docs/ai-agents.md](../docs/ai-agents.md) — Frontend and UX agent charters
- [`spec-architecture-identity-module.md`](spec-architecture-identity-module.md) — **supersedes** the Users module entry in this navigation registry (`users` → `identity`, routes `/identities`, `/identity/[id]`); implementers MUST amend the module table, active-state rules, and `?tab=users` redirects when shipping Identity
- Reference implementation pattern: `frontend/findevilanalyzer/app/settings/layout.tsx`
- Current org hub (to be migrated): `frontend/findevilanalyzer/app/organization/[id]/page.tsx`
- Global sidebar: `frontend/findevilanalyzer/components/app-sidebar.tsx`
