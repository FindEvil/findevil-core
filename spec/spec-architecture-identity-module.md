---
title: Identity Module — Forensic Identity Inventory, Sessions, and Agent Lookup
version: 1.0
date_created: 2026-07-14
last_updated: 2026-07-14
owner: Platform / Spec Engineer → Forensic Parser + OCSF + Elasticsearch + Backend + Frontend
tags: [architecture, design, identity, forensic, evtx, registry, ocsf, elasticsearch, agent]
---

# Introduction

This specification defines the **Identity** module for FinDevil Analyzer: a rebrand and modernization of the forensic **Users** feature into a SaaS-style identity inventory derived from **local forensic evidence**. Windows accounts (local and domain), SIDs, logon/session activity, observed group memberships and privileges, registry SID↔username maps, and RDP client/server registry history feed a durable `OrganizationIdentity` entity that analysts and agents can look up by SID, username, session/logon ID, group, privilege, or RDP destination.

v1 is **Windows-first**. Linux/macOS UIDs and email association are specified as phased requirements in this document but MUST NOT block Windows Identity v1 acceptance.

# 1. Purpose & Scope

**Purpose:** Replace username-only Users aggregation with an evidence-backed Identity model that is:

1. Useful to human investigators on an Identity list and detail page
2. Stable and queryable for agentic tools via REST (MCP wrappers are a follow-on)
3. Correlated across EVTX, UAL, ShellBags, PowerShell Console History, and registry hives

**In scope (v1 — Windows):**

- Rebrand module, routes, and APIs from Users → Identity (with legacy redirects/aliases)
- Identity entity model with SID-first merge, aliases, sources, systems, first/last seen
- First-class logon/session IDs linked to identities
- Login/session and group/privilege EVTX event matrices (REQUIRED / SHOULD)
- Registry enrichment: ProfileList, SAM, NTUSER, Winlogon (SHOULD), RDP Terminal Server Client / Terminal Server keys
- Identity detail UI sections: Overview, Sessions, Login activity, Groups & memberships, Privileges, Remote access, Activity timeline
- Agent-ready REST contracts (list, get, search, sessions, groups, privileges, RDP destinations)
- Auto-sync of the identity roster after EVTX and identity-relevant registry parse

**Out of scope (this specification / v1):**

- Application code changes in this document phase (contract only)
- Live Active Directory / Entra ID LDAP or Graph sync as source of truth
- Django auth `User` / `UserProfile` tenancy (product login — unrelated)
- MCP server implementation (document as follow-on per [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md))
- Productizing “malicious activity → investigate active sessions” agent workflows (rationale/use case only)
- Filesystem RDP companions (`.rdp` files, bitmap cache, jump lists) — phased

**Audience:** Spec engineer handoff to Forensic parser, OCSF mapping, Elasticsearch, Backend (Django), Frontend (Next.js), Security, QA, and orchestrator agents.

**Assumptions:**

- Forensic Users today: `OrganizationUser` + [`user_artifacts.py`](../backend/processor/user_artifacts.py) aggregating `actor.user.name` over indices `useraccesslogging`, `powershell`, `shellbags`, `evtx`
- Org navigation module registry: [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md)
- EVTX Tier-1 login/RDP already partially mapped: [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md), [`backend/processor/parsers/evtx/OCSF_SCHEMA.md`](../backend/processor/parsers/evtx/OCSF_SCHEMA.md)
- Tenant scoping via organization / `case_name` per [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md)
- Group membership and privileges shown are **evidence-observed**, not guaranteed current live directory state
- Registry associations apply only when those hives were collected for a system

# 2. Definitions

| Term | Definition |
|------|------------|
| **Identity** | A durable forensic account entity for an organization, preferably keyed by Windows SID when known, with display names and aliases. |
| **OrganizationIdentity** | Postgres materialized roster row (evolution of `OrganizationUser`) for one identity within an organization. |
| **SID** | Windows Security Identifier (e.g. `S-1-5-21-…-1001`). Durable key for Windows identities. |
| **LogonId** | Windows logon session identifier from Security events (e.g. `TargetLogonId`, `SubjectLogonId`, `TargetLinkedLogonId`). |
| **SessionID** | Terminal Services session identifier from LocalSessionManager / related RDP events. |
| **Local account** | Account defined on a single host (SAM), not a domain principal. |
| **Domain account** | Account authenticated via Active Directory (or equivalent), typically `DOMAIN\user`. |
| **Machine account** | Windows/AD computer account; username conventionally ends with `$`. |
| **UPN** | User Principal Name (`user@domain`); phase-adjacent to email enrichment. |
| **Evidence-observed group membership** | Groups seen in Event ID 4627, membership-change events, or SAM local groups — not a live AD enumeration. |
| **Special privilege assignment** | Windows `Se*` rights recorded on Security Event ID 4672 for a logon. |
| **ProfileList** | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>` — maps SID to profile path. |
| **SAM** | Security Account Manager hive — local users and local groups. |
| **NTUSER** | Per-user registry hive (`NTUSER.DAT`) under a profile path. |
| **Terminal Server Client** | NTUSER keys under `Software\Microsoft\Terminal Server Client` storing outbound RDP MRU/Servers/UsernameHint. |
| **UsernameHint** | Registry value under `Servers\<hostname>` indicating the username used for that RDP destination. |
| **RDP-Tcp / Terminal Server** | SYSTEM/SOFTWARE keys controlling inbound RDP enablement, port, and policy. |
| **Agent lookup** | Authenticated REST API designed for humans and tools: stable IDs, filterable fields, tenant-scoped, self-describing JSON. |
| **Session correlation** | Joining logon/session identifiers across EVTX events (and optionally RDP registry) to the same Identity. |
| **Users module (legacy)** | Former org module labeled Users; routes `/users`, `/user/[username]`; APIs under `/users/`. |

# 3. Requirements, Constraints & Guidelines

## 3.1 Product / information architecture

- **REQ-ID-001**: The org module formerly identified as `users` MUST be rebranded to `identity` (registry `id`), with user-facing label **Identity** (or **Identities** for list views — implementers MUST pick one label and use it consistently in sidebar and page titles).
- **REQ-ID-002**: Primary list route MUST be `/organization/[id]/identities`. Detail route MUST be `/organization/[id]/identity/[identityId]` where `identityId` is the durable Postgres identity id (integer or opaque string). Detail MUST NOT require URL-encoding of `DOMAIN\user` as the sole key when a Postgres id exists.
- **REQ-ID-003**: Legacy routes `/organization/[id]/users` and `/organization/[id]/user/[username]` MUST redirect (or rewrite) to the Identity equivalents for at least one release cycle. Username-only legacy URLs MUST resolve to the matching Identity when unambiguous, otherwise land on the list with a search query.
- **REQ-ID-004**: Implementers MUST amend [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md) / `config/org-modules.ts` so the module registry entry, `parentModuleId` for nested identity routes, and legacy `?tab=users` mapping follow REQ-ID-001–003.
- **REQ-ID-005**: Identity list MUST present inventory-style columns at minimum: display name, SID (or “—”), type (local / domain / machine), systems count, first seen, last seen, sources, optional high-privilege / group-count indicators.
- **REQ-ID-006**: Identity detail MUST include sections: **Overview**, **Sessions**, **Login activity**, **Groups & memberships**, **Privileges**, **Remote access**, **Activity timeline**. Empty sections MUST explain when evidence was not collected or auditing was not present.

## 3.2 Identity data model

- **REQ-ID-010**: Prefer **SID as the durable Windows merge key** when present. Username, UPN, and UsernameHint values are display names and aliases.
- **REQ-ID-011**: Whenever EVTX provides `TargetUserSid` / `SubjectUserSid` (or equivalent) for a trustworthy account, parsers MUST promote the SID to OCSF `actor.user.uid` (and keep `actor.user.name` as the canonical display name in `DOMAIN\user` form when known).
- **REQ-ID-012**: Whenever ProfileList or SAM provides SID↔username, Identity sync MUST create or merge an Identity with that SID even if the account never appears in EVTX.
- **REQ-ID-013**: Identity merge order MUST be: (1) exact SID match within organization, (2) unambiguous `DOMAIN\user` (or equivalent) on the same system when SID absent, (3) otherwise keep separate entities and record variants — MUST NOT aggressively merge ambiguous local short names across hosts.
- **REQ-ID-014**: Store at minimum: `sid` (nullable), `display_name`, `username_variants[]`, `profile_paths[]`, `system_names[]`, `artifact_sources[]`, `first_seen`, `last_seen`, `is_machine_account`, `account_type` (`local` \| `domain` \| `machine` \| `unknown`).
- **REQ-ID-015**: Store **observed_groups** as structured observations: `{ name, sid?, first_seen, last_seen, source }` where `source` ∈ `logon` \| `membership_change` \| `sam`.
- **REQ-ID-016**: Store **observed_privileges** as structured observations: `{ name, first_seen, last_seen, logon_id?, source }` where privilege `name` is a Windows `Se*` string when available.
- **REQ-ID-017**: Store **rdp_destinations** observations: `{ host, username_hint?, cert_hash?, mru_index?, last_write?, system_name, source: "registry_tsc" }`.
- **REQ-ID-018**: Placeholders such as `S-1-0-0` MUST NOT become Identity SIDs. SID-looking strings MUST NOT be stored as `display_name` / `actor.user.name` without a real username (continue existing `is_likely_username` / filter behavior, inverted correctly for SID fields).

## 3.3 Login and session activity (Windows EVTX)

### REQUIRED logon / session events

| Priority | Channel (normalized) | Event IDs | Role |
|----------|----------------------|-----------|------|
| REQUIRED | `security` | 4624, 4625, 4634, 4647, 4648 | Logon success/fail, logoff, explicit credentials |
| REQUIRED | `microsoft-windows-terminalservices-localsessionmanager/operational` | 21–25, 40 | RDP session lifecycle |
| REQUIRED | `microsoft-windows-terminalservices-localsessionmanager/operational` and `…-remoteconnectionmanager/operational` | 1149 | RDP authentication succeeded |
| REQUIRED | `security` | 4627, 4672 | Groups at logon; special privileges |

### SHOULD enrichment / membership events

| Priority | Channel | Event IDs | Role |
|----------|---------|-------------|------|
| SHOULD | `security` | 4768, 4769, 4771, 4776 | Kerberos / NTLM validation |
| SHOULD | `security` | 4728, 4729, 4732, 4733, 4756, 4757 | Group membership add/remove |
| SHOULD | `security` | 4738 (documented account-change subset) | Account attribute changes |
| SHOULD | `security` | 4740, 4800–4803 | Lockout; workstation lock/unlock |

- **REQ-ID-020**: Implementers MUST treat the REQUIRED rows as Identity Tier-1 for ingest promotion and sync. Events already mapped in EVTX production (4624/4625/4634/4647/4648/21–25/40/1149) remain in force; **4627** and **4672** MUST gain dedicated converters (or equivalent Tier-1 treatment) if not already present.
- **REQ-ID-021**: SHOULD events MUST be listed in EVTX dispatcher plans; absence of dedicated converters in the first Identity UI ship MUST NOT block v1 if REQUIRED events + registry path work, but Identity sync MUST ignore them safely until implemented.
- **REQ-ID-022**: For auth/session events, parsers MUST promote when present:
  - `TargetUserSid` / relevant user SID → `actor.user.uid`
  - `TargetLogonId` / `SubjectLogonId` / `TargetLinkedLogonId` → first-class fields (recommended: `unmapped.logon_id`, `unmapped.linked_logon_id`, and/or OCSF-aligned session uid)
  - TS `SessionID` → first-class `unmapped.ts_session_id` (or equivalent)
  - Group lists from 4627 → queryable fields (array of names/SIDs)
  - Privilege lists from 4672 → queryable fields (array of `Se*` names)
- **REQ-ID-023**: Identity Sessions view MUST list **reconstructed sessions** keyed by `(system_name, logon_id)`: first/last seen, event count, sample event codes, completeness badge, wipe signals, and a Search deep-link that fans out to **all** EVTX on that host sharing the LogonId (identity filter removed). Lifecycle events (4624/4634/4647) are **optional**; their absence MUST NOT suppress a session.
- **REQ-ID-023a**: A reconstructed session is defined solely by shared LogonId on a host (plus case scope). Typical wipe remnant streams (e.g. Security **4798**, **5379**, **1102** with no 4624/4634) MUST surface as `completeness: inferred` and remain first-class in the UI.
- **REQ-ID-023b**: Signal `security_log_cleared` MUST be set when (1) an **1102** (or System **104**) is a **member** of the session (SubjectLogonId equals the session LogonId), or (2) such a clear occurs on the same `system_name` within one hour of the session’s `[first_seen, last_seen]` window (host-level overlap; clearer LogonId may differ).
- **REQ-ID-023c**: Reboot caveat — the same hex LogonId MAY recycle after reboot; v1 MUST NOT split sessions by boot and MUST document this limitation (API note / UI tooltip).
- **REQ-ID-023d**: Session timeline MUST list every EVTX action for a `(system_name, logon_id)` via `GET /organizations/{org_id}/session-events/` (org-scoped; identity id optional). Results MUST use the same LogonId fan-out as reconstructed sessions (including `search_blob` matches). UI MAY derive short action labels from Event ID / channel / OCSF fields; indexed `message` is NOT required.
- **REQ-ID-024**: After successful parse of identity-bearing EVTX for an organization, the pipeline MUST trigger identity roster sync (close the gap vs UAL/ShellBags/PowerShell-only auto-sync).

## 3.4 Groups, privileges, permissions

- **REQ-ID-030**: Identity detail **Groups & memberships** MUST union observations from 4627, membership-change SHOULD events (when ingested), and SAM local groups, with source badges.
- **REQ-ID-031**: Identity detail **Privileges** MUST union `Se*` observations from 4672, linked to LogonId when available.
- **REQ-ID-032**: Empty Groups/Privileges panels MUST state that required Event IDs or SAM hive were not present / not audited — MUST NOT imply the identity has no privileges in reality.
- **REQ-ID-033**: Agent APIs MUST support filter/search by `group` and `privilege` (exact or keyword match on observed names).

## 3.5 Registry identity enrichment

When SOFTWARE / SAM / NTUSER / SYSTEM hives are present in acquisition output, the following MUST be extracted into searchable docs and Identity sync.

| Priority | Hive / key area | Association produced |
|----------|-----------------|----------------------|
| REQUIRED | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>` | SID ↔ `ProfileImagePath` (derive username from `C:\Users\<name>` when path matches); profile flags |
| REQUIRED | `SAM\Domains\Account\Users` (+ Names) | Local account RID/SID ↔ username; last-logon-style values when parseable |
| REQUIRED | `SAM` local groups / Builtin / Aliases | Local group membership for local accounts |
| REQUIRED | `NTUSER.DAT` path / ownership | Profile occupancy for SID/username on a host |
| SHOULD | `SOFTWARE\...\Winlogon` (`LastUsedUsername`, `DefaultUserName`) | Host last interactive username hint |
| SHOULD | Short allowlist (document in implementation): Volatile Environment, cached domain logon hints, Outlook/mail profile keys under NTUSER | Prep for email phase; optional aliases |
| REQUIRED (source already Tier-1) | UAL `authenticated_user` | Alias / activity contribution |

- **REQ-ID-040**: Registry parser work MUST go beyond hive-type classification to extract the REQUIRED keys above into structured identity payloads.
- **REQ-ID-041**: ProfileList/SAM SIDs MUST merge into the same Identity as EVTX `actor.user.uid` when SIDs match within the organization.
- **REQ-ID-042**: After identity-relevant registry parse completes for an organization, the pipeline MUST trigger identity roster sync.

## 3.6 RDP registry enrichment

| Priority | Key / value | Forensic signal |
|----------|-------------|-----------------|
| REQUIRED | `NTUSER\Software\Microsoft\Terminal Server Client\Default` (`MRU0`…`MRU9`) | Recent outbound RDP hosts (FQDN/IP), MRU order |
| REQUIRED | `NTUSER\Software\Microsoft\Terminal Server Client\Servers\<hostname>` | Per-destination history; key LastWrite as last-connect pivot |
| REQUIRED | Same Servers key → `UsernameHint` | Username used toward that host (alias + lateral-movement edge) |
| REQUIRED | Same Servers key → `CertHash` (when present) | Remote RDP certificate thumbprint |
| REQUIRED | `SYSTEM\CurrentControlSet\Control\Terminal Server` (`fDenyTSConnections`, related) | Whether inbound RDP enabled |
| REQUIRED | `SYSTEM\...\Terminal Server\WinStations\RDP-Tcp` (`PortNumber`, related) | Listen port / station config |
| REQUIRED | `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` (related policy keys) | Policy-forced RDP settings |
| PHASED | `.rdp` files, bitmap cache, jump lists for `mstsc.exe` | Filesystem companions |

- **REQ-ID-050**: Outbound Terminal Server Client data MUST attach to the Identity that owns the NTUSER hive (via ProfileList SID when available).
- **REQ-ID-051**: `UsernameHint` values MUST be recorded as aliases and as edges on `rdp_destinations`.
- **REQ-ID-052**: Identity **Remote access** MUST show destinations, hints, last-write, and system; SHOULD correlate with EVTX RDP (21–25, 40, 1149, 4624 LogonType 10/7) by time/host/username when possible.
- **REQ-ID-053**: Empty Remote access MUST mention that `mstsc /public` may skip writing Terminal Server Client history and that hives may be absent.
- **REQ-ID-054**: Agent search MUST support `rdp_destination` (and MAY support `username_hint`).

## 3.7 Agent readiness (REST first)

- **REQ-ID-060**: Normative HTTP API is OpenAPI companion [`spec-api-identity.openapi.yaml`](spec-api-identity.openapi.yaml). Markdown Section 4 summarizes; OpenAPI wins on conflict.
- **REQ-ID-061**: All endpoints MUST be authenticated and organization-scoped. Authorization MUST match existing organization access rules (MUST NOT widen access).
- **REQ-ID-062**: Responses MUST use stable field names suitable for tool calling (snake_case JSON) and MUST NOT require HTML scraping.
- **REQ-ID-063**: MCP read tools for Identity are **out of scope for Identity v1** but SHOULD wrap these REST endpoints later under the same tenant injection rules as EVTX MCP contracts (`SEC-EVT-001` style: read-only, tenant-scoped).
- **REQ-ID-064**: Legacy `/api/organizations/{id}/users/` endpoints MUST continue for one deprecation window as aliases to Identity list/sync/activity, or return redirects; clients MUST be able to migrate to `/identities/`.

## 3.8 Phased platforms (non-blocking)

- **REQ-ID-070** (phase 2): Linux identities — UID/GID, `wtmp`/`utmp`/`lastlog`, `auth.log`/`secure`, `/etc/passwd` + `/etc/group` observations.
- **REQ-ID-071** (phase 2): macOS identities — Open Directory / Unified Log auth artifacts as collected by acquisition.
- **REQ-ID-072** (phase 2 / SHOULD enrichment): Email association suggestions — Outlook profile paths under NTUSER, browser login DBs when collected, M365-related artifacts; store as `emails[]` aliases when high confidence.
- **GUD-ID-001**: v1 acceptance MUST NOT require REQ-ID-070–072.

## 3.9 Security, constraints, patterns

- **SEC-ID-001**: Identity APIs MUST enforce organization membership / authorization consistent with existing Users endpoints.
- **SEC-ID-002**: Agents and users MUST only receive identities within organizations they can already access.
- **SEC-ID-003**: Registry and EVTX parsers MUST operate only on acquired evidence paths; no live domain admin queries.
- **CON-ID-001**: Evidence-observed groups/privileges MUST NOT be labeled as “current AD membership” in UI copy.
- **CON-ID-002**: Machine accounts (`username` ending `$`) remain filterable (users_only / machine_only / all equivalents).
- **CON-ID-003**: This specification does not authorize productizing automated investigation workflows beyond lookup APIs.
- **GUD-ID-002**: Prefer OCSF-native fields when they exist; use `unmapped.*` for Windows-specific session/group/privilege arrays until OCSF paths are confirmed.
- **PAT-ID-001**: SID-first merge; username second; never invent SIDs.
- **PAT-ID-002**: Empty states teach analysts about missing audit/collection rather than implying clean bill of health.

# 4. Interfaces & Data Contracts

## 4.1 Data flow

```text
EVTX (login/RDP/4627/4672/…) ──┐
SOFTWARE/SAM/NTUSER/SYSTEM ─────┼─▶ promote SID, name, sessions, groups, privs, RDP
UAL / ShellBags / PowerShell ───┘              │
                                               ▼
                                    Elasticsearch indices
                                               │
                                               ▼
                              sync → Postgres OrganizationIdentity
                                               │
                          ┌────────────────────┴────────────────────┐
                          ▼                                         ▼
                 REST /api/.../identities/                  Identity UI module
                          │
                          ▼
                 Future MCP wrappers (phase)
```

## 4.2 Postgres model (logical)

Evolve `OrganizationUser` → `OrganizationIdentity` (rename or additive migration — implementer choice, MUST preserve data).

| Field | Type | Notes |
|-------|------|-------|
| `id` | PK | Durable identity id for URLs and agents |
| `organization_id` | FK | Tenant |
| `sid` | string nullable, indexed | Windows SID |
| `display_name` | string | Preferred `DOMAIN\user` or local name |
| `username_variants` | JSON list | Including UsernameHints, UAL forms |
| `profile_paths` | JSON list | From ProfileList / NTUSER |
| `system_names` | JSON list | Hosts where observed |
| `artifact_sources` | JSON list | e.g. `evtx`, `registry_profilelist`, `registry_sam`, `registry_tsc`, `ual`, … |
| `first_seen` / `last_seen` | datetime nullable | |
| `is_machine_account` | bool | |
| `account_type` | string | `local` \| `domain` \| `machine` \| `unknown` |
| `observed_groups` | JSON list | See REQ-ID-015 |
| `observed_privileges` | JSON list | See REQ-ID-016 |
| `rdp_destinations` | JSON list | See REQ-ID-017 |

Implementations MAY normalize groups/privileges/RDP into child tables if JSON size becomes a concern; API shapes MUST remain as specified in OpenAPI.

## 4.3 Elasticsearch / OCSF promotion (summary)

| Concern | Canonical target | Notes |
|---------|------------------|-------|
| Username | `actor.user.name` | Existing Users aggregation key; keep |
| SID | `actor.user.uid` | NEW required promotion for Identity |
| LogonId | `unmapped.logon_id` (+ linked) | First-class, keyword/aggregated |
| TS SessionID | `unmapped.ts_session_id` | First-class |
| Groups (4627) | `unmapped.group_names` / `unmapped.group_sids` | Arrays |
| Privileges (4672) | `unmapped.privilege_names` | Array of Se* |
| Registry identity docs | index `registry` or dedicated identity-enrichment docs | MUST be queryable for sync |
| RDP destinations | structured fields on registry-derived docs | host, username_hint, cert_hash, last_write |

Sync aggregation MUST prefer SID when present, else `actor.user.name.keyword` as today.

## 4.4 HTTP API (summary)

Normative detail: [`spec-api-identity.openapi.yaml`](spec-api-identity.openapi.yaml).

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/organizations/{org_id}/identities/` | Paginated list + filters |
| `POST` | `/api/organizations/{org_id}/identities/sync/` | Rebuild/merge roster from ES (+ registry docs) |
| `GET` | `/api/organizations/{org_id}/identities/{id}/` | Detail |
| `GET` | `/api/organizations/{org_id}/identities/{id}/activity/` | Timeline |
| `GET` | `/api/organizations/{org_id}/identities/{id}/sessions/` | Reconstructed LogonId sessions (aggregated) |
| `GET` | `/api/organizations/{org_id}/identities/{id}/groups/` | Observed groups |
| `GET` | `/api/organizations/{org_id}/identities/{id}/privileges/` | Observed privileges |
| `GET` | `/api/organizations/{org_id}/identities/{id}/rdp/` | RDP destinations / hints |
| `GET` | `/api/organizations/{org_id}/identities/lookup/` | Agent lookup by `sid`, `username`, `session_id`, `group`, `privilege`, `rdp_destination` |

**List query params (minimum):** `page`, `page_size`, `filter` (`all` \| `users_only` \| `machine_only`), `sort`, `q`, `sid`, `group`, `privilege`, `rdp_destination`.

**Legacy aliases:** `/api/organizations/{org_id}/users/` list/sync/activity MUST map to identities equivalents during deprecation.

**Case URL aliases:** Existing `/api/cases/{id}/users/` pattern MAY mirror to identities for compatibility.

## 4.5 Frontend contracts

| Item | Contract |
|------|----------|
| Module registry | `id: "identity"`, href `/organization/{id}/identities`, group Assets (or current Users group) |
| List UI | Replace `UserActivityPanel` inventory with Identity inventory (keep refresh/sync UX) |
| Detail UI | Sections per REQ-ID-006 |
| Types | Shared TypeScript types aligned to OpenAPI schemas |

## 4.6 Example identity detail payload (illustrative)

```json
{
  "id": 42,
  "sid": "S-1-5-21-111-222-333-1001",
  "display_name": "CONTOSO\\alice",
  "account_type": "domain",
  "is_machine_account": false,
  "username_variants": ["CONTOSO\\alice", "alice", "alice@contoso.com"],
  "profile_paths": ["C:\\Users\\alice"],
  "system_names": ["WS-01", "WS-02"],
  "artifact_sources": ["evtx", "registry_profilelist", "registry_tsc", "ual"],
  "first_seen": "2026-06-01T12:00:00Z",
  "last_seen": "2026-07-14T18:00:00Z",
  "observed_groups": [
    {"name": "Domain Admins", "sid": "S-1-5-21-111-222-333-512", "source": "logon", "last_seen": "2026-07-14T18:00:00Z"}
  ],
  "observed_privileges": [
    {"name": "SeDebugPrivilege", "source": "4672", "logon_id": "0x1a2b3c", "last_seen": "2026-07-14T18:00:00Z"}
  ],
  "rdp_destinations": [
    {"host": "dc01.contoso.com", "username_hint": "CONTOSO\\alice", "source": "registry_tsc", "system_name": "WS-01"}
  ]
}
```

# 5. Acceptance Criteria

- **AC-001**: Given an org with the legacy Users module, When navigation is rendered after Identity ship, Then the sidebar shows Identity and `/users` redirects to `/identities`.
- **AC-002**: Given a 4624 event with `TargetUserSid` and `TargetLogonId`, When ingested, Then `actor.user.uid` equals that SID and the LogonId is queryable as a first-class field, and Sessions for that identity includes that LogonId.
- **AC-003**: Given ProfileList entry SID → `C:\Users\bob` and no EVTX for bob, When registry is parsed and identities synced, Then an OrganizationIdentity exists with that SID and display derived from the profile path.
- **AC-004**: Given 4627 for an identity, When the Identity detail Groups section loads, Then the groups from that event appear with source `logon`.
- **AC-005**: Given 4672 listing `SeDebugPrivilege` for a logon, When Privileges section loads, Then `SeDebugPrivilege` appears linked to that identity.
- **AC-006**: Given NTUSER Terminal Server Client `Servers\dc01` with `UsernameHint=CONTOSO\alice`, When Remote access loads for alice’s identity, Then `dc01` appears with that hint.
- **AC-007**: Given `GET .../identities/lookup/?sid=S-1-5-21-…`, When authorized, Then the matching identity JSON is returned; When unauthorized, Then 403/404 per existing org rules.
- **AC-008**: Given `GET .../identities/?privilege=SeDebugPrivilege`, When synced observations include that privilege, Then matching identities are returned.
- **AC-009**: Given `GET .../identities/?rdp_destination=dc01.contoso.com`, When TSC history includes that host, Then the owning identity is returned.
- **AC-010**: Given EVTX parse completes for identity-bearing channels, When the task finishes, Then identity sync runs without requiring manual Refresh (Refresh remains available).
- **AC-011**: Given SAM local Administrators membership for a local account, When Groups section loads, Then the group appears with source `sam`.
- **AC-012**: Given missing 4627/4672 and no SAM, When Groups/Privileges load, Then empty states explain missing evidence/audit — not “no privileges”.
- **AC-013**: Given legacy `GET .../users/`, When called during deprecation, Then results remain available via alias or documented redirect to identities.
- **AC-014**: Linux/macOS/email REQ-ID-070–072 are documented; v1 verification suite does not fail if they are unimplemented.

# 6. Test Automation Strategy

- **Test Levels**: Unit (EVTX converters for SID/session/group/privilege promotion; ProfileList/SAM/TSC extractors; merge/canonicalization), Integration (fixture EVTX + hive slices → ES → sync → API), End-to-End (org Identity list/detail in frontend against API mocks or staged backends).
- **Frameworks**: pytest / Django tests for backend; existing EVTX fixture patterns; frontend Jest/RTL where UI is covered.
- **Test Data Management**: Golden 4624/4627/4672/RDP JSONL fixtures; minimal SOFTWARE/SAM/NTUSER registry test hives or mocked key dumps; cleanup via org teardown helpers.
- **CI/CD Integration**: Include Identity unit/integration tests in `./scripts/verify.sh` gate once implementation lands; this spec phase adds no CI unless verify already scans `spec/`.
- **Coverage Requirements**: REQUIRED event converters and REQUIRED registry extractors MUST have unit tests; merge SID collision cases MUST be tested.
- **Performance Testing**: Sync over large EVTX orgs SHOULD remain comparable to current Users sync; document batching if degraded — not a hard SLA in v1.

# 7. Rationale & Context

Security SaaS products treat **identity** as a first-class inventory (account, SID/UID, groups, privileges, session history), not a derived activity feed. FinDevil’s Users module already aggregates forensic usernames but drops SIDs, buries LogonIds in raw EventData, and ignores ProfileList/SAM/RDP registry — all of which investigators and agents need for correlation when a username is missing, reused, or spoofed.

Promoting SID and session identifiers enables questions such as: “which identity owned this LogonId?”, “who had SeDebugPrivilege?”, “which local profiles exist on this host?”, “where did this user RDP next?” Those support human hunt and future agent workflows without productizing the workflow itself in v1.

Evidence-observed groups/privileges are intentionally weaker than live directory sync but match the product’s forensic acquisition model and avoid requiring domain credentials.

# 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Windows EVTX evidence — Security, Terminal Services LocalSessionManager, RemoteConnectionManager channels
- **EXT-002**: Windows registry hives — SOFTWARE, SAM, SYSTEM, NTUSER

### Third-Party Services

- **SVC-001**: None required for Identity v1 beyond existing stack

### Infrastructure Dependencies

- **INF-001**: PostgreSQL — OrganizationIdentity persistence
- **INF-002**: Elasticsearch — activity and enrichment document store
- **INF-003**: Celery — parse completion hooks to trigger identity sync

### Data Dependencies

- **DAT-001**: Existing Tier-1 UAL, ShellBags, PowerShell Console History identity-bearing docs
- **DAT-002**: EVTX OCSF pipeline per [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md)
- **DAT-003**: Registry recovery/parse path per [`spec-registry-recovery.md`](spec-registry-recovery.md)

### Technology Platform Dependencies

- **PLT-001**: Django REST Framework APIs for organization-scoped endpoints
- **PLT-002**: Next.js App Router org module pages under `frontend/findevilanalyzer/`
- **PLT-003**: OCSF 1.7.x field conventions already used by EVTX ingest

### Compliance Dependencies

- **COM-001**: Organization authorization boundaries MUST be preserved (tenant isolation)

# 9. Examples & Edge Cases

```text
# Edge: SID in EventData but username is "-"
# Expect: Identity keyed by SID; display_name may stay SID-unknown until ProfileList merge

# Edge: Local "Administrator" on two hosts without SID
# Expect: Two identities unless ProfileList/SAM SIDs prove shared — do not merge on short name alone

# Edge: Machine account WS-01$
# Expect: is_machine_account true; filterable via machine_only

# Edge: mstsc /public
# Expect: No Terminal Server Client MRU; Remote access empty with explanatory copy

# Edge: 4627 present, 4672 absent
# Expect: Groups populated; Privileges empty with audit/collection explanation

# Edge: UsernameHint CONTOSO\admin on RDP to dc01 from bob's NTUSER
# Expect: Destination on bob's identity; alias recorded; does not claim bob IS CONTOSO\admin without EVTX corroboration (GUD: show as hint)
```

# 10. Validation Criteria

- Spec completeness: all template sections present; REQ/SEC/CON/GUD/PAT identifiers unique.
- Cross-links resolve to existing specs listed in Section 11.
- OpenAPI companion validates as OpenAPI 3.x and matches Section 4.4 paths.
- Implementation gate: AC-001–AC-013 pass for Windows v1; AC-014 acknowledges phased items.
- Security review of Identity APIs against SEC-ID-001–003 before marking complete.
- `./scripts/verify.sh` green after implementation PR (not required for this spec-only change).

# 11. Related Specifications / Further Reading

- [`spec-api-identity.openapi.yaml`](spec-api-identity.openapi.yaml) — normative REST contract
- [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md) — org module registry and routes (amend Users → Identity)
- [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md) — EVTX OCSF / ES / future MCP
- [`spec-registry-recovery.md`](spec-registry-recovery.md) — registry hive recovery/parse constraints
- [`spec-infrastructure-pilot-tenant-isolation.md`](spec-infrastructure-pilot-tenant-isolation.md) — tenant scoping
- [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) — SDD gates
- [`../backend/processor/parsers/evtx/OCSF_SCHEMA.md`](../backend/processor/parsers/evtx/OCSF_SCHEMA.md) — EVTX login/RDP matrix
- [`../backend/processor/user_artifacts.py`](../backend/processor/user_artifacts.py) — current Users sync baseline
- [OCSF Authentication class](https://schema.ocsf.io/1.7.0/classes/authentication) — class_uid 3002
- [OCSF RDP Activity](https://schema.ocsf.io/1.7.0/classes/rdp_activity) — class_uid 4005

---

## Founder fine-tune appendix — enrichment matrices

Use this section to add/drop Event IDs or registry keys before implementation.

### A. Login / session EVTX

| Status | Channel | Event IDs | Notes |
|--------|---------|-----------|-------|
| REQUIRED | Security | 4624, 4625, 4634, 4647, 4648 | Core logon lifecycle |
| REQUIRED | TS LSM / RCM | 21–25, 40, 1149 | RDP |
| REQUIRED | Security | 4627, 4672 | Groups / privileges |
| SHOULD | Security | 4768, 4769, 4771, 4776 | Kerberos / NTLM |
| SHOULD | Security | 4728, 4729, 4732, 4733, 4756, 4757 | Membership changes |
| SHOULD | Security | 4738, 4740, 4800–4803 | Account change / lockout / lock |

### B. Registry

| Status | Artifact | Keys |
|--------|----------|------|
| REQUIRED | SOFTWARE | ProfileList\\\<SID> |
| REQUIRED | SAM | Users + local groups |
| REQUIRED | NTUSER | Hive ownership; Terminal Server Client Default + Servers |
| REQUIRED | SYSTEM | Terminal Server; WinStations\\RDP-Tcp |
| REQUIRED | SOFTWARE policies | Windows NT\\Terminal Services |
| SHOULD | SOFTWARE | Winlogon LastUsedUsername / DefaultUserName |
| SHOULD | NTUSER | Volatile Environment; mail/Outlook profile hints |
| PHASED | Filesystem | .rdp, BMC, mstsc jump lists |

### C. Phased non-Windows / email

| Status | Item |
|--------|------|
| Phase 2 | Linux UID/GID + auth logs + passwd/group |
| Phase 2 | macOS Open Directory / Unified Log auth |
| Phase 2 SHOULD | Email aliases from Outlook/browser/M365 artifacts |
