---
title: Pilot Infrastructure — Multi-Tenant Organization Isolation & Access Control
version: 1.0
date_created: 2026-06-24
last_updated: 2026-06-24
owner: Platform / Backend + Security
tags: [infrastructure, architecture, security, pilot, multi-tenant]
---

# Introduction

This specification defines **organization-scoped multi-tenancy** for the Find Evil Core / `file_processor` pilot (~**10 paying clients**). Today, authenticated users can access any `Organization` by numeric ID; `UserProfile.organization` exists but is not enforced on APIs. This spec requires **hard isolation**: each client user sees only their organization's cases, systems, evidence, storage configuration, acquisitions, and search context.

This is a **blocker** for paid pilot clients alongside [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md) and [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md).

## 1. Purpose & Scope

**Purpose:** Ensure Client A cannot read, modify, upload to, or delete Client B's forensic data or metadata via API, WebSocket, or management commands exposed to non-staff users.

**In scope:**

- Authorization model: `UserProfile.organization` (required for non-staff pilot users), staff/superuser bypass
- DRF permission class or mixin applied to organization-scoped views under [`backend/processor/`](../backend/processor/)
- Filtering `organization_list` to the caller's org (or all for staff)
- Object-level checks on `organization_id`, `system_id`, `case_id` path parameters
- Frontend assumptions: dashboard lists only authorized orgs (no change to route shape required)
- Celery tasks: validate `system_id` / `organization_id` belongs to initiating user's org when task enqueued from API (defense in depth; tasks triggered only from authorized views)
- Storage and ingest endpoints per storage spec
- Admin provisioning runbook: create org, assign user, optional Cloudflare Access email
- Automated tests for cross-tenant denial (403)

**Environments:**

| Environment | Requirement |
|-------------|-------------|
| Pilot prod | **Mandatory** |
| Docker dev | **Mandatory** (same code paths) |
| CI tests | SQLite in-memory with multi-user fixtures |

**Audience:** Backend, Security, Frontend, QA.

**Assumptions:**

- One primary organization per pilot user (`UserProfile.organization` FK) is sufficient for phase 1; multi-org membership is **FUT-001**.
- Authentication remains JWT + session ([`settings.py`](../backend/file_processor/settings.py) `REST_FRAMEWORK`).
- Cloudflare Access may gate the site perimeter but is **not** a substitute for app-level tenant checks.
- ~10 clients; manual user provisioning via Django admin is acceptable.

**Out of scope:**

- SSO / SAML (optional later)
- Fine-grained RBAC (analyst vs admin roles within org) — all org users have same capabilities unless **FUT-002**
- Row-level security in PostgreSQL
- Elasticsearch document-level security plugins
- Billing portal

## 2. Definitions

| Term | Definition |
|------|------------|
| **Organization** | Tenant boundary (`Organization` model); maps to one pilot **client**. |
| **Tenant user** | Authenticated user with `UserProfile.organization` set; not staff. |
| **Staff user** | `is_staff` or `is_superuser`; may access all orgs for support. |
| **IDOR** | Insecure Direct Object Reference — accessing another tenant's resources by ID. |
| **Org-scoped resource** | Any model with FK to `Organization` or reachable via `System.organization`. |

## 3. Requirements, Constraints & Guidelines

### PM sign-off decisions

| ID | Decision | Choice |
|----|----------|--------|
| **DEC-TEN-001** | Users per client | **One org per pilot user** (phase 1); staff sees all. |
| **DEC-TEN-002** | Unassigned users | Users without `organization` MUST NOT access org/system APIs (403), except staff. |
| **DEC-TEN-003** | Create org via API | Tenant users MUST NOT create arbitrary orgs in prod; **staff-only** or disabled POST on `organization_list` for pilot. |

### Functional requirements — authorization

- **REQ-TEN-001**: A reusable permission helper `user_can_access_organization(user, organization_id) -> bool` MUST be implemented and used consistently.
- **REQ-TEN-002**: A reusable helper `user_can_access_system(user, system_id) -> bool` MUST resolve `System.organization_id` and delegate to **REQ-TEN-001**.
- **REQ-TEN-003**: All API views under `/api/organizations/{id}/` and `/api/cases/{id}/` MUST call the org access helper; on failure return **403 Forbidden** (not 404, to avoid ID enumeration — **GUD-TEN-001** may use 404 if product prefers).
- **REQ-TEN-004**: `organization_list` GET MUST return only the tenant user's organization; staff receives all organizations.
- **REQ-TEN-005**: `organization_list` POST MUST be restricted to staff for pilot (or removed).
- **REQ-TEN-006**: `organization_detail` DELETE MUST require staff **or** org admin role if **FUT-002**; pilot default: **staff only** for delete.
- **REQ-TEN-007**: System upload, offline confirm, acquisition, storage, Falcon integration, record comments, and network diagram endpoints MUST enforce **REQ-TEN-002** or **REQ-TEN-001**.
- **REQ-TEN-008**: Search and ES queries initiated via API MUST filter by the requesting user's organization `case_name` / org folder path; MUST NOT accept arbitrary `case_name` from client without validation against authorized org.
- **REQ-TEN-009**: WebSocket `progress_group` messages MUST include `system_id`; clients MUST only subscribe to systems they own (server-side subscription auth or channel group per org — implementation choice documented in PR).

### Functional requirements — provisioning

- **REQ-PRV-001**: Pilot onboarding runbook MUST document: create `Organization`, set `folder_path`, create `User`, set `UserProfile.organization`, set initial `storage_limit_bytes` (see storage spec).
- **REQ-PRV-002**: `createsuperuser` remains for operators; tenant users MUST NOT receive `is_superuser`.

### Security requirements

- **SEC-TEN-001**: Cross-tenant access attempts MUST be logged at `WARNING` with `user_id`, `requested_org_id`, and endpoint.
- **SEC-TEN-002**: Encrypted integration secrets (Falcon, storage) MUST NOT be returned to users outside the owning organization.
- **SEC-TEN-003**: Management commands that mutate forensic data MUST document staff-only usage or accept `--organization-id` with no user context (operator shell only).
- **SEC-TEN-004**: JWT tokens MUST NOT embed org_id without signature validation; org scope MUST be loaded from `UserProfile` server-side on each request.

### Constraints

- **CON-TEN-001**: Must not break existing dev workflows: staff dev accounts MAY access all orgs.
- **CON-TEN-002**: `./scripts/verify.sh` MUST pass.

### Guidelines

- **GUD-TEN-001**: Prefer **403** for unauthorized org access; **404** acceptable if uniform across product for "not found or no access."
- **GUD-TEN-002**: Implement `IsOrganizationMember` DRF permission class wrapping **REQ-TEN-001**.
- **GUD-TEN-003**: Pair with Cloudflare Access per [`docs/cloudflare-access.md`](../docs/cloudflare-access.md) for perimeter control.

### Patterns

- **PAT-TEN-001**: **Every request resolves tenant from `UserProfile`, not from client-supplied org name alone.**
- **PAT-TEN-002**: **Staff break-glass** for support without disabling checks for tenant users.

## 4. Interfaces & Data Contracts

### 4.1 UserProfile (existing fields)

| Field | Requirement |
|-------|-------------|
| `organization` | MUST be set for each pilot tenant user before production access |

### 4.2 Permission helpers (illustrative)

```python
def get_user_organization_id(user) -> int | None:
    if user.is_staff or user.is_superuser:
        return None  # sentinel: all orgs
    profile = UserProfile.objects.filter(user=user).first()
    return profile.organization_id if profile else None


def user_can_access_organization(user, organization_id: int) -> bool:
    if user.is_staff or user.is_superuser:
        return True
    return get_user_organization_id(user) == organization_id
```

### 4.3 API error response

```json
{
  "error": "You do not have access to this organization.",
  "code": "organization_forbidden"
}
```

HTTP status: **403**.

### 4.4 organization_list response shape

Unchanged serializer; cardinality changes: tenant user receives **0 or 1** org in list.

## 5. Acceptance Criteria

- **AC-TEN-001**: Given User A in Org 1 and User B in Org 2, When User A GETs `/api/organizations/2/`, Then response is 403 (or 404 per **GUD-TEN-001**).
- **AC-TEN-002**: Given User A, When GET `/api/organizations/`, Then only Org 1 is returned.
- **AC-TEN-003**: Given staff User S, When GET `/api/organizations/`, Then all organizations are returned.
- **AC-TEN-004**: Given User A, When POST upload to System belonging to Org 2, Then 403 and no object written to storage.
- **AC-TEN-005**: Given User A, When ES search API is called, Then results cannot include Org 2 `case_name` documents. Implementation: `POST /api/search/dsl/` via [`search_proxy.py`](../backend/processor/search_proxy.py) and [`tenant_es.py`](../backend/processor/tenant_es.py). Operator runbook: [docs/search-tenant-isolation.md](../docs/search-tenant-isolation.md).
- **AC-TEN-006**: Given user without `profile.organization`, When any org-scoped API is called, Then 403.
- **AC-TEN-007**: Automated tests cover at least upload, org detail, system detail, and storage backend endpoints.
- **AC-TEN-008**: `./scripts/verify.sh` passes.

## 6. Test Automation Strategy

- **Unit:** `user_can_access_organization`, `user_can_access_system` with staff/tenant/unassigned fixtures.
- **Integration:** `APIClient` with two users, two orgs, cross-tenant denial tests on representative endpoints (mirror [`test_current_user.py`](../backend/processor/test_current_user.py)).
- **Security:** optional Security agent review before pilot launch.
- **CI:** `DJANGO_USE_SQLITE_TESTS=1` in `verify.sh`.

## 7. Rationale & Context

Shipping **10 clients at $200/month** with forensic data requires contractual and technical isolation. Current code lists all organizations to any authenticated user ([`organization_list`](../backend/processor/views.py)) and loads orgs by ID without membership checks ([`organization_detail`](../backend/processor/views.py)). `UserProfile.organization` was added in migrations but not wired to authorization.

Object storage per tenant ([`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md)) increases blast radius of IDOR (cross-customer bucket keys). Tenant isolation MUST land **before or with** storage ingest pilot.

## 8. Dependencies & External Integrations

### External systems

- **EXT-001**: **Django auth** — User, UserProfile.
- **EXT-002**: **Cloudflare Access** (optional) — perimeter allowlist; not app authz.

### Infrastructure dependencies

- **INF-001**: Operator access to Django admin for provisioning.

### Compliance dependencies

- **COM-001**: Pilot MSA should state logical separation per organization; this spec implements technical controls.

## 9. Examples & Edge Cases

### 9.1 Support staff

Staff user impersonates no one; uses admin UI or staff JWT to view client org for support ticket.

### 9.2 Developer local account

Local superuser: full access. Non-staff test user: assign to test org only.

### 9.3 Deleted user

User deactivated (`is_active=False`): authentication fails; no org access.

### 9.4 Org rename

`folder_path` stable; authorization by `organization_id`, not display name.

## 10. Validation Criteria

- All **REQ-TEN-*** and **SEC-TEN-*** addressed.
- Cross-tenant test suite green.
- Security skill sign-off recommended before first paid client.
- `./scripts/verify.sh` passes.

## 11. Related Specifications / Further Reading

- [`spec-infrastructure-pilot-storage-ingest.md`](spec-infrastructure-pilot-storage-ingest.md)
- [`spec-infrastructure-pilot-celery-reliability.md`](spec-infrastructure-pilot-celery-reliability.md)
- [`docs/cloudflare-access.md`](../docs/cloudflare-access.md)
- [`docs/ai-agents.md`](../docs/ai-agents.md) — Security agent charter
- [`.cursor/rules/secops.mdc`](../.cursor/rules/secops.mdc)
