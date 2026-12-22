---
title: Investigation AI MCP — Read-Only Tool Catalog & Auth
version: 1.0
date_created: 2026-07-19
last_updated: 2026-07-19
owner: Spec Engineer → Security → Backend → QA
tags: [tool, ai, investigation, mcp, security]
---

# Introduction

This specification defines the **Phase 4 Model Context Protocol (MCP)** packaging for Investigation AI: a **read-only** external agent surface that exposes the same allowlisted, org-scoped tools as the Django copilot/triage loop. **Investigation Case writes are NOT exposed on MCP** in Phase 4 (DEC-AI-023); case create/update/merge remain Django-internal typed tools + REST.

Architecture: [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md) Phase 4 Slice A  
Assistant allowlist (includes case write tools): [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)  
Cases REST (human + agent backend): [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml)  
EVTX MCP alignment: [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md) (SEC-EVT-001)  
Identity MCP alignment: [`spec-architecture-identity-module.md`](spec-architecture-identity-module.md) (REQ-ID-063)

# 1. Purpose & Scope

**Purpose:** Provide an implementation-ready MCP server contract so external agent clients can perform the same **read** investigations as org members, without weakening tenant isolation or introducing write paths beyond the audited Investigation Case REST/tools.

**Audience:** Security, Backend, QA.

**In scope:**

- MCP transport endpoint and auth token binding (org + user)
- Read-only tool catalog (Phase 1 reads + Phase 4 richer pivots + EVTX/Identity mirrors)
- Error model, allowlist enforcement, SEC-EVT-001 parity with REST
- Explicit exclusion of case write tools from MCP

**Out of scope:**

- MCP exposure of `create_investigation_case`, member adds, history append, or merge propose/confirm
- Shell, RTR, evidence mutation, outbound public IOC enrichment, malware execution
- MCP exposure of malware analysis tools (DEC-AI-033): `decode_base64_blob`, `calculate_entropy`, `xor_bruteforce_search`, `scan_yara_signatures`, `emulate_shellcode_speakeasy` — Django/Celery only; see [`spec-architecture-agentic-malware-analysis.md`](spec-architecture-agentic-malware-analysis.md)
- Customer BYOM / multi-vendor inference configuration
- Case UI (see [`spec-design-investigation-cases-ui.md`](spec-design-investigation-cases-ui.md))

# 2. Definitions

| Term | Definition |
|------|------------|
| **MCP session** | Authenticated connection bound to one `organization_id` and one user principal. |
| **MCP tool** | Read-only function exposed over MCP; maps 1:1 to an internal typed tool implementation shared with REST/copilot. |
| **case_name** | ES tenant key derived from organization; injected server-side; never trusted from MCP client args for authz. |
| **Investigation Case** | Phase 4 durable breach tracker; distinct from Organization / `case_name` (DEC-AI-016). |

# 3. Requirements, Constraints & Guidelines

## 3.1 Auth & tenant isolation

- **REQ-MCP-001**: MCP MUST require a platform-issued token bound to **`organization_id` + user id** (JWT-derived or equivalent). Token MUST NOT authorize cross-org access.
- **REQ-MCP-002**: Every MCP tool invocation MUST derive `case_name` / org scope **server-side** from the session binding. Client-supplied `organization_id`, `case_name`, or foreign org ids in tool args MUST NOT widen access ([SEC-EVT-001](spec-architecture-evtx-production-pipeline.md), SEC-AI-003).
- **REQ-MCP-003**: MCP server MUST enforce the same dual feature flags as Investigation AI REST: `investigation_ai_global_enabled` AND `organization.investigation_ai_enabled`. Failure → tool error `investigation_ai_disabled`.
- **SEC-MCP-001**: MCP tools MUST be **read-only** ([SEC-EVT-001](spec-architecture-evtx-production-pipeline.md)). No MCP tool may mutate Postgres case rows, ES documents, evidence files, or leads lifecycle.
- **SEC-MCP-002**: MCP MUST NOT expose case write tools listed in §4.3. Case writes use Django assistant/triage tool registry only.
- **SEC-MCP-003**: MCP MUST NOT expose outbound HTTP tools for public IOC/threat-intel lookup.
- **SEC-MCP-004**: MCP MUST NOT expose malware analysis tools (`decode_base64_blob`, `calculate_entropy`, `xor_bruteforce_search`, `scan_yara_signatures`, `emulate_shellcode_speakeasy`) (DEC-AI-033).
- **CON-MCP-001**: MCP catalog MUST be a subset of the internal allowlist — no ad-hoc tools visible only on MCP.
- **CON-MCP-002**: Cross-organization MCP sessions or multi-tenant tokens are FORBIDDEN.

## 3.2 Transport & discovery

- **REQ-MCP-010**: MCP server SHOULD expose standard MCP `tools/list` (or equivalent) returning the catalog in §4.1 with JSON Schema parameters matching the assistant OpenAPI tool registry.
- **REQ-MCP-011**: Tool results MUST respect the same byte caps as copilot (`max_tool_result_bytes`); oversized results truncate with explicit `truncated=true` or return error `tool_result_too_large`.
- **REQ-MCP-012**: Every MCP tool call MUST be audited (tool name, session org/user, latency, result size hash) with **90-day** retention.

## 3.3 Feature flags

- **REQ-MCP-020**: Phase 4 MCP availability uses the **same dual Investigation AI flags** as Phases 1–3 (DEC-AI-022). No separate `investigation_cases_enabled` or `investigation_mcp_enabled` product flag in Phase 4 MVP.

# 4. Interfaces & Data Contracts

## 4.1 MCP read tool catalog (Phase 4)

All tools: `read_only: true`. Wrap the same internal implementations as copilot/triage.

### Phase 1 core (unchanged)

| MCP tool | Internal tool | Wraps |
|----------|---------------|-------|
| `search_org` | `search_org` | `search_dsl` + forced `case_name` |
| `get_document` | `get_document` | ES get + tenant verify |
| `list_findings` | `list_findings` | detection-findings list |
| `get_finding` | `get_finding` | detection-finding detail |
| `list_identities` | `list_identities` | Identity list API |
| `get_identity` | `get_identity` | Identity detail/activity |
| `describe_capability` | `describe_capability` | static/catalog help |

### Phase 4 richer read pivots (REST-first, then MCP mirror)

| MCP tool | Purpose | Notes |
|----------|---------|-------|
| `get_timeline_window` | Time-bounded activity slice for host/user/process | Thin wrapper over constrained `search_org` + time/host filters; no new ES write |
| `pivot_entity` | Entity pivot fan-out (user, IP, hash, host, …) | Aggregation-first `search_org` fan-out; no new ES write |
| `list_filevault_metadata` | List FileVault-related metadata docs only | Metadata fields only; no full disk image reads |
| `summarize_network_activity` | Aggregated network connection summaries | Bounded aggs; no raw packet capture |

Parameter schemas are normative in assistant OpenAPI `ToolDefinition` entries (Phase 4 addendum).

### EVTX specialized reads ([SEC-EVT-001](spec-architecture-evtx-production-pipeline.md))

| MCP tool | Purpose |
|----------|---------|
| `search_evtx` | EVTX index search with injected `case_name` |
| `get_evtx_event` | Single EVTX document by id |
| `get_event_dispatch_matrix` | Tier 1/2 converter coverage table |

`run_sigma_rule` remains **staff-only / not in product MCP allowlist** unless separately approved (matches EVTX pipeline out-of-scope posture for agent clients).

### Identity reads (REQ-ID-063 mirror)

| MCP tool | Wraps |
|----------|-------|
| `list_identities` | Identity REST list |
| `get_identity` | Identity REST detail |

## 4.2 Auth contract

| Item | Rule |
|------|------|
| Token issuance | Staff or org-member obtains MCP token via authenticated REST endpoint (implementer detail) scoped to one org |
| Token claims | MUST include `organization_id`, `user_id`, `exp`; MUST NOT include raw `case_name` as sole authz |
| Session binding | MCP connection inherits org from token; tool args cannot switch org |
| Revocation | Token expiry + org flag off → immediate `investigation_ai_disabled` on tool calls |

Suggested REST bootstrap (implementer):

```
POST /api/organizations/{org_id}/investigation-assistant/mcp-token/
→ { "token": "...", "expires_at": "...", "organization_id": 6 }
```

Exact path MAY vary; Security MUST review before merge.

## 4.3 Tools intentionally excluded from MCP (Phase 4)

| Internal write tool | MCP visible? | Route |
|---------------------|--------------|-------|
| `propose_lead` | No (Django copilot/triage only) | Assistant tool loop |
| `create_investigation_case` | **No** | Assistant / triage tool loop |
| `add_investigation_case_members` | **No** | Assistant / triage tool loop |
| `append_investigation_case_history` | **No** | Assistant / triage tool loop |
| `propose_investigation_case_merge` | **No** | Assistant / triage tool loop |
| Human merge confirm | **No** | Cases REST only |
| `decode_base64_blob` | **No** | Django/Celery malware analysis (DEC-AI-033) |
| `calculate_entropy` | **No** | Django/Celery malware analysis (DEC-AI-033) |
| `xor_bruteforce_search` | **No** | Django/Celery malware analysis (DEC-AI-033) |
| `scan_yara_signatures` | **No** | Django/Celery malware analysis (DEC-AI-033) |
| `emulate_shellcode_speakeasy` | **No** | Django/Celery malware analysis (DEC-AI-033) |

Rationale (DEC-AI-023 / DEC-AI-033): MCP stays read-only; durable breach tracker writes and powerful malware-analysis tools stay on audited Django paths.

## 4.4 Error model

MCP tool errors MUST map to stable codes:

| Code | Meaning |
|------|---------|
| `investigation_ai_disabled` | Feature flags off |
| `organization_forbidden` | Session org mismatch |
| `not_found` | Resource absent or cross-tenant |
| `tenant_mismatch` | Document/finding not in org |
| `index_not_allowed` | Index outside allowlist |
| `validation_error` | Bad args |
| `tool_result_too_large` | Result over cap |
| `inference_unavailable` | Not used on MCP read tools |

# 5. Acceptance Criteria

- **AC-MCP-001**: Given MCP session for Org A, When any read tool is invoked with Org B ids in args, Then results are empty / error — never Org B data.
- **AC-MCP-002**: Given MCP `tools/list`, When inspected, Then every tool has `read_only=true` and no case write tool names appear.
- **AC-MCP-003**: Given Org A MCP token, When client attempts Org B path bootstrap, Then 403/404.
- **AC-MCP-004**: Given global or org Investigation AI flag off, When MCP tool invoked, Then `investigation_ai_disabled`.
- **AC-MCP-005**: Given internal registry adds a non-allowlisted tool, When MCP catalog built, Then tool is not exposed.
- **AC-MCP-006**: Given `search_evtx` on Org A, When executed, Then `case_name` filter is server-injected per SEC-EVT-001.

# 6. Test Automation Strategy

- Integration tests: MCP session fixture Org A/B; catalog allowlist snapshot; cross-tenant denial; flag gating.
- Parity tests: MCP tool result equals Django tool wrapper result for same args (read tools only).
- Security suite: attempt case write tool name over MCP → rejected/not listed.

# 7. Rationale & Context

MCP is packaging, not a new privilege tier ([PAT-AI-002](spec-architecture-investigation-ai.md)). Keeping case writes off MCP preserves a single audited write path (copilot/triage tool loop + REST) while enabling external read clients for pivot-heavy investigations.

# 8. Dependencies & External Integrations

- **EXT-MCP-001**: MCP SDK / transport — server implementation detail
- **INF-MCP-001**: Same Django tool registry as assistant/triage
- **INF-MCP-002**: Elasticsearch + Identity REST proxies (read-only)

# 9. Examples & Edge Cases

```text
# Allowed
MCP session (Org 6, user alice) → search_org(query=..., indices=["evtx"])
→ server injects case_name for org 6; returns hits.

# Forbidden
MCP client → create_investigation_case(...)
→ tool not in MCP catalog; if forced internally, rejected.

# Tenant isolation
MCP session Org 6 → get_document(index=evtx, doc_id=<org7 doc>)
→ not_found or tenant_mismatch
```

# 10. Validation Criteria

- Catalog matches §4.1; exclusions in §4.3 documented in assistant OpenAPI.
- Security signs off SEC-MCP-* before Backend exposes MCP endpoint.

# 11. Related Specifications / Further Reading

- [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md)
- [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml)
- [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml)
- [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md)
