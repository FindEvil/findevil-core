---
title: Windows Firewall Rules — Registry Inventory + EVTX Policy Changes
version: 1.0
date_created: 2026-07-20
last_updated: 2026-07-20
owner: Platform / Forensic Parser + OCSF + Backend + Frontend
tags: [architecture, forensic, registry, evtx, ocsf, firewall, systems]
---

# Introduction

This specification defines how Find Evil surfaces **local Windows Firewall (WFAS) rules** for a system: current rule inventory from SYSTEM hive `FirewallRules` registry values, profile enablement flags, and recent rule/setting change history from Security EVTX policy-audit events. Analysts view this on the system information sidebar under Acquisitions.

**Companion API contract:** [`spec-api-system-firewall-rules.openapi.yaml`](spec-api-system-firewall-rules.openapi.yaml)

## 1. Purpose & Scope

**Purpose:** Let analysts quickly see which local firewall rules are in place on a host and how rules/settings recently changed, correlated to a `System` record.

**In scope (v1):**

- Parse pipe-delimited `FirewallRules` `REG_SZ` values from the SYSTEM hive (already indexed in Elasticsearch `registry`)
- Read Domain/Private/Public profile enablement and default actions under `FirewallPolicy\*Profile`
- Prefer `Select\Current` control set when multiple `ControlSet*` copies exist
- Map Security EVTX Event IDs **4946–4948**, **4950**, **4954**, **4956–4958** to OCSF Network Activity (`class_uid` 4001)
- System-scoped REST API aggregating registry rules + recent EVTX changes
- SystemInfoSidebar **Firewall Rules** card (inventory + recent changes)
- Search/detail chips for FirewallRules registry values and mapped EVTX events

**Out of scope (v1):**

- Filtering Platform connection allow/block events **5156 / 5157**
- Full Microsoft-Windows-Windows Firewall With Advanced Security operational-channel dossier set beyond the Security Event IDs listed above
- Persisting rule lists into `System.system_metadata` (avoid row bloat)
- GPO-only SOFTWARE Policies tree as a separate first-class source (may appear in ES if collected; v1 query targets SYSTEM `SharedAccess\...\FirewallRules`)

**Audience:** Spec implementers (Backend, Frontend, Forensic parser, OCSF, Elasticsearch, Security, QA).

**Assumptions:**

- Registry hive walk already indexes value docs with `key_path`, `value_name`, `data`, `system_name`, `case_name`, `@timestamp`
- Tenant isolation per existing `/api/systems/{id}/…` authz patterns
- Fixtures and docs use synthetic placeholders (`contoso`, `WS-01`) only

## 2. Definitions

| Term | Definition |
|------|------------|
| **WFAS** | Windows Firewall with Advanced Security |
| **FirewallRules key** | `…\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` under a SYSTEM control set |
| **Rule GUID** | Registry value name identifying one rule (typically a braced GUID) |
| **Pipe schema** | `v2.xx\|Key=Value\|…\|` string stored in the value `data` field |
| **Control set** | `ControlSet001`, `ControlSet002`, etc.; current set from `Select\Current` |
| **Profile** | Domain, Private, or Public firewall profile |
| **Recent change** | EVTX Security event describing rule add/modify/delete or setting change |

## 3. Requirements, Constraints & Guidelines

### Registry inventory

- **REQ-FW-001**: The system MUST decode `FirewallRules` `REG_SZ` data by splitting on `|`, parsing `Key=Value` pairs, and stripping embedded nulls.
- **REQ-FW-002**: Decoded fields MUST include at minimum when present: `Action`, `Active`, `Dir`, `Protocol`, `Profile`, `App`, `Svc`, `Name`, `Desc`, `LPort`/`LPort2_10`, `RPort`/`RPort2_10`, `LA4`/`LA6`, `RA4`/`RA6`.
- **REQ-FW-003**: Protocol numbers MUST map `6→TCP`, `17→UDP`, `1→ICMP` (other numbers retained as string/number).
- **REQ-FW-004**: When multiple control sets contain the same rule GUID, the API MUST prefer the control set indicated by `Select\Current`; otherwise prefer the newest `@timestamp`.
- **REQ-FW-005**: Profile status MUST be read from `…\FirewallPolicy\{Domain,Private,Public}Profile\` values `EnableFirewall`, `DefaultInboundAction`, `DefaultOutboundAction` when present in the `registry` index.
- **REQ-FW-006**: Standard registry indexing MAY attach `fw_*` keyword fields on FirewallRules value docs; the API MUST still parse raw `data` for already-indexed orgs without re-parse.
- **CON-FW-001**: Rules MUST NOT be bulk-copied into `system_metadata` JSON.
- **CON-FW-002**: API rule list MUST cap at **2000** rules and set `meta.truncated=true` when exceeded.

### EVTX policy changes

- **REQ-FW-010**: Security Event IDs **4946** (added), **4947** (modified), **4948** (deleted) MUST map to OCSF `class_uid` **4001** with activity create/update/delete respectively.
- **REQ-FW-011**: Security Event IDs **4950**, **4954**, **4956**, **4957**, **4958** MUST map to OCSF `class_uid` **4001** with activity other (or update when clearly a setting change).
- **REQ-FW-012**: Converters MUST retain full event data under `unmapped.evtx_event_data` and populate rule id/name/profile/actor when present in EventData.
- **REQ-FW-013**: The system firewall API MUST return up to **50** recent changes ordered by time descending for the system.
- **CON-FW-010**: Event IDs **5156** and **5157** MUST NOT be included in v1 firewall inventory/changes.

### API & UI

- **REQ-FW-020**: `GET /api/systems/{system_id}/firewall-rules/` MUST enforce the same object-level authorization as other system routes.
- **REQ-FW-021**: Response MUST include `profiles`, `rules`, `recent_changes`, and `meta` per the OpenAPI contract.
- **REQ-FW-022**: SystemInfoSidebar MUST show a Firewall Rules card immediately under Acquisitions, with profile chips, active-rule list (default filter Active), and recent changes section.
- **GUD-FW-001**: Prefer sorting Allow+Inbound app/service rules above bulk OS defaults in the UI.
- **SEC-FW-001**: No live client hostnames, SIDs, or case names in fixtures, specs, or PR text; use placeholders.

### Decisions

| ID | Decision | Choice |
|----|----------|--------|
| **DEC-FW-001** | Storage | Query ES `registry` + `evtx`; do not store inventory on System model |
| **DEC-FW-002** | UI placement | Card under Acquisitions in `SystemInfoSidebar` |
| **DEC-FW-003** | EVTX class | OCSF Network Activity **4001** |
| **DEC-FW-004** | Connection logs | Defer 5156/5157 |

## 4. Interfaces & Data Contracts

### Registry path patterns

```
{ControlSet}\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules
{ControlSet}\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile
{ControlSet}\Services\SharedAccess\Parameters\FirewallPolicy\PrivateProfile
{ControlSet}\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile
Select\Current   → DWORD selecting ControlSet00N
```

### Pipe schema example (synthetic)

```
v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|App=C:\ProgramData\ExampleRMM\agent.exe|Name=ExampleRMM|
```

### HTTP

See [`spec-api-system-firewall-rules.openapi.yaml`](spec-api-system-firewall-rules.openapi.yaml).

### EVTX OCSF

Dispatch and dossiers live under `backend/processor/parsers/evtx/` (`ocsf_catalog.yaml`, `event_dossiers/4946`…, `evtx_ocsf.py`, `OCSF_SCHEMA.md`).

## 5. Acceptance Criteria

- **AC-FW-001**: Given indexed FirewallRules values for `WS-01`, when `GET /api/systems/{id}/firewall-rules/` is called by an authorized user, then parsed `rules[]` include Action/Dir/App/Name and `meta.sources` contains `registry`.
- **AC-FW-002**: Given duplicate GUIDs in ControlSet001 and ControlSet002 with Select\Current=1, then only ControlSet001’s rule is returned for that GUID.
- **AC-FW-003**: Given Security EVTX 4946 for the system, when the API is called, then `recent_changes[]` includes that event with activity indicating add/create.
- **AC-FW-004**: Given no registry hits, when the API is called, then `rules` is `[]` and UI shows empty inventory without erroring; EVTX changes may still appear.
- **AC-FW-005**: Unauthorized user receives 403/404 consistent with other system endpoints.
- **AC-FW-006**: Decoder unit tests pass for Allow/Block synthetic pipe strings without live client identifiers.

## 6. Test Automation Strategy

- **Unit**: `parse_firewall_rule_sz` / protocol maps; EVTX OCSF sample validation for 4946 family
- **API**: Mocked ES responses for registry + evtx; authz negative case
- **Frontend**: Types for panel props; render empty/loading states
- **CI**: Covered by `./scripts/verify.sh`

## 7. Follow-up

- FFP 5156/5157 connection timelines
- WFAS operational channel dedicated dossiers beyond Security 4946–4958 family
- SOFTWARE `\Policies\Microsoft\WindowsFirewall\` GPO rule tree as first-class source
