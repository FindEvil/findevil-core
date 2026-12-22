# Specifications workspace

All specifications live in this directory — process docs, architecture, and per-feature API contracts.

## File types

| Pattern | Purpose | Example |
|---------|---------|---------|
| `spec-{purpose}-{slug}.md` | Process, architecture, design (Markdown template) | `spec-process-sdd-pipeline.md` |
| `spec-api-{slug}.openapi.yaml` | HTTP API contract for one feature (OpenAPI 3.x) | `spec-api-acquisition-jobs.openapi.yaml` |
| `spec-schema-{slug}.schema.json` | JSON Schema for payloads or non-REST contracts | `spec-schema-evidence-upload.schema.json` |

`purpose` for Markdown files is one of: `schema`, `tool`, `data`, `infrastructure`, `process`, `architecture`, `design`.

## Workflow

1. **Author** — `@ai-spec-engineer` or open a file under `spec/` (activates `spec-engineer.mdc`).
2. **Implement** — orchestrator routes to Backend, Frontend, Celery, etc. per the contract.
3. **Verify** — `./scripts/verify.sh` before merge; optional `./scripts/submit_pr.sh` for PR handoff.

See [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) for gates, CI, and agent orchestration.

## Active feature contracts (selected)

| Spec | Purpose |
|------|---------|
| [`spec-api-first-run.openapi.yaml`](spec-api-first-run.openapi.yaml) | First superuser and organization; closed after any user exists |
| [`spec-architecture-windows-firewall-rules.md`](spec-architecture-windows-firewall-rules.md) | System firewall inventory from SYSTEM `FirewallRules` + Security EVTX 4946–4958 |
| [`spec-api-system-firewall-rules.openapi.yaml`](spec-api-system-firewall-rules.openapi.yaml) | `GET /api/systems/{id}/firewall-rules/` |
| [`spec-architecture-identity-module.md`](spec-architecture-identity-module.md) | Forensic Users → Identity module (SID, sessions, groups/privileges, registry/RDP enrichment, agent REST) |
| [`spec-api-identity.openapi.yaml`](spec-api-identity.openapi.yaml) | Normative Identity HTTP API |
| [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md) | EVTX → OCSF → ES → Sigma (+ future MCP) |
| [`spec-architecture-rmm-local-artifact-parsers.md`](spec-architecture-rmm-local-artifact-parsers.md) | RMM local log parsers (Splashtop FTC/SPLog first; AnyDesk/TeamViewer/Atera/…) |
| [`spec-architecture-browser-activity.md`](spec-architecture-browser-activity.md) | Browser activity — Visits, Downloads, Typed searches, Cookies, Saved logins, Session tabs, Media playbacks; OCSF 4002/1001 |
| [`spec-schema-browser-activity-record.schema.json`](spec-schema-browser-activity-record.schema.json) | JSON Schema for one Browser activity OCSF record |
| [`spec-design-browser-activity-ui.md`](spec-design-browser-activity-ui.md) | Search formatter + artifact-area registration for `browser_activity` |
| [`spec-architecture-activities-cache.md`](spec-architecture-activities-cache.md) | Activities cache — Connected Devices Platform `ActivitiesCache.db`; kinds + on-host/synced; OCSF 1007/1001 |
| [`spec-schema-activities-cache-record.schema.json`](spec-schema-activities-cache-record.schema.json) | JSON Schema for one Activities cache OCSF record |
| [`spec-design-activities-cache-ui.md`](spec-design-activities-cache-ui.md) | Search formatter + identity timeline for `activities_cache` |
| [`spec-architecture-windows-lnk-parser.md`](spec-architecture-windows-lnk-parser.md) | Windows `.lnk` (MS-SHLLINK) parser — ShellItems reuse, OCSF 1001/Open, MFT join via `unmapped.mft_reference` |
| [`spec-schema-windows-lnk-record.schema.json`](spec-schema-windows-lnk-record.schema.json) | JSON Schema for one LNK OCSF record (+ ES envelope) |
| [`spec-architecture-windows-logfile-parser.md`](spec-architecture-windows-logfile-parser.md) | NTFS `$LogFile` parser — dfir_ntfs decode, OCSF 1001, `reference_number` joins, NTFS timeline UI |
| [`spec-schema-windows-logfile-record.schema.json`](spec-schema-windows-logfile-record.schema.json) | JSON Schema for one `$LogFile` OCSF record (+ ES envelope) |
| [`spec-architecture-resident-lnk-recovery.md`](spec-architecture-resident-lnk-recovery.md) | FileVault resident `.lnk` → `raw/recovered/lnk/` → `lnk2es` with hash dedupe + recovered/deleted flags |
| [`spec-design-organization-navigation.md`](spec-design-organization-navigation.md) | Org sidebar module registry (amend Users → Identity per Identity spec) |
| [`spec-design-ocsf-field-catalog.md`](spec-design-ocsf-field-catalog.md) | In-app OCSF field catalog under Parsers (YAML registry, CI drift gate, agent-readable) |
| [`spec-schema-ocsf-field-catalog.schema.json`](spec-schema-ocsf-field-catalog.schema.json) | JSON Schema for per-artifact `ocsf_catalog.yaml` documents |
| [`spec-api-ocsf-catalog.openapi.yaml`](spec-api-ocsf-catalog.openapi.yaml) | Read-only OCSF catalog list/detail HTTP API |
| [`spec-api-detection-library.openapi.yaml`](spec-api-detection-library.openapi.yaml) | Detection library list (metadata only) and detail (rule body on open) |
| [`spec-design-detection-editor.md`](spec-design-detection-editor.md) | Sigma editor, ES|QL preview, Test (no Findings), Host pack run; v1.1 Log sources for every Artifact family |
| [`spec-api-detection-editor.openapi.yaml`](spec-api-detection-editor.openapi.yaml) | Compile / create / update / Test HTTP for the platform Sigma pack |
| [`spec-architecture-investigation-ai.md`](spec-architecture-investigation-ai.md) | Investigation AI roadmap (copilot → triage jobs → MCP + Cases → Phase 5 auto-triage); Phases 2–5 normative; platform Ollama + Qwen |
| [`spec-architecture-agentic-malware-analysis.md`](spec-architecture-agentic-malware-analysis.md) | Opt-in agentic deobfuscation + Speakeasy HTTP sidecar (DEC-AI-031–038); decode-stage artifacts; case config/IOCs; auto propose_lead + pivots; not MCP |
| [`spec-design-search-decode-stages-ui.md`](spec-design-search-decode-stages-ui.md) | Search record notebook tabs for decode stages (default = final stage); no client-side emulate |
| [`spec-api-investigation-assistant.openapi.yaml`](spec-api-investigation-assistant.openapi.yaml) | Org investigation assistant HTTP + tool allowlist; status includes Phase 5 auto-triage fields |
| [`spec-design-investigation-assistant-ui.md`](spec-design-investigation-assistant-ui.md) | Phase 1 copilot panel placement, citations, UI states |
| [`spec-api-investigation-leads.openapi.yaml`](spec-api-investigation-leads.openapi.yaml) | Phase 2 investigation lead CRUD, accept/dismiss, citations, search pivot |
| [`spec-design-investigation-leads-ui.md`](spec-design-investigation-leads-ui.md) | Phase 2 leads panel, proposed-lead cards, search-triage deep-link |
| [`spec-api-investigation-triage-jobs.openapi.yaml`](spec-api-investigation-triage-jobs.openapi.yaml) | Phase 3–5 triage job create/list/get/cancel/report/trace; auto trigger fields |
| [`spec-schema-investigation-triage-report.schema.json`](spec-schema-investigation-triage-report.schema.json) | Phase 3 structured triage report JSON Schema |
| [`spec-schema-forensic-benchmark-scenario.schema.json`](spec-schema-forensic-benchmark-scenario.schema.json) | Forensic harness benchmark scenario + answer key (issue #306) |
| [`spec-design-investigation-triage-ui.md`](spec-design-investigation-triage-ui.md) | Phase 3 Run AI triage, progress, report + proposed leads UI |
| [`spec-api-investigation-cases.openapi.yaml`](spec-api-investigation-cases.openapi.yaml) | Phase 4 Investigation Case CRUD, members, IOCs, history, merge proposals |
| [`spec-schema-investigation-case.schema.json`](spec-schema-investigation-case.schema.json) | Phase 4 Investigation Case body JSON Schema |
| [`spec-schema-investigation-case-ioc.schema.json`](spec-schema-investigation-case-ioc.schema.json) | Phase 4 typed IOC member schema |
| [`spec-schema-investigation-case-history-entry.schema.json`](spec-schema-investigation-case-history-entry.schema.json) | Phase 4 case history entry schema |
| [`spec-schema-investigation-case-merge-request.schema.json`](spec-schema-investigation-case-merge-request.schema.json) | Phase 4 merge proposal schema |
| [`spec-design-investigation-cases-ui.md`](spec-design-investigation-cases-ui.md) | Phase 4 org sidebar Cases module, tabs, merge review UX |
| [`spec-tool-investigation-mcp.md`](spec-tool-investigation-mcp.md) | Phase 4 MCP read-only tool catalog, auth, exclusions |
| [`spec-api-investigation-auto-triage-settings.openapi.yaml`](spec-api-investigation-auto-triage-settings.openapi.yaml) | Phase 5 auto-triage org policy, audit, skip log |
| [`spec-schema-investigation-playbook.schema.json`](spec-schema-investigation-playbook.schema.json) | Phase 5 declarative auto-triage playbook JSON Schema |
| [`spec-architecture-investigation-playbooks.md`](spec-architecture-investigation-playbooks.md) | Phase 5 playbook git governance, pin/rollback |
| [`spec-design-investigation-auto-triage-ui.md`](spec-design-investigation-auto-triage-ui.md) | Phase 5 settings toggle, analyst banner, Needs review, skip visibility |
| [`spec-design-acquisition-parse-kpis.md`](spec-design-acquisition-parse-kpis.md) | Phase 1 per-acquisition parse KPIs (size, duration, records) with artifact-area drill-down; fleet trends deferred |
| [`spec-api-acquisition-parse-kpis.openapi.yaml`](spec-api-acquisition-parse-kpis.openapi.yaml) | Additive `parse_summary` / `parse_by_type` / per-file size and duration on existing acquisition job GETs |
| [`spec-schema-testbed-results.schema.json`](spec-schema-testbed-results.schema.json) | Content-free local parser testbed results (#320) |
| [`spec-architecture-parser-testbed.md`](spec-architecture-parser-testbed.md) | Local parser testbed architecture, privacy rules, acceptance criteria |

| [`spec-api-cloud-bucket-intake.openapi.yaml`](spec-api-cloud-bucket-intake.openapi.yaml) | Cloud-bucket intake (OCI/AWS/GCP), issue #481 |
