# Find Evil Core operator documentation

Concise runbooks for running, securing, and troubleshooting the Find Evil Core / FindEvil Analyzer stack. For **normative contracts** (OpenAPI, architecture specs, acceptance criteria), see [`spec/README.md`](../spec/README.md).

## Quick start

| Doc | Use when |
|-----|----------|
| [docker.md](docker.md) | One-command Core install (`curl … install.sh`), first run, Compose profiles, Celery, PostgreSQL, pilot provisioning |
| [demo-data-retention.md](demo-data-retention.md) | Public demo resets and retention policy |

## Platform workflows

| Doc | Use when |
|-----|----------|
| [parse-pipeline.md](parse-pipeline.md) | Offline ingest phases, parse states, heartbeat reclaim, `retry_failed_parses` |
| [parser-routing.md](parser-routing.md) | Signature-first parser selection and how to add a new magic-byte rule |
| [testbed/README.md](testbed/README.md) | Local parser testbed on macOS (private corpus, content-free scorecard) |
| [adr/0002-parse-reclaim.md](adr/0002-parse-reclaim.md) | Why reclaim is Postgres-backed and HTTP reads do not enqueue Celery |
| [search-tenant-isolation.md](search-tenant-isolation.md) | ES DSL scoping, global-agg blocks, 403 debugging |
| [filevault.md](filevault.md) | MFT resident stream recovery (opt-in per org) |
| [detections-as-code.md](detections-as-code.md) | Git Hayabusa sync and Classic EVTX autorun |
| [detection-editor.md](detection-editor.md) | In-app Sigma editor, Test preview, ES\|QL pack run on a Host |
| [edr-collection.md](edr-collection.md) | Multi-artifact Acquire wizard, profiles, per-EDR capabilities |
| [falcon-integration.md](falcon-integration.md) | CrowdStrike Falcon RTR acquisition |

## Infrastructure and access

| Doc | Use when |
|-----|----------|
| [aws-prod/RUNBOOK.md](aws-prod/RUNBOOK.md) | Find Evil Forensics on AWS prod — operations index |
| [aws-prod/owner-checklist.md](aws-prod/owner-checklist.md) | One-time owner setup (account, Tailscale, GitHub gates) |
| [aws-prod/deploy.md](aws-prod/deploy.md) | Release, deploy, rollback, park workflows |
| [operations/error-tracking.md](operations/error-tracking.md) | Opt-in Sentry / GlitchTip crash reporting |
| [cloudflare-access.md](cloudflare-access.md) | Per-user Access allowlists |
| [cloudflare-tunnel.md](cloudflare-tunnel.md) | cloudflared tunnel to nginx |
| [oci-object-storage-setup.md](oci-object-storage-setup.md) | Oracle OSS / BYOB storage |
| [stack-analysis-arm-cloud.md](stack-analysis-arm-cloud.md) | ARM VM sizing notes |

## Developer guides (outside `docs/`)

| Path | Use when |
|------|----------|
| [`instructions/adding_new_parsers.md`](../instructions/adding_new_parsers.md) | New forensic parser checklist |
| [`docs/ai-agents.md`](ai-agents.md) | Cursor agent routing for this repo |
| [`docs/agents/edr-connectors.md`](agents/edr-connectors.md) | Standing EDR/security connector checklist (region + console deep-link) |
| [`frontend/findevilanalyzer/README.md`](../frontend/findevilanalyzer/README.md) | Next.js app structure and routes |
| [`scripts/verify.sh`](../scripts/verify.sh) | Pre-merge verification gate |

## Doc layers

```text
spec/          Contracts, OpenAPI, acceptance criteria (SDD)
docs/          Operator runbooks and troubleshooting (this folder)
instructions/  Legacy PRD + how-to guides; prefer spec/ for new features
```

When a feature ships, update the relevant **spec** for contracts and add or extend a **docs/** page if operators or on-call engineers need runbook steps.
