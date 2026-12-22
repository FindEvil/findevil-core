---
title: Spec-Driven Development Pipeline — Process, Gates, and Agent Orchestration
version: 1.0
date_created: 2026-06-23
last_updated: 2026-06-23
owner: Platform / Engineering
tags: [process, architecture, infrastructure, security, design]
---

# Introduction

This specification defines the **Spec-Driven Development (SDD) pipeline** for the `file_processor` monorepo: where specifications live, how agents and humans author and consume them, which verification gates must pass before merge, and how automated pull-request handoff works. It consolidates intent scattered across scripts, Cursor rules/skills, and CI into a single executable contract.

## 1. Purpose & Scope

**Purpose:** Ensure every cross-layer or API-bearing change is preceded by a machine-readable contract, validated locally and in CI, and implemented only after security and quality gates pass.

**Scope:**

- Single `spec/` directory layout (process docs and feature contracts)
- Local gates (`scripts/verify.sh`), PR handoff (`scripts/submit_pr.sh`), and GitHub Actions (`.github/workflows/sdd-validation.yml`)
- Supply-chain cooldowns (npm `min-release-age`, pip `--uploaded-prior-to=P5D`)
- Cursor agent boundaries (rules, skills, orchestration via `docs/ai-agents.md`)

**Audience:** Founders, implementer agents, human developers, and CI operators.

**Assumptions:**

- Primary branch is `main`; PRs target `main`.
- Canonical Python dependencies live at repo-root `requirements.txt`.
- Frontend app root is `frontend/findevilanalyzer/`.

**Out of scope:** Implementation code in `backend/`, `frontend/`, and parsers (those follow contracts authored in `spec/`).

## 2. Definitions

| Term | Definition |
|------|------------|
| **SDD** | Spec-Driven Development — contract before code. |
| **Process spec** | Markdown in `spec/` describing workflows, architecture, or process (`spec-{purpose}-{slug}.md`). |
| **Feature contract** | OpenAPI 3.x (`spec-api-{slug}.openapi.yaml`) or JSON Schema (`spec-schema-{slug}.schema.json`) in `spec/` describing one feature's interfaces. |
| **Local gate** | `./scripts/verify.sh` — fail-fast sequential checks. |
| **PR handoff** | `./scripts/submit_pr.sh` — verify, branch, commit, push. |
| **Agent skill** | `.cursor/skills/ai-*/SKILL.md` — discoverable specialist charter. |
| **Agent rule** | `.cursor/rules/*.mdc` — path-scoped or always-on Cursor instructions. |
| **Waived audit** | CVE/GHSA listed in `security/*-allowlist.txt` with documented constraint. |

## 3. Requirements, Constraints & Guidelines

### Repository layout

- **REQ-001**: All specifications MUST live under [`/spec/`](/spec/). See [`spec/README.md`](/spec/README.md) for naming.
- **REQ-002**: Process and architecture specs MUST use `spec-{purpose}-{slug}.md` where `purpose` is one of: `schema`, `tool`, `data`, `infrastructure`, `process`, `architecture`, `design`.
- **REQ-003**: Feature API contracts MUST use `spec-api-{slug}.openapi.yaml` (OpenAPI 3.x) or `spec-schema-{slug}.schema.json` (JSON Schema).
- **REQ-004**: [`docs/ai-agents.md`](/docs/ai-agents.md) MUST document `spec/` as the single specifications workspace.

### Local verification gate

- **REQ-010**: [`scripts/verify.sh`](/scripts/verify.sh) MUST exist, be executable, and run with `set -euo pipefail`.
- **REQ-011**: `verify.sh` MUST sequentially run: frontend `tsc --noEmit`, `npm run lint`, `npm run test`, `npm run build`, backend `ruff check` + `ruff format --check`, high-severity npm audit (via `run-npm-audit.sh`), `pip-audit` (via `run-pip-audit.sh`), and `python manage.py test` in `backend/`.
- **REQ-012**: `verify.sh` MUST set `REDIS_HOST=127.0.0.1` (or equivalent) for Django tests.

### PR handoff

- **REQ-020**: [`scripts/submit_pr.sh`](/scripts/submit_pr.sh) MUST run `verify.sh` before any git push.
- **REQ-021**: Branch names MUST follow `agent/feat-{slug}-{YYYYMMDDHHMMSS}`.
- **REQ-022**: `submit_pr.sh` MUST refuse empty commits and non-git directories.

### Supply-chain protection

- **REQ-030**: [`frontend/findevilanalyzer/.npmrc`](/frontend/findevilanalyzer/.npmrc) MUST set `min-release-age=5` for `npm install` resolution.
- **REQ-031**: [`backend/install-requirements.sh`](/backend/install-requirements.sh) MUST install with `pip install --uploaded-prior-to=P5D`.
- **REQ-032**: [`backend/Dockerfile`](/backend/Dockerfile) production pip install MUST use the same `--uploaded-prior-to=P5D` flag.

### CI

- **REQ-040**: [`.github/workflows/sdd-validation.yml`](/.github/workflows/sdd-validation.yml) MUST run on `pull_request` and `push` to `main`.
- **REQ-041**: CI MUST provide Redis 7 service, Node 20, Python 3.12, ruff, pip-audit, Django tests, and `timeout-minutes: 15`.
- **GUD-041**: CI invokes `./scripts/verify.sh` as the single source of truth (setup installs `node_modules` and Python deps first).

### Agent orchestration

- **REQ-050**: Skill **`ai-spec-engineer`** MUST exist at `.cursor/skills/ai-spec-engineer/SKILL.md` and MUST forbid application code edits.
- **REQ-051**: Rule **`spec-engineer.mdc`** MUST target `spec/**/*` and pair with `ai-spec-engineer`.
- **REQ-052**: Rule **`secops.mdc`** MUST target `backend/**/*` and `frontend/**/*` and mandate `./scripts/verify.sh` before completion.
- **REQ-053**: Skills **`ai-qa`**, **`ai-security`**, and **`ai-orchestrator`** MUST reference `verify.sh` (and `submit_pr.sh` where appropriate).
- **REQ-054**: New APIs or cross-layer features WITHOUT a contract in `spec/` MUST trigger Spec engineer lens before implementation (`ai-orchestrator` / `ai-router-pm`).

### Security

- **SEC-001**: Audit waivers MUST be documented in `security/pip-audit-allowlist.txt` and `security/npm-audit-allowlist.txt` with rationale in comments or linked specs.
- **SEC-002**: `secops.mdc` / `ai-security` MUST trace untrusted inputs and flag IDOR before merge.

### Constraints

- **CON-001**: `spec-engineer` agents MUST NOT edit `backend/`, `frontend/`, parsers, migrations, or CI config during spec phase.
- **CON-002**: Cursor cannot auto-spawn separate agent sessions; orchestration is sequential lenses in one chat (per `docs/ai-agents.md`).
- **CON-003**: `min-release-age` applies to `npm install`, not `npm ci` (lockfile verbatim).

## 4. Interfaces & Data Contracts

### Directory contract

```text
spec/                          # All specs: process (.md), API (.openapi.yaml), schema (.schema.json)
spec/README.md                 # Naming conventions and workflow
scripts/verify.sh              # Local gate entrypoint
scripts/submit_pr.sh           # PR handoff entrypoint
scripts/run-npm-audit.sh       # npm audit + allowlist
scripts/run-pip-audit.sh       # pip-audit + allowlist
security/*-allowlist.txt       # Documented audit waivers
.cursor/skills/ai-*/           # Specialist skills
.cursor/rules/*.mdc            # Path-scoped rules
.github/workflows/sdd-validation.yml
```

### SDD workflow (human or agent)

```mermaid
flowchart LR
  A[route / interview] --> B[contract in spec/]
  B --> C[implement backend frontend async]
  C --> D[secops review]
  D --> E[verify.sh]
  E --> F[submit_pr.sh optional]
  F --> G[CI sdd-validation.yml]
  G --> H[merge main]
```

### Callable steps (Phase 3 compatible)

| Step ID | Agent | Input | Output |
|---------|-------|-------|--------|
| `route` | Router / PM | Goal | Ticket + agent order |
| `spec` | Spec engineer | Interview | `spec/spec-api-*.openapi.yaml` + AC-* |
| `implement-*` | Specialists | Spec | Code patches |
| `secure-review` | Security | Diff | Findings |
| `verify` | QA | AC | `verify.sh` pass |
| `submit-pr` | DevOps / human | Verified tree | Branch on origin + PR |

## 5. Acceptance Criteria

- **AC-001**: Given no staged changes, When a developer runs `./scripts/verify.sh` on a clean SDD-only tree, Then all gates pass or failures are limited to documented waivers only.
- **AC-002**: Given a new feature without a `spec/` contract, When orchestrator triages the request, Then Spec engineer lens runs before Backend/Frontend implementation.
- **AC-003**: Given `submit_pr.sh` is invoked with a failing verify step, When the script runs, Then no branch is pushed.
- **AC-004**: Given a PR to `main`, When GitHub Actions runs, Then `sdd-validation.yml` completes within 10 minutes or reports failure.
- **AC-005**: Given a file created under `spec/`, When opened in Cursor chat, Then `spec-engineer.mdc` applies and agent refuses application code edits.
- **AC-006**: Given `ai-spec-engineer` skill exists, When user runs `@ai-spec-engineer`, Then behavior matches `spec-engineer.mdc` charter.

## 6. Test Automation Strategy

- **Test Levels**: Local script (verify), CI workflow, Django unit tests (in verify), manual spec review.
- **Frameworks**: `tsc`, ESLint, ruff, pip-audit, npm audit (wrapped), Django `manage.py test`, GitHub Actions.
- **CI/CD Integration**: `.github/workflows/sdd-validation.yml` on PR/push to `main`.
- **Coverage Requirements**: No new global coverage threshold in v1.0; verify MUST run existing Django suite.
- **Performance Testing**: Out of scope for pipeline v1.0.

**GUD-060**: Future: OpenAPI lint (e.g. Spectral) in verify for `spec/spec-api-*.openapi.yaml`.

## 7. Rationale & Context

The monorepo mixes forensic parsers, Django APIs, Next.js UI, Celery, and Elasticsearch. SDD reduces rework by fixing API shapes before implementation. A single `spec/` directory holds process docs and feature contracts so agents and humans have one place to look. Scripts provide deterministic gates agents cannot skip rhetorically.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: GitHub — PR, Actions, origin push target.

### Third-Party Services

- **SVC-001**: npm registry — frontend deps; subject to `min-release-age`.
- **SVC-002**: PyPI — backend deps; subject to `--uploaded-prior-to=P5D`.

### Infrastructure Dependencies

- **INF-001**: Redis 7 — CI service for Django/Channels settings.
- **INF-002**: Node.js 20 — frontend typecheck in CI.
- **INF-003**: Python 3.12 — backend lint, audit, tests in CI.

### Technology Platform Dependencies

- **PLT-001**: Cursor IDE — rules (`.mdc`) and skills (`SKILL.md`) for agent boundaries.
- **PLT-002**: Django 5.x + DRF — backend test suite in verify.

### Compliance Dependencies

- **COM-001**: Supply-chain cooldown policy — 5-day npm/pip age gates unless waived with approval.

## 9. Examples & Edge Cases

**Example — feature with API:**

1. Author `spec/spec-api-acquisition-jobs.openapi.yaml` via `@ai-spec-engineer`.
2. Implement with orchestrator → `ai-backend-django`, `ai-frontend-next`.
3. `./scripts/verify.sh` → `./scripts/submit_pr.sh acquisition-jobs "Add acquisition jobs API"`.

**Edge case — spec-only docs change:** `verify.sh` still runs full suite; docs-only PRs pay full gate cost (acceptable for v1.0).

**Edge case — audit waiver:** urllib3 pinned for Elasticsearch 7.x; waiver in `security/pip-audit-allowlist.txt` until ES client upgrade.

## 10. Validation Criteria

Pipeline v1.0 is compliant when:

1. All **REQ-*** items in §3 are satisfied in the repository.
2. **AC-001** through **AC-006** pass on `main` (or documented waiver with owner approval).
3. `docs/ai-agents.md` skill index matches on-disk skills (no dangling references).

## 11. Related Specifications / Further Reading

- [docs/ai-agents.md](/docs/ai-agents.md) — agent org chart and routing
- [spec/README.md](/spec/README.md) — naming conventions and workspace guide
- [.agents/skills/create-specification/SKILL.md](/.agents/skills/create-specification/SKILL.md) — process spec authoring skill
- [.cursor/rules/spec-engineer.mdc](/.cursor/rules/spec-engineer.mdc) — Principal Architect rule
- [.cursor/rules/secops.mdc](/.cursor/rules/secops.mdc) — AppSec rule

---

## Appendix A — Current repository review (2026-06-23)

**Staged changes:** None at review time.

**SDD artifacts present (untracked or modified, not necessarily committed):**

| Artifact | Status vs REQ | Notes |
|----------|---------------|-------|
| `scripts/verify.sh` | Meets REQ-010–012 | Present, untracked |
| `scripts/submit_pr.sh` | Meets REQ-020–022 | Present, untracked |
| `scripts/run-*-audit.sh` | Meets REQ-011 | Present, untracked |
| `security/*-allowlist.txt` | Meets SEC-001 | Present, untracked |
| `.github/workflows/sdd-validation.yml` | Meets REQ-040–041 | Present, untracked; partial parity with verify (no ESLint step) |
| `spec-engineer.mdc`, `secops.mdc` | Meets REQ-051–052 | Present, untracked |
| `spec/README.md` | Meets REQ-001–004 | Present |
| `ai-spec-engineer/SKILL.md` | Meets REQ-050 | Present |
| `docs/ai-agents.md` updates | Partial REQ-053–054 | Modified, not committed |
| `/spec/` (this file) | Meets REQ-001 | Created by this review |
| Acquisition feature files | **Out of scope** | Mixed in working tree; exclude from SDD-only commits |

**Recommended execution order (from this spec):**

1. Add missing `.cursor/skills/ai-spec-engineer/SKILL.md`.
2. Commit SDD-only paths (exclude acquisition feature + `.DS_Store` + bulk ruff-only if unrelated).
3. Align CI with `verify.sh` or document intentional deltas in §6 GUD-041.
4. Use `spec/spec-api-*.openapi.yaml` per feature before implementation.
