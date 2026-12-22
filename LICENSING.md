# Licensing

This repository contains two product editions that share one codebase:

| Edition | Public name | License |
| --- | --- | --- |
| Open source | **Find Evil Core** | [GNU Affero General Public License v3.0](LICENSE) (or any later version, unless a future commit narrows that) |
| Enterprise / hosted | **Find Evil Forensics** | Proprietary commercial terms — see [LICENSE-ENTERPRISE](LICENSE-ENTERPRISE) |

## What is Core (AGPL-3.0)

Unless a path is listed as enterprise-only below, Find Evil LLC licenses the software in this repository as **Find Evil Core** under the AGPL-3.0 (see [LICENSE](LICENSE)).

That includes the Django/Celery backend, Next.js frontend, parsers, agent harness, AI pipeline pieces that ship in Core, Docker Compose stack definitions for Core, and related documentation.

Third-party components keep their own licenses. See [NOTICE](NOTICE), the generated inventory in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), and the narrative notes in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Flagged copyleft and container licenses are called out in [docs/licensing/dependency-review.md](docs/licensing/dependency-review.md).

## What is Forensics (commercial)

Enterprise-only modules for **Find Evil Forensics** are proprietary. When those trees exist, they live under:

- `backend/enterprise/`
- `frontend/findevilanalyzer/enterprise/`
- `deploy/enterprise/`

and any file this repository explicitly marks as Forensics-only. They are **not** AGPL. See [LICENSE-ENTERPRISE](LICENSE-ENTERPRISE).

Find Evil Forensics is **hosted only** (no self-hosted Forensics installs under this plan).

## Boundary rules (from the approved #692 plan)

1. Keep Forensics features in separate enterprise plugin modules; do not fold proprietary hosted logic into AGPL Core files.
2. The MemProcFS memory worker image must remain Core-only (no enterprise code in that image); talk over Redis/Celery.
3. The Speakeasy sandbox stays a separate HTTP sidecar (never in-process with AGPL/GPL Core code) because transitive `unicorn` is GPL-2.0-only.
4. Standalone clean-room Rust parsers (`fe-evtx`, `fe-mft`, future `fe-registry`) may later be dual-licensed or relicensed Apache-2.0 after a separate clearance; Core v1 treats the platform as AGPL-3.0.

## Contributor License Agreement

Outside contributions require the CLA in [CLA.md](CLA.md) (also published at <https://findevil.com/cla>). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Follow-ups (not in this change)

- Per-file license headers across the codebase are **not** added yet; track as a follow-up before public Core launch.
- Publishing `findevil.com/cla`, enabling the CLA bot on the future public repo, Speakeasy sidecar MIT wrapper labeling, ShellItems README cleanup, and `fe-compare` license alignment remain tracked with #692 / #693 / #285 as applicable.
- Elasticsearch 8.15.2 ELv2/SSPL decision remains #285 (no dependency change in this PR).
