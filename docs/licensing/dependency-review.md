# Dependency license review (Find Evil Core)

Snapshot for issue #692 (parent #678). **No dependency versions were changed in this pass.** Inventory source: [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) generated 2026-12-15 from `requirements.txt` and frontend production `node_modules`, plus compose/sidecar pins.

Recommendations below match the approved #692 plan and the open Elasticsearch track in #285.

## Critical / action flags

| Dependency | Where | License | Recommendation |
| --- | --- | --- | --- |
| **unicorn** (via `speakeasy-emulator`) | `backend/services/sandbox_speakeasy/` image | **GPL-2.0-only** | Keep as an **isolated HTTP sidecar** forever (never import into the Django/Celery process). GPL-2.0-only is incompatible with GPL-3.0/AGPL-3.0 in the same process. Follow-up: license the sidecar wrapper (`app.py`) as **MIT** and keep `speakeasy-emulator` / `unicorn` / `pefile` listed in notices. Do not change the dependency pin in this PR. |
| **Elasticsearch 8.15.2** | `docker-compose.yml` | **ELv2 / SSPL v1** (8.15.2 predates Elastic’s AGPL option) | Separate container over HTTP, so it does not force Core’s code license—but ELv2 restricts offering Elasticsearch itself as a managed service. Track the upgrade / OpenSearch / counsel confirmation in **#285**. Do not change the image pin here. |
| **yarp 1.0.33** | `requirements.txt` (in-process) | **GPL-3.0** | Compatible with AGPL-3.0 via GPL §13. Keep for Core. Blocks any future Apache-2.0 relicensing of the combined backend until replaced (e.g. clean-room `fe-registry`). |
| **dfir-ntfs 1.1.20** | `requirements.txt` (in-process) | **GPL-3.0** | Same as yarp: fine with AGPL Core; isolate or replace only if self-hosted closed Forensics were ever sold (Forensics is hosted-only under current Gate 1). |
| **MemProcFS + LeechCore** | `backend/memory/` worker image | **AGPL-3.0** + **GPL-3.0** | Keep the memory worker as a **Core-only** image with no enterprise code. Confirm unused Elastic Yara rows in `info.db` remain disabled/safe (see `docs/memory/license-inventory.md`). Memory analysis ships in Core v1.1 per Gate 1. |
| **Redis `7-alpine`** | `docker-compose.yml` | BSD-3-Clause through 7.2; **RSALv2/SSPLv1** from 7.4+ | Separate container. Prefer pinning a digest known to be &lt;7.4, or plan a move to **Valkey** (BSD-3-Clause), if strict OSI-only containers are required. No change in this PR. |

## Other copyleft / notable licenses (compatible with AGPL Core if handled correctly)

| Dependency | License | Recommendation |
| --- | --- | --- |
| `libscca-python`, `libesedb-python`, `libewf-python`, `libvhdi-python`, `libvmdk-python` | LGPL-3.0-or-later (or LGPL-3.0 family) | Keep; retain version pins so recipients can obtain matching upstream source. |
| `psycopg` / `psycopg-binary` | LGPL-3.0 | Keep; dynamic/binary distribution as today. |
| `py7zr`, `pybcj`, `pyppmd`, `inflate64`, `multivolumefile` | LGPL-2.1-or-later | Keep. |
| `pysigma` | LGPL-2.1-only | Keep; do not relicensed as AGPL. |
| `pysigma-backend-elasticsearch` | LGPL-3.0 | Keep. |
| `@img/sharp-libvips-*` (frontend transitive) | LGPL-3.0-or-later | Keep; sharp/libvips native dependency. |
| Hayabusa rules (operator-cloned) | Detection Rule License 1.1 | **Never commit** rules into git; preserve author attribution on matches in product UI. |
| ShellItems format notes | GFDL-1.3-or-later | Keep as a separate document; fix README license misstatements before public launch (#692 follow-up). |
| Volatility 3 | Volatility Software License | **Keep out of scope** unless separately cleared. |

## Frontend production tree

Aside from LGPL libvips binaries and one ambiguous `Apache*` classifier on a Sentry helper package name collision in the license-checker output, production npm licenses are MIT / ISC / Apache-2.0 / BSD / BlueOak / CC-BY / 0BSD / Python-2.0. No GPL/SSPL/ELv2 packages appeared in the production npm inventory.

## Regenerating the inventory

```bash
# Python (example)
python3 -m venv /tmp/fe-licenses-venv
/tmp/fe-licenses-venv/bin/pip install -r requirements.txt pip-licenses
/tmp/fe-licenses-venv/bin/pip-licenses --format=markdown --with-urls --output-file=/tmp/py-licenses.md

# Frontend production
cd frontend/findevilanalyzer && npm ci
npx license-checker --production --summary
```

Then refresh [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) and this review if pins change.
