# Contributing to Find Evil Core

Thank you for your interest in **Find Evil Core**!

Find Evil Core is free software under the GNU Affero General Public License, version 3 or any later version. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md). Some third-party components keep their own licenses; see [NOTICE](NOTICE), [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

All contributors must follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## What Fits Core vs. Forensics

Before writing a large patch, check whether the change belongs in **Find Evil Core**:

- **In scope for Core:** forensic artifact parsers, Rust parser improvements, Sigma detections, AI investigation tooling, EDR and cloud-storage connectors, single-organization workflows (up to 3 active teammates), single-node Elasticsearch performance, docs, and bug fixes.
- **Out of scope for Core (reserved for hosted Find Evil Forensics):** multi-tenant / multi-organization support, raising or bypassing the 3-teammate cap, SSO/cross-org RBAC, compliance audit log exports, per-client quotas, and clustered/HA Elasticsearch.

Open a [GitHub Discussion](https://github.com/FindEvil/findevil-core/discussions) or feature request before starting large changes so maintainers can confirm scope early.

## No Client Evidence or Live Malware

Do **not** put client, engagement, or live-malware data into a pull request, commit, test fixture, issue, or doc:

- No real hostnames, usernames, SIDs, email addresses, case names, or triage payloads.
- No real disk images, memory dumps, EVTX/MFT files from investigations, or live malware samples.
- Use synthetic or clearly redacted placeholders such as `contoso` and `WS-01`.

## Contributor License Agreement (CLA)

Find Evil LLC also operates a hosted commercial service, **Find Evil Forensics** ([findevil.com](https://findevil.com)). A pull request licensed only under AGPL-3.0 does not by itself allow Find Evil LLC to offer that contribution in hosted Forensics under commercial terms. Before a pull request from an outside contributor can be merged, a signed CLA is required:

- **Full text:** [CLA.md](CLA.md)
- **Legal entity:** Find Evil LLC (Delaware)
- **Contact:** [support@findevil.com](mailto:support@findevil.com)

Summary (the [CLA.md](CLA.md) text controls):

- You wrote the contribution or are authorized to submit it.
- You keep your copyright (this is a license grant, not a copyright assignment).
- You license the contribution to Find Evil LLC for Find Evil Core (AGPL) and Find Evil Forensics (commercial terms).

Note: automated CLA checks are currently disabled while outside contribution workflows are finalized; maintainers accept outside pull requests selectively and record CLA acceptance manually.

Security reports are not contributions under this section—follow [SECURITY.md](SECURITY.md) instead.

## Local Checks & Pull Requests

1. Fork or branch from `main` and keep pull requests focused on one change.
2. Run **`make check`** (`scripts/check`) locally before pushing: Python `ruff` check/format, frontend ESLint/TypeScript check, and unit tests.
3. For user-facing UI changes, add or update Playwright specs under `frontend/findevilanalyzer/e2e/workflows/` (see [`docs/testing/e2e.md`](docs/testing/e2e.md)).
4. Fill out the pull request checklist completely. Find Evil maintainers review and merge pull requests manually.
