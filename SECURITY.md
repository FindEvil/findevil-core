# Security Policy

This policy covers the **Find Evil Core** source code, the Docker Compose stack built from it, and the hosted service Find Evil offers at [findevil.com](https://findevil.com).

The contact for vulnerability reports is **support@findevil.com**.

**Report suspected vulnerabilities privately.** Do not open a public GitHub issue, pull request, or discussion for a security report.

## Supported Versions

| Version | Supported |
| --- | --- |
| `v0.1.x` / `main` | Yes |

## How to Report

Use GitHub Private Vulnerability Reporting (Security tab -> Report a vulnerability) or email [support@findevil.com](mailto:support@findevil.com) with:

- What the issue is and the impact you believe it has
- The affected file path, service, or dependency, and the version or commit if known
- Minimal reproduction steps using synthetic data only

**Never include client evidence, live malware, or production secrets in a security report.** Use placeholders such as `contoso` and `WS-01`.

Find Evil acknowledges reports by email and coordinates a fix before any public discussion. Please give us a chance to respond and patch before disclosing the issue elsewhere.

## Dependency Exceptions

`scripts/verify.sh` fails closed on unwaived `pip-audit` findings and on high or critical npm findings. When a dependency cannot be upgraded yet, record the exception in the existing allowlist:

| File | What it waives | Consumed by |
| --- | --- | --- |
| `security/pip-audit-allowlist.txt` | Python advisory ids for `requirements.txt` | `scripts/run-pip-audit.sh` (`pip-audit --ignore-vuln`) |
| `security/npm-audit-allowlist.txt` | GHSA ids for `frontend/findevilanalyzer` | `scripts/run-npm-audit.sh` |

Both scripts ignore blank lines and anything after `#` on a line. The advisory id stays alone on its own line so the gate can parse it. The comment block directly above that id must record:

- **owner** — who is accountable for the exception
- **reason** — why the pin cannot move yet
- **expiry** — the date (`YYYY-MM-DD`) by which the exception is removed or renewed

```
# owner: Find Evil
# reason: The fixed release conflicts with a pinned transitive dependency.
# expiry: 2027-03-31
GHSA-xxxx-xxxx-xxxx
```

A pull request that adds an id without an owner, reason, and expiry should not be merged. Delete the id when the upgrade lands.
