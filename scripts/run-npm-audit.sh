#!/usr/bin/env bash
# Run npm audit at high severity, honoring security/npm-audit-allowlist.txt waivers.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FRONTEND="${ROOT}/frontend/findevilanalyzer"
ALLOWLIST="${ROOT}/security/npm-audit-allowlist.txt"

cd "${FRONTEND}"

AUDIT_JSON="$(mktemp)"
trap 'rm -f "${AUDIT_JSON}"' EXIT

npm audit --audit-level=high --json > "${AUDIT_JSON}" || true

python3 - "${AUDIT_JSON}" "${ALLOWLIST}" <<'PY'
import json
import sys
from pathlib import Path

audit_path, allowlist_path = sys.argv[1], sys.argv[2]
allowed = set()
if Path(allowlist_path).is_file():
    for line in Path(allowlist_path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            allowed.add(line)

data = json.loads(Path(audit_path).read_text() or "{}")
vulns = data.get("vulnerabilities") or {}

blocking = []
for name, entry in vulns.items():
    severity = (entry.get("severity") or "").lower()
    if severity not in {"high", "critical"}:
        continue
    via = entry.get("via") or []
    gh_ids = set()
    for item in via:
        if isinstance(item, str) and item.startswith("GHSA-"):
            gh_ids.add(item)
        elif isinstance(item, dict):
            url = item.get("url") or ""
            if "GHSA-" in url:
                gh_ids.add(url.rstrip("/").split("/")[-1])
    if gh_ids and gh_ids.issubset(allowed):
        continue
    if not gh_ids:
        blocking.append(f"{name} ({severity})")
        continue
    unwaived = sorted(gh_ids - allowed)
    if unwaived:
        blocking.append(f"{name}: {', '.join(unwaived)}")

if blocking:
    print("npm audit found unwaived high/critical issues:", file=sys.stderr)
    for item in blocking:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

print("npm audit high/critical check passed (waivers applied).")
PY
