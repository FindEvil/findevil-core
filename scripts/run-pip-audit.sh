#!/usr/bin/env bash
# Run pip-audit with documented allowlist waivers from security/pip-audit-allowlist.txt

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ALLOWLIST="${ROOT}/security/pip-audit-allowlist.txt"
ARGS=()

if [[ -f "${ALLOWLIST}" ]]; then
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%%#*}"
    line="$(echo "${line}" | xargs)"
    [[ -z "${line}" ]] && continue
    ARGS+=(--ignore-vuln "${line}")
  done < "${ALLOWLIST}"
fi

exec python3 -m pip_audit -r "${ROOT}/requirements.txt" "${ARGS[@]}"
