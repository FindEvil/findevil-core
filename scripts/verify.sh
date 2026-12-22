#!/usr/bin/env bash
# Local SDD verification gate — fail-fast quality, security, and test checks.
#
# Prerequisites: npm ci in frontend/findevilanalyzer (node_modules required).
# Backend deps: use backend/install-requirements.sh (pip --uploaded-prior-to=P5D).
# Frontend cooldown: min-release-age=5 in frontend/findevilanalyzer/.npmrc (npm install only).
#
# Usage:
#   ./scripts/verify.sh

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FRONTEND="${ROOT}/frontend/findevilanalyzer"
BACKEND="${ROOT}/backend"

log() {
  printf '\n==> %s\n' "$1"
}

require_frontend_deps() {
  if [[ ! -d "${FRONTEND}/node_modules" ]]; then
    echo "error: ${FRONTEND}/node_modules not found. Run: cd frontend/findevilanalyzer && npm ci" >&2
    exit 1
  fi
}

require_ruff() {
  if ! python3 -m ruff --version >/dev/null 2>&1; then
    log "Installing ruff (dev tool)"
    python3 -m pip install -q ruff
  fi
}

log "Frontend: TypeScript typecheck"
require_frontend_deps
(
  cd "${FRONTEND}"
  npx tsc --noEmit
)

log "Frontend: ESLint"
(
  cd "${FRONTEND}"
  npm run lint
)

log "Frontend: unit tests"
(
  cd "${FRONTEND}"
  npm run test
)

log "Frontend: production build"
(
  cd "${FRONTEND}"
  npm run build
)

log "Backend: ruff check"
require_ruff
(
  cd "${BACKEND}"
  python3 -m ruff check .
)

log "Backend: ruff format --check"
(
  cd "${BACKEND}"
  python3 -m ruff format --check .
)

log "Backend: Django migration leaf graph (no parallel endpoints)"
python3 "${ROOT}/scripts/check_django_migration_leaves.py"
(
  cd "${ROOT}/scripts"
  python3 -m unittest test_check_django_migration_leaves.py
)

if [[ -f "${ROOT}/scripts/test_deploy_pilot.py" ]]; then
  log "Pilot deploy: Release command"
  python3 -m unittest "${ROOT}/scripts/test_deploy_pilot.py"
fi

log "Public install script"
python3 -m unittest "${ROOT}/scripts/test_install.py"

log "Parser testbed host wrapper (compose cpus override, no run --cpus)"
python3 -m unittest "${ROOT}/scripts/test_testbed_host.py"

if [[ -f "${ROOT}/scripts/test_product_fact_declaration.py" ]]; then
  log "Product-fact declaration parser and payload builder"
  (
    cd "${ROOT}/scripts"
    python3 -m unittest test_product_fact_declaration.py
  )
fi

log "OCSF field catalog: schema + drift gate"
python3 "${ROOT}/scripts/check_ocsf_catalog_drift.py"

log "Frontend: npm audit (high severity)"
"${ROOT}/scripts/run-npm-audit.sh"

log "Backend: pip-audit"
python3 -m pip install -q pip-audit
"${ROOT}/scripts/run-pip-audit.sh"

log "Backend: Django unit tests"
export REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
export DJANGO_USE_SQLITE_TESTS=1
(
  cd "${BACKEND}"
  python manage.py test
)

log "AWS prod runbook reference check"
python3 "${ROOT}/scripts/check_aws_prod_runbook.py"
python3 -m unittest "${ROOT}/scripts/test_check_aws_prod_runbook.py"

log "All verification gates passed."
