#!/usr/bin/env bash
# Install backend dependencies with a 5-day PyPI upload cooldown (supply-chain gate).
#
# Usage:
#   ./backend/install-requirements.sh [extra pip install args...]

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

exec python3 -m pip install --uploaded-prior-to=P5D -r "${ROOT}/requirements.txt" "$@"
