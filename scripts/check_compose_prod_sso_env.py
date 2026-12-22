#!/usr/bin/env python3
"""Ensure prod compose passes Enterprise SSO env into backend services (#659)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"

_REQUIRED_IN_PROD_ANCHOR = (
    "AUTH_SSO_ENABLED",
    "AUTH_GOOGLE_ENABLED",
    "AUTH_GOOGLE_OIDC_CLIENT_ID",
    "AUTH_GOOGLE_OIDC_CLIENT_SECRET",
    "AUTH_SSO_PUBLIC_BACKEND_URL",
    "AUTH_SSO_FRONTEND_CALLBACK_URL",
    "AUTH_GOOGLE_OIDC_REDIRECT_URI",
)

_OFF_DEFAULTS = (
    "AUTH_SSO_ENABLED: ${AUTH_SSO_ENABLED:-false}",
    "AUTH_GOOGLE_ENABLED: ${AUTH_GOOGLE_ENABLED:-false}",
)


def _anchor_block(text: str, anchor_name: str) -> str:
    pattern = rf"^x-backend-env-prod: &{anchor_name}\n(.*?)(?=^[a-zA-Z#]|\Z)"
    match = re.search(pattern, text, re.MULTILINE | re.DOTALL)
    if not match:
        return ""
    return match.group(1)


def main() -> int:
    if not COMPOSE.is_file():
        print("compose-prod-sso: missing docker-compose.yml", file=sys.stderr)
        return 1
    text = COMPOSE.read_text(encoding="utf-8")
    block = _anchor_block(text, "backend_env_prod")
    if not block:
        print("compose-prod-sso: x-backend-env-prod anchor not found", file=sys.stderr)
        return 1
    errors: list[str] = []
    for key in _REQUIRED_IN_PROD_ANCHOR:
        if key not in block:
            errors.append(f"x-backend-env-prod missing {key}")
    for line in _OFF_DEFAULTS:
        if line not in block:
            errors.append(f"x-backend-env-prod missing default-off line: {line}")
    if errors:
        for err in errors:
            print(f"compose-prod-sso: {err}", file=sys.stderr)
        return 1
    print("compose-prod-sso: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())