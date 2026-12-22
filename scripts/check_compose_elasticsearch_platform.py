#!/usr/bin/env python3
"""CI guard: prod Elasticsearch must not default to amd64 on arm64 hosts (#662 AC-6)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
AWS_PROD = ROOT / "docker-compose.aws-prod.yml"
ES_NODE = ROOT / "docker-compose.es-node.yml"

_FORBIDDEN = re.compile(r"platform:\s*linux/\$\{TARGETARCH:-amd64\}")


def main() -> int:
    errors: list[str] = []
    if not COMPOSE.is_file():
        errors.append("missing docker-compose.yml")
    else:
        text = COMPOSE.read_text(encoding="utf-8")
        if _FORBIDDEN.search(text):
            errors.append(
                "elasticsearch must not use platform: linux/${TARGETARCH:-amd64} "
                "(silently forces amd64 on arm64 hosts)"
            )
        if "elasticsearch:" in text and "platform:" in text:
            es_block = text.split("elasticsearch:", 1)[1].split("\n  ", 1)[0]
            if "linux/amd64" in es_block and "${" not in es_block:
                errors.append("elasticsearch must not hard-code platform: linux/amd64")

    for prod_path in (AWS_PROD, ES_NODE):
        if prod_path.is_file():
            prod_text = prod_path.read_text(encoding="utf-8")
            if "elasticsearch:" in prod_text and "platform: linux/arm64" not in prod_text:
                errors.append(f"{prod_path.name} must set platform: linux/arm64 on Elasticsearch services")
        elif prod_path == AWS_PROD:
            errors.append("missing docker-compose.aws-prod.yml")

    if errors:
        for err in errors:
            print(f"compose-elasticsearch-platform: {err}", file=sys.stderr)
        return 1
    print("compose-elasticsearch-platform: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())