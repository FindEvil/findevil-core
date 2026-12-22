#!/usr/bin/env python3
"""stdin: JSON object (_source without search_blob). stdout: search_blob string."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

_backend_root = os.environ.get("FE_EVTX_BACKEND_ROOT", "").strip()
if _backend_root:
    sys.path.insert(0, _backend_root)
else:
    _repo = Path(__file__).resolve().parents[4]
    if (_repo / "backend").is_dir():
        sys.path.insert(0, str(_repo / "backend"))
    else:
        sys.path.insert(0, "/app")

from processor.parsers.search_blob import build_search_blob  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        max_bytes = 8192
    else:
        max_bytes = int(sys.argv[1])
    payload = sys.stdin.read()
    if not payload.strip():
        return 0
    doc = json.loads(payload)
    text = build_search_blob(doc)
    raw = text.encode("utf-8")
    if len(raw) > max_bytes:
        text = raw[:max_bytes].decode("utf-8", errors="ignore")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())