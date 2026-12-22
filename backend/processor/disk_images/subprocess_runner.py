"""Isolate disk-image extraction in a subprocess (#512).

A malformed image must not crash or hang the ingest worker. The child is
killed on timeout; optional ``RLIMIT_AS`` caps memory. Only a JSON result line
crosses back on stdout.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Optional

from processor.disk_images.constants import (
    DEFAULT_DISK_IMAGE_SUBPROCESS_RLIMIT_KB,
    DEFAULT_DISK_IMAGE_SUBPROCESS_TIMEOUT_SECONDS,
    ERROR_MESSAGES,
    ERROR_TIMEOUT,
    ERROR_WORKER,
)
from processor.disk_images.errors import DiskImageError


class DiskImageSubprocessError(DiskImageError):
    def __init__(self, code: str, message: Optional[str] = None, *, detail: Any = None):
        self.code = code
        self.detail = detail
        super().__init__(message or ERROR_MESSAGES.get(code, code))


def _timeout_seconds() -> int:
    try:
        from django.conf import settings

        return int(
            getattr(
                settings,
                "DISK_IMAGE_SUBPROCESS_TIMEOUT_SECONDS",
                DEFAULT_DISK_IMAGE_SUBPROCESS_TIMEOUT_SECONDS,
            )
        )
    except Exception:
        return DEFAULT_DISK_IMAGE_SUBPROCESS_TIMEOUT_SECONDS


def _rlimit_kb() -> int:
    try:
        from django.conf import settings

        return int(
            getattr(
                settings,
                "DISK_IMAGE_SUBPROCESS_RLIMIT_KB",
                DEFAULT_DISK_IMAGE_SUBPROCESS_RLIMIT_KB,
            )
        )
    except Exception:
        return DEFAULT_DISK_IMAGE_SUBPROCESS_RLIMIT_KB


_WORKER_SCRIPT = r"""
import json
import os
import sys

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")
import django
django.setup()

from processor.disk_images.ingest_core import extract_image_payload

payload = json.loads(sys.argv[1])
result = extract_image_payload(payload)
print(json.dumps(result, separators=(",", ":")))
"""


def run_extract_subprocess(
    payload: dict[str, Any],
    *,
    timeout_seconds: Optional[int] = None,
    memory_limit_kb: Optional[int] = None,
    heartbeat: Optional[Callable[[], None]] = None,
) -> dict[str, Any]:
    """Run :func:`extract_image_payload` in a child process; return its JSON."""
    timeout = int(timeout_seconds) if timeout_seconds is not None else _timeout_seconds()
    limit_kb = int(memory_limit_kb) if memory_limit_kb is not None else _rlimit_kb()
    cmd = [sys.executable, "-c", _WORKER_SCRIPT, json.dumps(payload)]
    preexec = None
    if limit_kb > 0:
        import resource

        limit = limit_kb * 1024

        def _set_limits() -> None:
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

        preexec = _set_limits

    if heartbeat:
        heartbeat()
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            preexec_fn=preexec,
            cwd=str(Path(__file__).resolve().parents[2]),
            env=os.environ.copy(),
        )
    except subprocess.TimeoutExpired as exc:
        raise DiskImageSubprocessError(ERROR_TIMEOUT) from exc

    if heartbeat:
        heartbeat()

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        # Child may still print a structured error on stdout before dying.
        parsed = _parse_last_json_line(completed.stdout or "")
        if isinstance(parsed, dict) and parsed.get("ok") is False:
            return parsed
        raise DiskImageSubprocessError(
            ERROR_WORKER,
            f"{ERROR_MESSAGES[ERROR_WORKER]}: exit={completed.returncode} {stderr[:200]}",
        )

    parsed = _parse_last_json_line(completed.stdout or "")
    if not isinstance(parsed, dict):
        raise DiskImageSubprocessError(
            ERROR_WORKER,
            f"{ERROR_MESSAGES[ERROR_WORKER]}: invalid worker output",
        )
    return parsed


def _parse_last_json_line(stdout: str) -> Any:
    lines = [line for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError:
        return None
