"""Privacy scrubbing for optional Sentry / GlitchTip error reports.

Keeps forensic evidence, auth material, search queries, and AI prompts out of
crash reports. Used by ``before_send`` when a DSN is configured.
"""

from __future__ import annotations

import re
from typing import Any

from processor.fe_env import legacy_codename

# Keys whose values must never leave the process (case-insensitive match).
_SENSITIVE_KEY_RE = re.compile(
    r"("
    r"password|passwd|secret|token|authorization|cookie|set-cookie|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|credential|"
    r"jwt|session|csrf|"
    r"query(_string)?|search(_blob)?|es(_)?query|elasticsearch|"
    r"prompt|completion|llm|openai|anthropic|chat(_)?message|"
    r"evidence|triage|artifact|file(_)?path|filepath|media(_)?path|"
    r"body|payload|request_body|raw_body"
    r")",
    re.IGNORECASE,
)

# Absolute / Windows paths that often point at evidence or media.
_EVIDENCE_PATH_RE = re.compile(
    rf"("
    rf"/media/|"
    rf"/tmp/(?:fe|{re.escape(legacy_codename())})|"
    rf"INGEST_SCRATCH|"
    rf"[A-Za-z]:\\\\Users\\\\|"
    rf"\\\\Users\\\\|"
    rf"/Users/[^/\s]+/"
    rf")",
    re.IGNORECASE,
)

_REDACTED = "[Filtered]"


def _is_sensitive_key(key: object) -> bool:
    if not isinstance(key, str):
        return False
    return bool(_SENSITIVE_KEY_RE.search(key))


def scrub_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively scrub nested structures; replace sensitive leaves."""
    if depth > 12:
        return _REDACTED
    if isinstance(value, dict):
        return scrub_mapping(value, depth=depth)
    if isinstance(value, list):
        return [scrub_value(item, depth=depth + 1) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_value(item, depth=depth + 1) for item in value)
    if isinstance(value, str):
        if _EVIDENCE_PATH_RE.search(value):
            return _REDACTED
        if len(value) > 2000:
            return value[:200] + "…[truncated]"
        return value
    return value


def scrub_mapping(data: dict[str, Any], *, depth: int = 0) -> dict[str, Any]:
    """Return a copy of ``data`` with sensitive keys/values redacted."""
    out: dict[str, Any] = {}
    for key, value in data.items():
        if _is_sensitive_key(key):
            out[key] = _REDACTED
            continue
        out[key] = scrub_value(value, depth=depth + 1)
    return out


def _scrub_request(request: dict[str, Any] | None) -> dict[str, Any] | None:
    if not request:
        return request
    scrubbed = scrub_mapping(request)
    for drop_key in ("data", "cookies", "headers", "query_string", "env"):
        if drop_key in scrubbed:
            scrubbed[drop_key] = _REDACTED
    # Keep method + URL path shape, but strip query string from URL if present.
    url = scrubbed.get("url")
    if isinstance(url, str) and "?" in url:
        scrubbed["url"] = url.split("?", 1)[0] + "?[Filtered]"
    return scrubbed


def _scrub_exception_values(event: dict[str, Any]) -> None:
    exception = event.get("exception")
    if not isinstance(exception, dict):
        return
    values = exception.get("values")
    if not isinstance(values, list):
        return
    for exc in values:
        if not isinstance(exc, dict):
            continue
        # Exception type/value are useful for debugging; strip path-like values.
        value = exc.get("value")
        if isinstance(value, str) and _EVIDENCE_PATH_RE.search(value):
            exc["value"] = _REDACTED
        stacktrace = exc.get("stacktrace")
        if not isinstance(stacktrace, dict):
            continue
        frames = stacktrace.get("frames")
        if not isinstance(frames, list):
            continue
        for frame in frames:
            if not isinstance(frame, dict):
                continue
            # Locals / vars can hold evidence blobs or ES responses.
            for var_key in ("vars", "local_vars"):
                if var_key in frame:
                    frame[var_key] = _REDACTED
            abs_path = frame.get("abs_path")
            if isinstance(abs_path, str) and _EVIDENCE_PATH_RE.search(abs_path):
                frame["abs_path"] = _REDACTED


def before_send(event: dict[str, Any], hint: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Sentry ``before_send`` hook: strip forensic and auth material."""
    del hint  # unused; keep signature compatible with sentry-sdk
    if "request" in event:
        event["request"] = _scrub_request(event.get("request"))
    if "user" in event:
        # Never send account identifiers from Django auth.
        event["user"] = {"id": "[Filtered]"}
    if "extra" in event and isinstance(event["extra"], dict):
        event["extra"] = scrub_mapping(event["extra"])
    if "contexts" in event and isinstance(event["contexts"], dict):
        event["contexts"] = scrub_mapping(event["contexts"])
    if "tags" in event and isinstance(event["tags"], dict):
        event["tags"] = scrub_mapping(event["tags"])
    breadcrumbs = event.get("breadcrumbs")
    if isinstance(breadcrumbs, dict) and isinstance(breadcrumbs.get("values"), list):
        event["breadcrumbs"] = {
            "values": [
                scrub_mapping(b) if isinstance(b, dict) else b for b in breadcrumbs["values"]
            ]
        }
    elif isinstance(breadcrumbs, list):
        event["breadcrumbs"] = [scrub_mapping(b) if isinstance(b, dict) else b for b in breadcrumbs]
    _scrub_exception_values(event)
    return event
