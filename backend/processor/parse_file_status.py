"""Per-file parse outcome helpers: status, error class, quarantine."""

from __future__ import annotations

from typing import Any, Optional

# Lifecycle statuses (in flight)
STATUS_PENDING = "PENDING"
STATUS_PARSING = "PARSING"

# Terminal outcomes (plain-language mapping for API consumers)
STATUS_COMPLETED = "COMPLETED"  # parsed
STATUS_PARTIAL = "PARTIAL"
STATUS_FAILED = "FAILED"
STATUS_UNSUPPORTED = "UNSUPPORTED"

TERMINAL_PARSE_STATUSES = frozenset(
    {STATUS_COMPLETED, STATUS_PARTIAL, STATUS_FAILED, STATUS_UNSUPPORTED}
)
INCOMPLETE_PARSE_STATUSES = frozenset({STATUS_PENDING, STATUS_PARSING})

# Stable error classes for API / UI filtering
ERROR_TRANSIENT = "transient"
ERROR_PARSE = "parse"
ERROR_UNSUPPORTED = "unsupported"
ERROR_TIMEOUT = "timeout"
ERROR_IO = "io"
ERROR_UNKNOWN = "unknown"

OUTCOME_LABELS = {
    STATUS_COMPLETED: "parsed",
    STATUS_PARTIAL: "partial",
    STATUS_FAILED: "failed",
    STATUS_UNSUPPORTED: "unsupported",
    STATUS_PENDING: "pending",
    STATUS_PARSING: "parsing",
}


def outcome_label(status: str) -> str:
    """Map storage status to the plain-language outcome name."""
    return OUTCOME_LABELS.get(status, status.lower())


def classify_exception(exc: BaseException) -> str:
    """Classify an exception as transient vs deterministic parse/IO failure."""
    name = type(exc).__name__
    module = type(exc).__module__ or ""
    text = f"{name} {exc}".lower()

    if isinstance(exc, (TimeoutError,)):
        return ERROR_TIMEOUT
    if "timeout" in text or "timed out" in text:
        return ERROR_TIMEOUT

    transient_names = {
        "ConnectionError",
        "ConnectionTimeout",
        "OperationalError",
        "InterfaceError",
        "BusyLoadingError",
        "LockError",
        "RedisConnectionError",
        "ConnectionResetError",
        "BrokenPipeError",
    }
    if name in transient_names or "operationalerror" in text:
        return ERROR_TRANSIENT
    if "elasticsearch" in module and ("connection" in text or "timeout" in text):
        return ERROR_TRANSIENT

    if isinstance(exc, OSError) and not isinstance(exc, FileNotFoundError):
        # OSError is in TRANSIENT_PARSER_EXCEPTIONS for locks/network mounts;
        # still tag as io for quarantine clarity when exhausted.
        return ERROR_IO

    if isinstance(exc, (ValueError, TypeError, KeyError, UnicodeDecodeError)):
        return ERROR_PARSE
    if "parse" in text or "corrupt" in text or "invalid" in text or "truncated" in text:
        return ERROR_PARSE

    return ERROR_UNKNOWN


def is_transient_error_class(error_class: str) -> bool:
    return error_class in {ERROR_TRANSIENT, ERROR_TIMEOUT, ERROR_IO}


def resolve_success_status(*, records_processed: int, failed_records: int) -> str:
    """COMPLETED when clean; PARTIAL when some records failed but work finished."""
    if failed_records > 0 and records_processed > 0:
        return STATUS_PARTIAL
    if failed_records > 0 and records_processed == 0:
        return STATUS_FAILED
    return STATUS_COMPLETED


def quarantine_fields(
    *,
    status: str,
    error_class: str,
    reason: str,
) -> dict[str, Any]:
    """Fields to mark a file as set aside with a reason (never silently dropped)."""
    return {
        "status": status,
        "error_class": error_class,
        "error_message": reason,
        "quarantined": True,
        "quarantine_reason": reason,
    }


def serialize_processed_file(pf) -> dict[str, Any]:
    """API payload for one evidence file parse row."""
    routing = (
        pf.routing_decision if isinstance(getattr(pf, "routing_decision", None), dict) else None
    )
    from processor.memory.constants import MEMORY_PARSER_NAME
    from processor.memory.queue import memory_queue_position

    payload = {
        "id": pf.id,
        "system_id": pf.system_id,
        "file_name": pf.file_name,
        "file_path": pf.file_path,
        "file_type": pf.file_type,
        "parser_name": pf.parser_name,
        "status": pf.status,
        "outcome": outcome_label(pf.status),
        "records_processed": pf.records_processed,
        "failed_records": pf.failed_records,
        "error_message": pf.error_message,
        "error_class": getattr(pf, "error_class", "") or "",
        "quarantined": bool(getattr(pf, "quarantined", False)),
        "quarantine_reason": getattr(pf, "quarantine_reason", "") or "",
        "routing_method": getattr(pf, "routing_method", "") or "",
        "routing_confidence": getattr(pf, "routing_confidence", None),
        "detected_type": getattr(pf, "detected_type", "") or "",
        "routing_decision": routing,
        "started_at": pf.started_at.isoformat() if pf.started_at else None,
        "completed_at": pf.completed_at.isoformat() if pf.completed_at else None,
        "size_bytes": pf.size_bytes,
        "duration_ms": pf.duration_ms,
        "parse_attempts": getattr(pf, "parse_attempts", 0),
    }
    if getattr(pf, "parser_name", "") == MEMORY_PARSER_NAME:
        payload["memory_queue_position"] = memory_queue_position(pf)
    return payload


def status_query_values(status_param: Optional[str]) -> Optional[list[str]]:
    """
    Normalize ?status= query values.

    Accepts storage names (FAILED) or plain outcomes (failed, parsed, partial,
    unsupported). Comma-separated lists allowed.
    """
    if not status_param or not str(status_param).strip():
        return None
    aliases = {
        "parsed": STATUS_COMPLETED,
        "complete": STATUS_COMPLETED,
        "completed": STATUS_COMPLETED,
        "partial": STATUS_PARTIAL,
        "failed": STATUS_FAILED,
        "unsupported": STATUS_UNSUPPORTED,
        "pending": STATUS_PENDING,
        "parsing": STATUS_PARSING,
    }
    values: list[str] = []
    for part in str(status_param).split(","):
        token = part.strip()
        if not token:
            continue
        upper = token.upper()
        if upper in {
            STATUS_COMPLETED,
            STATUS_PARTIAL,
            STATUS_FAILED,
            STATUS_UNSUPPORTED,
            STATUS_PENDING,
            STATUS_PARSING,
        }:
            values.append(upper)
        else:
            mapped = aliases.get(token.lower())
            if mapped:
                values.append(mapped)
    return values or None
