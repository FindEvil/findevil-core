"""Memory-specific reclaim and quarantine rules (#517)."""

from __future__ import annotations

from processor.memory.constants import MEMORY_PARSER_NAME, memory_engine_max_parse_attempts
from processor.models import ProcessedFile


def is_memory_parser_row(processed_file: ProcessedFile) -> bool:
    return processed_file.parser_name == MEMORY_PARSER_NAME


def memory_failure_retryable(processed_file: ProcessedFile) -> bool:
    """Engine crash may re-queue; deterministic failures do not."""
    if not is_memory_parser_row(processed_file):
        return True
    error_class = (processed_file.error_class or "").lower()
    if error_class == "oom":
        return False
    if processed_file.quarantined:
        if error_class in {"parse", "unsupported", "timeout"}:
            return False
        message = (processed_file.error_message or "").lower()
        if any(
            token in message
            for token in (
                "symbol",
                "unsupported",
                "corrupt",
                "truncated",
                "timed out",
                "timeout",
                "memory limit",
                "non-windows",
            )
        ):
            return False
    return (processed_file.parse_attempts or 0) < memory_engine_max_parse_attempts()
