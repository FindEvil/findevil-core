"""Memory engine failure types (#517)."""

from __future__ import annotations


class MemoryEngineError(Exception):
    """Deterministic memory parse failure with a stable category."""

    def __init__(self, message: str, *, category: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.category = category
        self.retryable = retryable


class MemoryEngineCrash(MemoryEngineError):
    """Subprocess or native engine exited unexpectedly (limited re-queue)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, category="crash", retryable=True)
