"""Per-stage wall timing for parser dumps (dump / map / bulk).

Off by default: when no recorder is installed on the current context, every
hook returns the original object with no wrapping and no clock reads. The
testbed installs a recorder per timed repeat; production parses pay nothing.

Exclusive attribution: nested stages credit time only to the innermost active
stage, so dump + map + bulk never overlap. See #361 / #385.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Any, Callable, Iterator, Optional

Clock = Callable[[], float]

STAGES = ("dump", "map", "bulk")

_recorder_var: ContextVar[Optional["StageRecorder"]] = ContextVar(
    "stage_timing_recorder", default=None
)


class StageRecorder:
    """Accumulates exclusive wall seconds per stage for one timed parse."""

    __slots__ = ("_clock", "_seconds", "_stack", "_segment_start")

    def __init__(self, clock: Clock | None = None) -> None:
        import time

        self._clock: Clock = clock or time.perf_counter
        self._seconds: dict[str, float] = {name: 0.0 for name in STAGES}
        self._stack: list[str] = []
        self._segment_start: float | None = None

    def enter(self, stage: str) -> None:
        """Push ``stage``; one clock read. Credits any open outer segment first."""
        seconds = self._seconds
        if stage not in seconds:
            raise ValueError(f"unknown stage: {stage!r}")
        now = self._clock()
        stack = self._stack
        if stack and self._segment_start is not None:
            seconds[stack[-1]] += now - self._segment_start
        stack.append(stage)
        self._segment_start = now

    def exit(self, stage: str) -> None:
        """Pop ``stage``; one clock read. Resumes the outer segment if any."""
        stack = self._stack
        if not stack or stack[-1] != stage:
            raise RuntimeError(f"stage stack mismatch: expected {stage!r}, stack={stack!r}")
        now = self._clock()
        if self._segment_start is not None:
            self._seconds[stage] += now - self._segment_start
        stack.pop()
        self._segment_start = now if stack else None

    def seconds(self, stage: str) -> float:
        return self._seconds[stage]

    def ms(self, stage: str) -> float:
        return round(self._seconds[stage] * 1000.0, 3)

    @property
    def dump_ms(self) -> float:
        return self.ms("dump")

    @property
    def map_ms(self) -> float:
        return self.ms("map")

    @property
    def bulk_ms(self) -> float:
        return self.ms("bulk")

    def snapshot(self) -> dict[str, float]:
        """Return dump/map/bulk milliseconds (rounded to 3 places)."""
        return {
            "dump_ms": self.dump_ms,
            "map_ms": self.map_ms,
            "bulk_ms": self.bulk_ms,
        }


def get_recorder() -> Optional[StageRecorder]:
    return _recorder_var.get()


def install_recorder(recorder: StageRecorder) -> Token:
    """Install ``recorder`` for the current context; return a reset token."""
    return _recorder_var.set(recorder)


def reset_recorder(token: Token) -> None:
    _recorder_var.reset(token)


@contextmanager
def recording(clock: Clock | None = None) -> Iterator[StageRecorder]:
    """Install a fresh recorder for the duration of the block."""
    recorder = StageRecorder(clock=clock)
    token = install_recorder(recorder)
    try:
        yield recorder
    finally:
        reset_recorder(token)


# File-like methods proxied so ``hasattr(wrapper, "read")`` stays true for
# pipes/StringIO (MFT CSV path via ``csv_to_ocsf_jsonl``). Each call is timed
# like a dump chunk refill. Absent on the raw object → ``AttributeError``.
_FILE_LIKE_METHODS = frozenset({"read", "readline", "readlines", "readable", "close"})

# Batch dump timer enter/exit across this many upstream items. Per-record clock
# calls on MFT (~32k events) were ~2–3% wall overhead; chunking keeps exclusive
# attribution while staying under the 2% A/B gate.
DUMP_TIMING_CHUNK_SIZE = 256


class _TimedUpstream:
    """Iterator that times upstream production in chunks against one stage."""

    __slots__ = ("_raw", "_it", "_stage", "_recorder", "_chunk_size", "_buf", "_i")

    def __init__(
        self,
        iterable: Any,
        stage: str,
        recorder: StageRecorder,
        *,
        chunk_size: int = DUMP_TIMING_CHUNK_SIZE,
    ) -> None:
        self._raw = iterable
        self._it = iter(iterable)
        self._stage = stage
        self._recorder = recorder
        self._chunk_size = max(1, int(chunk_size))
        self._buf: list[Any] = []
        self._i = 0

    def __iter__(self) -> "_TimedUpstream":
        return self

    def __next__(self) -> Any:
        if self._i >= len(self._buf):
            self._refill()
        item = self._buf[self._i]
        self._i += 1
        return item

    def _refill(self) -> None:
        # One enter/exit for up to chunk_size items (not per record).
        rec = self._recorder
        stage = self._stage
        seconds = rec._seconds
        stack = rec._stack
        clock = rec._clock
        now = clock()
        if stack and rec._segment_start is not None:
            seconds[stack[-1]] += now - rec._segment_start
        stack.append(stage)
        rec._segment_start = now
        self._buf = []
        self._i = 0
        try:
            while len(self._buf) < self._chunk_size:
                try:
                    self._buf.append(next(self._it))
                except StopIteration:
                    break
        finally:
            now = clock()
            seconds[stage] += now - rec._segment_start
            stack.pop()
            rec._segment_start = now if stack else None
        if not self._buf:
            raise StopIteration

    def _timed_call(self, method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        rec = self._recorder
        stage = self._stage
        seconds = rec._seconds
        stack = rec._stack
        clock = rec._clock
        now = clock()
        if stack and rec._segment_start is not None:
            seconds[stack[-1]] += now - rec._segment_start
        stack.append(stage)
        rec._segment_start = now
        try:
            return method(*args, **kwargs)
        finally:
            now = clock()
            seconds[stage] += now - rec._segment_start
            stack.pop()
            rec._segment_start = now if stack else None

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._raw, name)
        if name in _FILE_LIKE_METHODS and callable(attr):
            return lambda *args, **kwargs: self._timed_call(attr, *args, **kwargs)
        return attr


def time_upstream(iterable: Any, stage: str, *, chunk_size: int | None = None) -> Any:
    """Time upstream production on ``iterable`` as ``stage`` (chunked).

    When no recorder is installed, returns ``iterable`` unchanged (identity).
    File-like inputs keep ``read`` / ``readline`` / ``close`` (timed) so
    ``csv_to_ocsf_jsonl`` and similar ``hasattr(..., "read")`` checks still work.
    Timer enter/exit runs once per ``chunk_size`` items (default
    ``DUMP_TIMING_CHUNK_SIZE``), not per record.
    """
    recorder = _recorder_var.get()
    if recorder is None:
        return iterable
    size = DUMP_TIMING_CHUNK_SIZE if chunk_size is None else chunk_size
    return _TimedUpstream(iterable, stage, recorder, chunk_size=size)


@contextmanager
def time_block(stage: str) -> Iterator[None]:
    """Time one call/block as ``stage``. No-op when no recorder is installed."""
    recorder = _recorder_var.get()
    if recorder is None:
        yield
        return
    recorder.enter(stage)
    try:
        yield
    finally:
        recorder.exit(stage)
