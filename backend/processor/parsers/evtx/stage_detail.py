"""Opt-in EVTX stage detail for the testbed (#556 / #364 E1).

The testbed installs a recorder only when ``FE_EVTX_STAGES=1``. Production
parses and ordinary testbed timings never install one, so the EVTX action
generator takes its existing loop after a single context lookup per file.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Callable, Iterator, Optional

from processor.fe_env import env_truthy

Clock = Callable[[], float]

EVTX_DETAIL_STAGES = ("loads", "map", "blob")

_recorder_var: ContextVar[Optional["EvtxStageRecorder"]] = ContextVar(
    "evtx_stage_detail_recorder", default=None
)


def evtx_stage_detail_enabled() -> bool:
    """True when ``FE_EVTX_STAGES`` (or legacy ``TESTBED_EVTX_STAGES``) is on."""
    return env_truthy("FE_EVTX_STAGES", "TESTBED_EVTX_STAGES")


class EvtxStageRecorder:
    """Accumulates wall seconds for loads / map / blob on one timed parse."""

    __slots__ = ("_clock", "_seconds")

    def __init__(self, clock: Clock | None = None) -> None:
        import time

        self._clock: Clock = clock or time.perf_counter
        self._seconds: dict[str, float] = {name: 0.0 for name in EVTX_DETAIL_STAGES}

    @contextmanager
    def measure(self, stage: str) -> Iterator[None]:
        seconds = self._seconds
        if stage not in seconds:
            raise ValueError(f"unknown EVTX stage: {stage!r}")
        start = self._clock()
        try:
            yield
        finally:
            seconds[stage] += self._clock() - start

    def ms(self, stage: str) -> float:
        return round(self._seconds[stage] * 1000.0, 3)


def get_evtx_stage_recorder() -> Optional[EvtxStageRecorder]:
    return _recorder_var.get()


def install_evtx_stage_recorder(recorder: EvtxStageRecorder) -> Token:
    return _recorder_var.set(recorder)


def reset_evtx_stage_recorder(token: Token) -> None:
    _recorder_var.reset(token)
