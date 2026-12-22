"""Core-count plan parsing and multi-core capability for the testbed."""

from __future__ import annotations

import os
from typing import Iterable

# Parsers whose binary honors FE_PARSER_THREADS / --threads.
# Find Evil Rust fe-mft (labels mft and mft-csv) supports --threads.
MULTI_CORE_PARSERS: frozenset[str] = frozenset({"evtx", "mft", "mft-csv"})


def machine_core_count() -> int:
    """Logical CPUs visible to this process (container or host)."""
    env = os.environ.get("TESTBED_MACHINE_CORES", "").strip()
    if env.isdigit() and int(env) > 0:
        return int(env)
    return max(1, os.cpu_count() or 1)


def parser_parallel_mode(parser: str | None) -> str:
    if parser and parser in MULTI_CORE_PARSERS:
        return "multi"
    return "single_core_only"


def parse_cores_spec(spec: str, *, machine_cores: int | None = None) -> list[int]:
    """Parse ``1,4`` or ``1,all`` into a sorted unique list of positive ints."""
    available = machine_cores if machine_cores and machine_cores > 0 else machine_core_count()
    text = (spec or "1,all").strip()
    if not text:
        text = "1,all"
    values: list[int] = []
    for part in text.split(","):
        token = part.strip().lower()
        if not token:
            continue
        if token in {"all", "max"}:
            values.append(available)
            continue
        if not token.isdigit() or int(token) < 1:
            raise ValueError(f"invalid cores token: {part!r}")
        values.append(int(token))
    if not values:
        values = [1, available]
    # Cap at machine size; keep order unique sorted
    capped = sorted({min(v, available) for v in values})
    return capped or [1]


def cores_for_parser(parser: str | None, plan: Iterable[int]) -> list[int]:
    """Core counts to measure for this parser.

    Single-core-only parsers run at 1 core when 1 is in the plan; they are
    skipped on multi-only passes so we never invent fake multi-core timings.
    """
    plan_list = list(plan)
    if parser_parallel_mode(parser) == "single_core_only":
        return [1] if 1 in plan_list else []
    return plan_list


def skipped_cores_for_parser(parser: str | None, plan: Iterable[int]) -> list[int]:
    """Core counts in ``plan`` that this parser will not measure.

    Used so the scorecard can show explicit ``skipped (single-core only)`` rows
    instead of silently omitting multi-core passes.
    """
    plan_list = list(plan)
    measured = set(cores_for_parser(parser, plan_list))
    return [c for c in plan_list if c not in measured]
