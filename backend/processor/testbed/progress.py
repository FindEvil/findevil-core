"""Live, content-free progress lines for the local parser testbed (#340).

Never prints file names, paths, or evidence content — salted file IDs and
counts only. Mirrors lines to an optional run log under the results dir.
"""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, TextIO


def parser_display_name(parser: str | None) -> str:
    """Human-friendly parser label."""
    if not parser:
        return "none"
    name = str(parser).strip().lower()
    if name in ("mft", "mft2es"):
        return "FE"
    if name == "mft-csv":
        return "FE-csv"
    return name


def short_file_id(file_id: str, *, length: int = 12) -> str:
    text = "".join(c for c in str(file_id).lower() if c in "0123456789abcdef")
    if len(text) < 8:
        return "unknown"
    return text[: max(8, min(length, len(text)))]


def format_duration(seconds: float) -> str:
    if seconds < 0:
        seconds = 0.0
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes = int(seconds // 60)
    rem = seconds - minutes * 60
    if minutes < 60:
        return f"{minutes}m{rem:04.1f}s"
    hours = minutes // 60
    minutes = minutes % 60
    return f"{hours}h{minutes:02d}m"


def new_run_log_path(results_dir: Path, *, when: Optional[datetime] = None) -> Path:
    stamp = (when or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    return results_dir / f"testbed-run-{stamp}.log"


def resolve_run_log_path(results_dir: Path) -> Path:
    """Use ``TESTBED_RUN_LOG`` when set (container path), else create a new file."""
    env = (os.environ.get("TESTBED_RUN_LOG") or "").strip()
    if env:
        path = Path(env)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    results_dir.mkdir(parents=True, exist_ok=True)
    return new_run_log_path(results_dir)


class ProgressReporter:
    """Prints short step lines + running summaries; mirrors to a run log."""

    def __init__(
        self,
        *,
        results_dir: Path,
        total_steps: int,
        quiet: bool = False,
        stream: Optional[TextIO] = None,
        log_path: Optional[Path] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.results_dir = results_dir
        self.total_steps = max(0, int(total_steps))
        self.quiet = bool(quiet)
        self.stream = stream or sys.stdout
        self._clock = clock or time.perf_counter
        self.started = self._clock()
        self.done = 0
        self.failed = 0
        self.unsupported = 0
        self.total_records = 0
        self.completed_steps = 0
        self.log_path = log_path or resolve_run_log_path(results_dir)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log: Optional[TextIO] = open(self.log_path, "a", encoding="utf-8", buffering=1)

    def close(self) -> None:
        if self._log is not None:
            try:
                self._log.close()
            except OSError:
                pass
            self._log = None

    def __enter__(self) -> "ProgressReporter":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def emit(self, message: str, *, step: bool = False) -> None:
        """Write a line to the run log; print unless quiet+step."""
        line = message.rstrip("\n")
        if self._log is not None:
            try:
                self._log.write(line + "\n")
                self._log.flush()
            except OSError:
                pass
        if self.quiet and step:
            return
        print(line, file=self.stream, flush=True)

    def header(self, message: str) -> None:
        self.emit(message, step=False)

    def step_line(
        self,
        *,
        cores: int,
        parser: str | None,
        file_index: int,
        file_total: int,
        file_id: str,
        kind: str,
        attempt: int,
        attempts: int,
        seconds: float,
        records: int,
        status: str = "",
        stages: Optional[dict[str, Any]] = None,
    ) -> None:
        from processor.testbed.stages import format_dmb_token

        label = parser_display_name(parser)
        fid = short_file_id(file_id)
        if kind == "warmup":
            phase = "warm-up"
        else:
            phase = f"repeat {attempt}/{attempts}"
        status_bit = f" {status}" if status and status not in ("COMPLETED", "") else ""
        dmb = format_dmb_token(stages)
        dmb_bit = f" {dmb}" if dmb else ""
        line = (
            f"[{cores}c] {label} file {file_index}/{file_total} id={fid} "
            f"{phase} {seconds:.2f}s records={records}{status_bit}{dmb_bit}"
        )
        if len(line) > 120:
            line = line[:119] + "…"
        self.emit(line, step=True)

    def after_file(self, row: dict[str, Any]) -> None:
        status = str(row.get("status") or "")
        records = int(row.get("records_out") or 0)
        self.completed_steps += 1
        self.total_records += max(0, records)
        if status == "FAILED":
            self.failed += 1
            detail = str(row.get("failure_detail") or "").strip()
            if not detail:
                detail = str(row.get("error_class") or "failed")
            # failure_detail is already sanitized by the runner
            self.emit(f"fail: {detail}", step=False)
        elif status == "UNSUPPORTED":
            self.unsupported += 1
            self.done += 1
        else:
            self.done += 1

        elapsed = self._clock() - self.started
        remaining_steps = max(0, self.total_steps - self.completed_steps)
        if self.completed_steps > 0 and remaining_steps > 0:
            avg = elapsed / self.completed_steps
            eta = format_duration(avg * remaining_steps)
        elif remaining_steps == 0:
            eta = "0s"
        else:
            eta = "?"

        self.emit(
            f"summary: done={self.done} failed={self.failed} "
            f"unsupported={self.unsupported} records={self.total_records} "
            f"elapsed={format_duration(elapsed)} remaining~{eta} "
            f"({self.completed_steps}/{self.total_steps})",
            step=False,
        )

    def footer(self) -> None:
        elapsed = self._clock() - self.started
        self.emit(
            f"Run log: {self.log_path.name} "
            f"(done={self.done} failed={self.failed} "
            f"records={self.total_records} elapsed={format_duration(elapsed)})",
            step=False,
        )
