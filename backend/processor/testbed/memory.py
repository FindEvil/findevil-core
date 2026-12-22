"""Peak RSS sampling for the current process tree.

Uses an **out-of-process** sampler so GIL-bound Python parsers (e.g. MFT CSV →
OCSF) cannot starve the sampler thread and under-report peak RSS. That bias
made stream (`ocsf-bulk`, mostly in Rust) look heavier than CSV under the old
in-thread sampler (#339 AC6 / #355).
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

import psutil

# Child process: poll target PID tree and write peak JSON on SIGINT/exit.
_SAMPLER_MAIN = r"""
import json, os, sys, time
import psutil

target = int(sys.argv[1])
interval = float(sys.argv[2])
out_path = sys.argv[3]
self_pid = os.getpid()
peak = 0
try:
    while True:
        try:
            proc = psutil.Process(target)
            total = int(proc.memory_info().rss)
            for child in proc.children(recursive=True):
                if child.pid == self_pid:
                    continue  # do not count this sampler process
                try:
                    total += int(child.memory_info().rss)
                except (psutil.Error, OSError):
                    pass
            if total > peak:
                peak = total
        except psutil.Error:
            break
        time.sleep(interval)
except KeyboardInterrupt:
    pass
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"peak_rss_bytes": peak}, fh)
"""


def current_rss_bytes() -> int:
    """Sum RSS for this process and living children."""
    try:
        proc = psutil.Process(os.getpid())
        total = int(proc.memory_info().rss)
        for child in proc.children(recursive=True):
            try:
                total += int(child.memory_info().rss)
            except (psutil.Error, OSError):
                continue
        return total
    except (psutil.Error, OSError):
        return 0


class PeakRssSampler:
    """Out-of-process peak RSS sampler for a parse (parent + children)."""

    def __init__(self, interval_s: float = 0.05) -> None:
        self.interval_s = interval_s
        self.peak = current_rss_bytes()
        self._proc: Optional[subprocess.Popen] = None
        self._out_path: Optional[Path] = None
        self._tmp: Optional[tempfile.TemporaryDirectory] = None

    def start(self) -> None:
        self.peak = max(self.peak, current_rss_bytes())
        self._tmp = tempfile.TemporaryDirectory(prefix="testbed-rss-")
        self._out_path = Path(self._tmp.name) / "peak.json"
        self._out_path.write_text("{}", encoding="utf-8")
        self._proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                _SAMPLER_MAIN,
                str(os.getpid()),
                str(self.interval_s),
                str(self._out_path),
            ],
        )
        # Let the sampler attach before the workload starts.
        time.sleep(min(0.05, max(self.interval_s, 0.01)))

    def stop(self) -> int:
        if self._proc is not None:
            try:
                self._proc.send_signal(signal.SIGINT)
            except (ProcessLookupError, OSError):
                pass
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                try:
                    self._proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
            self._proc = None
        if self._out_path is not None and self._out_path.is_file():
            try:
                payload = json.loads(self._out_path.read_text(encoding="utf-8"))
                sampled = int(payload.get("peak_rss_bytes") or 0)
                if sampled > self.peak:
                    self.peak = sampled
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                pass
        self.peak = max(self.peak, current_rss_bytes())
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None
            self._out_path = None
        return self.peak
