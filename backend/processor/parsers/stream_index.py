"""Bounded Elasticsearch bulk indexing for parser streams.

EVTX and MFT already yield one document at a time. The helpers here let the
other artifact parsers do the same: one JSONL line in flight, plus a single
bulk chunk, instead of the whole file.
"""

from __future__ import annotations

import logging
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterator

from elasticsearch import helpers

logger = logging.getLogger(__name__)

BULK_CHUNK_SIZE = 500
MAX_CHUNK_BYTES = 8 * 1024 * 1024


def iter_text_lines(data: Any) -> Iterator[str]:
    """Yield non-empty lines from a string or a file/iterator.

    A string still splits in memory. Callers that have a file should pass the
    open file so this never builds the full line list.
    """
    if isinstance(data, str):
        lines: Any = data.splitlines()
    else:
        lines = data
    for line in lines:
        if line and str(line).strip():
            yield line


def _approx_action_bytes(action: Any) -> int:
    if not isinstance(action, dict):
        return 64
    src = action.get("_source")
    if isinstance(src, (bytes, bytearray)):
        return len(src)
    if isinstance(src, str):
        return len(src)
    if isinstance(src, dict):
        return 256 + sum(len(str(k)) + len(str(v)) for k, v in list(src.items())[:32])
    return 64


class _ChunkMapActions:
    """Iterator that attaches search_blob in map-timed refills of ``chunk_size``.

    ``streaming_bulk`` still sees a generator (never a full list). Map is timed
    once per refill (not per record); when nested under a bulk ``time_block``,
    exclusive attribution still credits refill time to map.
    """

    __slots__ = ("_pending", "_chunk_size", "_max_chunk_bytes", "_buf", "_i", "_attach")

    def __init__(
        self,
        actions: Any,
        *,
        chunk_size: int,
        max_chunk_bytes: int,
        attach: bool = True,
    ) -> None:
        self._pending = iter(actions)
        self._chunk_size = max(1, int(chunk_size))
        self._max_chunk_bytes = max(1, int(max_chunk_bytes))
        self._buf: list[Any] = []
        self._i = 0
        self._attach = attach

    def __iter__(self) -> "_ChunkMapActions":
        return self

    def __next__(self) -> Any:
        if self._i >= len(self._buf):
            self._refill()
        item = self._buf[self._i]
        self._i += 1
        return item

    def _refill(self) -> None:
        from .document_id import ensure_deterministic_action_id
        from .search_blob import attach_search_blob
        from .stage_timing import time_block

        self._buf = []
        self._i = 0
        batch_bytes = 0
        with time_block("map"):
            while len(self._buf) < self._chunk_size:
                try:
                    action = next(self._pending)
                except StopIteration:
                    break
                if self._attach and isinstance(action, dict):
                    src = action.get("_source")
                    if isinstance(src, dict):
                        attach_search_blob(src)
                    ensure_deterministic_action_id(action)
                self._buf.append(action)
                batch_bytes += _approx_action_bytes(action)
                if batch_bytes >= self._max_chunk_bytes and self._buf:
                    break
        if not self._buf:
            raise StopIteration


def index_action_stream(
    es,
    actions: Any,
    *,
    chunk_size: int = BULK_CHUNK_SIZE,
    max_chunk_bytes: int = MAX_CHUNK_BYTES,
) -> tuple[int, int]:
    """Index a generator of bulk actions. Holds one chunk, not the whole set.

    Map is timed per refill of ``chunk_size`` actions; bulk wraps
    ``streaming_bulk``. Nested dump waits inside the action generator still
    attribute via exclusive stage hooks.
    """
    from .stage_timing import time_block

    mapped = _ChunkMapActions(
        actions, chunk_size=chunk_size, max_chunk_bytes=max_chunk_bytes, attach=True
    )
    ok_count = 0
    fail_count = 0
    with time_block("bulk"):
        for ok, item in helpers.streaming_bulk(
            es,
            mapped,
            chunk_size=chunk_size,
            max_chunk_bytes=max_chunk_bytes,
            request_timeout=120,
            max_retries=3,
            raise_on_error=False,
            yield_ok=True,
        ):
            if ok:
                ok_count += 1
            else:
                fail_count += 1
                if fail_count <= 20:
                    logger.error("Failed to index document: %s", item)
    return ok_count, fail_count


def run_command(cmd: list[str], *, cwd: str | Path | None = None) -> None:
    """Run a parser that writes its own output file. Do not capture stdout."""
    from .stage_timing import time_block

    err_path = None
    try:
        with tempfile.NamedTemporaryFile(
            suffix=".parser.err", mode="w", delete=False, encoding="utf-8"
        ) as err_file:
            err_path = err_file.name
        with open(err_path, "w", encoding="utf-8") as err_handle:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=err_handle,
                cwd=cwd,
            )
            with time_block("dump"):
                code = proc.wait()
        if code != 0:
            err = ""
            try:
                err = Path(err_path).read_text(encoding="utf-8", errors="replace")[-4000:]
            except OSError:
                err = ""
            raise subprocess.CalledProcessError(code, cmd, stderr=err)
    finally:
        if err_path:
            try:
                os.unlink(err_path)
            except OSError:
                pass


def iter_process_stdout(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
) -> Iterator[str]:
    """Yield stdout lines while the child runs. Stderr goes to a temp file.

    ``env`` is passed to ``Popen`` when set (e.g. PYTHONPATH for script CLIs).
    """
    from .stage_timing import time_upstream

    err_path = None
    proc = None
    try:
        with tempfile.NamedTemporaryFile(
            suffix=".parser.err", mode="w", delete=False, encoding="utf-8"
        ) as err_file:
            err_path = err_file.name
        with open(err_path, "w", encoding="utf-8") as err_handle:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=err_handle,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
        if proc.stdout is None:
            raise RuntimeError("parser stdout pipe missing")
        for line in time_upstream(proc.stdout, "dump"):
            yield line
        proc.wait()
        if proc.returncode not in (0, None):
            err = ""
            try:
                err = Path(err_path).read_text(encoding="utf-8", errors="replace")[-4000:]
            except OSError:
                err = ""
            raise subprocess.CalledProcessError(proc.returncode, cmd, stderr=err)
    finally:
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        if err_path:
            try:
                os.unlink(err_path)
            except OSError:
                pass
