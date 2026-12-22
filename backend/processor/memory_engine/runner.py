"""MemProcFS engine runner for the memory worker (#517–#520).

Ticket 2 validated images; ticket 3 extracts process records; ticket 4 adds
network and module rows; ticket 5 adds suspicious-sign rows (FindEvil).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from django.conf import settings

from processor.memory_engine import build_vmm_argv
from processor.memory_engine.constants import MEMPROCFS_ENGINE_NAME, MEMPROCFS_ENGINE_VERSION
from processor.memory_engine.errors import MemoryEngineCrash, MemoryEngineError
from processor.memory_engine.module_extract import extract_module_rows
from processor.memory_engine.network_extract import extract_network_rows_from_vmm
from processor.memory_engine.process_extract import extract_process_rows, read_os_build
from processor.memory_engine.suspicious_extract import (
    MEMPROCFS_FORENSIC_ARGV,
    extract_suspicious_rows_from_vmm,
)

logger = logging.getLogger(__name__)


def _engine_home() -> Path:
    raw = os.environ.get("MEMPROCFS_HOME") or getattr(settings, "MEMPROCFS_HOME", "/opt/memprocfs")
    return Path(raw)


def memory_scratch_root() -> Path:
    """Disk-backed scratch for memory worker subprocesses (#517)."""
    raw = os.environ.get("MEMORY_SCRATCH_ROOT") or getattr(
        settings,
        "MEMORY_SCRATCH_ROOT",
        "/var/fe-memory-scratch",
    )
    root = Path(raw)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _offline_symbol_cache_ready() -> tuple[bool, str]:
    """Return (ok, human-readable reason when not ok)."""
    if getattr(settings, "MEMPROCFS_ONLINE_SYMBOLS", False):
        return True, ""
    home = _engine_home()
    info_db = home / "info.db"
    if not info_db.is_file():
        return False, (
            "Offline symbol mode is enabled but shipped info.db is missing under "
            f"{home}; fill MEMPROCFS_SYMBOL_CACHE_DIR with symbol cache files or enable "
            "MEMPROCFS_ONLINE_SYMBOLS."
        )
    cache_dir = (getattr(settings, "MEMPROCFS_SYMBOL_CACHE_DIR", "") or "").strip()
    if cache_dir:
        cache_path = Path(cache_dir)
        if not cache_path.is_dir():
            return (
                False,
                f"Offline symbol cache directory does not exist: {cache_path}",
            )
        if not any(cache_path.iterdir()):
            return (
                False,
                f"Offline symbol cache is empty at {cache_path}; download Microsoft PDBs "
                "into this folder or enable MEMPROCFS_ONLINE_SYMBOLS.",
            )
    return True, ""


def _ensure_import_path(home: Path) -> None:
    home_s = str(home)
    os.environ["LD_LIBRARY_PATH"] = home_s + os.pathsep + os.environ.get("LD_LIBRARY_PATH", "")
    if home_s not in sys.path:
        sys.path.insert(0, home_s)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze_memory_image(
    device_path: Path,
    *,
    heartbeat: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Open the image, extract process/network/module/suspicious rows.

    Raises MemoryEngineError on deterministic failures and MemoryEngineCrash
    when the engine exits badly. Does not write Elasticsearch documents.
    """
    device_path = device_path.resolve()
    if not device_path.is_file():
        raise MemoryEngineError(
            f"Memory image file not found: {device_path}",
            category="io",
        )

    ok, reason = _offline_symbol_cache_ready()
    if not ok:
        raise MemoryEngineError(reason, category="symbols")

    home = _engine_home()
    if not (home / "vmmpyc.so").is_file():
        raise MemoryEngineError(
            f"MemProcFS engine is not installed (vmmpyc.so missing under {home})",
            category="unsupported",
        )

    size = device_path.stat().st_size
    if size < 4096:
        raise MemoryEngineError(
            "Memory image is too small or truncated to analyze",
            category="unsupported",
        )

    _ensure_import_path(home)
    if heartbeat:
        heartbeat()

    online = bool(getattr(settings, "MEMPROCFS_ONLINE_SYMBOLS", False))
    # Forensic mode 1 enables MemProcFS FindEvil (suspicious-sign source).
    argv = build_vmm_argv(
        str(device_path),
        online_symbols=online,
        extra=MEMPROCFS_FORENSIC_ARGV,
    )

    try:
        os.chdir(home)
        import memprocfs
    except OSError as exc:
        raise MemoryEngineCrash(f"MemProcFS failed to load: {exc}") from exc
    except ImportError as exc:
        raise MemoryEngineError(
            "MemProcFS Python binding is not available in this worker image",
            category="unsupported",
        ) from exc

    vmm = None
    try:
        if heartbeat:
            heartbeat()
        try:
            vmm = memprocfs.Vmm(argv)
        except Exception as exc:
            text = str(exc).lower()
            if "symbol" in text or "pdb" in text:
                raise MemoryEngineError(
                    f"Missing debug symbols for this image: {exc}",
                    category="symbols",
                ) from exc
            raise MemoryEngineError(
                f"Unsupported or corrupt memory image: {exc}",
                category="unsupported",
            ) from exc

        if heartbeat:
            heartbeat()
        procs = list(vmm.process_list())
        if heartbeat:
            heartbeat()
        if not procs:
            raise MemoryEngineError(
                "No Windows processes found; image may be non-Windows or unreadable",
                category="unsupported",
            )
        names = {getattr(p, "name", "").lower() for p in procs}
        if "system" not in names and "lsass.exe" not in names:
            raise MemoryEngineError(
                "Image does not look like a Windows memory capture (expected System or lsass.exe)",
                category="unsupported",
            )

        process_rows = extract_process_rows(procs)
        if heartbeat:
            heartbeat()
        network_rows = extract_network_rows_from_vmm(vmm)
        if heartbeat:
            heartbeat()
        module_rows = extract_module_rows(procs)
        if heartbeat:
            heartbeat()
        forensic_wait = int(getattr(settings, "MEMPROCFS_FORENSIC_WAIT_SECONDS", 600) or 600)
        try:
            suspicious_rows = extract_suspicious_rows_from_vmm(
                vmm,
                heartbeat=heartbeat,
                forensic_wait_seconds=forensic_wait,
            )
        except Exception as exc:
            # FindEvil is best-effort; process/network/module rows still index.
            logger.warning("MemProcFS FindEvil suspicious extract skipped: %s", exc)
            suspicious_rows = []
        if heartbeat:
            heartbeat()
        image_sha256 = sha256_file(device_path)
        os_build = read_os_build(vmm)
        indexed = len(process_rows) + len(network_rows) + len(module_rows) + len(suspicious_rows)
        return {
            "process_count": len(procs),
            "process_rows": process_rows,
            "network_rows": network_rows,
            "module_rows": module_rows,
            "suspicious_rows": suspicious_rows,
            "network_count": len(network_rows),
            "module_count": len(module_rows),
            "suspicious_count": len(suspicious_rows),
            "indexed_records": indexed,
            "image_sha256": image_sha256,
            "os_build": os_build,
            "engine": MEMPROCFS_ENGINE_NAME,
            "engine_version": MEMPROCFS_ENGINE_VERSION,
        }
    finally:
        if vmm is not None:
            close = getattr(vmm, "close", None)
            if callable(close):
                close()


# Back-compat alias used by older tests / call sites.
probe_memory_image = analyze_memory_image


def run_engine_subprocess_probe(
    device_path: Path,
    *,
    heartbeat: Callable[[], None] | None = None,
    timeout_seconds: int | None = None,
) -> dict:
    """Run analysis in-process (subprocess wrapper uses run_with_rlimit_subprocess)."""
    del timeout_seconds
    return analyze_memory_image(device_path, heartbeat=heartbeat)


def run_with_rlimit_subprocess(
    device_path: Path,
    *,
    memory_limit_kb: int | None,
    heartbeat: Callable[[], None] | None = None,
    timeout_seconds: int,
) -> dict:
    """Isolate engine in a child process (crash/OOM does not kill the worker)."""
    script = """
import json, os, sys
from pathlib import Path
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")
import django
django.setup()
from processor.memory_engine.runner import analyze_memory_image
path = Path(sys.argv[1])
out = analyze_memory_image(path)
print(json.dumps(out))
"""
    env = os.environ.copy()
    home = _engine_home()
    scratch = memory_scratch_root()
    env["MEMPROCFS_HOME"] = str(home)
    env["MEMORY_SCRATCH_ROOT"] = str(scratch)
    env["LD_LIBRARY_PATH"] = str(home) + os.pathsep + env.get("LD_LIBRARY_PATH", "")
    cmd = [sys.executable, "-c", script, str(device_path)]
    preexec = None
    if memory_limit_kb and memory_limit_kb > 0:
        import resource

        limit = memory_limit_kb * 1024

        def _set_limits() -> None:
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

        preexec = _set_limits

    if heartbeat:
        heartbeat()
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
            preexec_fn=preexec,
            cwd=str(scratch),
        )
    except subprocess.TimeoutExpired as exc:
        raise MemoryEngineError(
            "Memory analysis timed out before completion",
            category="timeout",
        ) from exc

    if heartbeat:
        heartbeat()

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        if "memory limit" in stderr.lower() or completed.returncode == -9:
            raise MemoryEngineError(
                "Memory analysis exceeded the worker memory limit",
                category="oom",
            )
        raise MemoryEngineCrash(stderr or f"MemProcFS engine exited with {completed.returncode}")

    line = (completed.stdout or "").strip().splitlines()[-1] if completed.stdout else ""
    try:
        return json.loads(line)
    except json.JSONDecodeError as exc:
        raise MemoryEngineCrash(f"Engine returned invalid output: {line[:200]}") from exc
