#!/usr/bin/env python3
"""Smoke: load MemProcFS via the Python API (no FUSE) and list processes.

Expects MemProcFS release files on ``MEMPROCFS_HOME`` (or next to this process
via ``LD_LIBRARY_PATH`` / ``PYTHONPATH``) and a public sample path.

Usage (inside the memory worker image)::

  python /opt/fe-memory/smoke_memprocfs.py --device /samples/win-xp-laptop-2005-06-25.img

Exit 0 only when at least one process is listed and a known name (System or
lsass.exe) appears.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def _ensure_engine_path(home: Path | None) -> None:
    if home is None:
        return
    home_s = str(home)
    os.environ["LD_LIBRARY_PATH"] = (
        home_s + os.pathsep + os.environ.get("LD_LIBRARY_PATH", "")
    )
    sys.path.insert(0, home_s)
    # MemProcFS looks for info.db / .so next to cwd for some loads; chdir is
    # intentional for the smoke only.
    os.chdir(home_s)


def _process_name(proc: object) -> str:
    try:
        return str(proc.name)
    except Exception:
        return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--device",
        required=True,
        type=Path,
        help="Path to a Windows memory image (public sample)",
    )
    parser.add_argument(
        "--engine-home",
        type=Path,
        default=Path(os.environ.get("MEMPROCFS_HOME", "/opt/memprocfs")),
        help="Directory with vmmpyc.so, vmm.so, info.db, memprocfs.py",
    )
    parser.add_argument(
        "--online-symbols",
        action="store_true",
        help="Allow Microsoft symbol-server egress (default: offline)",
    )
    parser.add_argument(
        "--min-processes",
        type=int,
        default=1,
        help="Minimum process count required for success",
    )
    args = parser.parse_args()

    device = args.device.resolve()
    if not device.is_file():
        print(f"error: device not found: {device}", file=sys.stderr)
        return 1

    engine_home = args.engine_home.resolve()
    if not (engine_home / "vmmpyc.so").is_file():
        print(f"error: vmmpyc.so missing under {engine_home}", file=sys.stderr)
        return 1
    if not (engine_home / "info.db").is_file():
        print(f"error: info.db missing under {engine_home}", file=sys.stderr)
        return 1

    _ensure_engine_path(engine_home)

    try:
        from processor.memory_engine import build_vmm_argv
    except ImportError:
        build_vmm_argv = None

    if build_vmm_argv is not None:
        argv = build_vmm_argv(str(device), online_symbols=args.online_symbols)
    else:
        argv = [
            "-device",
            str(device),
            "-disable-python",
            "-disable-yara",
            "-disable-yara-builtin",
        ]
        if not args.online_symbols:
            argv.append("-disable-symbolserver")

    import memprocfs

    print("memprocfs import ok")
    print("argv:", " ".join(argv))
    vmm = memprocfs.Vmm(argv)
    try:
        procs = list(vmm.process_list())
        names = [_process_name(p) for p in procs]
        print(f"process_count={len(procs)}")
        for p in procs[:20]:
            name = _process_name(p)
            pid = getattr(p, "pid", "?")
            print(f"  pid={pid} name={name}")
        lowered = {n.lower() for n in names if n}
        if len(procs) < args.min_processes:
            print("error: process count below minimum", file=sys.stderr)
            return 1
        if "system" not in lowered and "lsass.exe" not in lowered:
            print(
                "error: neither System nor lsass.exe found in process list",
                file=sys.stderr,
            )
            return 1
        print("smoke ok")
        return 0
    finally:
        close = getattr(vmm, "close", None)
        if callable(close):
            close()


if __name__ == "__main__":
    raise SystemExit(main())
