#!/usr/bin/env python3
"""Import native wheels/extensions expected in the arm64 backend image (#662 AC-3)."""

from __future__ import annotations

import importlib
import sys

# (import_name, optional human label)
_BACKEND_NATIVE_MODULES: list[tuple[str, str]] = [
    ("pyscca", "libscca/pyscca"),
    ("pyesedb", "libesedb"),
    ("pyewf", "pyewf"),
    ("pyvhdi", "pyvhdi"),
    ("pyvmdk", "pyvmdk"),
    ("dfir_ntfs", "dfir_ntfs"),
    ("yarp", "yarp registry parser"),
    ("inflate64", "inflate64"),
    ("pyppmd", "pyppmd"),
    ("bcj", "pybcj"),
    ("grpc", "grpcio"),
    ("cryptography", "cryptography"),
    ("psycopg", "psycopg binary"),
    ("PIL", "Pillow"),
    ("lz4", "lz4"),
    ("brotli", "brotli"),
    ("cbor2", "cbor2"),
    ("msgpack", "msgpack"),
    ("ujson", "ujson"),
    ("maxminddb", "maxminddb"),
]

_SPEAKEASY_NATIVE_MODULES: list[tuple[str, str]] = [
    ("unicorn", "unicorn (speakeasy-emulator)"),
    ("pefile", "pefile"),
]


def _import_all(pairs: list[tuple[str, str]], label: str) -> int:
    failures: list[str] = []
    for mod, _desc in pairs:
        try:
            importlib.import_module(mod)
        except Exception as exc:  # noqa: BLE001 — smoke test
            failures.append(f"{label}: import {mod} failed: {exc}")
    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1
    print(f"arm64-import-native: OK ({label}, {len(pairs)} modules)")
    return 0


def main() -> int:
    mode = (sys.argv[1] if len(sys.argv) > 1 else "backend").lower()
    if mode == "speakeasy":
        return _import_all(_SPEAKEASY_NATIVE_MODULES, "speakeasy")
    return _import_all(_BACKEND_NATIVE_MODULES, "backend")


if __name__ == "__main__":
    raise SystemExit(main())