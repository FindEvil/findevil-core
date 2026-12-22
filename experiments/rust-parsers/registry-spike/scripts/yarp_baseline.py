#!/usr/bin/env python3
"""YARP baseline JSONL emitter for the registry spike (#391).

Runs today's open+recover+walk path (same helpers as ``RegistryParser``) in a
separate process with **no Elasticsearch** (records go to stdout / a file).

Django offline setup mirrors the testbed: ``DJANGO_SETTINGS_MODULE`` +
``django.setup()`` so ``registry_recovery`` imports resolve; ES is never used.

Output shape matches fe-registry / registry-compare JSONL:
  key_path, value_name, type, sha256, data_size, last_write_time,
  is_deleted, deleted_kind (unallocated|slack|\"\"), recovered_from_logs

``recovered_from_logs`` (hive-level, mirrored by fe-registry / notatin meta):
  - YARP: ``open_hive_with_recovery``'s ``recovered`` flag (transaction logs applied).
  - fe-registry: HvLE replay ``applied`` (at least one log entry written into the hive).
  - notatin: parse-log text shows applied transaction logs / recovered base block,
    or cells marked Modified/DeletedTransactionLog during the walk — **not** merely
    that log paths were passed to the builder.

``deleted_kind`` mapping (production ``RegistryParser`` collapses both to
``is_deleted`` only):
  - ``key.remnant_values()`` → slack
  - ``RegistryRecover.Scanner`` hits → unallocated

SHA-256 is over YARP ``value.data_raw()`` bytes (not the hex-dump ES field).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path


def _setup_django() -> None:
    """Minimal Django boot so processor imports work offline (testbed style)."""
    repo = Path(__file__).resolve().parents[4]  # .../repo root
    backend = repo / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")
    os.environ.setdefault("DJANGO_USE_SQLITE_TESTS", "1")
    os.environ.setdefault("ELASTICSEARCH_HOSTS", "http://127.0.0.1:9")
    try:
        import django

        django.setup()
    except Exception as exc:  # noqa: BLE001
        # Fall back to importing registry_recovery without full Django when the
        # module graph allows it (yarp-only path).
        print(f"yarp_baseline: django.setup skipped ({exc})", file=sys.stderr)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _timestamp(key) -> str:
    try:
        ts = key.last_written_timestamp()
        if isinstance(ts, datetime):
            return ts.isoformat()
        return str(ts)
    except Exception:
        return "1700-01-01T00:00:00"


def _value_payload(value) -> tuple[bytes, int, str]:
    """Return (raw_bytes, declared_size, type_str)."""
    try:
        raw = value.data_raw()
        if raw is None:
            raw = b""
        elif not isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw)
        else:
            raw = bytes(raw)
    except Exception:
        raw = b""
    try:
        size = int(value.data_size())
    except Exception:
        size = len(raw)
    try:
        type_str = value.type_str() or "REG_UNKNOWN"
    except Exception:
        type_str = "REG_UNKNOWN"
    # Align YARP REG_BIN → REG_BINARY if ever emitted.
    if type_str == "REG_BIN":
        type_str = "REG_BINARY"
    return raw, size, type_str


def _emit_value(
    out,
    *,
    key_path: str,
    value,
    last_write: str,
    is_deleted: bool,
    deleted_kind: str,
    recovered_from_logs: bool,
) -> None:
    raw, size, type_str = _value_payload(value)
    try:
        name = value.name() or ""
    except Exception:
        name = ""
    rec = {
        "key_path": key_path or "Root",
        "value_name": name,
        "type": type_str,
        "sha256": _sha256(raw),
        "data_size": size,
        "last_write_time": last_write,
        "is_deleted": bool(is_deleted),
        "deleted_kind": deleted_kind if is_deleted else "",
        "recovered_from_logs": bool(recovered_from_logs),
    }
    out.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n")


def _walk_key(out, key, *, recovered_from_logs: bool) -> None:
    from yarp import Registry

    try:
        key_path = key.path() or "Root"
    except Exception:
        key_path = "Root"
    last_write = _timestamp(key)

    try:
        for value in key.values():
            _emit_value(
                out,
                key_path=key_path,
                value=value,
                last_write=last_write,
                is_deleted=False,
                deleted_kind="",
                recovered_from_logs=recovered_from_logs,
            )
    except Exception:
        pass

    try:
        for value in key.remnant_values():
            _emit_value(
                out,
                key_path=key_path,
                value=value,
                last_write=last_write,
                is_deleted=True,
                deleted_kind="slack",
                recovered_from_logs=recovered_from_logs,
            )
    except (Registry.RegistryException, UnicodeDecodeError):
        pass

    try:
        subkeys = key.subkeys()
    except Exception:
        return
    for sub in subkeys:
        try:
            _walk_key(out, sub, recovered_from_logs=recovered_from_logs)
        except Exception:
            continue


def _process_deleted_scanner(out, hive, *, recovered_from_logs: bool) -> None:
    from yarp import Registry, RegistryRecover

    try:
        scanner = RegistryRecover.Scanner(hive)
    except Exception as exc:
        print(f"yarp_baseline: scanner unavailable: {exc}", file=sys.stderr)
        return

    deleted_values = []
    try:
        for item in scanner.scan():
            if isinstance(item, Registry.RegistryKey):
                try:
                    key_path = item.path() or "Root"
                except Exception:
                    key_path = "Root"
                last_write = _timestamp(item)
                try:
                    for value in item.values():
                        _emit_value(
                            out,
                            key_path=key_path,
                            value=value,
                            last_write=last_write,
                            is_deleted=True,
                            deleted_kind="unallocated",
                            recovered_from_logs=recovered_from_logs,
                        )
                except Exception:
                    pass
            elif isinstance(item, Registry.RegistryValue):
                deleted_values.append(item)
    except Exception as exc:
        print(f"yarp_baseline: scanner interrupted: {exc}", file=sys.stderr)

    for value in deleted_values:
        _emit_value(
            out,
            key_path="(Orphaned)",
            value=value,
            last_write="1700-01-01T00:00:00",
            is_deleted=True,
            deleted_kind="unallocated",
            recovered_from_logs=recovered_from_logs,
        )


def _process_truncated(out, hive, *, recovered_from_logs: bool) -> None:
    from yarp import Registry

    for item in hive.scan():
        try:
            if isinstance(item, Registry.RegistryKey):
                _walk_key(out, item, recovered_from_logs=recovered_from_logs)
            elif isinstance(item, Registry.RegistryValue):
                _emit_value(
                    out,
                    key_path="(Truncated)",
                    value=item,
                    last_write="1700-01-01T00:00:00",
                    is_deleted=False,
                    deleted_kind="",
                    recovered_from_logs=recovered_from_logs,
                )
        except (Registry.RegistryException, UnicodeDecodeError):
            continue


def run_hive(hive_path: Path, out) -> dict:
    from processor.parsers.registry.registry_recovery import (
        REGISTRY_TRAVERSAL_ERRORS,
        open_hive_with_recovery,
    )
    from yarp import Registry

    meta = {
        "reader": "yarp",
        "yarp_pin": "git+https://github.com/msuhanov/yarp.git@1.0.33",
        "recovered_from_logs": False,
        "truncated_scan": False,
        "records": 0,
    }

    class _CountingWriter:
        def __init__(self, inner):
            self.inner = inner
            self.count = 0

        def write(self, s: str) -> None:
            self.inner.write(s)
            self.count += 1

    counted = _CountingWriter(out)

    with open_hive_with_recovery(hive_path) as (hive, truncated, recovered):
        meta["recovered_from_logs"] = bool(recovered)
        meta["truncated_scan"] = bool(truncated)
        if truncated:
            _process_truncated(counted, hive, recovered_from_logs=recovered)
            _process_deleted_scanner(counted, hive, recovered_from_logs=recovered)
        else:
            walk_ok = False
            try:
                hive.walk_everywhere()
                walk_ok = True
            except REGISTRY_TRAVERSAL_ERRORS as exc:
                print(f"yarp_baseline: walk_everywhere failed ({exc})", file=sys.stderr)

            if walk_ok:
                try:
                    _walk_key(counted, hive.root_key(), recovered_from_logs=recovered)
                    _process_deleted_scanner(counted, hive, recovered_from_logs=recovered)
                except REGISTRY_TRAVERSAL_ERRORS as exc:
                    print(f"yarp_baseline: key walk failed ({exc})", file=sys.stderr)
                    walk_ok = False

            if not walk_ok:
                meta["truncated_scan"] = True
                try:
                    hive.rollback_changes()
                except Exception:
                    pass
                file_object = hive.registry_file.file_object
                truncated_hive = Registry.RegistryHiveTruncated(file_object)
                _process_truncated(counted, truncated_hive, recovered_from_logs=recovered)
                _process_deleted_scanner(counted, truncated_hive, recovered_from_logs=recovered)

    meta["records"] = counted.count
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hive", type=Path, help="Path to registry hive")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="JSONL output path (default: stdout)",
    )
    parser.add_argument(
        "--meta",
        type=Path,
        help="Optional path for a small JSON meta summary",
    )
    args = parser.parse_args()

    if not args.hive.is_file():
        print(f"error: hive not found: {args.hive}", file=sys.stderr)
        return 1

    _setup_django()

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        out_f = args.output.open("w", encoding="utf-8")
    else:
        out_f = sys.stdout

    try:
        meta = run_hive(args.hive, out_f)
    finally:
        if args.output:
            out_f.close()

    if args.meta:
        args.meta.parent.mkdir(parents=True, exist_ok=True)
        args.meta.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(
        f"yarp_baseline: records={meta['records']} "
        f"recovered_from_logs={meta['recovered_from_logs']} "
        f"truncated_scan={meta['truncated_scan']}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
