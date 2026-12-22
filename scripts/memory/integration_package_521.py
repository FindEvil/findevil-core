#!/usr/bin/env python3
"""Integration: ≥4 GiB Collection package + memory parse to COMPLETED (#521).

Fetches the pinned public Volatility XP sample (gitignored cache), builds a
synthetic Collection zip whose **uncompressed** payload is at least 4 GiB,
unzips it, discovers the memory artifact, and runs the memory parser through
``process_parser_task`` (Celery eager) until ``ProcessedFile`` is ``COMPLETED``.

Runs twice when ``--modes offline,online`` (default: ``offline`` only for CI
without symbol egress). Offline mode requires shipped ``info.db`` under
``MEMPROCFS_HOME`` and sets ``MEMPROCFS_ONLINE_SYMBOLS=0``.

Environment:
  ELASTICSEARCH_HOSTS — required (e.g. http://127.0.0.1:9200)
  MEMPROCFS_HOME — engine directory (default /opt/memprocfs in worker image)

Usage::

  python scripts/memory/integration_package_521.py \\
    --log /tmp/memory-package-521.log
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

MANIFEST = REPO_ROOT / "docs" / "memory" / "samples" / "manifest.json"
CACHE_DIR = REPO_ROOT / ".cache" / "memory"

from scripts.memory.package_fixture import (
    MIN_UNCOMPRESSED_BYTES,
    PADDING_MEMBER,
    build_collection_package,
    extract_collection_members,
)


def _scratch_root() -> Path:
    env = os.environ.get("MEMORY_INTEGRATION_SCRATCH")
    base = Path(env) if env else REPO_ROOT / ".cache" / "memory-integration-521"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _ensure_public_sample() -> tuple[Path, dict]:
    import gzip
    import hashlib
    import urllib.request

    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    sample = data["samples"][0]
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    raw_path = CACHE_DIR / sample["filename_raw"]
    gz_path = CACHE_DIR / sample["filename_gz"]

    def sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    if not raw_path.is_file() or sha256(raw_path) != sample["sha256_raw"]:
        if not gz_path.is_file() or sha256(gz_path) != sample["sha256_gz"]:
            urllib.request.urlretrieve(sample["url"], gz_path)
        with gzip.open(gz_path, "rb") as src, raw_path.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        if sha256(raw_path) != sample["sha256_raw"]:
            raise SystemExit("public sample SHA-256 mismatch")
    return raw_path, sample


def _run_mode(
    *,
    mode: str,
    log_handle,
    sample_meta: dict,
    memory_path: Path,
    package_meta: dict,
    scratch_root: Path,
    delete_zip_after: bool,
) -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")
    os.environ["CELERY_TASK_ALWAYS_EAGER"] = "1"
    os.environ["DJANGO_USE_SQLITE_TESTS"] = "1"

    if mode == "offline":
        os.environ["MEMPROCFS_ONLINE_SYMBOLS"] = "0"
        os.environ.pop("MEMPROCFS_SYMBOL_CACHE_DIR", None)
    else:
        os.environ["MEMPROCFS_ONLINE_SYMBOLS"] = "1"

    sys.path.insert(0, str(REPO_ROOT / "backend"))
    import django

    django.setup()

    from django.core.management import call_command

    call_command("migrate", interactive=False, verbosity=0)

    from django.conf import settings

    hosts = getattr(settings, "ELASTICSEARCH_HOSTS", None) or []
    if not hosts:
        raise SystemExit("ELASTICSEARCH_HOSTS is required for integration #521")

    from processor.models import Organization, ProcessedFile, System
    from processor.scanner_discovery import discover_scannable_artifacts
    from processor.tasks import process_parser_task

    with tempfile.TemporaryDirectory(prefix="fe-mem-pkg-", dir=scratch_root) as tmp:
        scratch = Path(tmp)
        media = scratch / "media" / "contoso" / "WS-01"
        raw_folder = media / "raw"
        raw_folder.mkdir(parents=True)

        collection_zip = Path(package_meta["zip_path"])
        recorded_bytes, extracted_on_disk = extract_collection_members(
            collection_zip,
            raw_folder,
            skip_padding=True,
        )
        if delete_zip_after and collection_zip.is_file():
            collection_zip.unlink()

        log_handle.write(
            f"\n=== mode={mode} package_recorded_uncompressed={recorded_bytes} "
            f"extracted_on_disk={extracted_on_disk} skipped_padding={PADDING_MEMBER!r} ===\n"
        )
        extracted_bytes = recorded_bytes
        if extracted_bytes < MIN_UNCOMPRESSED_BYTES:
            raise SystemExit(
                f"extracted bytes {extracted_bytes} < {MIN_UNCOMPRESSED_BYTES}"
            )

        matches = discover_scannable_artifacts(str(raw_folder))
        memory_matches = [
            m
            for m in matches
            if (m.get("parser_info") or {}).get("parser") == "memory2es"
        ]
        if len(memory_matches) != 1:
            raise SystemExit(f"expected one memory match, got {memory_matches!r}")

        memory_file = memory_matches[0]["full_path"]
        log_handle.write(f"memory_file={memory_file}\n")

        org = Organization.objects.create(name="Acme", folder_path="contoso")
        system = System.objects.create(
            organization=org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing",
        )

        pf = ProcessedFile.objects.create(
            system=system,
            file_name=Path(memory_file).name,
            file_path=memory_file,
            file_type="memory",
            parser_name="memory2es",
            status="PENDING",
        )

        process_parser_task.apply(
            args=[
                memory_file,
                "memory2es",
                "{input_file} {output_file}",
                system.id,
                {"processed_file_id": pf.id, "parse_generation": 1},
            ],
        ).get()

        pf.refresh_from_db()
        log_handle.write(f"ProcessedFile.status={pf.status}\n")
        log_handle.write(
            f"records_processed={pf.records_processed} error={pf.error_message}\n"
        )
        if pf.status != "COMPLETED":
            raise SystemExit(f"ProcessedFile not COMPLETED: {pf.status} {pf.error_message}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--log",
        type=Path,
        default=REPO_ROOT / "memory-package-integration-521.log",
    )
    parser.add_argument(
        "--modes",
        default="offline",
        help="Comma-separated: offline,online",
    )
    args = parser.parse_args()

    memory_path, sample = _ensure_public_sample()
    scratch_root = _scratch_root()
    with tempfile.TemporaryDirectory(prefix="fe-mem-zip-", dir=scratch_root) as ztmp:
        zip_path = Path(ztmp) / "collection-4gib.zip"
        package_meta = build_collection_package(zip_path, memory_path)

        with args.log.open("w", encoding="utf-8") as log:
            log.write("=== Memory Collection package integration (#521) ===\n")
            log.write(f"integration_scratch: {scratch_root}\n")
            log.write(f"public_sample_url: {sample['url']}\n")
            log.write(f"public_sample_sha256_raw: {sample['sha256_raw']}\n")
            log.write(f"public_sample_terms: {sample['terms']}\n")
            log.write(f"package_meta: {json.dumps(package_meta)}\n")

            modes = [m.strip() for m in args.modes.split(",") if m.strip()]
            for index, mode in enumerate(modes):
                _run_mode(
                    mode=mode,
                    log_handle=log,
                    sample_meta=sample,
                    memory_path=memory_path,
                    package_meta=package_meta,
                    scratch_root=scratch_root,
                    delete_zip_after=index == len(modes) - 1,
                )
                log.write(f"mode={mode} ok\n")

    print(f"integration ok; log={args.log}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())