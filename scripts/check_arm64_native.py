#!/usr/bin/env python3
"""Fail if any ELF under container image paths is not AArch64 (#662 AC-2).

Usage:
  python3 scripts/check_arm64_native.py IMAGE [IMAGE...]
  python3 scripts/check_arm64_native.py --pinned-manifest scripts/arm64_pinned_manifest.json IMAGE

Uses ``docker export`` on the host and parses ELF headers (no ``file(1)`` inside slim images).
Optional pinned manifest checks SHA-256 of shipped download artifacts.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EM_AARCH64 = 183
_PATH_PREFIXES = ("usr/", "opt/", "app/", "lib/", "bin/", "sbin/")


def _should_scan_path(name: str, mode: int) -> bool:
    n = name.lstrip("./")
    if not n.startswith(_PATH_PREFIXES):
        return False
    if n.endswith(".so") or ".so." in n:
        return True
    if "/bin/" in n or n.startswith(("bin/", "sbin/")):
        return True
    return bool(mode & 0o111)


def elf_machine(data: bytes) -> int | None:
    """Return ELF e_machine for 32/64-bit little-endian headers."""
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    if ei_class not in (1, 2):
        return None
    return struct.unpack_from("<H", data, 0x12)[0]


def _docker_export_tar(image: str) -> tuple[list[str], tarfile.TarFile | None]:
    """Create container, export filesystem tar; return (errors, tar)."""
    create = subprocess.run(
        ["docker", "create", image],
        capture_output=True,
        text=True,
        check=False,
    )
    if create.returncode != 0:
        return ([f"{image}: docker create failed: {create.stderr.strip()}"], None)
    cid = create.stdout.strip()
    export = subprocess.run(["docker", "export", cid], capture_output=True, check=False)
    subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)
    if export.returncode != 0:
        err = export.stderr.decode(errors="replace").strip()
        return ([f"{image}: docker export failed: {err}"], None)
    return ([], tarfile.open(fileobj=io.BytesIO(export.stdout), mode="r:"))


def scan_image_elf(image: str) -> list[str]:
    errors, tar = _docker_export_tar(image)
    if tar is None:
        return errors
    with tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            if not _should_scan_path(member.name, member.mode):
                continue
            extracted = tar.extractfile(member)
            if extracted is None:
                continue
            head = extracted.read(20)
            machine = elf_machine(head)
            if machine is None:
                continue
            if machine != EM_AARCH64:
                path = member.name.lstrip("./")
                errors.append(f"{image}: non-aarch64 ELF {path}: e_machine={machine}")
    return errors


def _read_file_from_tar(tar: tarfile.TarFile, container_path: str) -> bytes | None:
    candidates = [
        container_path.lstrip("/"),
        container_path if container_path.startswith(".") else f".{container_path}",
    ]
    for key in candidates:
        try:
            member = tar.getmember(key)
        except KeyError:
            continue
        extracted = tar.extractfile(member)
        if extracted is None:
            return None
        return extracted.read()
    return None


def _sha256_in_image(image: str, container_path: str) -> str | None:
    _errors, tar = _docker_export_tar(image)
    if tar is None:
        return None
    with tar:
        data = _read_file_from_tar(tar, container_path)
    if data is None:
        return None
    return hashlib.sha256(data).hexdigest()


def _elf_machine_in_image(image: str, container_path: str) -> int | None:
    _errors, tar = _docker_export_tar(image)
    if tar is None:
        return None
    with tar:
        data = _read_file_from_tar(tar, container_path)
    if data is None:
        return None
    return elf_machine(data[:20])


def verify_pinned_manifest(image: str, manifest_path: Path) -> list[str]:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for entry in data.get("artifacts", []):
        path = entry["path"]
        expect = entry["sha256"].lower()
        arch_note = entry.get("arch", "aarch64")
        if arch_note != "aarch64":
            continue
        actual = _sha256_in_image(image, path)
        if actual is None:
            if entry.get("optional"):
                continue
            errors.append(f"{image}: missing pinned artifact {path}")
            continue
        if actual.lower() != expect:
            errors.append(
                f"{image}: sha256 mismatch for {path}: expected {expect}, got {actual}"
            )
        machine = _elf_machine_in_image(image, path)
        if machine is not None and machine != EM_AARCH64:
            errors.append(f"{image}: pinned ELF not aarch64: {path}: e_machine={machine}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pinned-manifest",
        type=Path,
        help="JSON manifest of aarch64 artifact paths and sha256 digests",
    )
    parser.add_argument("images", nargs="+", help="Docker image tags to scan")
    args = parser.parse_args()

    all_errors: list[str] = []
    for image in args.images:
        all_errors.extend(scan_image_elf(image))
        if args.pinned_manifest and args.pinned_manifest.is_file():
            all_errors.extend(verify_pinned_manifest(image, args.pinned_manifest))

    if all_errors:
        for err in all_errors:
            print(err, file=sys.stderr)
        return 1
    print(f"check-arm64-native: OK ({len(args.images)} image(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())