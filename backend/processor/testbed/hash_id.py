"""Salted file identifiers — never emit paths or raw SHA of content alone."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from processor.testbed import SALT_FILENAME


def load_or_create_salt(results_dir: Path) -> bytes:
    """Persist a local HMAC salt beside results so run-to-run ids stay stable."""
    results_dir.mkdir(parents=True, exist_ok=True)
    salt_path = results_dir / SALT_FILENAME
    if salt_path.is_file():
        data = salt_path.read_bytes()
        if len(data) >= 16:
            return data
    salt = secrets.token_bytes(32)
    salt_path.write_bytes(salt)
    try:
        os.chmod(salt_path, 0o600)
    except OSError:
        pass
    return salt


def file_id_for_path(file_path: Path, salt: bytes, *, chunk_size: int = 1024 * 1024) -> str:
    """HMAC-SHA256 of file bytes with the local salt (hex digest)."""
    digest = hmac.new(salt, digestmod=hashlib.sha256)
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def file_id_for_bytes(data: bytes, salt: bytes) -> str:
    return hmac.new(salt, data, hashlib.sha256).hexdigest()
