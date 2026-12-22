"""MpEngineDb container: decrypt pages and replay WAL into a plaintext SQLite image.

Pure library: no Django, no sqlite3. Evidence paths are read-only. The plaintext
image is written to a private temp file (mode 0600) that is always deleted when
the context manager exits (success or failure).

Format (Spec v2 §5.3 steps 1–4):
- Page size from plaintext header bytes 16–17 (big-endian u16; 1 means 65536).
- Known RC4 keys from ``known_keys.json`` (never inlined in code).
- Page 1: XOR keystream on bytes 0–15 and 24..end (bytes 16–23 stay clear).
- Other pages: full-page XOR.
- WAL header/frame headers are plaintext; checksums cover encrypted frame bytes.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator, Sequence

SQLITE_MAGIC = b"SQLite format 3\x00"
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683

_DEFAULT_KEYS_PATH = Path(__file__).resolve().parent / "known_keys.json"


class ContainerError(Exception):
    """Clean failure with a plain reason string (no unhandled stack for callers)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class ContainerStats:
    """Facts about a decrypt + WAL replay (for parse stats / tests)."""

    page_size: int
    protection: str  # "none" | "rc4"
    key_source: str  # "" | "known:<id>"
    db_pages: int
    db_sha256_before: str
    db_sha256_after: str
    wal_path: str | None
    wal_sha256_before: str | None
    wal_sha256_after: str | None
    wal_header_valid: bool
    wal_frames_total: int
    wal_frames_committed: int
    wal_note: str
    set_header_change_counter: bool


@dataclass(frozen=True)
class _KnownKey:
    key_id: str
    key: bytes


@dataclass
class _WalFrame:
    index: int  # 1-based
    pgno: int
    commit: int
    data: bytes  # encrypted page bytes
    valid: bool


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rc4_keystream(key: bytes, length: int) -> bytes:
    """RC4 KSA/PRGA: return the first ``length`` keystream bytes (clean-room)."""
    if not key:
        raise ContainerError("empty RC4 key")
    s = list(range(256))
    j = 0
    key_len = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % key_len]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(length)
    for n in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _xor_bytes(data: bytes, mask: bytes) -> bytes:
    """XOR two equal-length byte strings via a single big-integer XOR."""
    n = len(data)
    if len(mask) != n:
        raise ContainerError("XOR length mismatch")
    return (int.from_bytes(data, "little") ^ int.from_bytes(mask, "little")).to_bytes(
        n, "little"
    )


def _page1_mask(keystream: bytes, page_size: int) -> bytes:
    """Build the page-1 XOR mask: ks[0:16], zeros at 16..23, ks[0..] from byte 24."""
    if len(keystream) < page_size - 8:
        raise ContainerError("keystream too short for page 1")
    mask = bytearray(page_size)
    mask[0:16] = keystream[0:16]
    # bytes 16–23 stay zero so XOR leaves the clear header fields unchanged
    mask[24:page_size] = keystream[0 : page_size - 24]
    return bytes(mask)


def decrypt_page(data: bytes, page_number: int, keystream: bytes) -> bytes:
    """Decrypt one page (1-based page number) with a page-sized keystream."""
    ps = len(data)
    if page_number != 1:
        if len(keystream) < ps:
            raise ContainerError("keystream shorter than page")
        return _xor_bytes(data, keystream[:ps])
    if ps < 24:
        raise ContainerError("page 1 shorter than 24 bytes")
    return _xor_bytes(data, _page1_mask(keystream, ps))


def encrypt_page(data: bytes, page_number: int, keystream: bytes) -> bytes:
    """Encrypt one page (XOR codec; identical to decrypt)."""
    return decrypt_page(data, page_number, keystream)


def read_page_size(db_header: bytes) -> int:
    """Read page size from plaintext bytes 16–17 before any key trial."""
    if len(db_header) < 18:
        raise ContainerError("file shorter than one page: header incomplete")
    raw = struct.unpack(">H", db_header[16:18])[0]
    if raw == 1:
        return 65536
    if raw < 512 or raw > 65536 or (raw & (raw - 1)) != 0:
        raise ContainerError(f"invalid page size field {raw}")
    return raw


def load_known_keys(path: Path | None = None) -> list[_KnownKey]:
    """Load RC4 keys from ``known_keys.json`` (never from inline constants)."""
    keys_path = path or _DEFAULT_KEYS_PATH
    try:
        payload = json.loads(keys_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ContainerError(f"cannot read known keys file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ContainerError(f"invalid known keys JSON: {exc}") from exc
    entries = payload.get("keys")
    if not isinstance(entries, list) or not entries:
        raise ContainerError("known keys file has no keys")
    out: list[_KnownKey] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        key_id = str(entry.get("id") or entry.get("engine_build") or "").strip()
        key_hex = str(entry.get("key_hex") or "").strip()
        if not key_id or not key_hex:
            continue
        try:
            key = bytes.fromhex(key_hex)
        except ValueError as exc:
            raise ContainerError(f"invalid key hex for {key_id}: {exc}") from exc
        if len(key) != 256:
            raise ContainerError(f"key {key_id} must be 256 bytes, got {len(key)}")
        out.append(_KnownKey(key_id=key_id, key=key))
    if not out:
        raise ContainerError("known keys file has no usable keys")
    return out


def _wal_cksum(data: bytes, s0: int, s1: int, big_endian: bool) -> tuple[int, int]:
    """SQLite WAL rolling checksum over 8-byte units."""
    for i in range(0, len(data) - (len(data) % 8), 8):
        if big_endian:
            v0 = struct.unpack(">I", data[i : i + 4])[0]
            v1 = struct.unpack(">I", data[i + 4 : i + 8])[0]
        else:
            v0 = struct.unpack("<I", data[i : i + 4])[0]
            v1 = struct.unpack("<I", data[i + 4 : i + 8])[0]
        s0 = (s0 + v0 + s1) & 0xFFFFFFFF
        s1 = (s1 + v1 + s0) & 0xFFFFFFFF
    return s0, s1


def parse_wal(wal: bytes, page_size: int, db_pages: int) -> tuple[list[_WalFrame], str, bool]:
    """Validate WAL checksum chain over encrypted frame bytes; return frames + note."""
    if len(wal) < 32:
        return [], "too short", False

    magic = struct.unpack(">I", wal[0:4])[0]
    if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
        return [], "bad magic", False

    wps = struct.unpack(">I", wal[8:12])[0]
    if wps != page_size:
        return [], f"page size {wps} != db page size {page_size}", False

    salt1 = struct.unpack(">I", wal[16:20])[0]
    salt2 = struct.unpack(">I", wal[20:24])[0]
    c1 = struct.unpack(">I", wal[24:28])[0]
    c2 = struct.unpack(">I", wal[28:32])[0]
    big = (magic & 1) != 0

    s0, s1 = _wal_cksum(wal[:24], 0, 0, big)
    header_ok = s0 == c1 and s1 == c2
    note = "" if header_ok else "header checksum invalid"

    frame_size = 24 + page_size
    total_frames = (len(wal) - 32) // frame_size
    max_pages = db_pages + total_frames

    frames: list[_WalFrame] = []
    offset = 32
    chain_ok = header_ok
    idx = 0
    while offset + frame_size <= len(wal):
        idx += 1
        pgno = struct.unpack(">I", wal[offset : offset + 4])[0]
        commit = struct.unpack(">I", wal[offset + 4 : offset + 8])[0]
        fs1 = struct.unpack(">I", wal[offset + 8 : offset + 12])[0]
        fs2 = struct.unpack(">I", wal[offset + 12 : offset + 16])[0]
        k1 = struct.unpack(">I", wal[offset + 16 : offset + 20])[0]
        k2 = struct.unpack(">I", wal[offset + 20 : offset + 24])[0]
        data = wal[offset + 24 : offset + 24 + page_size]

        if chain_ok:
            if fs1 != salt1 or fs2 != salt2:
                chain_ok = False
                if not note:
                    note = f"frame {idx} invalid: salt mismatch"
            else:
                s0, s1 = _wal_cksum(wal[offset : offset + 8], s0, s1, big)
                # Checksums cover the stored (encrypted) page bytes.
                s0, s1 = _wal_cksum(data, s0, s1, big)
                if s0 != k1 or s1 != k2:
                    chain_ok = False
                    if not note:
                        note = f"frame {idx} invalid: checksum mismatch"
                elif pgno == 0:
                    chain_ok = False
                    if not note:
                        note = f"frame {idx} invalid: pgno 0"
                elif pgno > max_pages:
                    chain_ok = False
                    if not note:
                        note = f"frame {idx} invalid: pgno {pgno} > max {max_pages}"
                elif commit > max_pages:
                    chain_ok = False
                    if not note:
                        note = f"frame {idx} invalid: commit {commit} > max {max_pages}"

        frames.append(
            _WalFrame(index=idx, pgno=pgno, commit=commit, data=data, valid=chain_ok)
        )
        offset += frame_size

    last_commit_idx = 0
    for frame in frames:
        if frame.valid and frame.commit > 0:
            last_commit_idx = frame.index
    for frame in frames:
        if frame.valid and frame.index > last_commit_idx:
            frame.valid = False

    committed = sum(1 for f in frames if f.valid)
    if not note and committed < len(frames):
        note = f"{len(frames) - committed} uncommitted trailing frames"

    return frames, note, header_ok


def _select_keystream(
    page1: bytes,
    page_size: int,
    known_keys: Sequence[_KnownKey],
) -> tuple[bytes | None, str, str]:
    """Return (keystream_or_None, protection, key_source)."""
    if page1[:16] == SQLITE_MAGIC:
        return None, "none", ""

    for entry in known_keys:
        try:
            ks = _rc4_keystream(entry.key, page_size)
        except ContainerError:
            continue
        plain = decrypt_page(page1, 1, ks)
        if plain[:16] == SQLITE_MAGIC:
            return ks, "rc4", f"known:{entry.key_id}"

    raise ContainerError("MpEngineDb key not recognised (engine build unknown)")


def _stream_decrypt_to_file(
    db_fh: BinaryIO,
    out_fh: BinaryIO,
    *,
    page_size: int,
    db_pages: int,
    keystream: bytes | None,
) -> None:
    """Decrypt DB pages from ``db_fh`` into ``out_fh`` one page at a time."""
    page1_mask = (
        _page1_mask(keystream, page_size) if keystream is not None else b""
    )
    for i in range(db_pages):
        page = db_fh.read(page_size)
        if len(page) != page_size:
            raise ContainerError("truncated database while reading pages")
        if keystream is None:
            out_fh.write(page)
        elif i == 0:
            out_fh.write(_xor_bytes(page, page1_mask))
        else:
            out_fh.write(_xor_bytes(page, keystream[:page_size]))


def _apply_frames_to_file(
    out_path: Path,
    frames: Sequence[_WalFrame],
    page_size: int,
    keystream: bytes | None,
    db_pages: int,
) -> int:
    """Apply committed WAL frames onto the plaintext image file; return count."""
    max_pages = db_pages + len(frames)
    committed = 0
    with out_path.open("r+b") as fh:
        for frame in frames:
            if not frame.valid or frame.pgno == 0 or frame.pgno > max_pages:
                continue
            if frame.commit > max_pages:
                continue
            plain = (
                decrypt_page(frame.data, frame.pgno, keystream)
                if keystream is not None
                else frame.data
            )
            need = frame.pgno * page_size
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size < need:
                fh.write(b"\x00" * (need - size))
            fh.seek((frame.pgno - 1) * page_size)
            fh.write(plain)
            committed += 1
            if frame.commit > 0:
                commit_bytes = frame.commit * page_size
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size > commit_bytes:
                    fh.truncate(commit_bytes)
                elif size < commit_bytes:
                    fh.write(b"\x00" * (commit_bytes - size))
    return committed


def materialize_image(
    db_bytes: bytes,
    wal_bytes: bytes | None = None,
    *,
    known_keys: Sequence[_KnownKey] | None = None,
    keys_path: Path | None = None,
) -> tuple[bytes, ContainerStats]:
    """Decrypt DB bytes and replay WAL; return plaintext image + stats.

    Convenience API for small fixtures/tests. Large evidence should use
    :func:`open_plaintext`, which streams pages to a temp file.
    """
    if len(db_bytes) < 512:
        raise ContainerError(f"file shorter than one page: size {len(db_bytes)}")

    page_size = read_page_size(db_bytes)
    if len(db_bytes) % page_size != 0:
        raise ContainerError(
            f"file size {len(db_bytes)} is not a multiple of page size {page_size}"
        )

    db_pages = len(db_bytes) // page_size
    keys = list(known_keys) if known_keys is not None else load_known_keys(keys_path)
    keystream, protection, key_source = _select_keystream(
        db_bytes[:page_size], page_size, keys
    )

    image = bytearray()
    for i in range(db_pages):
        page = db_bytes[i * page_size : (i + 1) * page_size]
        if keystream is not None:
            image.extend(decrypt_page(page, i + 1, keystream))
        else:
            image.extend(page)

    wal_note = "no WAL"
    wal_header_valid = False
    wal_frames_total = 0
    wal_frames_committed = 0
    set_change_counter = False

    if wal_bytes:
        frames, wal_note, wal_header_valid = parse_wal(wal_bytes, page_size, db_pages)
        wal_frames_total = len(frames)
        if not wal_note and not frames:
            wal_note = "header-only"
        max_pages = db_pages + len(frames)
        for frame in frames:
            if not frame.valid or frame.pgno == 0 or frame.pgno > max_pages:
                continue
            if frame.commit > max_pages:
                continue
            plain = (
                decrypt_page(frame.data, frame.pgno, keystream)
                if keystream is not None
                else frame.data
            )
            need = frame.pgno * page_size
            if len(image) < need:
                image.extend(b"\x00" * (need - len(image)))
            start = (frame.pgno - 1) * page_size
            image[start : start + page_size] = plain
            wal_frames_committed += 1
            if frame.commit > 0:
                commit_bytes = frame.commit * page_size
                if len(image) > commit_bytes:
                    del image[commit_bytes:]
                elif len(image) < commit_bytes:
                    image.extend(b"\x00" * (commit_bytes - len(image)))
        if wal_frames_committed > 0:
            set_change_counter = True

    if protection == "rc4" or set_change_counter:
        if len(image) >= 20:
            image[18] = 1
            image[19] = 1
            set_change_counter = True

    stats = ContainerStats(
        page_size=page_size,
        protection=protection,
        key_source=key_source,
        db_pages=db_pages,
        db_sha256_before="",
        db_sha256_after="",
        wal_path=None,
        wal_sha256_before=None,
        wal_sha256_after=None,
        wal_header_valid=wal_header_valid,
        wal_frames_total=wal_frames_total,
        wal_frames_committed=wal_frames_committed,
        wal_note=wal_note,
        set_header_change_counter=set_change_counter,
    )
    return bytes(image), stats


@contextmanager
def open_plaintext(
    db_path: Path | str,
    wal_path: Path | str | None = None,
    *,
    keys_path: Path | None = None,
    known_keys: Sequence[_KnownKey] | None = None,
) -> Iterator[tuple[Path, ContainerStats]]:
    """Read evidence read-only, yield a temp plaintext image path, then delete it.

    Streams DB pages into the temp file (one page at a time). Hashes the DB and
    WAL before and after reading. Raises :class:`ContainerError` with a plain
    reason on failure. The temp file is removed on both success and failure.
    """
    db = Path(db_path)
    wal = Path(wal_path) if wal_path else None
    temp_path: Path | None = None
    fd = -1

    try:
        if not db.is_file():
            raise ContainerError(f"database path is not a regular file: {db}")
        if wal is not None and not wal.is_file():
            raise ContainerError(f"WAL path is not a regular file: {wal}")

        db_before = _sha256_file(db)
        wal_before = _sha256_file(wal) if wal is not None else None

        db_size = db.stat().st_size
        if db_size < 512:
            raise ContainerError(f"file shorter than one page: size {db_size}")

        with db.open("rb") as db_fh:
            header = db_fh.read(24)
            if len(header) < 18:
                raise ContainerError("file shorter than one page: header incomplete")
            page_size = read_page_size(header)
            if db_size % page_size != 0:
                raise ContainerError(
                    f"file size {db_size} is not a multiple of page size {page_size}"
                )
            db_pages = db_size // page_size
            db_fh.seek(0)
            page1 = db_fh.read(page_size)
            if len(page1) != page_size:
                raise ContainerError("truncated database while reading page 1")

            keys = (
                list(known_keys)
                if known_keys is not None
                else load_known_keys(keys_path)
            )
            keystream, protection, key_source = _select_keystream(
                page1, page_size, keys
            )

            fd, name = tempfile.mkstemp(prefix="mpenginedb-", suffix=".sqlite")
            temp_path = Path(name)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as out_fh:
                fd = -1
                db_fh.seek(0)
                _stream_decrypt_to_file(
                    db_fh,
                    out_fh,
                    page_size=page_size,
                    db_pages=db_pages,
                    keystream=keystream,
                )

        wal_bytes: bytes | None = None
        if wal is not None:
            try:
                wal_bytes = wal.read_bytes()
            except OSError as exc:
                raise ContainerError(f"cannot read WAL: {exc}") from exc

        db_after = _sha256_file(db)
        wal_after = _sha256_file(wal) if wal is not None else None
        if db_before != db_after:
            raise ContainerError("database changed while reading (hash mismatch)")
        if wal is not None and wal_before != wal_after:
            raise ContainerError("WAL changed while reading (hash mismatch)")

        wal_note = "no WAL"
        wal_header_valid = False
        wal_frames_total = 0
        wal_frames_committed = 0
        set_change_counter = False

        if wal_bytes:
            frames, wal_note, wal_header_valid = parse_wal(
                wal_bytes, page_size, db_pages
            )
            wal_frames_total = len(frames)
            if not wal_note and not frames:
                wal_note = "header-only"
            wal_frames_committed = _apply_frames_to_file(
                temp_path, frames, page_size, keystream, db_pages
            )
            if wal_frames_committed > 0:
                set_change_counter = True

        if protection == "rc4" or set_change_counter:
            with temp_path.open("r+b") as fh:
                fh.seek(18)
                fh.write(b"\x01\x01")
            set_change_counter = True

        stats = ContainerStats(
            page_size=page_size,
            protection=protection,
            key_source=key_source,
            db_pages=db_pages,
            db_sha256_before=db_before,
            db_sha256_after=db_after,
            wal_path=str(wal) if wal is not None else None,
            wal_sha256_before=wal_before,
            wal_sha256_after=wal_after,
            wal_header_valid=wal_header_valid,
            wal_frames_total=wal_frames_total,
            wal_frames_committed=wal_frames_committed,
            wal_note=wal_note,
            set_header_change_counter=set_change_counter,
        )
        yield temp_path, stats
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def hash_path(path: Path | str) -> str:
    """SHA-256 hex digest of a file (for AC-8 tests)."""
    return _sha256_file(Path(path))


def hash_bytes(data: bytes) -> str:
    """SHA-256 hex digest of bytes."""
    return _sha256_bytes(data)
