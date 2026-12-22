"""Test-only synthetic MpEngineDb fixture builder.

Independent RC4 encryption lives here so production ``container.py`` is not the
encryptor under test. Builds plain SQLite with the eight v1 table schemas,
optional WAL chains (good and deliberately broken), and encrypted images.
Placeholder rows only (contoso / WS-01 / alice). Never used by the parser.
"""

from __future__ import annotations

import sqlite3
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path

# Independent RC4 (test-side only; do not import container._rc4_keystream).
def _test_rc4_keystream(key: bytes, length: int) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(length)
    for n in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _test_xor_bytes(data: bytes, mask: bytes) -> bytes:
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(mask, "little")).to_bytes(
        n, "little"
    )


def _test_page1_mask(keystream: bytes, page_size: int) -> bytes:
    mask = bytearray(page_size)
    mask[0:16] = keystream[0:16]
    mask[24:page_size] = keystream[0 : page_size - 24]
    return bytes(mask)


def _test_encrypt_page(data: bytes, page_number: int, keystream: bytes) -> bytes:
    ps = len(data)
    if page_number != 1:
        return _test_xor_bytes(data, keystream[:ps])
    return _test_xor_bytes(data, _test_page1_mask(keystream, ps))


def _wal_cksum(data: bytes, s0: int, s1: int, big_endian: bool) -> tuple[int, int]:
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


EIGHT_TABLE_DDL = """
CREATE TABLE AttributePersistContext (
    FilePath TEXT,
    Context TEXT,
    InsertTime INTEGER,
    ExpireTime INTEGER
);
CREATE TABLE RollingQueuesTables (
    Name TEXT,
    Namespace TEXT
);
CREATE TABLE RollingQueuesValues (
    EntryTable TEXT,
    EntryKey TEXT,
    EntryValue TEXT,
    InsertTime INTEGER,
    ExpireTime INTEGER
);
CREATE TABLE FileHashes (
    SHA1 BLOB,
    MD5 BLOB,
    SHA256 BLOB,
    Ssdeep TEXT,
    VSN INTEGER,
    FileID INTEGER,
    USN INTEGER,
    InstanceTime INTEGER,
    LSH BLOB,
    CRC INTEGER
);
CREATE TABLE BackupProcessInfo (
    FilePath TEXT,
    InstanceTime INTEGER,
    FirstStartTime INTEGER,
    NextUsn INTEGER,
    AutomaticRemovalPolicy INTEGER,
    ImpactedCbpNamespaces TEXT
);
CREATE TABLE FileLowFiAsync (
    FileName TEXT,
    InstanceTime INTEGER,
    SigSeq INTEGER,
    SigSha BLOB,
    SigIsSync INTEGER
);
CREATE TABLE ProcessBlockHistory (
    TimeStamp INTEGER,
    ProcessPath TEXT,
    TargetPath TEXT,
    RuleId TEXT,
    IsAudit INTEGER,
    Action INTEGER,
    ProcessTaintReason INTEGER,
    ProcessIntegrity INTEGER
);
CREATE TABLE BmProcessInfo (
    ProcessStartTime INTEGER,
    Pid INTEGER,
    ImageFileName TEXT,
    CmdLine TEXT,
    PpidHash BLOB,
    Flags INTEGER,
    MonitoringFlags INTEGER
);
CREATE TABLE RansomwareDetections (
    DetectionTime INTEGER,
    RemediationCompleteTime INTEGER,
    DetectionGuid BLOB,
    LastKnownGoodTime INTEGER,
    NextUsn INTEGER,
    ImpactedCbpNamespaces TEXT
);
"""


PLACEHOLDER_SEED_SQL = """
INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
VALUES ('C:\\Users\\alice\\AppData\\Local\\Temp\\contoso.exe', 'UnsignedPe', 133000000000000000, 133100000000000000);
INSERT INTO RollingQueuesTables(Name, Namespace) VALUES ('Tech-pid', 'contoso');
INSERT INTO RollingQueuesValues(EntryTable, EntryKey, EntryValue, InsertTime, ExpireTime)
VALUES ('Tech-pid:contoso', 'pid:4242,ProcessStart:133000000000000000', 'T1059.001', 133000000000000000, 133100000000000000);
-- On disk the SHA1 column holds MD5 and the MD5 column holds SHA-1 (swapped).
INSERT INTO FileHashes(SHA1, MD5, SHA256, Ssdeep, VSN, FileID, USN, InstanceTime, LSH, CRC)
VALUES (X'00112233445566778899aabbccddeeff',
        X'00112233445566778899aabbccddeeff00112233',
        X'00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
        '3:abc:def', 0x12345678, 1001, 42, 133000000000000000, X'00', 1);
INSERT INTO BackupProcessInfo(FilePath, InstanceTime, FirstStartTime, NextUsn, AutomaticRemovalPolicy, ImpactedCbpNamespaces)
VALUES ('C:\\Windows\\Temp\\ws-01-drop.exe', 133000000000000000, 133000000000000000, 99, 0, 'contoso');
INSERT INTO FileLowFiAsync(FileName, InstanceTime, SigSeq, SigSha, SigIsSync)
VALUES ('contoso.dll', 133000000000000000, 1, X'aabb', 0);
INSERT INTO ProcessBlockHistory(TimeStamp, ProcessPath, TargetPath, RuleId, IsAudit, Action, ProcessTaintReason, ProcessIntegrity)
VALUES (133000000000000000, 'C:\\Users\\alice\\tool.exe', 'C:\\Temp\\target.bin',
        'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', 1, 1, 0, 8192);
INSERT INTO BmProcessInfo(ProcessStartTime, Pid, ImageFileName, CmdLine, PpidHash, Flags, MonitoringFlags)
VALUES (133000000000000000, 4242, 'C:\\Users\\alice\\tool.exe', 'tool.exe --contoso', X'01', 0, 0);
INSERT INTO RansomwareDetections(DetectionTime, RemediationCompleteTime, DetectionGuid, LastKnownGoodTime, NextUsn, ImpactedCbpNamespaces)
VALUES (133000000000000000, 133000000000000001,
        X'00112233445566778899aabbccddeeff', 133000000000000000, 100, 'contoso');
"""


@dataclass
class SyntheticBundle:
    """Paths produced by :func:`build_bundle`."""

    directory: Path
    db_path: Path
    wal_path: Path | None
    plain_db_bytes: bytes
    page_size: int
    key: bytes | None


def encrypt_db_bytes(plain: bytes, key: bytes, page_size: int) -> bytes:
    """Encrypt a full DB image with the independent test RC4 codec."""
    if len(plain) % page_size != 0:
        raise ValueError("plain size must be a multiple of page size")
    ks = _test_rc4_keystream(key, page_size)
    out = bytearray()
    pages = len(plain) // page_size
    for i in range(pages):
        page = plain[i * page_size : (i + 1) * page_size]
        out.extend(_test_encrypt_page(page, i + 1, ks))
    return bytes(out)


def recompute_wal_checksums(
    wal: bytearray,
    page_size: int,
    *,
    encrypt_key: bytes | None = None,
    corrupt_frame_at: int = 0,
    salt_mismatch_at: int = 0,
    truncate_final_frame: bool = False,
    uncommitted_frames: int = 0,
) -> bytes:
    """Rewrite WAL frame checksums over stored (optionally encrypted) page bytes."""
    if len(wal) < 32:
        return bytes(wal)

    magic = struct.unpack(">I", wal[0:4])[0]
    big = (magic & 1) != 0
    salt1 = struct.unpack(">I", wal[16:20])[0]
    salt2 = struct.unpack(">I", wal[20:24])[0]
    ks = _test_rc4_keystream(encrypt_key, page_size) if encrypt_key else None

    s0, s1 = _wal_cksum(wal[:24], 0, 0, big)
    struct.pack_into(">I", wal, 24, s0)
    struct.pack_into(">I", wal, 28, s1)

    offset = 32
    frame_idx = 0
    last_frame_off = None
    while offset + 24 + page_size <= len(wal):
        frame_idx += 1
        last_frame_off = offset
        pgno = struct.unpack(">I", wal[offset : offset + 4])[0]
        data = bytes(wal[offset + 24 : offset + 24 + page_size])
        if ks is not None:
            data = _test_encrypt_page(data, int(pgno), ks)
            wal[offset + 24 : offset + 24 + page_size] = data

        if salt_mismatch_at and frame_idx == salt_mismatch_at:
            struct.pack_into(">I", wal, offset + 8, salt1 ^ 0xFFFFFFFF)
            struct.pack_into(">I", wal, offset + 12, salt2 ^ 0xFFFFFFFF)

        if corrupt_frame_at and frame_idx == corrupt_frame_at:
            # Advance true chain state, then store a wrong checksum.
            s0, s1 = _wal_cksum(wal[offset : offset + 8], s0, s1, big)
            s0, s1 = _wal_cksum(data, s0, s1, big)
            struct.pack_into(">I", wal, offset + 16, s0 ^ 0xDEADBEEF)
            struct.pack_into(">I", wal, offset + 20, s1)
        else:
            s0, s1 = _wal_cksum(wal[offset : offset + 8], s0, s1, big)
            s0, s1 = _wal_cksum(data, s0, s1, big)
            struct.pack_into(">I", wal, offset + 16, s0)
            struct.pack_into(">I", wal, offset + 20, s1)
        offset += 24 + page_size

    extras = bytearray()
    for _ in range(uncommitted_frames):
        extra = bytearray(24 + page_size)
        if last_frame_off is not None:
            extra[:] = wal[last_frame_off : last_frame_off + 24 + page_size]
        else:
            struct.pack_into(">I", extra, 0, 2)
            struct.pack_into(">I", extra, 8, salt1)
            struct.pack_into(">I", extra, 12, salt2)
        struct.pack_into(">I", extra, 4, 0)  # commit = 0
        s0, s1 = _wal_cksum(extra[:8], s0, s1, big)
        s0, s1 = _wal_cksum(extra[24:], s0, s1, big)
        struct.pack_into(">I", extra, 16, s0)
        struct.pack_into(">I", extra, 20, s1)
        extras.extend(extra)

    out = bytes(wal) + bytes(extras)
    if truncate_final_frame and len(out) > 32 + page_size:
        # Drop the last few bytes of the final frame body.
        return out[: -(page_size // 4)]
    return out


def build_bundle(
    *,
    page_size: int = 4096,
    encrypt: bool = True,
    key: bytes | None = None,
    seed: bool = True,
    keep_wal: bool = False,
    after_checkpoint_sql: str | None = None,
    before_checkpoint_sql: str | None = None,
    wal_extension: str = "-wal",
    corrupt_frame_at: int = 0,
    salt_mismatch_at: int = 0,
    truncate_final_frame: bool = False,
    uncommitted_frames: int = 0,
    empty_wal: bool = False,
    header_only_wal: bool = False,
    directory: Path | None = None,
) -> SyntheticBundle:
    """Build a synthetic mpenginedb.db (+ optional WAL) under ``directory``."""
    if encrypt and key is None:
        raise ValueError("encrypt=True requires a key")
    if page_size not in (4096, 65536) and page_size != 1:
        # Allow other powers of two for experiments; tests use 4096 and 65536.
        pass

    out_dir = directory or Path(tempfile.mkdtemp(prefix="mpenginedb-synth-"))
    out_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="mpenginedb-work-"))
    plain_path = work / "plain.db"

    conn = sqlite3.connect(plain_path)
    try:
        conn.execute(f"PRAGMA page_size = {int(page_size)}")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA wal_autocheckpoint = 0")
        conn.executescript(EIGHT_TABLE_DDL)
        if seed:
            conn.executescript(PLACEHOLDER_SEED_SQL)
        if before_checkpoint_sql:
            conn.executescript(before_checkpoint_sql)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        if after_checkpoint_sql:
            # Separate auto-committed statements so SQLite emits multiple WAL frames.
            for stmt in after_checkpoint_sql.split(";"):
                stmt = stmt.strip()
                if stmt:
                    conn.execute(stmt)
                    conn.commit()
        # Read while open so a post-checkpoint WAL (after_checkpoint) is preserved.
        plain = plain_path.read_bytes()
        wal_src = Path(str(plain_path) + "-wal")
        wal_bytes = wal_src.read_bytes() if wal_src.is_file() else b""
    finally:
        conn.close()

    if empty_wal:
        wal_bytes = b""
    elif header_only_wal:
        if len(wal_bytes) >= 32:
            wal_bytes = wal_bytes[:32]
        else:
            # Minimal LE-checksum WAL header with matching page size.
            hdr = bytearray(32)
            struct.pack_into(">I", hdr, 0, 0x377F0682)
            struct.pack_into(">I", hdr, 4, 3007000)
            struct.pack_into(">I", hdr, 8, page_size)
            s0, s1 = _wal_cksum(hdr[:24], 0, 0, False)
            struct.pack_into(">I", hdr, 24, s0)
            struct.pack_into(">I", hdr, 28, s1)
            wal_bytes = bytes(hdr)

    want_wal = keep_wal or bool(after_checkpoint_sql) or empty_wal or header_only_wal
    if want_wal and wal_bytes is not None:
        wal_mut = bytearray(wal_bytes)
        wal_out = recompute_wal_checksums(
            wal_mut,
            page_size,
            encrypt_key=key if encrypt else None,
            corrupt_frame_at=corrupt_frame_at,
            salt_mismatch_at=salt_mismatch_at,
            truncate_final_frame=truncate_final_frame,
            uncommitted_frames=uncommitted_frames,
        )
    else:
        wal_out = b""

    db_bytes = encrypt_db_bytes(plain, key, page_size) if encrypt else plain
    db_path = out_dir / "mpenginedb.db"
    db_path.write_bytes(db_bytes)

    wal_path: Path | None = None
    if want_wal:
        wal_path = out_dir / f"mpenginedb.db{wal_extension}"
        wal_path.write_bytes(wal_out)

    # Cleanup work dir (best-effort).
    for p in work.glob("*"):
        try:
            p.unlink()
        except OSError:
            pass
    try:
        work.rmdir()
    except OSError:
        pass

    return SyntheticBundle(
        directory=out_dir,
        db_path=db_path,
        wal_path=wal_path,
        plain_db_bytes=plain,
        page_size=page_size,
        key=key,
    )


def pad_encrypted_to_size(db_bytes: bytes, key: bytes, page_size: int, target_bytes: int) -> bytes:
    """Append encrypted zero pages so the image reaches ``target_bytes`` (AC-14)."""
    if target_bytes < len(db_bytes):
        raise ValueError("target smaller than source")
    if target_bytes % page_size != 0:
        raise ValueError("target must be a multiple of page size")
    ks = _test_rc4_keystream(key, page_size)
    out = bytearray(db_bytes)
    next_pgno = len(db_bytes) // page_size + 1
    zero = b"\x00" * page_size
    while len(out) < target_bytes:
        out.extend(_test_encrypt_page(zero, next_pgno, ks))
        next_pgno += 1
    return bytes(out)


def write_large_encrypted(
    path: Path,
    key: bytes,
    *,
    page_size: int = 4096,
    size_bytes: int,
) -> Path:
    """Create a large encrypted synthetic DB at ``path`` for performance tests."""
    bundle = build_bundle(page_size=page_size, encrypt=True, key=key, seed=True, keep_wal=False)
    padded = pad_encrypted_to_size(bundle.db_path.read_bytes(), key, page_size, size_bytes)
    path.write_bytes(padded)
    try:
        bundle.db_path.unlink()
        bundle.directory.rmdir()
    except OSError:
        pass
    return path
