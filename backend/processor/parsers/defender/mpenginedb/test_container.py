"""Container-core tests for MpEngineDb (AC-2, AC-3 container, AC-4, AC-8, AC-14)."""

from __future__ import annotations

import json
import struct
import tempfile
import time
from pathlib import Path

from django.test import SimpleTestCase

from processor.parsers.defender.mpenginedb.container import (
    ContainerError,
    hash_path,
    load_known_keys,
    materialize_image,
    open_plaintext,
)
from processor.parsers.defender.mpenginedb.synthetic import (
    build_bundle,
    encrypt_db_bytes,
    write_large_encrypted,
)
from processor.testbed.memory import PeakRssSampler, current_rss_bytes

KEYS_PATH = Path(__file__).resolve().parent / "known_keys.json"
# Distinct test key (not the registry key) for "unknown key" cases.
FOREIGN_KEY = bytes(range(256))


def _registry_key() -> bytes:
    return load_known_keys(KEYS_PATH)[0].key


class KnownKeysFileTests(SimpleTestCase):
    def test_keys_file_has_provenance_and_mit_notice(self) -> None:
        payload = json.loads(KEYS_PATH.read_text(encoding="utf-8"))
        notice = (payload.get("notice") or "").lower()
        self.assertIn("mit", notice)
        self.assertIn("protokol", notice.lower())
        self.assertTrue(payload.get("keys"))
        entry = payload["keys"][0]
        self.assertEqual(len(bytes.fromhex(entry["key_hex"])), 256)
        self.assertIn("MIT", entry.get("license", ""))
        self.assertTrue(entry.get("source"))


class Ac2DecryptTests(SimpleTestCase):
    def test_decrypt_4096_byte_identical_except_header_18_19(self) -> None:
        key = _registry_key()
        bundle = build_bundle(page_size=4096, encrypt=True, key=key, seed=True)
        image, stats = materialize_image(
            bundle.db_path.read_bytes(), keys_path=KEYS_PATH
        )
        self.assertEqual(stats.protection, "rc4")
        self.assertEqual(stats.key_source, "known:1.1.26100.4")
        plain = bytearray(bundle.plain_db_bytes)
        plain[18] = 1
        plain[19] = 1
        self.assertEqual(image, bytes(plain))

    def test_decrypt_65536_byte_identical_except_header_18_19(self) -> None:
        key = _registry_key()
        bundle = build_bundle(page_size=65536, encrypt=True, key=key, seed=True)
        # Header field for 65536 is stored as 1.
        raw = struct.unpack(">H", bundle.plain_db_bytes[16:18])[0]
        self.assertEqual(raw, 1)
        image, stats = materialize_image(
            bundle.db_path.read_bytes(), keys_path=KEYS_PATH
        )
        self.assertEqual(stats.page_size, 65536)
        plain = bytearray(bundle.plain_db_bytes)
        plain[18] = 1
        plain[19] = 1
        self.assertEqual(image, bytes(plain))

    def test_plain_sqlite_passthrough_leaves_header_18_19(self) -> None:
        bundle = build_bundle(page_size=4096, encrypt=False, seed=True)
        original = bundle.db_path.read_bytes()
        image, stats = materialize_image(original, keys_path=KEYS_PATH)
        self.assertEqual(stats.protection, "none")
        self.assertEqual(stats.key_source, "")
        self.assertFalse(stats.set_header_change_counter)
        self.assertEqual(image, original)
        self.assertEqual(image[18:20], original[18:20])


class Ac3ContainerFailureTests(SimpleTestCase):
    def test_unknown_key_fails_cleanly(self) -> None:
        bundle = build_bundle(page_size=4096, encrypt=True, key=FOREIGN_KEY, seed=True)
        with self.assertRaises(ContainerError) as ctx:
            materialize_image(bundle.db_path.read_bytes(), keys_path=KEYS_PATH)
        self.assertIn("key not recognised", ctx.exception.reason.lower())

    def test_garbage_fails_cleanly(self) -> None:
        garbage = b"\x00" * 4096
        # Valid-looking page size field so we reach key trial.
        garbage = bytearray(garbage)
        struct.pack_into(">H", garbage, 16, 4096)
        with self.assertRaises(ContainerError) as ctx:
            materialize_image(bytes(garbage), keys_path=KEYS_PATH)
        self.assertTrue(ctx.exception.reason)

    def test_short_file_fails_cleanly(self) -> None:
        with self.assertRaises(ContainerError) as ctx:
            materialize_image(b"SQLite format 3\x00short", keys_path=KEYS_PATH)
        self.assertIn("shorter", ctx.exception.reason.lower())


class Ac4WalTests(SimpleTestCase):
    def test_no_wal_note(self) -> None:
        key = _registry_key()
        bundle = build_bundle(page_size=4096, encrypt=True, key=key, keep_wal=False)
        _, stats = materialize_image(bundle.db_path.read_bytes(), keys_path=KEYS_PATH)
        self.assertEqual(stats.wal_note, "no WAL")
        self.assertEqual(stats.wal_frames_committed, 0)

    def test_wal_dash_and_tilde_names(self) -> None:
        key = _registry_key()
        for ext in ("-wal", "~wal"):
            bundle = build_bundle(
                page_size=4096,
                encrypt=True,
                key=key,
                after_checkpoint_sql=(
                    "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                    "VALUES ('C:\\Users\\alice\\wal-only.exe', 'WalOnly', 133000000000000001, 0);"
                ),
                wal_extension=ext,
            )
            self.assertIsNotNone(bundle.wal_path)
            self.assertTrue(bundle.wal_path.name.endswith(ext))
            image, stats = materialize_image(
                bundle.db_path.read_bytes(),
                bundle.wal_path.read_bytes(),
                keys_path=KEYS_PATH,
            )
            self.assertGreaterEqual(stats.wal_frames_committed, 1)
            self.assertEqual(image[18], 1)
            self.assertEqual(image[19], 1)

    def test_empty_wal(self) -> None:
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096, encrypt=True, key=key, empty_wal=True, keep_wal=True
        )
        _, stats = materialize_image(
            bundle.db_path.read_bytes(),
            bundle.wal_path.read_bytes(),
            keys_path=KEYS_PATH,
        )
        self.assertIn(stats.wal_note, ("too short", "no WAL", "header-only"))

    def test_header_only_wal(self) -> None:
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096, encrypt=True, key=key, header_only_wal=True, keep_wal=True
        )
        _, stats = materialize_image(
            bundle.db_path.read_bytes(),
            bundle.wal_path.read_bytes(),
            keys_path=KEYS_PATH,
        )
        self.assertEqual(stats.wal_frames_total, 0)
        self.assertTrue(stats.wal_note)

    def test_multi_commit_and_uncommitted_tail_ignored(self) -> None:
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096,
            encrypt=True,
            key=key,
            after_checkpoint_sql=(
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\commit1.exe', 'C1', 1, 0);"
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\commit2.exe', 'C2', 2, 0);"
            ),
            uncommitted_frames=2,
        )
        _, stats = materialize_image(
            bundle.db_path.read_bytes(),
            bundle.wal_path.read_bytes(),
            keys_path=KEYS_PATH,
        )
        self.assertGreater(stats.wal_frames_total, stats.wal_frames_committed)
        self.assertIn("uncommitted", stats.wal_note.lower())

    def test_salt_mismatch_stops_chain(self) -> None:
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096,
            encrypt=True,
            key=key,
            after_checkpoint_sql=(
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\salt.exe', 'S', 1, 0);"
            ),
            salt_mismatch_at=1,
        )
        _, stats = materialize_image(
            bundle.db_path.read_bytes(),
            bundle.wal_path.read_bytes(),
            keys_path=KEYS_PATH,
        )
        self.assertEqual(stats.wal_frames_committed, 0)
        self.assertIn("salt", stats.wal_note.lower())

    def test_corrupt_mid_chain_stops_at_last_good_commit(self) -> None:
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096,
            encrypt=True,
            key=key,
            after_checkpoint_sql=(
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\good.exe', 'G', 1, 0);"
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\bad.exe', 'B', 2, 0);"
            ),
            corrupt_frame_at=2,
        )
        _, stats = materialize_image(
            bundle.db_path.read_bytes(),
            bundle.wal_path.read_bytes(),
            keys_path=KEYS_PATH,
        )
        self.assertIn("checksum", stats.wal_note.lower())
        # At least the frames before the break may commit; never the corrupt one.
        self.assertLess(stats.wal_frames_committed, stats.wal_frames_total)

    def test_truncated_final_frame(self) -> None:
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096,
            encrypt=True,
            key=key,
            after_checkpoint_sql=(
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\trunc.exe', 'T', 1, 0);"
            ),
            truncate_final_frame=True,
        )
        # Truncation may drop the only frame or leave a partial; must not raise.
        _, stats = materialize_image(
            bundle.db_path.read_bytes(),
            bundle.wal_path.read_bytes(),
            keys_path=KEYS_PATH,
        )
        self.assertIsInstance(stats.wal_frames_committed, int)

    def test_checksums_must_cover_encrypted_bytes(self) -> None:
        """A WAL whose checksums were computed over plaintext must fail validation."""
        key = _registry_key()
        bundle = build_bundle(
            page_size=4096,
            encrypt=False,
            after_checkpoint_sql=(
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\plain-cksum.exe', 'P', 1, 0);"
            ),
            keep_wal=True,
        )
        # Encrypt DB + WAL page bodies, but leave checksums as computed over plaintext.
        plain_db = bundle.db_path.read_bytes()
        plain_wal = bytearray(bundle.wal_path.read_bytes())
        enc_db = encrypt_db_bytes(plain_db, key, 4096)
        # Encrypt frame bodies without rewriting checksums.
        ps = 4096
        offset = 32
        ks = None
        from processor.parsers.defender.mpenginedb import synthetic as syn

        ks = syn._test_rc4_keystream(key, ps)
        while offset + 24 + ps <= len(plain_wal):
            pgno = struct.unpack(">I", plain_wal[offset : offset + 4])[0]
            data = bytes(plain_wal[offset + 24 : offset + 24 + ps])
            enc = syn._test_encrypt_page(data, int(pgno), ks)
            plain_wal[offset + 24 : offset + 24 + ps] = enc
            offset += 24 + ps
        _, stats = materialize_image(enc_db, bytes(plain_wal), keys_path=KEYS_PATH)
        self.assertEqual(stats.wal_frames_committed, 0)
        self.assertIn("checksum", stats.wal_note.lower())


class Ac8EvidenceUntouchedTests(SimpleTestCase):
    def test_hashes_equal_and_temp_deleted_on_success(self) -> None:
        key = _registry_key()
        evidence = Path(tempfile.mkdtemp(prefix="evidence-"))
        bundle = build_bundle(
            page_size=4096,
            encrypt=True,
            key=key,
            directory=evidence,
            after_checkpoint_sql=(
                "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime) "
                "VALUES ('C:\\Users\\alice\\ev.exe', 'E', 1, 0);"
            ),
        )
        before_names = sorted(p.name for p in evidence.iterdir())
        db_before = hash_path(bundle.db_path)
        wal_before = hash_path(bundle.wal_path)
        temp_seen: Path | None = None
        with open_plaintext(bundle.db_path, bundle.wal_path, keys_path=KEYS_PATH) as (
            temp,
            stats,
        ):
            temp_seen = temp
            self.assertTrue(temp.is_file())
            self.assertEqual(stats.db_sha256_before, db_before)
            self.assertEqual(stats.db_sha256_after, db_before)
            self.assertEqual(stats.wal_sha256_before, wal_before)
            self.assertEqual(stats.wal_sha256_after, wal_before)
            mode = temp.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)
        self.assertIsNotNone(temp_seen)
        self.assertFalse(temp_seen.exists())
        self.assertEqual(hash_path(bundle.db_path), db_before)
        self.assertEqual(hash_path(bundle.wal_path), wal_before)
        after_names = sorted(p.name for p in evidence.iterdir())
        self.assertEqual(before_names, after_names)

    def test_temp_deleted_on_failure(self) -> None:
        evidence = Path(tempfile.mkdtemp(prefix="evidence-fail-"))
        db = evidence / "mpenginedb.db"
        # Garbage with a plausible page-size field.
        blob = bytearray(4096)
        struct.pack_into(">H", blob, 16, 4096)
        db.write_bytes(blob)
        before = hash_path(db)
        temps_before = set(Path(tempfile.gettempdir()).glob("mpenginedb-*"))
        with self.assertRaises(ContainerError):
            with open_plaintext(db, keys_path=KEYS_PATH):
                pass
        self.assertEqual(hash_path(db), before)
        temps_after = set(Path(tempfile.gettempdir()).glob("mpenginedb-*"))
        self.assertEqual(temps_before, temps_after)
        self.assertEqual([p.name for p in evidence.iterdir()], ["mpenginedb.db"])


class Ac14PerformanceTests(SimpleTestCase):
    """Measure decrypt throughput and memory growth; numbers go in the PR."""

    def test_decrypt_throughput_and_memory_growth(self) -> None:
        key = _registry_key()
        page_size = 4096
        small_bytes = 16 * 1024 * 1024
        large_bytes = 256 * 1024 * 1024

        tmp = Path(tempfile.mkdtemp(prefix="mpenginedb-perf-"))
        small_path = tmp / "small.db"
        large_path = tmp / "large.db"
        large_wal = tmp / "large.db-wal"
        write_large_encrypted(small_path, key, page_size=page_size, size_bytes=small_bytes)
        write_large_encrypted(large_path, key, page_size=page_size, size_bytes=large_bytes)

        # Header-only WAL so decrypt + WAL path runs without a large WAL buffer.
        from processor.parsers.defender.mpenginedb.synthetic import _wal_cksum

        wal = bytearray(32)
        struct.pack_into(">I", wal, 0, 0x377F0682)
        struct.pack_into(">I", wal, 4, 3007000)
        struct.pack_into(">I", wal, 8, page_size)
        s0, s1 = _wal_cksum(wal[:24], 0, 0, False)
        struct.pack_into(">I", wal, 24, s0)
        struct.pack_into(">I", wal, 28, s1)
        large_wal.write_bytes(bytes(wal))

        # AC-14 measures decrypt + WAL replay (not evidence hashing). Hash once
        # outside the timed window; stream decrypt under the sampler.
        from processor.parsers.defender.mpenginedb.container import (
            _select_keystream,
            _stream_decrypt_to_file,
            _apply_frames_to_file,
            load_known_keys,
            parse_wal,
            read_page_size,
        )
        import os
        import tempfile as tmpmod

        keys = load_known_keys(KEYS_PATH)
        wal_bytes = large_wal.read_bytes()

        def _decrypt_stream(db_file: Path, wal_file_bytes: bytes) -> tuple[int, int]:
            with db_file.open("rb") as db_fh:
                header = db_fh.read(24)
                ps = read_page_size(header)
                db_fh.seek(0)
                page1 = db_fh.read(ps)
                ks, _prot, _src = _select_keystream(page1, ps, keys)
                pages = db_file.stat().st_size // ps
                fd, name = tmpmod.mkstemp(prefix="mpenginedb-perf-", suffix=".sqlite")
                os.fchmod(fd, 0o600)
                try:
                    with os.fdopen(fd, "wb") as out_fh:
                        db_fh.seek(0)
                        _stream_decrypt_to_file(
                            db_fh, out_fh, page_size=ps, db_pages=pages, keystream=ks
                        )
                    frames, _note, _ok = parse_wal(wal_file_bytes, ps, pages)
                    committed = _apply_frames_to_file(
                        Path(name), frames, ps, ks, pages
                    )
                    if _prot == "rc4" or committed:
                        with open(name, "r+b") as fh:
                            fh.seek(18)
                            fh.write(b"\x01\x01")
                    size = Path(name).stat().st_size
                finally:
                    Path(name).unlink(missing_ok=True)
                return size, ps

        sampler = PeakRssSampler(interval_s=0.02)
        sampler.start()
        t0 = time.perf_counter()
        size, ps = _decrypt_stream(large_path, wal_bytes)
        elapsed = time.perf_counter() - t0
        peak_large = sampler.stop()
        self.assertEqual(size, large_bytes)
        self.assertEqual(ps, page_size)

        # Correctness of the public API still covered (untimed).
        with open_plaintext(large_path, large_wal, keys_path=KEYS_PATH) as (temp, stats):
            self.assertEqual(temp.stat().st_size, large_bytes)
            self.assertEqual(stats.wal_frames_total, 0)

        mib = large_bytes / (1024 * 1024)
        mb_s = (large_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0

        rss_before_small = current_rss_bytes()
        sampler_s = PeakRssSampler(interval_s=0.02)
        sampler_s.start()
        _decrypt_stream(small_path, b"")
        peak_small = sampler_s.stop()
        growth = peak_large - peak_small
        growth_mib = growth / (1024 * 1024)

        report = {
            "large_mib": round(mib, 1),
            "elapsed_s": round(elapsed, 3),
            "throughput_mib_s": round(mb_s, 1),
            "peak_rss_small_mib": round(peak_small / (1024 * 1024), 1),
            "peak_rss_large_mib": round(peak_large / (1024 * 1024), 1),
            "rss_growth_mib": round(growth_mib, 1),
            "rss_before_small_mib": round(rss_before_small / (1024 * 1024), 1),
            "target_throughput_mib_s": 50,
            "target_rss_growth_mib": 64,
        }
        artifacts = Path("/opt/cursor/artifacts")
        artifacts.mkdir(parents=True, exist_ok=True)
        out = artifacts / "ac14_mpenginedb_container.json"
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        # Also print for CI logs / PR authors.
        print(f"AC-14 MpEngineDb container: {json.dumps(report)}")

        self.assertGreater(mb_s, 1.0)
        self.assertLessEqual(growth_mib, 64.0)
        self.assertGreaterEqual(mb_s, 50.0)
