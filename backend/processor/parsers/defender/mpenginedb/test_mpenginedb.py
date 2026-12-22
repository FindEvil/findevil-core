"""MpEngineDb: routing, hardened reader, eight tables, WAL provenance."""

from __future__ import annotations

import builtins
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import yaml
from django.test import SimpleTestCase

from processor.browser_db_grouping import is_supporting_browser_db_path
from processor.parsers.defender.mpenginedb.container import hash_path, load_known_keys
from processor.parsers.defender.mpenginedb.mpenginedb import (
    collected_artifact_path,
    filetime_to_unix_ms,
    parse_mpenginedb,
)
from processor.parsers.defender.mpenginedb.mpenginedb2es import MpEngineDbParser
from processor.parsers.defender.mpenginedb.reader import _ro_uri, connect_hardened
from processor.parsers.defender.mpenginedb.synthetic import (
    EIGHT_TABLE_DDL,
    build_bundle,
    encrypt_db_bytes,
)
from processor.parsers.document_id import ES_ID_MAX_BYTES, hashed_document_id
from processor.testbed.cores import parser_parallel_mode
from processor.testbed.scorecard import render_scorecard
from processor.testbed.types import implied_detected_type

YAML_PATH = Path(__file__).resolve().parent / "mpenginedb.yaml"
KEYS_PATH = Path(__file__).resolve().parent / "known_keys.json"
FOREIGN_KEY = bytes(range(256))
ASR_GUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

SEED_RECORD_KINDS = frozenset(
    {
        "path_tag",
        "attack_score",
        "file_hashed",
        "rollback_tracked",
        "process_first_start",
        "lowfi_cloud_lookup",
        "asr_block",
        "process_monitored",
        "ransomware_detected",
        "ransomware_remediated",
    }
)


def _registry_key() -> bytes:
    return load_known_keys(KEYS_PATH)[0].key


def _by_kind(records: list[dict]) -> dict[str, dict]:
    return {rec["unmapped"]["record_kind"]: rec for rec in records}


class MpEngineDbRoutingNeighborTests(SimpleTestCase):
    def test_scanner_matches_db_not_wal(self) -> None:
        cfg = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))
        pattern = re.compile(cfg["pattern"])
        self.assertEqual(cfg["parser"], "mpenginedb2es")
        self.assertTrue(pattern.search("mpenginedb.db"))
        self.assertTrue(pattern.search("MPENGINEDB.DB"))
        self.assertFalse(pattern.search("mpenginedb.db-wal"))
        self.assertFalse(pattern.search("mpenginedb.db~wal"))
        self.assertTrue(is_supporting_browser_db_path("mpenginedb.db-wal"))
        self.assertTrue(is_supporting_browser_db_path("mpenginedb.db~wal"))
        self.assertTrue(is_supporting_browser_db_path("MPENGINEDB.DB~WAL"))
        self.assertFalse(is_supporting_browser_db_path("mpenginedb.db"))

    def test_testbed_type_and_single_core_scorecard(self) -> None:
        self.assertEqual(implied_detected_type("mpenginedb2es"), "mpenginedb")
        self.assertEqual(implied_detected_type("mpenginedb"), "mpenginedb")
        self.assertEqual(parser_parallel_mode("mpenginedb2es"), "single_core_only")
        self.assertNotIn("mpenginedb2es", __import__(
            "processor.testbed.cores", fromlist=["MULTI_CORE_PARSERS"]
        ).MULTI_CORE_PARSERS)
        md = render_scorecard(
            {
                "corpus_file_count": 0,
                "files": [],
                "summaries": [],
                "core_counts": [1],
                "sink": "dry",
                "schema_version": "1",
            }
        )
        self.assertIn("Corpus files: **0**", md)


class MpEngineDbTableTests(SimpleTestCase):
    def test_seed_rows_map_with_hash_swap_and_stable_ids(self) -> None:
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=True,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-seed-")),
        )
        before = hash_path(bundle.db_path)
        names_before = {p.name for p in bundle.directory.iterdir()}
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertEqual(hash_path(bundle.db_path), before)
        self.assertEqual({p.name for p in bundle.directory.iterdir()}, names_before)
        self.assertFalse(bundle.db_path.with_suffix(".sqlite").exists())
        kinds = _by_kind(outcome.records)
        self.assertEqual(set(kinds), SEED_RECORD_KINDS)
        self.assertEqual(len(outcome.records), len(SEED_RECORD_KINDS))

        path = kinds["path_tag"]
        self.assertEqual(path["class_uid"], 2004)
        self.assertEqual(path["activity_id"], 99)
        self.assertEqual(path["type_uid"], 200499)
        self.assertFalse(path["is_alert"])
        self.assertEqual(path["severity_id"], 1)
        self.assertEqual(path["time"], filetime_to_unix_ms(133000000000000000))
        self.assertEqual(path["unmapped"]["insert_time_raw"], 133000000000000000)
        self.assertIn("contoso.exe", path["file"]["path"])
        self.assertEqual(path["file"]["name"], "contoso.exe")
        self.assertEqual(path["unmapped"]["context"], "UnsignedPe")
        self.assertEqual(path["unmapped"]["provenance"], "db")
        self.assertIn("expire_time", path["unmapped"])
        self.assertEqual(path["unmapped"]["expire_time_raw"], 133100000000000000)
        self.assertNotIn("file.path", path)  # path lives under file.path, not a flat key

        hashed = kinds["file_hashed"]
        self.assertEqual(hashed["class_uid"], 1001)
        self.assertEqual(hashed["activity_id"], 99)
        self.assertNotIn("path", hashed.get("file") or {})
        by_alg = {item["algorithm"]: item for item in hashed["file"]["hashes"]}
        # SHA1 column stored the 16-byte MD5; MD5 column stored the 20-byte SHA-1.
        self.assertEqual(by_alg["MD5"]["value"], "00112233445566778899aabbccddeeff")
        self.assertEqual(by_alg["MD5"]["algorithm_id"], 1)
        self.assertEqual(by_alg["SHA-1"]["value"], "00112233445566778899aabbccddeeff00112233")
        self.assertEqual(by_alg["SHA-1"]["algorithm_id"], 2)
        self.assertEqual(len(by_alg["SHA-256"]["value"]), 64)
        self.assertEqual(by_alg["CTPH"]["value"], "3:abc:def")
        self.assertEqual(hashed["unmapped"]["volume_serial"], "1234-5678")
        self.assertEqual(hashed["unmapped"]["mft_entry"], "1001")
        self.assertEqual(hashed["unmapped"]["mft_sequence"], 0)
        self.assertEqual(hashed["unmapped"]["usn"], "42")
        self.assertEqual(hashed["unmapped"]["instance_time_raw"], 133000000000000000)
        self.assertEqual(hashed["time"], filetime_to_unix_ms(133000000000000000))

        self.assertEqual(kinds["attack_score"]["unmapped"].get("technique_id"), "T1059.001")
        self.assertEqual(kinds["ransomware_remediated"].get("status_id"), 4)

        parser = MpEngineDbParser.__new__(MpEngineDbParser)
        payload = "\n".join(json.dumps(rec) for rec in outcome.records)
        first = parser.prepare_actions(payload, "Acme", "WS-01")
        second = parser.prepare_actions(payload, "Acme", "WS-01")
        self.assertEqual([row["_id"] for row in first], [row["_id"] for row in second])
        self.assertEqual(len({row["_id"] for row in first}), len(first))
        for row in first:
            self.assertLessEqual(len(row["_id"].encode("utf-8")), ES_ID_MAX_BYTES)
            self.assertEqual(row["_index"], "mpenginedb")
            self.assertEqual(row["_source"]["type"], "mpenginedb")
            self.assertEqual(row["_source"]["case_name"], "Acme")
            self.assertEqual(row["_source"]["system_name"], "WS-01")
            self.assertEqual(row["_source"]["device"]["name"], "WS-01")
            self.assertTrue(row["_source"]["@timestamp"].startswith("2022-06-18"))

        other = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=False,
            before_checkpoint_sql=(
                "INSERT INTO FileHashes(SHA256, InstanceTime) "
                "VALUES (X'aa', 133000000000000000);"
            ),
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-other-")),
        )
        other_outcome = parse_mpenginedb(other.db_path)
        self.assertIsNone(other_outcome.error, other_outcome.error)
        other_payload = "\n".join(json.dumps(rec) for rec in other_outcome.records)
        other_ids = {row["_id"] for row in parser.prepare_actions(other_payload, "Acme", "WS-01")}
        self.assertTrue(other_ids.isdisjoint({row["_id"] for row in first}))

    def test_plain_sqlite_passthrough(self) -> None:
        bundle = build_bundle(
            encrypt=False,
            seed=True,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-plain-")),
        )
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertEqual(outcome.stats["protection"], "none")
        kinds = set(_by_kind(outcome.records))
        self.assertEqual(kinds, SEED_RECORD_KINDS)

    def test_without_rowid_rows_get_distinct_document_ids(self) -> None:
        sql = """
        DROP TABLE BmProcessInfo;
        CREATE TABLE BmProcessInfo (
            ProcessStartTime INTEGER,
            Pid INTEGER PRIMARY KEY,
            ImageFileName TEXT,
            CmdLine TEXT,
            PpidHash BLOB,
            Flags INTEGER,
            MonitoringFlags INTEGER
        ) WITHOUT ROWID;
        INSERT INTO BmProcessInfo VALUES (
            133000000000000000, 100, 'C:\\\\Users\\\\alice\\\\a.exe', 'a.exe', X'01', 0, 0);
        INSERT INTO BmProcessInfo VALUES (
            133000000000000001, 200, 'C:\\\\Users\\\\alice\\\\b.exe', 'b.exe', X'02', 0, 0);
        """
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=False,
            before_checkpoint_sql=sql,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-without-rowid-")),
        )
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertEqual(len(outcome.records), 2)
        self.assertTrue(
            all(rec["unmapped"]["record_kind"] == "process_monitored" for rec in outcome.records)
        )
        for rec in outcome.records:
            self.assertNotIn("row_id", rec["unmapped"])
            self.assertIn("row_key", rec["unmapped"])
        parser = MpEngineDbParser.__new__(MpEngineDbParser)
        payload = "\n".join(json.dumps(rec) for rec in outcome.records)
        actions = parser.prepare_actions(payload, "Acme", "WS-01")
        self.assertEqual(len(actions), 2)
        ids = [row["_id"] for row in actions]
        self.assertEqual(len(set(ids)), len(actions))
        repeat = parser.prepare_actions(payload, "Acme", "WS-01")
        self.assertEqual(ids, [row["_id"] for row in repeat])

    def test_asr_rule_and_invalid_filetimes(self) -> None:
        sql = f"""
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('AsrRuleStateChangeFor:{ASR_GUID}', 'Enabled', 133000000000000000, NULL);
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('AsrRuleStateChangeFor:not-a-guid', 'Enabled', 133000000000000000, NULL);
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('C:\\\\Users\\\\alice\\\\skip.exe', 'Old', 0, NULL);
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('C:\\\\Users\\\\alice\\\\neg.exe', 'Old', -5, NULL);
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('C:\\\\Users\\\\alice\\\\far.exe', 'Old', 200000000000000000, NULL);
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('C:\\\\Users\\\\alice\\\\kept.exe', 'Kept', 0, 133000000000000000);
        INSERT INTO FileHashes(InstanceTime) VALUES (0);
        """
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=False,
            before_checkpoint_sql=sql,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-times-")),
        )
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertGreaterEqual(outcome.stats["skipped_invalid_time"], 4)
        kinds = [rec["unmapped"]["record_kind"] for rec in outcome.records]
        self.assertEqual(kinds.count("asr_rule_state"), 2)
        asr = next(
            rec
            for rec in outcome.records
            if rec["unmapped"].get("asr_rule_id") == ASR_GUID
        )
        self.assertNotIn("file", asr)
        self.assertEqual(asr["unmapped"]["context"], "Enabled")
        bare = next(
            rec
            for rec in outcome.records
            if rec["unmapped"]["record_kind"] == "asr_rule_state"
            and "asr_rule_id" not in rec["unmapped"]
        )
        self.assertNotIn("asr_rule_id", bare["unmapped"])
        kept = next(
            rec
            for rec in outcome.records
            if rec["unmapped"].get("context") == "Kept"
        )
        self.assertNotIn("time", kept)
        self.assertTrue(kept["unmapped"]["time_invalid"])
        self.assertEqual(kept["unmapped"]["insert_time_raw"], 0)
        self.assertIn("expire_time", kept["unmapped"])
        self.assertEqual(asr["unmapped"]["insert_time_raw"], 133000000000000000)
        parser = MpEngineDbParser.__new__(MpEngineDbParser)
        actions = parser.prepare_actions(json.dumps(kept), "Acme", "WS-01")
        self.assertNotIn("@timestamp", actions[0]["_source"])

    def test_schema_tolerance(self) -> None:
        directory = Path(tempfile.mkdtemp(prefix="mpenginedb-schema-"))
        plain = directory / "plain.db"
        conn = sqlite3.connect(plain)
        conn.execute("PRAGMA page_size = 4096")
        conn.executescript(EIGHT_TABLE_DDL)
        conn.execute("DROP TABLE FileHashes")
        conn.execute("DROP TABLE AttributePersistContext")
        conn.execute(
            "CREATE TABLE FileHashes (SHA256 BLOB, InstanceTime INTEGER, ExtraNote TEXT)"
        )
        conn.execute(
            "INSERT INTO FileHashes(SHA256, InstanceTime, ExtraNote) VALUES (X'ab', ?, 'contoso')",
            (133000000000000000,),
        )
        conn.commit()
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        conn.close()
        image = encrypt_db_bytes(plain.read_bytes(), _registry_key(), int(page_size))
        dest = directory / "mpenginedb.db"
        dest.write_bytes(image)
        plain.unlink()
        outcome = parse_mpenginedb(dest)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertIn("AttributePersistContext", outcome.stats["tables_missing"])
        self.assertIn("MD5", outcome.stats["columns_missing"]["FileHashes"])
        self.assertIn("ExtraNote", outcome.stats["columns_extra"]["FileHashes"])
        self.assertEqual(len(outcome.records), 1)
        self.assertEqual(outcome.records[0]["unmapped"]["record_kind"], "file_hashed")

    def test_empty_table_does_not_fail(self) -> None:
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=False,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-empty-")),
        )
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertEqual(outcome.records, [])
        for table in (
            "AttributePersistContext",
            "RollingQueuesValues",
            "FileHashes",
            "BackupProcessInfo",
            "FileLowFiAsync",
            "ProcessBlockHistory",
            "BmProcessInfo",
            "RansomwareDetections",
        ):
            self.assertIn(table, outcome.stats["tables_empty"])

    def test_wal_provenance_labels_rows(self) -> None:
        sql = """
        UPDATE AttributePersistContext SET Context = 'WalModified'
        WHERE Context = 'UnsignedPe';
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('C:\\\\Temp\\\\wal-only.exe', 'WalOnly', 133000000000000000, NULL);
        """
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=True,
            after_checkpoint_sql=sql,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-prov-")),
        )
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertGreater(outcome.stats.get("wal_frames_committed", 0), 0)
        unchanged = next(
            rec for rec in outcome.records if rec["unmapped"].get("record_kind") == "file_hashed"
        )
        self.assertEqual(unchanged["unmapped"]["provenance"], "db")
        modified = next(
            rec
            for rec in outcome.records
            if rec["unmapped"].get("context") == "WalModified"
        )
        self.assertEqual(modified["unmapped"]["provenance"], "wal-modified")
        wal_only = next(
            rec for rec in outcome.records if rec["unmapped"].get("context") == "WalOnly"
        )
        self.assertEqual(wal_only["unmapped"]["provenance"], "wal-only")

    def test_unknown_key_garbage_short_and_unreadable_master(self) -> None:
        unknown = build_bundle(
            encrypt=True,
            key=FOREIGN_KEY,
            seed=True,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-unknown-")),
        )
        outcome = parse_mpenginedb(unknown.db_path)
        self.assertEqual(outcome.records, [])
        self.assertIn("key not recognised", outcome.error or "")
        parser = MpEngineDbParser.__new__(MpEngineDbParser)
        failed = parser.parse(unknown.db_path, unknown.directory)
        self.assertFalse(failed.success)
        self.assertIn("key not recognised", failed.error or "")

        junk_dir = Path(tempfile.mkdtemp(prefix="mpenginedb-junk-"))
        junk = junk_dir / "mpenginedb.db"
        junk.write_bytes(os.urandom(800))
        junk_outcome = parse_mpenginedb(junk)
        self.assertEqual(junk_outcome.records, [])
        self.assertTrue(junk_outcome.error)

        short = junk_dir / "short.db"
        short.write_bytes(b"tiny")
        short_outcome = parse_mpenginedb(short)
        self.assertEqual(short_outcome.records, [])
        self.assertIn("shorter than one page", short_outcome.error or "")

        good = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=True,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-corrupt-")),
        )
        plain = bytearray(good.plain_db_bytes)
        plain[100:4096] = b"\x00" * (4096 - 100)
        corrupt = good.directory / "corrupt.db"
        corrupt.write_bytes(encrypt_db_bytes(bytes(plain), _registry_key(), 4096))
        corrupt_outcome = parse_mpenginedb(corrupt)
        self.assertEqual(corrupt_outcome.records, [])
        self.assertIn("sqlite_master", corrupt_outcome.error or "")

    def test_hostile_view_trigger_virtual_and_no_content_path_open(self) -> None:
        directory = Path(tempfile.mkdtemp(prefix="mpenginedb-hostile-"))
        sentinel = directory / "mpenginedb-sentinel-contoso"
        sentinel.write_bytes(b"contoso-sentinel")
        sentinel_text = str(sentinel)
        sql = f"""
        CREATE VIEW v_paths AS SELECT FilePath FROM AttributePersistContext;
        CREATE TRIGGER tr_block BEFORE DELETE ON AttributePersistContext
        BEGIN SELECT RAISE(ABORT, 'blocked'); END;
        CREATE VIRTUAL TABLE vt_notes USING fts5(body);
        INSERT INTO AttributePersistContext(FilePath, Context, InsertTime, ExpireTime)
        VALUES ('{sentinel_text}', 'UnsignedPe', 133000000000000000, NULL);
        """
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=False,
            before_checkpoint_sql=sql,
            directory=directory,
        )
        opened: list[str] = []
        real_open = builtins.open
        real_path_open = Path.open

        def tracking_open(file, *args, **kwargs):
            opened.append(os.fspath(file))
            return real_open(file, *args, **kwargs)

        def tracking_path_open(self, *args, **kwargs):
            opened.append(os.fspath(self))
            return real_path_open(self, *args, **kwargs)

        builtins.open = tracking_open
        Path.open = tracking_path_open  # type: ignore[method-assign]
        try:
            outcome = parse_mpenginedb(bundle.db_path)
        finally:
            builtins.open = real_open
            Path.open = real_path_open  # type: ignore[method-assign]
        self.assertIsNone(outcome.error, outcome.error)
        kinds = {item["kind"] for item in outcome.stats["skipped_objects"]}
        self.assertIn("view", kinds)
        self.assertIn("trigger", kinds)
        self.assertIn("virtual", kinds)
        self.assertEqual(len(outcome.records), 1)
        self.assertEqual(outcome.records[0]["file"]["path"], sentinel_text)
        self.assertEqual(sentinel.read_bytes(), b"contoso-sentinel")
        self.assertNotIn(sentinel_text, opened)
        self.assertFalse(any(Path(item) == sentinel for item in opened))

    def test_caps_symlink_unc_and_text_truncation(self) -> None:
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=True,
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-caps-")),
        )
        before = hash_path(bundle.db_path)
        os.environ["MPENGINEDB_MAX_DB_BYTES"] = "100"
        try:
            capped = parse_mpenginedb(bundle.db_path)
        finally:
            os.environ.pop("MPENGINEDB_MAX_DB_BYTES", None)
        self.assertIn("size cap", capped.error or "")
        self.assertEqual(capped.records, [])
        self.assertEqual(hash_path(bundle.db_path), before)

        os.environ["MPENGINEDB_MAX_ROWS"] = "1"
        try:
            # seed has one row per table; add a second path row over the cap
            over = build_bundle(
                encrypt=True,
                key=_registry_key(),
                seed=True,
                before_checkpoint_sql=(
                    "INSERT INTO AttributePersistContext(FilePath, Context, InsertTime) "
                    "VALUES ('C:\\\\Temp\\\\second.exe', 'Second', 133000000000000000);"
                ),
                directory=Path(tempfile.mkdtemp(prefix="mpenginedb-rows-")),
            )
            row_cap = parse_mpenginedb(over.db_path)
        finally:
            os.environ.pop("MPENGINEDB_MAX_ROWS", None)
        self.assertIn("row cap", row_cap.error or "")
        self.assertEqual(row_cap.records, [])

        os.environ["MPENGINEDB_MAX_TEXT_BYTES"] = "4"
        try:
            clipped = parse_mpenginedb(bundle.db_path)
        finally:
            os.environ.pop("MPENGINEDB_MAX_TEXT_BYTES", None)
        self.assertIsNone(clipped.error, clipped.error)
        path = _by_kind(clipped.records)["path_tag"]
        self.assertTrue(path["unmapped"]["text_truncated"])
        self.assertLessEqual(len(path["unmapped"]["context"].encode("utf-8")), 4)

        link_dir = Path(tempfile.mkdtemp(prefix="mpenginedb-link-"))
        target = link_dir / "real.db"
        target.write_bytes(bundle.db_path.read_bytes())
        link = link_dir / "mpenginedb.db"
        link.symlink_to(target)
        linked = parse_mpenginedb(link)
        self.assertIn("symlink", linked.error or "")
        self.assertEqual(hash_path(target), hash_path(bundle.db_path))

        wal_dir = Path(tempfile.mkdtemp(prefix="mpenginedb-wal-link-"))
        db = wal_dir / "mpenginedb.db"
        db.write_bytes(bundle.db_path.read_bytes())
        sidecar = wal_dir / "mpenginedb.db-wal"
        sidecar.symlink_to(db)
        wal_link = parse_mpenginedb(db)
        self.assertIn("symlink", wal_link.error or "")

        unc = parse_mpenginedb(Path("\\\\contoso\\share\\mpenginedb.db"))
        self.assertIn("UNC", unc.error or "")
        device = parse_mpenginedb(Path("\\\\.\\PhysicalDrive0"))
        self.assertIn("device-prefix", device.error or "")

    def test_tilde_wal_is_seen_and_authorizer_follows_attach(self) -> None:
        bundle = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=True,
            keep_wal=True,
            header_only_wal=True,
            wal_extension="~wal",
            directory=Path(tempfile.mkdtemp(prefix="mpenginedb-tilde-")),
        )
        self.assertTrue(str(bundle.wal_path).endswith("~wal"))
        before_db = hash_path(bundle.db_path)
        before_wal = hash_path(bundle.wal_path)
        outcome = parse_mpenginedb(bundle.db_path)
        self.assertIsNone(outcome.error, outcome.error)
        self.assertEqual(hash_path(bundle.db_path), before_db)
        self.assertEqual(hash_path(bundle.wal_path), before_wal)
        self.assertEqual(outcome.stats.get("wal_note"), "header-only")
        self.assertEqual(outcome.records[0]["unmapped"]["provenance"], "db")

        directory = Path(tempfile.mkdtemp(prefix="mpenginedb-auth-"))
        main = directory / "main.db"
        other = directory / "other.db"
        for path in (main, other):
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE AttributePersistContext (FilePath TEXT)")
            conn.execute("INSERT INTO AttributePersistContext(FilePath) VALUES ('alice')")
            conn.commit()
            conn.close()
        with connect_hardened(main, attach=[("aux", other)]) as (conn, schema):
            self.assertIn("AttributePersistContext", schema.tables)
            count = conn.execute("SELECT COUNT(*) FROM aux.AttributePersistContext").fetchone()[0]
            self.assertEqual(count, 1)
            with self.assertRaises(sqlite3.Error):
                conn.execute("INSERT INTO AttributePersistContext(FilePath) VALUES ('bob')")
            with self.assertRaises(sqlite3.Error):
                conn.execute("ATTACH DATABASE ':memory:' AS extra")
            with self.assertRaises(sqlite3.Error):
                conn.execute("PRAGMA writable_schema = ON")

    def test_document_id_inputs_match_spec(self) -> None:
        doc_id = hashed_document_id("Acme", "WS-01", "0123456789abcdef", "FileHashes", 1, "file_hashed")
        self.assertEqual(len(doc_id), 64)
        self.assertLessEqual(len(doc_id.encode("utf-8")), ES_ID_MAX_BYTES)

    def test_two_collected_copies_keep_distinct_paths_and_ids(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="mpenginedb-collection-"))
        left_dir = root / "media" / "Acme" / "WS-01" / "ProgramData" / "Windows Defender"
        right_dir = root / "media" / "Acme" / "WS-01" / "Users" / "alice"
        left = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=True,
            directory=left_dir,
        )
        right = build_bundle(
            encrypt=True,
            key=_registry_key(),
            seed=False,
            before_checkpoint_sql=(
                "INSERT INTO FileHashes(SHA256, InstanceTime) "
                "VALUES (X'bb', 133000000000000000);"
            ),
            directory=right_dir,
        )
        left_outcome = parse_mpenginedb(left.db_path)
        right_outcome = parse_mpenginedb(right.db_path)
        self.assertIsNone(left_outcome.error, left_outcome.error)
        self.assertIsNone(right_outcome.error, right_outcome.error)
        left_paths = {rec["unmapped"]["artifact_path"] for rec in left_outcome.records}
        right_paths = {rec["unmapped"]["artifact_path"] for rec in right_outcome.records}
        self.assertEqual(left_paths, {"ProgramData/Windows Defender/mpenginedb.db"})
        self.assertEqual(right_paths, {"Users/alice/mpenginedb.db"})
        self.assertTrue(left_paths.isdisjoint(right_paths))
        self.assertNotEqual(
            left_outcome.records[0]["unmapped"]["db_sha16"],
            right_outcome.records[0]["unmapped"]["db_sha16"],
        )
        parser = MpEngineDbParser.__new__(MpEngineDbParser)
        left_ids = {
            row["_id"]
            for row in parser.prepare_actions(
                "\n".join(json.dumps(rec) for rec in left_outcome.records),
                "Acme",
                "WS-01",
            )
        }
        right_ids = {
            row["_id"]
            for row in parser.prepare_actions(
                "\n".join(json.dumps(rec) for rec in right_outcome.records),
                "Acme",
                "WS-01",
            )
        }
        self.assertTrue(left_ids)
        self.assertTrue(right_ids)
        self.assertTrue(left_ids.isdisjoint(right_ids))

    def test_sqlite_uri_encodes_question_and_hash(self) -> None:
        uri = _ro_uri(Path("/tmp/mpenginedb-image?x#y.db"))
        self.assertIn("%3F", uri)
        self.assertIn("%23", uri)
        self.assertTrue(uri.endswith("?mode=ro&immutable=1"))
        self.assertEqual(uri.count("?"), 1)
        self.assertEqual(
            collected_artifact_path(
                Path("/srv/media/Acme/WS-01/Users/alice/mpenginedb.db")
            ),
            "Users/alice/mpenginedb.db",
        )
