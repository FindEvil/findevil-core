"""Real-hive Amcache tests + RegistryParser wiring (#394).

Public samples only. The committed plaso win10 hive never skips. Other samples
are fetched into testdata/cache (gitignored) and may skip when offline — except
the factory PR must show a log where every real-hive test ran.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from processor.parsers.amcache import (
    AMCACHE_INDEX,
    AmcacheCounters,
    YarpHiveAdapter,
    amcache_document_id,
    decode_amcache,
    get_amcache_index_mapping,
)
from processor.parsers.amcache.indexing import (
    amcache_required_mapping_fields,
    amcache_required_mapping_properties,
)
from processor.parsers.document_id import hashed_document_id
from processor.parsers.registry.registry import RegistryParser
from processor.parsers.registry.registry_recovery import open_hive_with_recovery
from processor.parsers.search_blob import (
    SEARCH_BLOB_MAX_BYTES,
    attach_search_blob,
    build_search_blob,
)

PACKAGE = Path(__file__).resolve().parent
TESTDATA = PACKAGE / "testdata"
COMMITTED_WIN10 = TESTDATA / "win10-Amcache.hve"
CACHE = TESTDATA / "cache"
MANIFEST = TESTDATA / "manifest.json"
FETCH_SCRIPT = PACKAGE / "scripts" / "fetch_samples.py"

# A1 expected counts (independent library run; primary hive / no log replay).
WIN10_FILES = 30
WIN10_PROGRAMS = 75
PLASO_MIXED_FILES = 247 + 1120
PLASO_MIXED_PROGRAMS = 74 + 26
WIN2012R2_FILES = 136
WIN2012R2_PROGRAMS = 3

# Registry raw-cell count for committed win10 hive (unchanged vs wiring on main).
WIN10_REGISTRY_DOC_COUNT = 4396

PLASO_SVCHOST_FILE_ID_RAW = "000075c5a97f521f760e32a4a9639a653eed862e9c61"
PLASO_SVCHOST_SHA1 = "75c5a97f521f760e32a4a9639a653eed862e9c61"
PLASO_SVCHOST_LINK_DATE = "1997-01-10T22:26:24Z"
PLASO_IDA_SHA1 = "82274eef0911a948f91425f5e5b0e730517fe75e"

FORBIDDEN_NAMES = ("first_run", "executed", "first_seen", "execution")


def _assert_hunt_fields_and_search_blob(
    test: unittest.TestCase, docs: List[Dict[str, Any]]
) -> None:
    """Hunt contract plus capped search_blob SHA-1 / file.path (A5)."""
    for doc in docs:
        test.assertEqual(doc.get("case_name"), "contoso")
        test.assertEqual(doc.get("system_name"), "WS-01")
        device = doc.get("device") or {}
        test.assertEqual(device.get("name"), "WS-01")
        test.assertEqual(device.get("hostname"), "WS-01")
        test.assertIn("@timestamp", doc)
        test.assertIn("time", doc)
        blob = build_search_blob(doc)
        test.assertLessEqual(len(blob.encode("utf-8")), SEARCH_BLOB_MAX_BYTES)
        file_obj = doc.get("file") or {}
        path = file_obj.get("path")
        if path:
            # search_blob is JSON; backslashes are escaped the same way dumps does.
            test.assertIn(json.dumps(path)[1:-1], blob)
        for h in file_obj.get("hashes") or []:
            if h.get("algorithm") == "SHA-1" and h.get("value"):
                test.assertIn(h["value"], blob)


def _ensure_cache_samples() -> bool:
    """Fetch manifest samples into cache. Return True when all are present."""
    if not MANIFEST.is_file():
        return False
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    samples = doc.get("samples") or []
    CACHE.mkdir(parents=True, exist_ok=True)
    missing = [s["id"] for s in samples if not (CACHE / s["id"]).is_file()]
    if not missing:
        return True
    try:
        proc = subprocess.run(
            [sys.executable, str(FETCH_SCRIPT), "--cache-dir", str(CACHE)],
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    return all((CACHE / s["id"]).is_file() for s in samples)


def _require_cache_or_skip(test: unittest.TestCase) -> None:
    if not _ensure_cache_samples():
        test.skipTest("Amcache sample cache unavailable (offline or fetch failed)")


def _decode_hive(
    hive_path: Path,
    *,
    with_logs: bool = False,
    hive_source: str = "primary",
    case_name: str = "contoso",
    system_name: str = "WS-01",
    log_paths: Optional[List[Path]] = None,
) -> Tuple[List[Dict[str, Any]], AmcacheCounters, bool]:
    td = Path(tempfile.mkdtemp())
    try:
        dest = td / "Amcache.hve"
        shutil.copy(hive_path, dest)
        if with_logs:
            logs = list(log_paths or [])
            if not logs:
                for suffix in (".LOG1", ".LOG2"):
                    sibling = Path(str(hive_path) + suffix)
                    if sibling.is_file():
                        logs.append(sibling)
            for log in logs:
                name = log.name.upper()
                if name.endswith(".LOG1"):
                    shutil.copy(log, td / "Amcache.hve.LOG1")
                elif name.endswith(".LOG2"):
                    shutil.copy(log, td / "Amcache.hve.LOG2")
        with open_hive_with_recovery(dest) as (hive, truncated, recovered):
            if truncated:
                counters = AmcacheCounters()
                counters.amcache_skipped_truncated = 1
                return [], counters, recovered
            docs, counters = decode_amcache(
                YarpHiveAdapter(hive),
                case_name=case_name,
                system_name=system_name,
                source_path="Amcache.hve",
                hive_source=hive_source,
                recovered_from_logs=recovered,
            )
            return docs, counters, recovered
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _copy_sample_tree(
    hive_src: Path,
    *,
    log_srcs: Optional[List[Path]] = None,
) -> Path:
    """Build media/contoso/WS-01/Amcache.hve[+logs] and return the hive path."""
    td = Path(tempfile.mkdtemp())
    media = td / "media" / "contoso" / "WS-01"
    media.mkdir(parents=True)
    dest = media / "Amcache.hve"
    shutil.copy(hive_src, dest)
    for log in log_srcs or []:
        if not log.is_file():
            continue
        name = log.name.upper()
        if name.endswith(".LOG1"):
            shutil.copy(log, media / "Amcache.hve.LOG1")
        elif name.endswith(".LOG2"):
            shutil.copy(log, media / "Amcache.hve.LOG2")
    return dest


def _parse_with_captured_actions(
    hive_path: Path,
) -> Tuple[Any, List[Dict[str, Any]]]:
    parser = RegistryParser()
    parser.es = MagicMock()
    parser.es.indices.exists.return_value = False
    actions: List[Dict[str, Any]] = []

    def capture_stream(es, acts, **kwargs):
        batch = list(acts)
        actions.extend(batch)
        return len(batch), 0

    with (
        patch.object(parser, "create_index_if_not_exists"),
        patch.object(parser, "create_aliases"),
        patch.object(parser, "_ensure_registry_index_properties"),
        patch.object(parser, "_ensure_amcache_index_properties"),
        patch(
            "processor.parsers.registry.registry.index_action_stream",
            side_effect=capture_stream,
        ),
    ):
        result = parser.parse(hive_path, hive_path.parent / "out.json")
    return result, actions


class CommittedWin10RealHiveTests(SimpleTestCase):
    """A4: committed plaso win10 hive — never skips."""

    def test_committed_hive_sha256(self):
        self.assertTrue(COMMITTED_WIN10.is_file())
        digest = hashlib.sha256(COMMITTED_WIN10.read_bytes()).hexdigest()
        self.assertEqual(
            digest,
            "4e574ac939d423947701302bc35d9a0da0b669a5fb86dbf8157a46c6f38f2c6d",
        )

    def test_win10_counts_and_svchost_values(self):
        docs, counters, recovered = _decode_hive(COMMITTED_WIN10, with_logs=False)
        self.assertFalse(recovered)
        self.assertEqual(counters.amcache_files, WIN10_FILES)
        self.assertEqual(counters.amcache_programs, WIN10_PROGRAMS)
        self.assertEqual(len(docs), WIN10_FILES + WIN10_PROGRAMS)

        svchost = [
            d
            for d in docs
            if ((d.get("file") or {}).get("path") or "")
            .lower()
            .endswith(r"\windows\system32\svchost.exe")
            or ((d.get("file") or {}).get("path") or "").lower()
            == r"c:\windows\system32\svchost.exe"
        ]
        self.assertTrue(svchost, "expected svchost.exe file doc")
        doc = svchost[0]
        unmapped = doc.get("unmapped") or {}
        self.assertEqual(unmapped.get("file_id_raw"), PLASO_SVCHOST_FILE_ID_RAW)
        hashes = (doc.get("file") or {}).get("hashes") or []
        self.assertEqual(hashes[0]["value"], PLASO_SVCHOST_SHA1)
        self.assertEqual(unmapped.get("link_date"), PLASO_SVCHOST_LINK_DATE)

    def test_win10_hunt_contract_and_search_blob(self):
        docs, _, _ = _decode_hive(COMMITTED_WIN10)
        _assert_hunt_fields_and_search_blob(self, docs)

    def test_win10_registry_doc_count_unchanged(self):
        hive = _copy_sample_tree(COMMITTED_WIN10)
        try:
            result, actions = _parse_with_captured_actions(hive)
            self.assertTrue(result.success)
            registry_actions = [a for a in actions if a.get("_index") == "registry"]
            amcache_actions = [a for a in actions if a.get("_index") == AMCACHE_INDEX]
            self.assertEqual(len(registry_actions), WIN10_REGISTRY_DOC_COUNT)
            self.assertEqual(len(amcache_actions), WIN10_FILES + WIN10_PROGRAMS)
            self.assertEqual(result.parsed_data.get("amcache_files"), WIN10_FILES)
            self.assertEqual(result.parsed_data.get("amcache_programs"), WIN10_PROGRAMS)
        finally:
            shutil.rmtree(hive.parents[3], ignore_errors=True)


class CachedRealHiveTests(SimpleTestCase):
    """Fetched samples: may skip offline; PR must show a full run."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.cache_ready = _ensure_cache_samples()

    def setUp(self):
        if not self.cache_ready:
            _require_cache_or_skip(self)

    def test_plaso_mixed_counts_and_published_values(self):
        hive = CACHE / "plaso-Amcache.hve"
        docs, counters, _ = _decode_hive(hive)
        self.assertEqual(counters.amcache_files, PLASO_MIXED_FILES)
        self.assertEqual(counters.amcache_programs, PLASO_MIXED_PROGRAMS)

        ida = [
            d for d in docs if "idafree50.tmp" in ((d.get("file") or {}).get("path") or "").lower()
        ]
        self.assertTrue(ida)
        hashes = (ida[0].get("file") or {}).get("hashes") or []
        self.assertEqual(hashes[0]["value"], PLASO_IDA_SHA1)
        self.assertEqual((ida[0].get("unmapped") or {}).get("format"), "legacy")

        insight = [
            d
            for d in docs
            if (d.get("package") or {}).get("name") == "FileInsight - File analysis tool"
            and (d.get("package") or {}).get("vendor_name") == "McAfee Inc."
        ]
        self.assertTrue(insight)
        formats = {(d.get("unmapped") or {}).get("format") for d in docs}
        self.assertIn("inventory", formats)
        self.assertIn("legacy", formats)

        for doc in docs:
            blob = build_search_blob(doc)
            file_obj = doc.get("file") or {}
            path = file_obj.get("path")
            if path:
                self.assertIn(json.dumps(path)[1:-1], blob)
            for h in file_obj.get("hashes") or []:
                if h.get("value"):
                    self.assertIn(h["value"], blob)

    def test_win2012r2_legacy_counts(self):
        hive = CACHE / "museum-win2012r2-Amcache.hve"
        # A1: primary with no log replay (or clean header).
        docs, counters, recovered = _decode_hive(hive, with_logs=False)
        self.assertEqual(counters.amcache_files, WIN2012R2_FILES)
        self.assertEqual(counters.amcache_programs, WIN2012R2_PROGRAMS)
        for doc in docs:
            self.assertEqual((doc.get("unmapped") or {}).get("format"), "legacy")
        _assert_hunt_fields_and_search_blob(self, docs)

    def test_win11_dirty_with_and_without_logs(self):
        hive = CACHE / "museum-win11-Amcache.hve"
        log1 = CACHE / "museum-win11-Amcache.hve.LOG1"
        log2 = CACHE / "museum-win11-Amcache.hve.LOG2"

        docs_no, counters_no, recovered_no = _decode_hive(hive, with_logs=False)
        self.assertFalse(recovered_no)

        td = Path(tempfile.mkdtemp())
        try:
            dest = td / "Amcache.hve"
            shutil.copy(hive, dest)
            shutil.copy(log1, td / "Amcache.hve.LOG1")
            shutil.copy(log2, td / "Amcache.hve.LOG2")
            with open_hive_with_recovery(dest) as (h, truncated, recovered):
                self.assertFalse(truncated)
                self.assertTrue(recovered)
                docs_yes, counters_yes = decode_amcache(
                    YarpHiveAdapter(h),
                    case_name="contoso",
                    system_name="WS-01",
                    source_path="Amcache.hve",
                    hive_source="primary",
                    recovered_from_logs=recovered,
                )
        finally:
            shutil.rmtree(td, ignore_errors=True)

        for doc in docs_yes:
            self.assertTrue(doc.get("recovered_from_logs"))

        _assert_hunt_fields_and_search_blob(self, docs_no)
        _assert_hunt_fields_and_search_blob(self, docs_yes)

        # Counts recorded for the PR (no expected direction).
        print(
            "WIN11_COUNTS "
            f"without_logs files={counters_no.amcache_files} "
            f"programs={counters_no.amcache_programs} docs={len(docs_no)}; "
            f"with_logs files={counters_yes.amcache_files} "
            f"programs={counters_yes.amcache_programs} docs={len(docs_yes)}"
        )
        self.assertGreater(counters_no.amcache_files, 0)
        self.assertGreater(counters_yes.amcache_files, 0)


class AmcacheWiringUnitTests(SimpleTestCase):
    """A2/A3/robustness without depending on fetched samples."""

    def test_document_id_stable_and_hive_source_distinct(self):
        base = {
            "case_name": "contoso",
            "system_name": "WS-01",
            "source_path": "Amcache.hve",
            "hive_source": "primary",
            "unmapped": {
                "entry_kind": "inventory_application_file",
                "key_path": r"Root\InventoryApplicationFile\svchost.exe",
            },
        }
        first = amcache_document_id(base)
        second = amcache_document_id(dict(base))
        self.assertEqual(first, second)
        self.assertEqual(
            first,
            hashed_document_id(
                "contoso",
                "WS-01",
                "Amcache.hve",
                "primary",
                "inventory_application_file",
                r"Root\InventoryApplicationFile\svchost.exe",
            ),
        )
        old = dict(base)
        old["hive_source"] = "old"
        self.assertNotEqual(first, amcache_document_id(old))

    def _index_amcache(self, parser: RegistryParser) -> Dict[str, Any]:
        parser._source_path = "Amcache.hve"
        parser._hive_source = "primary"
        parser._recovered_from_logs = False
        with (
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.registry.registry.index_action_stream",
                return_value=(0, 0),
            ),
            patch.object(parser, "_iter_amcache_actions", return_value=iter(())),
        ):
            return parser._index_amcache_from_hive(
                MagicMock(),
                case_name="contoso",
                system_name="WS-01",
                truncated_scan=False,
            )

    def test_ensure_amcache_put_mapping_when_index_exists(self):
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = True
        created = []

        def fake_create(index_name, mapping):
            created.append((index_name, mapping))

        with patch.object(parser, "create_index_if_not_exists", side_effect=fake_create):
            stats = self._index_amcache(parser)
        self.assertEqual(stats["amcache_errors"], 0)
        bodies = [call.kwargs.get("body") for call in parser.es.indices.put_mapping.call_args_list]
        self.assertEqual(bodies, list(amcache_required_mapping_fields().values()))
        dumped = json.dumps(bodies)
        self.assertNotIn("hashes", dumped)
        self.assertNotIn("nested", dumped)
        for call in parser.es.indices.put_mapping.call_args_list:
            self.assertEqual(call.kwargs.get("index"), AMCACHE_INDEX)
        subset = amcache_required_mapping_properties()["properties"]
        self.assertEqual(set(subset), {"@timestamp", "time", "case_name", "system_name", "device"})
        self.assertEqual(created[0][0], AMCACHE_INDEX)

    def test_create_amcache_index_when_missing(self):
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = False
        created = []

        def fake_create(index_name, mapping):
            created.append((index_name, mapping))

        with patch.object(parser, "create_index_if_not_exists", side_effect=fake_create):
            stats = self._index_amcache(parser)
        parser.es.indices.put_mapping.assert_not_called()
        self.assertEqual(created[0][0], AMCACHE_INDEX)
        self.assertEqual(created[0][1], get_amcache_index_mapping())
        self.assertEqual(stats["amcache_errors"], 0)

    def test_a3_index_prepare_put_or_create(self):
        """A3: put_mapping when index exists; create when it does not."""
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = True
        with patch.object(parser, "create_index_if_not_exists") as create:
            self._index_amcache(parser)
        parser.es.indices.put_mapping.assert_called()
        create.assert_called_once_with(AMCACHE_INDEX, get_amcache_index_mapping())

        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = False
        with patch.object(parser, "create_index_if_not_exists") as create:
            self._index_amcache(parser)
        parser.es.indices.put_mapping.assert_not_called()
        create.assert_called_once_with(AMCACHE_INDEX, get_amcache_index_mapping())

    def test_existing_index_mapping_conflict_is_counted(self):
        """A conflicting hunt field is counted; remaining fields still ensure; parse continues."""
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = True

        def put_mapping(*, index, body):
            props = (body or {}).get("properties") or {}
            device = (props.get("device") or {}).get("properties") or {}
            if "time" in props:
                raise RuntimeError("mapper_parsing_exception: conflict on time")
            if "hostname" in device:
                return None
            return None

        parser.es.indices.put_mapping.side_effect = put_mapping
        with patch.object(parser, "create_index_if_not_exists") as create:
            stats = self._index_amcache(parser)
        self.assertEqual(stats["amcache_errors"], 1)
        attempted = [
            call.kwargs.get("body") for call in parser.es.indices.put_mapping.call_args_list
        ]
        self.assertEqual(len(attempted), len(amcache_required_mapping_fields()))
        self.assertTrue(
            any(
                "hostname"
                in (((body or {}).get("properties") or {}).get("device") or {}).get(
                    "properties", {}
                )
                for body in attempted
            )
        )
        create.assert_called_once()

    def test_truncated_scan_skips_amcache(self):
        parser = RegistryParser()
        parser.es = MagicMock()
        parser._source_path = "Amcache.hve"
        parser._hive_source = "primary"
        parser._recovered_from_logs = False
        stats = parser._index_amcache_from_hive(
            MagicMock(),
            case_name="contoso",
            system_name="WS-01",
            truncated_scan=True,
        )
        self.assertEqual(stats["amcache_skipped_truncated"], 1)
        self.assertEqual(stats["amcache_files"], 0)

    def test_decoder_exception_does_not_fail_parse(self):
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = False
        parser._source_path = "Amcache.hve"
        parser._hive_source = "primary"
        parser._recovered_from_logs = False

        with (
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(
                parser,
                "_iter_amcache_actions",
                side_effect=RuntimeError("boom"),
            ),
        ):
            stats = parser._index_amcache_from_hive(
                MagicMock(),
                case_name="contoso",
                system_name="WS-01",
                truncated_scan=False,
            )
        self.assertEqual(stats["amcache_errors"], 1)

    def test_empty_root_decode_succeeds(self):
        from processor.parsers.amcache import FakeHive

        docs, counters = decode_amcache(FakeHive(), case_name="contoso", system_name="WS-01")
        self.assertEqual(docs, [])
        self.assertEqual(counters.amcache_files, 0)
        self.assertEqual(counters.amcache_programs, 0)

    def test_empty_root_parse_succeeds_with_zero_counters(self):
        """Empty Amcache root through RegistryParser.parse: success and zero counters."""

        class _EmptyKey:
            def path(self) -> str:
                return "Root"

            def classname(self):
                return None

            def last_written_timestamp(self) -> datetime:
                return datetime(2020, 1, 1, tzinfo=timezone.utc)

            def access_bits(self) -> int:
                return 0

            def flags_str(self):
                return None

            def security(self):
                return None

            def values(self) -> list:
                return []

            def remnant_values(self) -> list:
                return []

            def subkeys(self) -> list:
                return []

            def name(self) -> str:
                return "Root"

        class _EmptyHive:
            def walk_everywhere(self):
                return None

            def root_key(self):
                return _EmptyKey()

            def find_key(self, path: str):
                cleaned = (path or "").replace("/", "\\").lstrip("\\")
                if cleaned.lower() == "root":
                    return _EmptyKey()
                return None

        @contextmanager
        def fake_open(_path) -> Iterator[Tuple[Any, bool, bool]]:
            yield (_EmptyHive(), False, False)

        td = Path(tempfile.mkdtemp())
        try:
            media = td / "media" / "contoso" / "WS-01"
            media.mkdir(parents=True)
            hive_path = media / "Amcache.hve"
            hive_path.write_bytes(b"regf" + b"\x00" * 64)

            parser = RegistryParser()
            parser.es = MagicMock()
            parser.es.indices.exists.return_value = False
            with (
                patch(
                    "processor.parsers.registry.registry.open_hive_with_recovery",
                    side_effect=fake_open,
                ),
                patch.object(parser, "_process_deleted_data"),
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch(
                    "processor.parsers.registry.registry.index_action_stream",
                    return_value=(1, 0),
                ),
            ):
                result = parser.parse(hive_path, hive_path.parent / "out.json")
            self.assertTrue(result.success)
            self.assertEqual(result.parsed_data.get("amcache_files"), 0)
            self.assertEqual(result.parsed_data.get("amcache_programs"), 0)
            self.assertEqual(result.parsed_data.get("amcache_bad_file_id"), 0)
            self.assertEqual(result.parsed_data.get("amcache_skipped_truncated"), 0)
            self.assertEqual(result.parsed_data.get("amcache_errors"), 0)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_reparse_ids_stable_via_parser(self):
        hive = _copy_sample_tree(COMMITTED_WIN10)
        try:
            result1, actions1 = _parse_with_captured_actions(hive)
            result2, actions2 = _parse_with_captured_actions(hive)
            self.assertTrue(result1.success and result2.success)
            ids1 = {a["_id"] for a in actions1 if a.get("_index") == AMCACHE_INDEX}
            ids2 = {a["_id"] for a in actions2 if a.get("_index") == AMCACHE_INDEX}
            self.assertEqual(ids1, ids2)
            self.assertEqual(len(ids1), WIN10_FILES + WIN10_PROGRAMS)
        finally:
            shutil.rmtree(hive.parents[3], ignore_errors=True)

    def test_hive_source_old_produces_distinct_ids(self):
        docs_primary, _, _ = _decode_hive(COMMITTED_WIN10, hive_source="primary")
        docs_old, _, _ = _decode_hive(COMMITTED_WIN10, hive_source="old")
        ids_primary = {amcache_document_id(d) for d in docs_primary}
        ids_old = {amcache_document_id(d) for d in docs_old}
        self.assertTrue(ids_primary)
        self.assertTrue(ids_old.isdisjoint(ids_primary))

    def test_mapping_has_hostname_keyword_and_time_range_fields(self):
        mapping = get_amcache_index_mapping()["mappings"]["properties"]
        self.assertEqual(mapping["@timestamp"]["type"], "date")
        self.assertEqual(mapping["time"]["type"], "long")
        device = mapping["device"]["properties"]
        self.assertIn("keyword", device["hostname"]["fields"])
        self.assertIn("keyword", device["name"]["fields"])

    def test_search_blob_attach_keeps_sha1_in_cap(self):
        docs, _, _ = _decode_hive(COMMITTED_WIN10)
        for doc in docs:
            attach_search_blob(doc)
            blob = doc["search_blob"]
            self.assertLessEqual(len(blob.encode("utf-8")), SEARCH_BLOB_MAX_BYTES)
            for h in (doc.get("file") or {}).get("hashes") or []:
                if h.get("value"):
                    self.assertIn(h["value"], blob[:SEARCH_BLOB_MAX_BYTES])
