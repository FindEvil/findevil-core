"""ShimCache RegistryParser wiring, index mapping, and public-hive tests (#397).

Public / synthetic data only. Real SYSTEM hive is download-on-test (see testdata/).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from processor.parsers.document_id import hashed_document_id
from processor.parsers.registry.registry import RegistryParser
from processor.parsers.shimcache import (
    SHIMCACHE_INDEX,
    FakeSystemHive,
    decode_shimcache,
    get_shimcache_index_mapping,
    shimcache_document_id,
)
from processor.parsers.shimcache.extract import entry_to_document
from processor.parsers.shimcache.indexing import (
    shimcache_required_mapping_fields,
    shimcache_required_mapping_properties,
)
from processor.parsers.shimcache.test_shimcache import (
    FT_SAMPLE,
    PATH_CMD,
    PATH_CONTOSO,
    PATH_NOTEPAD,
    build_win7_cache,
    build_win10_cache,
)

PACKAGE = Path(__file__).resolve().parent
TESTDATA = PACKAGE / "testdata"
CACHE = TESTDATA / "cache"
MANIFEST = TESTDATA / "manifest.json"
FETCH_SCRIPT = PACKAGE / "scripts" / "fetch_samples.py"

# Independent published tool (shimcache4n6) run by hand against dfwinreg-SYSTEM:
#   AppCompatCache: Win8_1, ControlSet001, 222 entries
INDEPENDENT_ORACLE_CONTROLSET001 = 222
DFWINREG_CONTROL_SET_COUNTS = {"ControlSet001": INDEPENDENT_ORACLE_CONTROLSET001}
# Registry raw-cell count for dfwinreg SYSTEM (unchanged by ShimCache wiring).
DFWINREG_REGISTRY_DOC_COUNT = 73831

FORBIDDEN_RUN_WORDS = ("execution time", "run time", "ran at", "executed at")
_NETWORK_MARKERS = (
    "urlerror",
    "timed out",
    "timeout",
    "temporarily unavailable",
    "name or service not known",
    "nodename nor servname",
    "network is unreachable",
    "network transport",
    "connection refused",
    "connection reset",
    "connection aborted",
    "failed to establish a new connection",
    "temporary failure in name resolution",
    "no route to host",
)


def _running_in_ci() -> bool:
    ci = os.environ.get("CI", "").strip().lower()
    return ci in {"1", "true", "yes"} or bool(os.environ.get("GITHUB_ACTIONS"))


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _is_network_transport_error(text: str) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _NETWORK_MARKERS)


def _cached_sample_status() -> Tuple[str, str]:
    """Hash every cached sample that exists. Status: ok | missing | hash_mismatch."""
    if not MANIFEST.is_file():
        return "fail", f"manifest missing: {MANIFEST}"
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    samples = doc.get("samples") or []
    missing: List[str] = []
    for sample in samples:
        path = CACHE / sample["id"]
        if not path.is_file():
            missing.append(sample["id"])
            continue
        digest = _sha256_file(path)
        expected = str(sample["sha256"]).lower()
        if digest != expected:
            return (
                "hash_mismatch",
                f"SHA-256 mismatch for cached {sample['id']}: "
                f"got {digest}, expected {expected}",
            )
    if missing:
        return "missing", "missing cache samples: " + ", ".join(missing)
    return "ok", ""


def _ensure_cache_samples() -> Tuple[str, str]:
    """Fetch if needed. Always re-hash existing cache files.

    Returns ``(status, reason)``: ok | hash_mismatch | network | fail.
    """
    CACHE.mkdir(parents=True, exist_ok=True)
    status, reason = _cached_sample_status()
    if status == "ok":
        return "ok", ""
    if status in {"hash_mismatch", "fail"}:
        return status, reason

    try:
        proc = subprocess.run(
            [sys.executable, str(FETCH_SCRIPT), "--cache-dir", str(CACHE)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired as exc:
        return "network", f"fetch timed out: {exc}"
    except OSError as exc:
        if _is_network_transport_error(str(exc)):
            return "network", f"fetch transport error: {exc}"
        return "fail", f"fetch failed: {exc}"

    combined = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0:
        if "sha-256 mismatch" in combined.lower():
            return "hash_mismatch", combined.strip() or "SHA-256 mismatch during fetch"
        if _is_network_transport_error(combined):
            return "network", combined.strip() or "fetch network transport error"
        return "fail", combined.strip() or f"fetch exited {proc.returncode}"

    status, reason = _cached_sample_status()
    if status == "ok":
        return "ok", ""
    if status == "hash_mismatch":
        return status, reason
    return "fail", reason or "cache samples still missing after fetch"


def _require_cache_or_skip(test: unittest.TestCase) -> Path:
    status, reason = _ensure_cache_samples()
    if status == "ok":
        return CACHE / "dfwinreg-SYSTEM"
    if status == "hash_mismatch":
        test.fail(reason)
    if status == "network" and not _running_in_ci():
        test.skipTest(
            "ShimCache public SYSTEM hive unavailable due to network transport: "
            + reason
        )
    if _running_in_ci():
        test.fail(
            "ShimCache public SYSTEM hive unavailable in CI "
            f"(fetch/cache must succeed): {reason}"
        )
    test.fail(f"ShimCache public SYSTEM hive unavailable: {reason}")
    raise AssertionError("unreachable")


def _copy_system_media(hive_src: Path) -> Path:
    td = Path(tempfile.mkdtemp())
    media = td / "media" / "contoso" / "WS-01"
    media.mkdir(parents=True)
    dest = media / "SYSTEM"
    shutil.copy(hive_src, dest)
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
        patch.object(parser, "_ensure_amcache_index_properties", return_value=0),
        patch.object(parser, "_ensure_shimcache_index_properties", return_value=0),
        patch(
            "processor.parsers.registry.registry.index_action_stream",
            side_effect=capture_stream,
        ),
    ):
        result = parser.parse(hive_path, hive_path.parent / "out.json")
    return result, actions


class FakeHiveExtractTests(SimpleTestCase):
    """Always-on wiring tests with FakeSystemHive + spec-built blobs."""

    def test_multi_control_set_no_dedupe(self) -> None:
        cs001 = build_win7_cache(
            [{"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE, "executed": True}],
            arch="x64",
        )
        cs002 = build_win7_cache(
            [
                {"path": PATH_CMD, "last_modified_ft": FT_SAMPLE, "executed": False},
                {"path": PATH_CONTOSO, "last_modified_ft": 0, "executed": True},
            ],
            arch="x64",
        )
        hive = FakeSystemHive(
            control_sets={"ControlSet001": cs001, "ControlSet002": cs002},
            current=1,
        )
        docs, counters = decode_shimcache(
            hive, case_name="contoso", system_name="WS-01", source_path="SYSTEM"
        )
        self.assertEqual(counters.shimcache_control_sets_decoded, 2)
        self.assertEqual(counters.shimcache_entries_decoded, 3)
        self.assertEqual(len(docs), 3)
        by_cs = {}
        for doc in docs:
            by_cs.setdefault(doc["control_set"], []).append(doc)
        self.assertEqual(len(by_cs["ControlSet001"]), 1)
        self.assertEqual(len(by_cs["ControlSet002"]), 2)
        self.assertTrue(by_cs["ControlSet001"][0]["is_current_control_set"])
        self.assertFalse(by_cs["ControlSet002"][0]["is_current_control_set"])
        self.assertTrue(by_cs["ControlSet001"][0]["executed"])
        self.assertIsNone(by_cs["ControlSet002"][1]["last_modified"])

    def test_win10_executed_null_and_last_modified_label(self) -> None:
        blob = build_win10_cache(
            [{"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE}]
        )
        hive = FakeSystemHive(control_sets={"ControlSet001": blob}, current=1)
        docs, _ = decode_shimcache(hive, system_name="WS-01")
        self.assertEqual(len(docs), 1)
        doc = docs[0]
        self.assertIsNone(doc["executed"])
        self.assertEqual(doc["unmapped"]["executed"], None)
        self.assertIn("file_last_modified", doc["unmapped"])
        dumped = json.dumps(doc).lower()
        for word in FORBIDDEN_RUN_WORDS:
            self.assertNotIn(word, dumped)
        # Field name is last_modified / file_last_modified — not a run time.
        self.assertIn("last_modified", doc)
        self.assertEqual(doc["type"], "shimcache")
        self.assertEqual(doc["class_uid"], 5007)

    def test_corrupt_and_unsupported_do_not_raise(self) -> None:
        hive = FakeSystemHive(
            control_sets={
                "ControlSet001": b"\xef\xbe\xad\xde" + b"\x00" * 20,  # XP sig
                "ControlSet002": b"",  # zero-length
                "ControlSet003": build_win7_cache(
                    [{"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE, "executed": False}],
                    arch="x64",
                )[:40],  # truncated
            },
            current=3,
        )
        docs, counters = decode_shimcache(hive, system_name="WS-01")
        self.assertGreaterEqual(counters.shimcache_unsupported_layout, 1)
        self.assertGreaterEqual(counters.shimcache_truncated_or_corrupt, 1)
        self.assertEqual(counters.shimcache_control_sets_decoded, 3)
        # Good entries before truncate may be zero for severe truncate; never raises.
        self.assertIsInstance(docs, list)

    def test_corrupt_and_unsupported_counters_via_registry_parse(self) -> None:
        """Corrupt/unsupported counters on a full RegistryParser.parse path."""

        class _EmptyKey:
            def path(self) -> str:
                return "Root"

            def classname(self):
                return None

            def last_written_timestamp(self):
                from datetime import datetime, timezone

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

        class _WalkableFakeHive(FakeSystemHive):
            def walk_everywhere(self):
                return None

            def root_key(self):
                return _EmptyKey()

            def find_key(self, path: str):
                return None

        hive = _WalkableFakeHive(
            control_sets={
                "ControlSet001": b"\xef\xbe\xad\xde" + b"\x00" * 20,  # XP sig
                "ControlSet002": b"",  # zero-length
            },
            current=1,
        )

        from contextlib import contextmanager

        @contextmanager
        def fake_open(_path):
            yield (hive, False, False)

        td = Path(tempfile.mkdtemp())
        try:
            media = td / "media" / "contoso" / "WS-01"
            media.mkdir(parents=True)
            hive_path = media / "SYSTEM"
            hive_path.write_bytes(b"regf" + b"\x00" * 64)

            parser = RegistryParser()
            parser.es = MagicMock()
            parser.es.indices.exists.return_value = False

            def consume_stream(es, acts, **kwargs):
                n = sum(1 for _ in acts)
                return n, 0

            with (
                patch(
                    "processor.parsers.registry.registry.open_hive_with_recovery",
                    side_effect=fake_open,
                ),
                patch.object(parser, "_process_deleted_data"),
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch.object(parser, "_ensure_registry_index_properties"),
                patch(
                    "processor.parsers.registry.registry.index_action_stream",
                    side_effect=consume_stream,
                ),
                patch.object(parser, "_ensure_shimcache_index_properties", return_value=0),
            ):
                result = parser.parse(hive_path, hive_path.parent / "out.json")
            self.assertTrue(result.success, result.error)
            self.assertGreaterEqual(
                result.parsed_data.get("shimcache_unsupported_layout") or 0, 1
            )
            self.assertGreaterEqual(
                result.parsed_data.get("shimcache_truncated_or_corrupt") or 0, 1
            )
            self.assertEqual(result.parsed_data.get("shimcache_control_sets_decoded"), 2)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_document_id_stable_and_distinct_per_control_set(self) -> None:
        blob = build_win7_cache(
            [{"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE, "executed": True}],
            arch="x64",
        )
        hive = FakeSystemHive(
            control_sets={"ControlSet001": blob, "ControlSet002": blob},
            current=1,
        )
        docs, _ = decode_shimcache(
            hive, case_name="contoso", system_name="WS-01", source_path="SYSTEM"
        )
        ids = [shimcache_document_id(d) for d in docs]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids[0], shimcache_document_id(docs[0]))
        expected = hashed_document_id(
            "contoso",
            "WS-01",
            "SYSTEM",
            "primary",
            "ControlSet001",
            "0",
            PATH_NOTEPAD,
        )
        self.assertEqual(shimcache_document_id(docs[0]), expected)

    def test_mapping_has_required_fields(self) -> None:
        mapping = get_shimcache_index_mapping()["mappings"]["properties"]
        self.assertEqual(mapping["@timestamp"]["type"], "date")
        self.assertEqual(mapping["time"]["type"], "long")
        self.assertEqual(mapping["last_modified"]["type"], "date")
        self.assertEqual(mapping["control_set"]["type"], "keyword")
        self.assertIn("keyword", mapping["path"]["fields"])
        device = mapping["device"]["properties"]
        self.assertIn("keyword", device["hostname"]["fields"])
        subset = shimcache_required_mapping_properties()["properties"]
        self.assertIn("last_modified", subset)
        self.assertIn("control_set", subset)
        self.assertTrue(shimcache_required_mapping_fields())

    def test_entry_to_document_never_calls_last_modified_execution(self) -> None:
        from datetime import datetime, timezone

        from processor.parsers.shimcache.decoder import ShimCacheEntry

        entry = ShimCacheEntry(
            position=0,
            path=PATH_NOTEPAD,
            last_modified=datetime(2020, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
            executed=None,
            layout="win10",
        )
        doc = entry_to_document(
            entry,
            control_set="ControlSet001",
            is_current_control_set=True,
            case_name="contoso",
            system_name="WS-01",
            source_path="SYSTEM",
            hive_source="primary",
            recovered_from_logs=False,
        )
        text = json.dumps(doc).lower()
        for word in FORBIDDEN_RUN_WORDS:
            self.assertNotIn(word, text)


class RegistryParserShimCacheTests(SimpleTestCase):
    """RegistryParser hooks: counters, never-fail, index prepare."""

    def _index_shimcache(self, parser: RegistryParser) -> Dict[str, Any]:
        parser._source_path = "SYSTEM"
        parser._hive_source = "primary"
        parser._recovered_from_logs = False
        blob = build_win10_cache([{"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE}])
        hive = FakeSystemHive(control_sets={"ControlSet001": blob}, current=1)

        def consume_stream(es, acts, **kwargs):
            n = sum(1 for _ in acts)
            return n, 0

        with (
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.registry.registry.index_action_stream",
                side_effect=consume_stream,
            ),
        ):
            return parser._index_shimcache_from_hive(
                hive,
                case_name="contoso",
                system_name="WS-01",
                truncated_scan=False,
            )

    def test_create_shimcache_index_when_missing(self) -> None:
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = False
        created = []

        def fake_create(index_name, mapping):
            created.append((index_name, mapping))

        with patch.object(parser, "create_index_if_not_exists", side_effect=fake_create):
            stats = self._index_shimcache(parser)
        parser.es.indices.put_mapping.assert_not_called()
        self.assertEqual(created[0][0], SHIMCACHE_INDEX)
        self.assertEqual(created[0][1], get_shimcache_index_mapping())
        self.assertEqual(stats["shimcache_entries_decoded"], 1)
        self.assertEqual(stats["shimcache_errors"], 0)

    def test_ensure_put_mapping_when_index_exists(self) -> None:
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = True
        with patch.object(parser, "create_index_if_not_exists"):
            stats = self._index_shimcache(parser)
        self.assertEqual(stats["shimcache_errors"], 0)
        bodies = [
            call.kwargs.get("body") for call in parser.es.indices.put_mapping.call_args_list
        ]
        self.assertEqual(bodies, list(shimcache_required_mapping_fields().values()))

    def test_truncated_scan_skips_shimcache(self) -> None:
        parser = RegistryParser()
        parser.es = MagicMock()
        parser._source_path = "SYSTEM"
        parser._hive_source = "primary"
        parser._recovered_from_logs = False
        stats = parser._index_shimcache_from_hive(
            MagicMock(),
            case_name="contoso",
            system_name="WS-01",
            truncated_scan=True,
        )
        self.assertEqual(stats["shimcache_skipped_truncated"], 1)
        self.assertEqual(stats["shimcache_entries_decoded"], 0)

    def test_decoder_exception_does_not_fail_parse(self) -> None:
        parser = RegistryParser()
        parser.es = MagicMock()
        parser.es.indices.exists.return_value = False
        parser._source_path = "SYSTEM"
        parser._hive_source = "primary"
        parser._recovered_from_logs = False
        with (
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(
                parser,
                "_iter_shimcache_actions",
                side_effect=RuntimeError("boom"),
            ),
        ):
            stats = parser._index_shimcache_from_hive(
                MagicMock(),
                case_name="contoso",
                system_name="WS-01",
                truncated_scan=False,
            )
        self.assertEqual(stats["shimcache_errors"], 1)

    def test_empty_system_parse_succeeds_with_zero_shimcache(self) -> None:
        """SYSTEM hive with no AppCompatCache: registry parse succeeds, counters zero."""

        class _EmptyKey:
            def path(self) -> str:
                return "Root"

            def classname(self):
                return None

            def last_written_timestamp(self):
                from datetime import datetime, timezone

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
                return None

        from contextlib import contextmanager
        from typing import Iterator

        @contextmanager
        def fake_open(_path) -> Iterator[Tuple[Any, bool, bool]]:
            yield (_EmptyHive(), False, False)

        td = Path(tempfile.mkdtemp())
        try:
            media = td / "media" / "contoso" / "WS-01"
            media.mkdir(parents=True)
            hive_path = media / "SYSTEM"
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
            self.assertEqual(result.parsed_data.get("shimcache_entries_decoded"), 0)
            self.assertEqual(result.parsed_data.get("shimcache_control_sets_decoded"), 0)
            self.assertEqual(result.parsed_data.get("shimcache_unsupported_layout"), 0)
            self.assertEqual(result.parsed_data.get("shimcache_truncated_or_corrupt"), 0)
        finally:
            shutil.rmtree(td, ignore_errors=True)


class PublicSystemHiveTests(SimpleTestCase):
    """Download-on-test: dfwinreg SYSTEM (Apache-2.0). CI must run, not skip."""

    def test_dfwinreg_end_to_end_counts(self) -> None:
        hive_src = _require_cache_or_skip(self)
        hive_path = _copy_system_media(hive_src)
        try:
            result, actions = _parse_with_captured_actions(hive_path)
            self.assertTrue(result.success)
            shim = [a for a in actions if a.get("_index") == SHIMCACHE_INDEX]
            reg = [a for a in actions if a.get("_index") == "registry"]
            self.assertEqual(len(shim), INDEPENDENT_ORACLE_CONTROLSET001)
            self.assertEqual(
                result.parsed_data.get("shimcache_entries_decoded"),
                INDEPENDENT_ORACLE_CONTROLSET001,
            )
            self.assertEqual(
                DFWINREG_CONTROL_SET_COUNTS["ControlSet001"],
                INDEPENDENT_ORACLE_CONTROLSET001,
            )
            self.assertEqual(result.parsed_data.get("shimcache_control_sets_decoded"), 1)
            self.assertEqual(len(reg), DFWINREG_REGISTRY_DOC_COUNT)
            # All docs tagged ControlSet001 / current
            for action in shim:
                src = action["_source"]
                self.assertEqual(src["control_set"], "ControlSet001")
                self.assertTrue(src["is_current_control_set"])
                self.assertEqual(src["system_name"], "WS-01")
                self.assertEqual(src["type"], "shimcache")
                self.assertEqual(src["layout"], "win81")
                # Win8.1 has executed flag (bool); never a run-time label on last_modified.
                self.assertIn(src["executed"], (True, False))
                dumped = json.dumps(src).lower()
                for word in FORBIDDEN_RUN_WORDS:
                    self.assertNotIn(word, dumped)
            print(
                "PublicSystemHiveTests ran "
                "test_dfwinreg_end_to_end_counts "
                f"ControlSet001={len(shim)} oracle={INDEPENDENT_ORACLE_CONTROLSET001}"
            )
        finally:
            shutil.rmtree(hive_path.parents[3], ignore_errors=True)

    def test_dfwinreg_registry_count_unchanged_vs_constant(self) -> None:
        """Raw registry index doc count matches the pre-wiring baseline constant."""
        hive_src = _require_cache_or_skip(self)
        hive_path = _copy_system_media(hive_src)
        try:
            result, actions = _parse_with_captured_actions(hive_path)
            self.assertTrue(result.success)
            reg = [a for a in actions if a.get("_index") == "registry"]
            self.assertEqual(len(reg), DFWINREG_REGISTRY_DOC_COUNT)
            self.assertEqual(result.parsed_data.get("total_records"), DFWINREG_REGISTRY_DOC_COUNT)
            print(
                "PublicSystemHiveTests ran "
                "test_dfwinreg_registry_count_unchanged_vs_constant "
                f"oracle_ControlSet001={INDEPENDENT_ORACLE_CONTROLSET001}"
            )
        finally:
            shutil.rmtree(hive_path.parents[3], ignore_errors=True)
