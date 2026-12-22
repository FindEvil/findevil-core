"""Unit tests for signature-based file type detection and routing."""

from __future__ import annotations

import os
import tempfile
import unittest

from processor.file_type_detector import (
    detect_signature,
    parsers_for_discovery,
    route_file,
)


def _write(tmp: str, name: str, header: bytes) -> str:
    path = os.path.join(tmp, name)
    with open(path, "wb") as handle:
        handle.write(header)
        handle.write(b"\x00" * 32)
    return path


class SignatureDetectionTest(unittest.TestCase):
    def test_regf_hive(self) -> None:
        hit = detect_signature(b"regf" + b"\x00" * 20)
        assert hit is not None
        self.assertEqual(hit.detected_type, "registry_hive")
        self.assertIn("registry", hit.candidate_parsers)

    def test_evtx_elffile(self) -> None:
        hit = detect_signature(b"ElfFile\x00" + b"\x00" * 20)
        assert hit is not None
        self.assertEqual(hit.detected_type, "evtx")
        self.assertEqual(hit.candidate_parsers, ("evtx",))

    def test_mft_file_and_file0(self) -> None:
        for header in (b"FILE", b"FILE0"):
            with self.subTest(header=header):
                hit = detect_signature(header + b"\x00" * 20)
                assert hit is not None
                self.assertEqual(hit.detected_type, "mft")

    def test_lnk_header_with_clsid(self) -> None:
        header = bytes.fromhex("4c0000000114020000000000c000000000000046") + b"\x00" * 8
        hit = detect_signature(header)
        assert hit is not None
        self.assertEqual(hit.detected_type, "lnk")

    def test_ole_cfb(self) -> None:
        hit = detect_signature(bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 8)
        assert hit is not None
        self.assertEqual(hit.detected_type, "ole_cfb")

    def test_ese_and_sqlite_and_prefetch(self) -> None:
        self.assertEqual(detect_signature(bytes.fromhex("efcdab89")).detected_type, "ese")
        self.assertEqual(
            detect_signature(b"SQLite format 3\x00").detected_type,
            "sqlite",
        )
        self.assertEqual(detect_signature(b"MAM\x04xxxx").detected_type, "prefetch")
        self.assertEqual(detect_signature(b"SCCA" + b"\x00" * 8).detected_type, "prefetch")

    def test_disk_image_signatures(self) -> None:
        self.assertEqual(
            detect_signature(b"EVF\x09\x0d\x0a\xff\x00").detected_type,
            "ewf",
        )
        self.assertEqual(detect_signature(b"conectix" + b"\x00" * 8).detected_type, "vhd")
        self.assertEqual(detect_signature(b"vhdxfile").detected_type, "vhdx")
        self.assertEqual(detect_signature(b"KDMV\x01\x00\x00\x00").detected_type, "vmdk")
        self.assertEqual(
            detect_signature(b"# Disk DescriptorFile\nversion=1\n").detected_type,
            "vmdk",
        )


class RoutingDecisionTest(unittest.TestCase):
    def test_renamed_hive_routes_by_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "hive_no_ext", b"regf")
            decision = route_file(path)
            self.assertEqual(decision.method, "signature")
            self.assertEqual(decision.chosen_parser, "registry")
            self.assertEqual(decision.detected_type, "registry_hive")

    def test_usrclass_adds_shellbags_secondary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "UsrClass.dat", b"regf")
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "registry")
            parsers = parsers_for_discovery(decision)
            self.assertIn("registry", parsers)
            self.assertIn("shellbags2es", parsers)

    def test_mft_collector_suffix_routes_by_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "$MFT_", b"FILE0")
            decision = route_file(path)
            self.assertEqual(decision.method, "signature")
            self.assertEqual(decision.chosen_parser, "mft2es")

    def test_evtx_renamed_without_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "Security_log_copy", b"ElfFile\x00")
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "evtx")
            self.assertEqual(decision.method, "signature")

    def test_ese_webcache_name_breaks_tie(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "WebCacheV01.dat", bytes.fromhex("efcdab89"))
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "browser_activity2es")

    def test_ese_mdb_routes_to_ual(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "Current.mdb", bytes.fromhex("efcdab89"))
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "ual2es")

    def test_ese_srudb_routes_to_srum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "SRUDB.dat", bytes.fromhex("efcdab89"))
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "srum2es")

    def test_sqlite_mpenginedb_plain_and_encrypted_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = _write(tmp, "mpenginedb.db", b"SQLite format 3\x00")
            decision = route_file(plain)
            self.assertEqual(decision.chosen_parser, "mpenginedb2es")
            self.assertEqual(decision.method, "signature")
            self.assertEqual(decision.detected_type, "sqlite")

            upper = _write(tmp, "MPENGINEDB.DB", b"not a sqlite header")
            named = route_file(upper)
            self.assertEqual(named.chosen_parser, "mpenginedb2es")
            self.assertEqual(named.method, "name")
            self.assertIsNone(named.detected_type)

            for sidecar in ("mpenginedb.db-wal", "mpenginedb.db~wal", "MPENGINEDB.DB~WAL"):
                path = _write(tmp, sidecar, b"not a sqlite header")
                self.assertIsNone(route_file(path).chosen_parser, sidecar)

    def test_sqlite_activities_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "ActivitiesCache.db", b"SQLite format 3\x00")
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "activities_cache2es")

    def test_name_hint_when_no_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "Security.evtx", b"not_a_real_header")
            decision = route_file(path)
            self.assertEqual(decision.method, "extension")
            self.assertEqual(decision.chosen_parser, "evtx")

    def test_custom_destinations_routes_by_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(
                tmp,
                "1b4dd67f29bb3140.customDestinations-ms",
                b"not_ole_custom_destinations",
            )
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "jumplist2es")
            self.assertEqual(decision.method, "name")
            self.assertIn("jumplist2es", decision.name_hint_parsers)

    def test_automatic_destinations_ole_selects_jumplist2es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(
                tmp,
                "1b4dd67f29bb3140.automaticDestinations-ms",
                bytes.fromhex("d0cf11e0a1b11ae1"),
            )
            decision = route_file(path)
            self.assertEqual(decision.chosen_parser, "jumplist2es")
            self.assertEqual(decision.detected_type, "ole_cfb")
            self.assertEqual(decision.method, "signature")
            reasons = [c.get("reason") for c in decision.conflicts]
            self.assertNotIn("ole_jumplist_no_parser", reasons)

    def test_office_ole_still_has_no_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "report.doc", bytes.fromhex("d0cf11e0a1b11ae1"))
            decision = route_file(path)
            self.assertIsNone(decision.chosen_parser)
            self.assertEqual(decision.detected_type, "ole_cfb")

    def test_routing_decision_serializes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "SYSTEM", b"regf")
            payload = route_file(path).to_dict()
            self.assertEqual(payload["chosen_parser"], "registry")
            self.assertEqual(payload["method"], "signature")
            self.assertIn("confidence", payload)


class DiscoverySignatureIntegrationTest(unittest.TestCase):
    def test_renamed_hive_discovered(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "mystery_hive", b"regf")
            matches = discover_scannable_artifacts(tmp)
            parsers = {m["parser_info"]["parser"] for m in matches}
            self.assertIn("registry", parsers)
            routing = next(
                m["routing_decision"] for m in matches if m["parser_info"]["parser"] == "registry"
            )
            self.assertEqual(routing["method"], "signature")
            self.assertEqual(routing["detected_type"], "registry_hive")

    def test_mft_underscore_variant_discovered(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "$MFT_", b"FILE")
            matches = discover_scannable_artifacts(tmp)
            parsers = {m["parser_info"]["parser"] for m in matches}
            self.assertIn("mft2es", parsers)


if __name__ == "__main__":
    unittest.main()
