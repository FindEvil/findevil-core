"""Confidence tests: golden headers route to the right parsers (synthetic only)."""

from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

from processor.file_type_detector import detect_file_signature, parsers_for_discovery, route_file

GOLDEN_DIR = Path(__file__).resolve().parent / "testdata" / "routing_golden"
LAYOUT_LISTING = (
    Path(__file__).resolve().parent / "testdata" / "win7_layout_synth" / "file_listing.txt"
)

# sample filename → expected primary parser (and optional secondary set)
GOLDEN_EXPECTATIONS: dict[str, dict] = {
    "registry_hive.bin": {
        "detected_type": "registry_hive",
        "parser": "registry",
        "renamed_as": "hive_no_extension",
    },
    "evtx_elffile.bin": {
        "detected_type": "evtx",
        "parser": "evtx",
        "renamed_as": "Security_copy",
    },
    "mft_file0.bin": {
        "detected_type": "mft",
        "parser": "mft2es",
        "renamed_as": "$MFT_",
    },
    "mft_file.bin": {
        "detected_type": "mft",
        "parser": "mft2es",
        "renamed_as": "MasterFileTable",
    },
    "lnk_shelllink.bin": {
        "detected_type": "lnk",
        "parser": "lnk2es",
        "renamed_as": "shortcut_no_ext",
    },
    "ole_cfb.bin": {
        "detected_type": "ole_cfb",
        "parser": "jumplist2es",
        "renamed_as": "abc.automaticDestinations-ms",
    },
    "ese_db.bin": {
        "detected_type": "ese",
        "parser": "browser_activity2es",
        "renamed_as": "WebCacheV01.dat",
    },
    "sqlite3.bin": {
        "detected_type": "sqlite",
        "parser": "activities_cache2es",
        "renamed_as": "ActivitiesCache.db",
    },
    "mpenginedb_plain.bin": {
        "detected_type": "sqlite",
        "parser": "mpenginedb2es",
        "renamed_as": "mpenginedb.db",
    },
    "prefetch_mam.bin": {
        "detected_type": "prefetch",
        "parser": "prefetch2es",
        "renamed_as": "APP.EXE-DEADBEEF.pf",
    },
    "prefetch_scca.bin": {
        "detected_type": "prefetch",
        "parser": "prefetch2es",
        "renamed_as": "renamed_prefetch.bin",
    },
}

# Disk image containers (#509): signature only — no ingest parser yet.
DISK_IMAGE_GOLDEN_EXPECTATIONS: dict[str, dict] = {
    "ewf_evf.bin": {
        "detected_type": "ewf",
        "renamed_as": "evidence_renamed.E01",
    },
    "vhd_conectix.bin": {
        "detected_type": "vhd",
        "renamed_as": "disk_renamed.vhd",
    },
    "vhdx_vhdxfile.bin": {
        "detected_type": "vhdx",
        "renamed_as": "disk_renamed.vhdx",
    },
    "vmdk_kdmv.bin": {
        "detected_type": "vmdk",
        "renamed_as": "disk_renamed.vmdk",
    },
    "vmdk_descriptor.bin": {
        "detected_type": "vmdk",
        "renamed_as": "descriptor_renamed.vmdk",
    },
}

# Veeam full backups (#523): content-based storage header; no ingest parser yet.
VEEAM_VBK_GOLDEN_EXPECTATIONS: dict[str, dict] = {
    "vbk_format9.bin": {
        "detected_type": "veeam_vbk",
        "renamed_as": "backup_renamed.vbk",
    },
    "vbk_format13.bin": {
        "detected_type": "veeam_vbk",
        "renamed_as": "agent_backup_no_ext",
    },
}


def _load_scanner_pattern(yaml_rel: str) -> re.Pattern[str]:
    path = Path(__file__).resolve().parent / "parsers" / yaml_rel
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    return re.compile(config["pattern"])


class GoldenSampleRoutingTest(unittest.TestCase):
    def test_every_golden_sample_has_expected_signature(self) -> None:
        for name, expected in GOLDEN_EXPECTATIONS.items():
            path = GOLDEN_DIR / name
            self.assertTrue(path.is_file(), msg=f"missing golden sample {name}")
            hit = detect_file_signature(str(path))
            assert hit is not None
            self.assertEqual(hit.detected_type, expected["detected_type"], msg=name)

    def test_renamed_files_route_to_expected_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for name, expected in GOLDEN_EXPECTATIONS.items():
                src = GOLDEN_DIR / name
                dest = tmp_path / expected["renamed_as"]
                shutil.copyfile(src, dest)
                decision = route_file(str(dest))
                with self.subTest(sample=name, renamed=expected["renamed_as"]):
                    self.assertEqual(decision.method, "signature")
                    self.assertEqual(decision.detected_type, expected["detected_type"])
                    self.assertEqual(decision.chosen_parser, expected["parser"])

    def test_discovery_covers_renamed_mft_and_hive(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            shutil.copyfile(GOLDEN_DIR / "mft_file0.bin", tmp_path / "$MFT_")
            shutil.copyfile(GOLDEN_DIR / "registry_hive.bin", tmp_path / "mystery_hive")
            shutil.copyfile(
                GOLDEN_DIR / "registry_hive.bin",
                tmp_path / "UsrClass.dat",
            )
            matches = discover_scannable_artifacts(str(tmp_path))
            by_path: dict[str, set[str]] = {}
            for item in matches:
                if item.get("unsupported"):
                    continue
                parser = (item.get("parser_info") or {}).get("parser")
                if not parser:
                    continue
                by_path.setdefault(item["full_path"], set()).add(parser)

            mft_path = str(tmp_path / "$MFT_")
            hive_path = str(tmp_path / "mystery_hive")
            usr_path = str(tmp_path / "UsrClass.dat")
            self.assertIn("mft2es", by_path.get(mft_path, set()))
            self.assertIn("registry", by_path.get(hive_path, set()))
            self.assertIn("registry", by_path.get(usr_path, set()))
            self.assertIn("shellbags2es", by_path.get(usr_path, set()))


class Win7LayoutCoverageRegressionTest(unittest.TestCase):
    """Synthetic listing that mirrors Win7 collector naming; no real evidence."""

    def test_listing_name_patterns_do_not_regress(self) -> None:
        listing = [
            line.strip()
            for line in LAYOUT_LISTING.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(listing), 10)

        patterns = {
            "registry": _load_scanner_pattern("registry/registry.yaml"),
            "shellbags": _load_scanner_pattern("shellitems/shellbags/shellbags.yaml"),
            "logfile": _load_scanner_pattern("logfile/logfile.yaml"),
            "usnjrnl": _load_scanner_pattern("usnjrnl/usnjrnl.yaml"),
            "evtx": _load_scanner_pattern("evtx/evtx.yaml"),
            "lnk": _load_scanner_pattern("shellitems/lnk_files/lnk.yaml"),
            "jumplist": _load_scanner_pattern("shellitems/jump_lists/jumplist.yaml"),
            "prefetch": _load_scanner_pattern("prefetch/prefetch.yaml"),
        }

        basenames = [Path(path).name for path in listing]
        must_match = {
            "$MFT_": None,  # signature-only; name may not match YAML
            "$LogFile_": "logfile",
            "$UsnJrnl_$J": "usnjrnl",
            "SYSTEM": "registry",
            "SOFTWARE": "registry",
            "SAM": "registry",
            "Security.evtx": "evtx",
            "NTUSER.DAT": {"registry", "shellbags"},
            "UsrClass.dat": {"registry", "shellbags"},
            "Document.lnk": "lnk",
            "NOTEPAD.EXE-12345678.pf": "prefetch",
        }

        for basename, expected in must_match.items():
            self.assertIn(basename, basenames, msg=f"listing missing {basename}")
            if expected is None:
                continue
            hits = {name for name, pattern in patterns.items() if pattern.search(basename)}
            if isinstance(expected, set):
                self.assertTrue(expected.issubset(hits), msg=f"{basename}: {hits}")
            else:
                self.assertIn(expected, hits, msg=f"{basename}: {hits}")

        # Transaction log siblings must be recognized as supporting logs, not hive targets.
        from processor.registry_hive_grouping import is_supporting_registry_log_path

        self.assertTrue(is_supporting_registry_log_path("Users/alice/ntuser.dat.LOG1"))
        self.assertTrue(is_supporting_registry_log_path("Users/alice/ntuser.dat.LOG2"))
        self.assertFalse(patterns["registry"].search("ntuser.dat.LOG1"))

        # $I30 names are present in the layout for coverage awareness (no parser required).
        self.assertTrue(any(name.endswith("$I30") or name == "$I30" for name in basenames))

    def test_layout_files_with_headers_are_discovered(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Materialize a subset with synthetic headers under Win7-like names.
            materialize = {
                "$MFT_": "mft_file0.bin",
                "$LogFile_": None,  # logfile has no global magic in detector yet
                "UsrClass.dat": "registry_hive.bin",
                "ntuser.dat": "registry_hive.bin",
                "Security.evtx": "evtx_elffile.bin",
                "Document.lnk": "lnk_shelllink.bin",
                "abc.automaticDestinations-ms": "ole_cfb.bin",
                "NOTEPAD.EXE-12345678.pf": "prefetch_mam.bin",
            }
            for basename, golden in materialize.items():
                dest = root / basename
                if golden:
                    shutil.copyfile(GOLDEN_DIR / golden, dest)
                else:
                    dest.write_bytes(b"\x00" * 64)

            matches = discover_scannable_artifacts(str(root))
            parsers_by_name: dict[str, set[str]] = {}
            unsupported = []
            for item in matches:
                name = Path(item["full_path"]).name
                if item.get("unsupported"):
                    unsupported.append(name)
                    continue
                parser = (item.get("parser_info") or {}).get("parser")
                if parser:
                    parsers_by_name.setdefault(name, set()).add(parser)

            self.assertIn("mft2es", parsers_by_name.get("$MFT_", set()))
            self.assertIn("registry", parsers_by_name.get("UsrClass.dat", set()))
            self.assertIn("shellbags2es", parsers_by_name.get("UsrClass.dat", set()))
            self.assertIn("registry", parsers_by_name.get("ntuser.dat", set()))
            self.assertIn("evtx", parsers_by_name.get("Security.evtx", set()))
            self.assertIn("lnk2es", parsers_by_name.get("Document.lnk", set()))
            self.assertIn("prefetch2es", parsers_by_name.get("NOTEPAD.EXE-12345678.pf", set()))
            self.assertIn(
                "jumplist2es",
                parsers_by_name.get("abc.automaticDestinations-ms", set()),
            )
            self.assertNotIn("abc.automaticDestinations-ms", unsupported)

            # Name-pattern coverage for $LogFile_ even without a magic header.
            self.assertIn("logfile2es", parsers_by_name.get("$LogFile_", set()))


class ShellbagsSecondaryRoutingTest(unittest.TestCase):
    def test_ntuser_signature_keeps_shellbags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ntuser.dat"
            shutil.copyfile(GOLDEN_DIR / "registry_hive.bin", path)
            decision = route_file(str(path))
            parsers = parsers_for_discovery(decision)
            self.assertEqual(decision.chosen_parser, "registry")
            self.assertIn("shellbags2es", parsers)


class SrumGoldenRoutingTest(unittest.TestCase):
    """Synthetic ESE header + SRUDB names → srum2es; UAL/WebCache unchanged."""

    def test_srudb_basenames_route_to_srum2es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for name in ("SRUDB.dat", "srudb.DAT", "WS-01_SRUDB.dat"):
                dest = tmp_path / name
                shutil.copyfile(GOLDEN_DIR / "ese_db.bin", dest)
                decision = route_file(str(dest))
                with self.subTest(name=name):
                    self.assertEqual(decision.method, "signature")
                    self.assertEqual(decision.detected_type, "ese")
                    self.assertEqual(decision.chosen_parser, "srum2es")

    def test_ual_mdb_and_webcache_still_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ual = tmp_path / "Current.mdb"
            shutil.copyfile(GOLDEN_DIR / "ese_db.bin", ual)
            self.assertEqual(route_file(str(ual)).chosen_parser, "ual2es")
            web = tmp_path / "WebCacheV01.dat"
            shutil.copyfile(GOLDEN_DIR / "ese_db.bin", web)
            self.assertEqual(route_file(str(web)).chosen_parser, "browser_activity2es")

    def test_windows_edb_is_not_routed_to_srum2es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Windows.edb"
            shutil.copyfile(GOLDEN_DIR / "ese_db.bin", path)
            decision = route_file(str(path))
            self.assertEqual(decision.detected_type, "ese")
            self.assertNotEqual(decision.chosen_parser, "srum2es")
            self.assertIsNone(decision.chosen_parser)

    def test_srum_yaml_pattern_matches_collector_names(self) -> None:
        pattern = _load_scanner_pattern("srum/srum.yaml")
        self.assertTrue(pattern.search("SRUDB.dat"))
        self.assertTrue(pattern.search("srudb.DAT"))
        self.assertTrue(pattern.search("WS-01_SRUDB.dat"))
        self.assertFalse(pattern.search("Current.mdb"))
        self.assertFalse(pattern.search("WebCacheV01.dat"))


class DiskImageGoldenRoutingTest(unittest.TestCase):
    """Synthetic disk-image headers route by signature; no parser until ingest wiring."""

    def test_disk_image_goldens_detect_type_without_parser(self) -> None:
        for name, expected in DISK_IMAGE_GOLDEN_EXPECTATIONS.items():
            path = GOLDEN_DIR / name
            self.assertTrue(path.is_file(), msg=f"missing golden sample {name}")
            hit = detect_file_signature(str(path))
            assert hit is not None
            self.assertEqual(hit.detected_type, expected["detected_type"], msg=name)
            self.assertEqual(hit.candidate_parsers, ())

    def test_renamed_disk_images_keep_signature_without_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for name, expected in DISK_IMAGE_GOLDEN_EXPECTATIONS.items():
                dest = tmp_path / expected["renamed_as"]
                shutil.copyfile(GOLDEN_DIR / name, dest)
                decision = route_file(str(dest))
                with self.subTest(sample=name, renamed=expected["renamed_as"]):
                    self.assertEqual(decision.method, "signature")
                    self.assertEqual(decision.detected_type, expected["detected_type"])
                    self.assertIsNone(decision.chosen_parser)

    def test_raw_mbr_with_raw_extension_routes_as_raw_disk_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for basename in ("disk.dd", "disk.raw", "disk.img", "disk.001"):
                dest = Path(tmp) / basename
                shutil.copyfile(GOLDEN_DIR / "raw_mbr.bin", dest)
                decision = route_file(str(dest))
                with self.subTest(name=basename):
                    self.assertEqual(decision.method, "signature")
                    self.assertEqual(decision.detected_type, "raw_disk_image")
                    self.assertIsNone(decision.chosen_parser)

    def test_raw_mbr_without_raw_extension_is_not_forced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "not_a_disk.bin"
            shutil.copyfile(GOLDEN_DIR / "raw_mbr.bin", dest)
            decision = route_file(str(dest))
            self.assertNotEqual(decision.detected_type, "raw_disk_image")


class VeeamVbkGoldenRoutingTest(unittest.TestCase):
    """Synthetic VBK storage headers (#523); signature only until ingest wiring."""

    def test_veeam_goldens_detect_type_without_parser(self) -> None:
        for name, expected in VEEAM_VBK_GOLDEN_EXPECTATIONS.items():
            path = GOLDEN_DIR / name
            self.assertTrue(path.is_file(), msg=f"missing golden sample {name}")
            hit = detect_file_signature(str(path))
            assert hit is not None
            self.assertEqual(hit.detected_type, expected["detected_type"], msg=name)
            self.assertEqual(hit.candidate_parsers, ())

    def test_renamed_veeam_headers_keep_signature_without_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for name, expected in VEEAM_VBK_GOLDEN_EXPECTATIONS.items():
                dest = tmp_path / expected["renamed_as"]
                shutil.copyfile(GOLDEN_DIR / name, dest)
                decision = route_file(str(dest))
                with self.subTest(sample=name, renamed=expected["renamed_as"]):
                    self.assertEqual(decision.method, "signature")
                    self.assertEqual(decision.detected_type, expected["detected_type"])
                    self.assertIsNone(decision.chosen_parser)


class IisW3cRoutingTest(unittest.TestCase):
    """IIS W3C header sniff routes to iis2es (spec v2 §5.2)."""

    def test_golden_headers_route_to_iis_parser(self) -> None:
        for name in (
            "iis_w3c_software.bin",
            "iis_w3c_date_first.bin",
            "iis_w3c_late_software.bin",
            "iis_httperr_software.bin",
        ):
            path = GOLDEN_DIR / name
            self.assertTrue(path.is_file(), msg=name)
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, "iis2es", msg=name)
            self.assertEqual(decision.method, "signature", msg=name)

    def test_headerless_httperr_and_ibl_name_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("httperr3.log", "u_in240101.log", "u_nc240101.log", "site.ibl"):
                path = Path(tmp) / name
                path.write_bytes(b"not a directive header\n")
                decision = route_file(str(path))
                self.assertEqual(decision.chosen_parser, "iis2es", msg=name)
                self.assertEqual(decision.method, "name", msg=name)

    def test_bom_prefixed_header_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "noise.log"
            payload = (
                b"\xef\xbb\xbf#Software: Microsoft Internet Information Services 10.0\n"
                b"#Fields: date time cs-method\n"
            )
            path.write_bytes(payload)
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, "iis2es")

    def test_u_ex_name_hint_routes_without_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240101.log"
            path.write_text("not a w3c file\n", encoding="utf-8")
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, "iis2es")
            self.assertEqual(decision.method, "name")


class CustomDestinationsRoutingTest(unittest.TestCase):
    def test_custom_destinations_name_selects_jumplist2es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "1b4dd67f29bb3140.customDestinations-ms"
            # Not OLE — custom destinations are a flat container.
            path.write_bytes(b"\x02\x00\x00\x00" + b"\x00" * 32)
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, "jumplist2es")
            self.assertEqual(decision.method, "name")
            self.assertIn("jumplist2es", parsers_for_discovery(decision))

    def test_custom_destinations_discovered(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "1b4dd67f29bb3140.customDestinations-ms"
            path.write_bytes(b"\x02\x00\x00\x00" + b"\x00" * 32)
            matches = discover_scannable_artifacts(tmp)
            parsers = {
                (m.get("parser_info") or {}).get("parser")
                for m in matches
                if not m.get("unsupported")
            }
            self.assertIn("jumplist2es", parsers)

    def test_jumplist_yaml_matches_custom_and_automatic_names(self) -> None:
        pattern = _load_scanner_pattern("shellitems/jump_lists/jumplist.yaml")
        self.assertTrue(pattern.search("1b4dd67f29bb3140.customDestinations-ms"))
        self.assertTrue(pattern.search("1b4dd67f29bb3140.automaticDestinations-ms"))
        self.assertFalse(pattern.search("report.doc"))

    def test_automatic_destinations_ole_selects_jumplist2es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "1b4dd67f29bb3140.automaticDestinations-ms"
            shutil.copyfile(GOLDEN_DIR / "ole_cfb.bin", path)
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, "jumplist2es")
            self.assertEqual(decision.detected_type, "ole_cfb")
            self.assertNotIn(
                "ole_jumplist_no_parser",
                [c.get("reason") for c in decision.conflicts],
            )


if __name__ == "__main__":
    unittest.main()
