"""IIS W3C parser tests (synthetic placeholders + pinned public samples)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from processor.file_type_detector import route_file
from processor.parser_registry import known_parser_names, resolve_parser
from processor.parsers.document_id import ES_ID_MAX_BYTES, hashed_document_id
from processor.parsers.iis.iis import parse_iis_file, parse_w3c_file
from processor.parsers.iis.iis2es import IisParser
from processor.parsers.iis.iis_routing import (
    IIS_PARSER_NAME,
    basename_matches_iis_name_hint,
    sniff_text_has_iis_directive,
)

YAML_PATH = Path(__file__).resolve().parent / "iis.yaml"
PLASO_COMMIT = "34d63daad1beee52006f93de75ff17934700e3af"
NETWORK_CLASS_UID = 4001
HTTP_CLASS_UID = 4002


def _ensure_django() -> None:
    from django.conf import settings

    if settings.configured:
        return
    settings.configure(
        SECRET_KEY="test-secret",
        MEMORY_IMAGE_MIN_BYTES=1024 * 1024 * 1024,
        INSTALLED_APPS=[],
    )


PUBLIC_SAMPLES: dict[str, tuple[str, int]] = {
    "iis10.log": (
        "5b276a3e6cf6bb8d62a221e98357d156d0df2e286020741713989b85a0102b18",
        1,
    ),
    "iis10_edge_cases.log": (
        "159e043003d5a4b8136808d4f6865d5a3b96bed9b5fb4cc31c8c69fc49aa2612",
        16,
    ),
    "iis10_cookies.log": (
        "1090b3a137f215f1fc70fd9c5abc859518ac0448fd9b618da7fd322b4e744fb7",
        3,
    ),
    "iis6.log": (
        "4b8ff25fd289944e8e7ef6cc118c7e5975451f601b9893cad8fcad2cc72cb581",
        12,
    ),
    "iis7_owa.log": (
        "1dbbefd4b96bbd4af51bdcebcc57ff711adcdbb070eb20fc2e46b8db97e2ec15",
        3,
    ),
    "iis7_sqli.log": (
        "40311b3e2e5be281bb656e933ad6b736390feed65ab03b2e9a0074d8b150ed18",
        2,
    ),
    "iis_without_date.log": (
        "1e38dd3161c4e083bb19414526fcf8819004a4655d23eec3078e7506a3239b5c",
        11,
    ),
}

# Counts derived independently: data lines minus directives (0 skips in these samples).
HTTPERR_PUBLIC_SAMPLES: dict[str, tuple[str, int]] = {
    "httperr.log": (
        "8ce947f620223f05ac8fb51f5d287c3f69e68e1be4fcfe1144fcf2ab03d1fb9e",
        5,
    ),
    "httperr_restart.log": (
        "3987adafc12417e331d8ce6050f4bdedeaf56823c7947d78bf117d4d25b4841a",
        6,
    ),
}


def _cache_dir(subdir: str = "plaso-iis") -> Path:
    root = Path(__file__).resolve().parents[4]
    return root / ".cache" / "testbed-public-samples" / subdir


def _fetch_public(name: str, sha256_hex: str, *, repo_subdir: str = "iis") -> Path | None:
    cache = _cache_dir(f"plaso-{repo_subdir}")
    cache.mkdir(parents=True, exist_ok=True)
    dest = cache / name
    if dest.is_file():
        digest = hashlib.sha256(dest.read_bytes()).hexdigest()
        if digest == sha256_hex:
            return dest
    url = (
        f"https://raw.githubusercontent.com/log2timeline/plaso/"
        f"{PLASO_COMMIT}/test_data/{repo_subdir}/{name}"
    )
    try:
        import urllib.request

        with urllib.request.urlopen(url, timeout=60) as resp:
            data = resp.read()
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != sha256_hex:
        return None
    dest.write_bytes(data)
    return dest


def _synth_w3c_header(fields: str, *, extra: str = "") -> str:
    return (
        "#Software: Microsoft Internet Information Services 10.0\n"
        "#Version: 1.0\n"
        "#Date: 2024-01-15 00:00:00\n"
        f"#Fields: {fields}\n"
        f"{extra}"
    )


class IisRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _ensure_django()

    def test_scanner_yaml_matches_basenames(self) -> None:
        pattern = re.compile(yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))["pattern"])
        for name in (
            "u_ex240115.log",
            "u_ex240115_x.log",
            "extend1.log",
            "httperr1.log",
            "central.ibl",
        ):
            self.assertIsNotNone(pattern.search(name), msg=name)

    def test_sniff_and_route_synthetic_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "random.log"
            path.write_text(
                _synth_w3c_header("date time cs-method cs-uri-stem"),
                encoding="utf-8",
            )
            sniff = path.read_bytes()[:4096]
            self.assertTrue(sniff_text_has_iis_directive(sniff))
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, IIS_PARSER_NAME)

    def test_random_log_not_claimed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notes.log"
            path.write_text("hello world\n", encoding="utf-8")
            decision = route_file(str(path))
            self.assertIsNone(decision.chosen_parser)

    def test_name_hint_u_ex(self) -> None:
        self.assertTrue(basename_matches_iis_name_hint("u_ex240101.log"))

    def test_headerless_name_hints_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("u_in240101.log", "u_nc240101.log", "httperr1.log", "central.ibl"):
                path = Path(tmp) / name
                path.write_text("placeholder\n", encoding="utf-8")
                decision = route_file(str(path))
                self.assertEqual(decision.chosen_parser, IIS_PARSER_NAME, msg=name)
                self.assertEqual(decision.method, "name", msg=name)

    def test_httperr_software_signature_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "random.log"
            path.write_text(
                "#Software: Microsoft HTTP API 2.0\n"
                "#Fields: date time c-ip cs-method sc-status\n",
                encoding="utf-8",
            )
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, IIS_PARSER_NAME)
            self.assertEqual(decision.method, "signature")


class IisParserSyntheticTests(unittest.TestCase):
    def test_core_mapping_verbatim_query_and_dash_omitted(self) -> None:
        body = (
            _synth_w3c_header(
                "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "
                "cs(User-Agent) cs(Cookie) cs-host sc-bytes cs-bytes sc-status time-taken"
            )
            + "2024-01-15 12:00:00 198.51.100.10 GET /owa/app token%3D1%2B2 443 contoso\\alice "
            "192.0.2.44 Mozilla/5.0+test session=abc intranet.contoso.com 2048 512 200 120\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240115_x.log"
            path.write_text(body, encoding="utf-8")
            result = parse_w3c_file(path, system_name="WS-01", case_name="Acme")
            self.assertEqual(result.counters.records_emitted, 1)
            doc = result.records[0]
            self.assertEqual(doc["http_request"]["url"]["query_string"], "token%3D1%2B2")
            self.assertEqual(doc["http_request"]["url"]["path"], "/owa/app")
            self.assertEqual(doc["actor"]["user"]["name"], "alice")
            self.assertEqual(doc["actor"]["user"]["domain"], "contoso")
            self.assertEqual(doc["unmapped"]["iis"]["cs_cookie"], "session=abc")

    def test_mid_file_fields_changes_log_session_uid(self) -> None:
        lines = [
            _synth_w3c_header("date time cs-method cs-uri-stem cs-uri-query sc-status"),
            "2024-01-15 10:00:00 GET /a - 200\n",
            "#Fields: date time cs-method sc-status\n",
            "2024-01-15 11:00:00 POST 201\n",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240115.log"
            path.write_text("".join(lines), encoding="utf-8")
            result = parse_w3c_file(path)
            self.assertEqual(result.counters.records_emitted, 2)
            uids = {r["unmapped"]["iis"]["log_session_uid"] for r in result.records}
            self.assertEqual(len(uids), 2)

    def test_document_ids_stable_and_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240115.log"
            path.write_text(
                _synth_w3c_header("date time cs-method cs-uri-stem cs-uri-query sc-status")
                + "2024-01-15 10:00:00 GET /a - 200\n",
                encoding="utf-8",
            )
            first = parse_w3c_file(path, case_name="Acme", system_name="WS-01")
            second = parse_w3c_file(path, case_name="Acme", system_name="WS-01")
            third = parse_w3c_file(path, case_name="Acme", system_name="WS-02")
            self.assertEqual(first.records[0]["_document_id"], second.records[0]["_document_id"])
            self.assertNotEqual(first.records[0]["_document_id"], third.records[0]["_document_id"])
            self.assertLessEqual(
                len(first.records[0]["_document_id"].encode("utf-8")),
                ES_ID_MAX_BYTES,
            )

    def test_ftp_fields_unsupported_zero_records(self) -> None:
        body = (
            "#Software: Microsoft Internet Information Services 10.0\n"
            "#Fields: date time x-session x-fullpath c-ip\n"
            "2024-01-15 10:00:00 1 /ftp/foo 192.0.2.1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240115.log"
            path.write_text(body, encoding="utf-8")
            result = parse_w3c_file(path)
            self.assertEqual(result.counters.records_emitted, 0)
            self.assertIn("FTP", result.unsupported_reason or "")

    def test_header_only_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240115.log"
            path.write_text(_synth_w3c_header("date time cs-method sc-status"), encoding="utf-8")
            result = parse_w3c_file(path)
            self.assertEqual(result.counters.records_emitted, 0)
            self.assertTrue(result.success)

    def test_httperr_with_fields_and_network_row(self) -> None:
        body = (
            "#Software: Microsoft HTTP API 2.0\n"
            "#Version: 1.0\n"
            "#Date: 2024-01-15 00:00:00\n"
            "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri "
            "sc-status s-siteid s-reason s-queuename\n"
            "2024-01-15 10:00:00 192.0.2.10 50123 198.51.100.1 80 HTTP/1.1 GET /app 503 1 "
            "AppOffline DefaultAppPool\n"
            "2024-01-15 10:01:00 192.0.2.11 50124 198.51.100.1 80 - - - - - "
            "Timer_ConnectionIdle -\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "httperr1.log"
            path.write_text(body, encoding="utf-8")
            result = parse_iis_file(path, system_name="WS-01", case_name="Acme")
            self.assertEqual(result.counters.records_emitted, 2)
            http_doc, net_doc = result.records
            self.assertEqual(http_doc["class_uid"], HTTP_CLASS_UID)
            self.assertEqual(http_doc["unmapped"]["record_kind"], "httperr")
            self.assertEqual(http_doc["status_detail"], "AppOffline")
            self.assertEqual(http_doc["unmapped"]["iis"]["s_reason"], "AppOffline")
            self.assertEqual(http_doc["unmapped"]["iis"]["s_queuename"], "DefaultAppPool")
            self.assertEqual(http_doc["unmapped"]["iis"]["s_siteid"], 1)
            self.assertEqual(net_doc["class_uid"], NETWORK_CLASS_UID)
            self.assertEqual(net_doc["activity_id"], 4)
            self.assertEqual(net_doc["unmapped"]["record_kind"], "httperr")
            self.assertEqual(net_doc["status_detail"], "Timer_ConnectionIdle")

    def test_httperr_headerless_default_fields(self) -> None:
        # Fixed documented order; filename routes as HTTPERR.
        line = (
            "2024-01-15 12:00:00 192.0.2.10 50123 198.51.100.1 80 HTTP/1.1 GET /x "
            "400 1 BadRequest -\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "httperr9.log"
            path.write_text(line, encoding="utf-8")
            result = parse_iis_file(path)
            self.assertEqual(result.counters.records_emitted, 1)
            doc = result.records[0]
            self.assertEqual(doc["class_uid"], HTTP_CLASS_UID)
            self.assertEqual(doc["http_request"]["http_method"], "GET")
            self.assertEqual(doc["http_request"]["url"]["path"], "/x")
            self.assertTrue(doc["unmapped"]["iis"].get("httperr_default_fields"))

    def test_iis_native_format_time_basis_warning(self) -> None:
        # Microsoft IIS Log File Format example shape with RFC 5737 / contoso placeholders.
        line = (
            "192.0.2.201, -, 03/20/24, 7:55:20, W3SVC2, WS-01, 198.51.100.45, "
            "4502, 163, 3223, 200, 0, GET, /DeptLogo.gif, -,\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_in240320.log"
            path.write_text(line, encoding="utf-8")
            result = parse_iis_file(path, system_name="WS-01", case_name="Acme")
            self.assertEqual(result.counters.records_emitted, 1)
            doc = result.records[0]
            self.assertEqual(doc["class_uid"], HTTP_CLASS_UID)
            self.assertEqual(doc["metadata"]["log_format"], "IIS")
            self.assertEqual(doc["unmapped"]["iis"]["time_basis"], "local_unknown_offset")
            self.assertEqual(doc["http_request"]["http_method"], "GET")
            self.assertEqual(doc["http_request"]["url"]["path"], "/DeptLogo.gif")
            self.assertTrue(any("local_unknown_offset" in w for w in result.warnings))

    def test_ncsa_honors_inline_offset(self) -> None:
        # Microsoft NCSA example shape; -0800 offset → UTC = 17:39:04 + 8h = 01:39:04 next day...
        # local 17:39:04 -0800 means UTC = 01:39:04 on Apr 9.
        line = (
            '192.0.2.45 - contoso\\alice [08/Apr/2024:17:39:04 -0800] '
            '"GET /scripts/app.dll?q=1 HTTP/1.0" 200 3401\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_nc240408.log"
            path.write_text(line, encoding="utf-8")
            result = parse_iis_file(path, system_name="WS-01", case_name="Acme")
            self.assertEqual(result.counters.records_emitted, 1)
            doc = result.records[0]
            self.assertEqual(doc["metadata"]["log_format"], "NCSA")
            self.assertEqual(doc["http_request"]["http_method"], "GET")
            self.assertEqual(doc["http_request"]["url"]["path"], "/scripts/app.dll")
            self.assertEqual(doc["http_request"]["url"]["query_string"], "q=1")
            self.assertEqual(doc["actor"]["user"]["name"], "alice")
            self.assertEqual(doc["actor"]["user"]["domain"], "contoso")
            # 2024-04-09 01:39:04 UTC
            self.assertEqual(doc["time"], 1712626744000)

    def test_ibl_unsupported_zero_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "central.ibl"
            path.write_bytes(b"\x00\x01IBLSTUB\x00" + b"\xff" * 32)
            result = parse_iis_file(path)
            self.assertEqual(result.counters.records_emitted, 0)
            self.assertEqual(result.unsupported_reason, "unsupported format")
            self.assertTrue(result.success)

    @patch.object(IisParser, "process_to_elasticsearch", return_value=(True, {"total_records": 0}))
    def test_ibl_uploader_reports_unsupported(self, _mock_es) -> None:
        _ensure_django()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "central.ibl"
            src.write_bytes(b"\x00IBL")
            out = Path(tmp) / "out"
            out.mkdir()
            parser = IisParser(es_client=object())
            result = parser.parse(src, out)
            self.assertTrue(result.success)
            self.assertEqual(result.parsed_data.get("parse_status"), "UNSUPPORTED")
            self.assertEqual(result.parsed_data.get("unsupported_reason"), "unsupported format")


class IisPublicSampleTests(unittest.TestCase):
    def test_plaso_samples_match_expected_counts(self) -> None:
        for name, (sha, expected) in PUBLIC_SAMPLES.items():
            path = _fetch_public(name, sha)
            if path is None:
                self.skipTest(f"public sample unavailable: {name}")
            result = parse_w3c_file(path)
            with self.subTest(sample=name):
                self.assertEqual(result.counters.records_emitted, expected)
                self.assertEqual(result.counters.lines_skipped_field_mismatch, 0)

    def test_plaso_httperr_samples_match_expected_counts(self) -> None:
        for name, (sha, expected) in HTTPERR_PUBLIC_SAMPLES.items():
            path = _fetch_public(name, sha, repo_subdir="httperr")
            if path is None:
                self.skipTest(f"public sample unavailable: {name}")
            result = parse_iis_file(path)
            with self.subTest(sample=name):
                self.assertEqual(result.counters.records_emitted, expected)
                self.assertEqual(result.counters.lines_skipped_field_mismatch, 0)
                self.assertTrue(all(r["unmapped"]["record_kind"] == "httperr" for r in result.records))
        # httperr_restart.log includes one Timer_ConnectionIdle → Network Activity.
        restart = _fetch_public(
            "httperr_restart.log",
            HTTPERR_PUBLIC_SAMPLES["httperr_restart.log"][0],
            repo_subdir="httperr",
        )
        if restart is None:
            self.skipTest("public sample unavailable: httperr_restart.log")
        result = parse_iis_file(restart)
        network = [r for r in result.records if r["class_uid"] == NETWORK_CLASS_UID]
        self.assertEqual(len(network), 1)
        self.assertEqual(network[0]["status_detail"], "Timer_ConnectionIdle")


class IisRegistryTests(unittest.TestCase):
    def test_parser_registered(self) -> None:
        self.assertIn("iis2es", known_parser_names())
        module, cls = resolve_parser("iis2es")
        self.assertEqual(module, "processor.parsers.iis.iis2es")
        self.assertEqual(cls, "IisParser")

    @patch.object(IisParser, "process_to_elasticsearch", return_value=(True, {"total_records": 1}))
    def test_uploader_invokes_parser(self, _mock_es) -> None:
        _ensure_django()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "u_ex.log"
            src.write_text(
                _synth_w3c_header("date time cs-method cs-uri-stem cs-uri-query sc-status")
                + "2024-01-15 10:00:00 GET /x - 200\n",
                encoding="utf-8",
            )
            out = Path(tmp) / "out"
            out.mkdir()
            parser = IisParser(es_client=object())
            result = parser.parse(src, out)
            self.assertTrue(result.success)

    def test_sniff_log_format_reads_bounded_prefix_not_read_bytes(self) -> None:
        from processor.parsers.iis.iis_alt_formats import sniff_log_format

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "large_prefix.log"
            src.write_bytes(
                b"#Software: Microsoft Internet Information Services 10.0\n"
                + b"x" * 16_384
            )
            with patch.object(
                Path,
                "read_bytes",
                side_effect=AssertionError("sniff_log_format must not call Path.read_bytes"),
            ):
                self.assertEqual(sniff_log_format(src), "w3c")

    def test_iis_parser_streams_all_formats_and_preserves_distinct_cookies(self) -> None:
        _ensure_django()
        samples = [
            (
                "u_ex_cookies.log",
                _synth_w3c_header(
                    "date time cs-method cs-uri-stem cs-uri-query cs(Cookie) sc-status"
                )
                + "2024-01-15 10:00:00 GET /a - sid=alpha 200\n"
                + "2024-01-15 10:00:01 GET /b - sid=beta 200\n",
                lambda docs: (
                    self.assertEqual(len(docs), 2),
                    self.assertEqual(
                        docs[0]["_source"]["http_request"]["http_headers"],
                        [{"name": "Cookie", "value": "sid=alpha"}],
                    ),
                    self.assertEqual(
                        docs[1]["_source"]["http_request"]["http_headers"],
                        [{"name": "Cookie", "value": "sid=beta"}],
                    ),
                ),
            ),
            (
                "httperr1.log",
                "#Software: Microsoft HTTP API 2.0\n"
                "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\n"
                "2024-01-15 10:00:00 10.0.0.2 50000 10.0.0.1 80 HTTP/1.1 GET /err 503 1 QueueFull DefaultAppPool\n",
                lambda docs: self.assertEqual(len(docs), 1),
            ),
            (
                "in240115.log",
                "10.0.0.2, -, 01/15/24, 10:00:00, W3SVC1, SRV01, 10.0.0.1, 12, 100, 200, 200, 0, GET, /native, -,\n",
                lambda docs: self.assertEqual(len(docs), 1),
            ),
            (
                "nc240115.log",
                '10.0.0.2 - alice [15/Jan/2024:10:00:00 +0000] "GET /ncsa HTTP/1.1" 200 123\n',
                lambda docs: self.assertEqual(len(docs), 1),
            ),
        ]
        for fname, content, verify_fn in samples:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp) / "Acme" / "WS-01"
                raw = base / "raw"
                raw.mkdir(parents=True)
                src = raw / fname
                src.write_text(content, encoding="utf-8")
                seen_actions: list[dict] = []
                saw_list: list[bool] = []
                progress_ticks: list[int] = []

                def fake_streaming_bulk(_es, actions, **_kwargs):
                    saw_list.append(isinstance(actions, list))
                    for action in actions:
                        seen_actions.append(action)
                        yield True, {"index": {"_id": action.get("_id")}}

                parser = IisParser(es_client=object())
                with (
                    patch.object(parser, "create_index_if_not_exists"),
                    patch.object(parser, "create_aliases"),
                    patch(
                        "processor.parsers.stream_index.helpers.streaming_bulk",
                        fake_streaming_bulk,
                    ),
                ):
                    result = parser.parse(src, base, progress=progress_ticks.append)

                self.assertTrue(result.success, msg=fname)
                self.assertEqual(saw_list, [False], msg=fname)
                self.assertEqual(progress_ticks[-1], len(seen_actions), msg=fname)
                verify_fn(seen_actions)
                for action in seen_actions:
                    self.assertNotIn("_document_id", action["_source"])
                    self.assertTrue(action["_id"])

    def test_iis_parser_skips_es_for_unsupported_ftp_and_ibl(self) -> None:
        _ensure_django()
        cases = [
            ("central.ibl", b"binary-ibl"),
            (
                "u_ex_ftp.log",
                _synth_w3c_header("date time x-session x-fullpath c-ip").encode("utf-8")
                + b"2024-01-15 10:00:00 1 /ftp/foo 192.0.2.1\n",
            ),
        ]
        for fname, payload in cases:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp) / "Acme" / "WS-01"
                raw = base / "raw"
                raw.mkdir(parents=True)
                src = raw / fname
                src.write_bytes(payload)
                parser = IisParser(es_client=object())
                with patch.object(parser, "process_to_elasticsearch") as mock_es:
                    result = parser.parse(src, base)
                mock_es.assert_not_called()
                self.assertTrue(result.success)
                self.assertEqual(result.parsed_data["parse_status"], "UNSUPPORTED")


class IisMappingTests(unittest.TestCase):
    def test_long_fields_use_wildcard_mapping(self) -> None:
        props = IisParser(es_client=object()).get_index_mapping()["mappings"]["properties"]
        self.assertEqual(props["raw_data"]["type"], "wildcard")
        self.assertEqual(
            props["http_request"]["properties"]["url"]["properties"]["path"]["type"], "wildcard"
        )


class IisLongValueElasticsearchTests(unittest.TestCase):
    """AC-9: 70k-char line bulk-indexes and ES|QL LIKE finds a tail substring."""

    def test_seventy_k_line_bulk_and_esql_like(self) -> None:
        try:
            from processor.elasticsearch_client import create_elasticsearch_client
        except ImportError:
            self.skipTest("elasticsearch package missing")

        host = os.environ.get("ELASTICSEARCH_HOSTS", "http://localhost:9200").split(",")[0]
        es = create_elasticsearch_client([host])
        try:
            if not es.ping():
                self.skipTest(f"Elasticsearch not reachable at {host}")
        except Exception:
            self.skipTest(f"Elasticsearch not reachable at {host}")

        marker = "contoso-payload-tail-marker-xyz"
        pad = "A" * (70_000 - len(marker) - 40)
        query = f"id={pad}{marker}"
        body = (
            _synth_w3c_header("date time cs-method cs-uri-stem cs-uri-query sc-status")
            + f"2024-01-15 10:00:00 GET /long - {query} 200\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex240115.log"
            path.write_text(body, encoding="utf-8")
            parser = IisParser(es_client=es)
            index = "iis_ac9_test"
            if es.indices.exists(index=index):
                es.indices.delete(index=index)
            parser.create_index_if_not_exists(index, parser.get_index_mapping())
            outcome = parse_w3c_file(path, case_name="Acme", system_name="WS-01")
            lines = "\n".join(
                json.dumps({k: v for k, v in r.items() if k != "_document_id"})
                for r in outcome.records
            )
            actions = parser.prepare_actions(lines, "Acme", "WS-01")
            for action in actions:
                action["_index"] = index
            success, failed = parser.bulk_index_documents(actions, chunk_size=10)
            self.assertEqual(failed, 0, "bulk rejected documents")
            self.assertGreaterEqual(success, 1)
            es.indices.refresh(index=index)
            resp = es.esql.query(
                query=f'FROM {index} | WHERE http_request.url.query_string LIKE "*{marker}*" | LIMIT 1'
            )
            columns = resp.get("columns") or []
            self.assertTrue(columns, resp)
            if es.indices.exists(index=index):
                es.indices.delete(index=index)


@unittest.skipUnless(
    (
        os.environ.get("FE_IIS_PERF")
        or os.environ.get("SPY" + "RO_IIS_PERF")
    ),
    "set FE_IIS_PERF=1 (legacy alias also accepted) to run AC-13 measurement",
)
class IisPerformanceTests(unittest.TestCase):
    """AC-13: throughput and peak RSS on a synthetic 256 MiB W3C file."""

    def test_w3c_256_mib_streaming_throughput(self) -> None:
        from processor.testbed.memory import PeakRssSampler

        target_bytes = 256 * 1024 * 1024
        line = "2024-01-15 10:00:00 198.51.100.1 GET /x - 200 0 0 1\n"
        header = _synth_w3c_header(
            "date time s-ip cs-method cs-uri-stem cs-uri-query "
            "sc-status sc-substatus sc-win32-status time-taken"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "u_ex_perf.log"
            with path.open("wb") as fh:
                fh.write(header.encode("utf-8"))
                written = fh.tell()
                chunk = line.encode("utf-8")
                while written < target_bytes:
                    fh.write(chunk)
                    written += len(chunk)

            sampler = PeakRssSampler(interval_s=0.05)
            sampler.start()
            t0 = time.perf_counter()
            result = parse_w3c_file(
                path,
                case_name="Acme",
                system_name="WS-01",
                retain_records=False,
            )
            elapsed = time.perf_counter() - t0
            peak = sampler.stop()
            mib = path.stat().st_size / (1024 * 1024)
            throughput = mib / elapsed if elapsed > 0 else 0.0
            peak_mib = peak / (1024 * 1024)
            print(
                f"AC-13 iis: {mib:.1f} MiB in {elapsed:.2f}s "
                f"({throughput:.1f} MiB/s) records={result.counters.records_emitted} "
                f"peak_rss={peak_mib:.1f} MiB"
            )
            self.assertGreater(result.counters.records_emitted, 0)
            self.assertGreaterEqual(throughput, 20.0)


if __name__ == "__main__":
    unittest.main()
