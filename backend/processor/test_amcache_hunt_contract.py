"""Amcache ticket 3: compact hit shape, hunt hint wording, and A7 query-contract."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from enterprise.investigation_assistant.host_pivot_hunt import host_should_clause
from enterprise.investigation_assistant.tools.executors import (
    _ARTIFACT_HUNT_GUIDE,
    _compact_search_hit,
    _entity_activity_searches,
)
from processor.parsers.search_blob import attach_search_blob

_SAMPLES = Path(__file__).resolve().parent / "parsers" / "amcache" / "samples"
_PLASO_SVCHOST_SHA1 = "75c5a97f521f760e32a4a9639a653eed862e9c61"
_PLASO_SVCHOST_PATH = r"c:\windows\system32\svchost.exe"


def _load_sample(name: str) -> dict[str, Any]:
    doc = json.loads((_SAMPLES / name).read_text(encoding="utf-8"))
    return attach_search_blob(copy.deepcopy(doc))


def _collect_query_fields(node: Any, out: set[str] | None = None) -> set[str]:
    """Collect Elasticsearch field names referenced by a query DSL fragment."""
    if out is None:
        out = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key in (
                "term",
                "terms",
                "match",
                "match_phrase",
                "wildcard",
                "prefix",
                "exists",
                "range",
            ):
                if isinstance(value, dict):
                    out.update(str(field) for field in value.keys())
                continue
            _collect_query_fields(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_query_fields(item, out)
    return out


def _nested_get(doc: dict[str, Any], dotted: str) -> Any:
    cur: Any = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


class AmcacheHuntContractTests(unittest.TestCase):
    def test_artifact_hunt_hint_uses_sha1_inventory_not_execution(self) -> None:
        row = _ARTIFACT_HUNT_GUIDE["amcache"]
        when = str(row.get("when") or "").lower()
        self.assertIn("sha-1", when)
        self.assertIn("presence/inventory", when)
        self.assertIn("not proof of execution", when)
        for banned in ("sha-256", "first-seen", "first run", "first seen"):
            self.assertNotIn(banned, when)
        # Must not call Amcache time "execution" / "first run" / "first seen".
        self.assertNotRegex(when, r"\bexecution of\b")
        self.assertNotRegex(when, r"\bfirst[- ]?(seen|run)\b")

    def test_compact_search_hit_returns_clipped_file_and_package(self) -> None:
        file_doc = _load_sample("sample_amcache_file_ocsf.json")
        package_doc = _load_sample("sample_amcache_program_ocsf.json")

        file_row = _compact_search_hit(
            {"_index": "amcache", "_id": "file-1", "_source": file_doc},
            case_name="contoso",
            triage=False,
        )
        assert file_row is not None
        self.assertIn("file", file_row)
        self.assertIn("package", file_row)
        file_obj = file_row["file"]
        self.assertIsInstance(file_obj, dict)
        path = str(file_obj.get("path") or "")
        self.assertEqual(path.lower(), _PLASO_SVCHOST_PATH)
        self.assertIn(_PLASO_SVCHOST_PATH, path.lower())

        package_row = _compact_search_hit(
            {"_index": "amcache", "_id": "pkg-1", "_source": package_doc},
            case_name="contoso",
            triage=False,
        )
        assert package_row is not None
        package_obj = package_row["package"]
        self.assertIsInstance(package_obj, dict)
        self.assertEqual(package_obj.get("name"), "FileInsight - File analysis tool")
        self.assertEqual(package_obj.get("vendor_name"), "McAfee Inc.")

        triage_row = _compact_search_hit(
            {"_index": "amcache", "_id": "file-1", "_source": file_doc},
            case_name="contoso",
            triage=True,
        )
        assert triage_row is not None
        self.assertNotIn("file", triage_row)
        self.assertNotIn("package", triage_row)

    def test_a7_query_contract_against_decoded_amcache_docs(self) -> None:
        """A7: real hunt query bodies target amcache and fields exist on docs."""
        file_doc = _load_sample("sample_amcache_file_ocsf.json")
        docs = [file_doc, _load_sample("sample_amcache_program_ocsf.json")]

        hash_specs = _entity_activity_searches("file_hash", _PLASO_SVCHOST_SHA1, None)
        path_specs = _entity_activity_searches("file_path", _PLASO_SVCHOST_PATH, None)
        host_clause = host_should_clause("WS-01")

        hash_amcache = [s for s in hash_specs if "amcache" in (s.get("indices") or [])]
        path_amcache = [s for s in path_specs if "amcache" in (s.get("indices") or [])]
        self.assertTrue(hash_amcache, "file_hash fan-out must target amcache")
        self.assertTrue(path_amcache, "file_path fan-out must target amcache")

        queries: list[tuple[str, dict[str, Any], str | None]] = [
            ("file_hash", hash_amcache[0]["query"], _PLASO_SVCHOST_SHA1),
            ("file_path", path_amcache[0]["query"], _PLASO_SVCHOST_PATH),
            ("host", host_clause, "WS-01"),
        ]

        for label, query, term in queries:
            fields = _collect_query_fields(query)
            self.assertTrue(fields, label)
            for field in fields:
                if field == "search_blob":
                    # search_blob is JSON text; backslashes are escaped like dumps.
                    needle = json.dumps(term)[1:-1] if term else ""
                    self.assertTrue(
                        any(needle and needle in str(doc.get("search_blob") or "") for doc in docs),
                        f"{label}: search_blob missing term {term!r} (escaped {needle!r})",
                    )
                    continue
                # device.hostname.keyword / device.name → strip .keyword for doc lookup
                doc_field = field[: -len(".keyword")] if field.endswith(".keyword") else field
                if doc_field.startswith("device."):
                    values = {_nested_get(doc, doc_field) for doc in docs}
                    self.assertTrue(
                        values and all(v == "WS-01" for v in values),
                        f"{label}: {doc_field} expected WS-01, got {values}",
                    )
                    continue
                # Any other referenced field must resolve on at least one doc.
                self.assertTrue(
                    any(_nested_get(doc, doc_field) is not None for doc in docs),
                    f"{label}: field {field} missing on decoded docs",
                )


if __name__ == "__main__":
    unittest.main()
