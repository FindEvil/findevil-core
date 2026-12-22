"""Hashed Elasticsearch document IDs stay under the 512-byte limit."""

from __future__ import annotations

import hashlib
import unittest

from processor.parsers.document_id import ES_ID_MAX_BYTES, hashed_document_id


class HashedDocumentIdTests(unittest.TestCase):
    def test_stable_for_same_parts(self) -> None:
        first = hashed_document_id("Acme", "WS-01", "visit", "https://intranet.contoso.com")
        second = hashed_document_id("Acme", "WS-01", "visit", "https://intranet.contoso.com")
        self.assertEqual(first, second)

    def test_changes_when_a_part_changes(self) -> None:
        left = hashed_document_id("Acme", "WS-01", "visit", "https://intranet.contoso.com/a")
        right = hashed_document_id("Acme", "WS-01", "visit", "https://intranet.contoso.com/b")
        self.assertNotEqual(left, right)

    def test_long_url_stays_under_es_id_limit(self) -> None:
        url = "https://intranet.contoso.com/app?" + ("token=" + "A" * 4000)
        doc_id = hashed_document_id(
            "Acme", "WS-01", "visit", "chromium", "Default", url, 1705320000000
        )
        self.assertEqual(len(doc_id), 64)
        self.assertLessEqual(len(doc_id.encode("utf-8")), ES_ID_MAX_BYTES)
        expected = hashlib.sha256(
            f"Acme|WS-01|visit|chromium|Default|{url}|1705320000000".encode("utf-8")
        ).hexdigest()
        self.assertEqual(doc_id, expected)

    def test_none_parts_match_str_none(self) -> None:
        self.assertEqual(
            hashed_document_id("Acme", None, "visit"),
            hashlib.sha256(b"Acme|None|visit").hexdigest(),
        )
