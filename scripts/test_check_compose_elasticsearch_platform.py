"""Unit tests for elasticsearch platform compose guard (#662)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_compose_elasticsearch_platform import _FORBIDDEN


class ComposeElasticsearchPlatformTests(unittest.TestCase):
    def test_forbidden_amd64_default_pattern(self) -> None:
        bad = "  elasticsearch:\n    platform: linux/${TARGETARCH:-amd64}\n"
        self.assertIsNotNone(_FORBIDDEN.search(bad))

    def test_multi_arch_without_forced_default_is_ok(self) -> None:
        good = "  elasticsearch:\n    image: docker.elastic.co/elasticsearch/elasticsearch:8.15.2\n"
        self.assertIsNone(_FORBIDDEN.search(good))


if __name__ == "__main__":
    unittest.main()