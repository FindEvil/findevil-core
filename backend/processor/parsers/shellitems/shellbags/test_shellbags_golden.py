"""Golden-diff tests for public ShellBags samples (#404 / #405 / #407).

Runs the ShellBags CLI (YARP reader seam as of #405) against committed golden
JSONL from the #404 one-time baseline capture. That capture does not need the
retired hive package to stay installed; regenerating goldens uses today's CLI.
Skips cleanly when public samples cannot be fetched (offline). Hash mismatches
fail. No client data.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from processor.parsers.shellitems.shellbags.public_samples.fetch_samples import (
    DEFAULT_MANIFEST,
    cache_path_for_sample,
    fetch_sample,
    load_manifest,
    require_https_url,
)
from processor.parsers.shellitems.shellbags.public_samples.golden_diff import (
    SampleFetchError,
    compare_sample_to_golden,
    diff_records,
    ensure_sample,
    golden_path_for_sample,
    list_samples,
    load_golden_jsonl,
    records_for_golden_compare,
    regenerate_goldens,
)


def _in_ci() -> bool:
    return bool(os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"))


class ShellBagsManifestTests(unittest.TestCase):
    def test_manifest_lists_url_sha256_and_license(self):
        doc = load_manifest(DEFAULT_MANIFEST)
        samples = doc.get("samples") or []
        self.assertGreaterEqual(len(samples), 1)
        for sample in samples:
            with self.subTest(sample_id=sample["id"]):
                self.assertTrue(sample.get("url"), "url required")
                self.assertTrue(
                    sample["url"].startswith("https://"),
                    "sample URL must be https",
                )
                self.assertRegex(sample.get("sha256", ""), r"^[0-9a-fA-F]{64}$")
                self.assertTrue(sample.get("license"), "license required")
                self.assertTrue(sample.get("has_bagmru"))
                self.assertTrue(sample.get("golden"), "golden path required")
                self.assertTrue(sample.get("stable_basename"), "stable_basename required")
                golden = golden_path_for_sample(sample)
                self.assertTrue(
                    golden.is_file(),
                    f"committed golden missing for {sample['id']}: {golden}",
                )
                records = load_golden_jsonl(golden)
                self.assertGreater(
                    len(records),
                    0,
                    f"golden for {sample['id']} must contain at least one ShellBag entry",
                )


class ShellBagsGoldenDiffTests(unittest.TestCase):
    def test_cli_matches_golden_for_each_public_sample(self):
        samples = list_samples()
        self.assertGreaterEqual(len(samples), 1)

        for sample in samples:
            with self.subTest(sample_id=sample["id"]):
                try:
                    ensure_sample(sample)
                except SampleFetchError as exc:
                    message = (
                        f"public ShellBags sample {sample['id']} unavailable "
                        f"(offline or fetch failed): {exc}"
                    )
                    if _in_ci():
                        self.fail(message)
                    self.skipTest(message)

                problems = compare_sample_to_golden(sample)
                self.assertEqual(
                    problems,
                    [],
                    "golden diff failed for {sid}:\n{detail}".format(
                        sid=sample["id"],
                        detail="\n".join(problems),
                    ),
                )

    def test_regenerate_then_compare_round_trips_on_public_sample(self):
        """regenerate_goldens and compare_sample_to_golden must stay symmetric."""
        samples = list_samples()
        self.assertGreaterEqual(len(samples), 1)
        sample = samples[0]
        try:
            ensure_sample(sample)
        except SampleFetchError as exc:
            message = f"public ShellBags sample {sample['id']} unavailable: {exc}"
            if _in_ci():
                self.fail(message)
            self.skipTest(message)

        with tempfile.TemporaryDirectory(prefix="shellbags-golden-rt-") as tmp:
            root = Path(tmp)
            with patch(
                "processor.parsers.shellitems.shellbags.public_samples.golden_diff.list_samples",
                return_value=[sample],
            ):
                regenerate_goldens(samples_root=root)

            problems = compare_sample_to_golden(sample, samples_root=root)
            self.assertEqual(
                problems,
                [],
                "regenerate-then-compare must be empty:\n" + "\n".join(problems),
            )

            # Committed golden active rows stay identical under the same normalize
            # (proves this PR did not need to rewrite committed goldens).
            regenerated = load_golden_jsonl(golden_path_for_sample(sample, root))
            committed = records_for_golden_compare(
                load_golden_jsonl(golden_path_for_sample(sample))
            )
            self.assertEqual(
                diff_records(regenerated, committed),
                [],
                "normalized CLI active rows must match committed goldens",
            )


class ShellBagsGoldenDiffUnitTests(unittest.TestCase):
    def test_diff_records_detects_reordered_same_multiset(self):
        first = {"unmapped": {"registry_key": "BagMRU\\0"}, "file": {"path": "a"}}
        second = {"unmapped": {"registry_key": "BagMRU\\1"}, "file": {"path": "b"}}
        problems = diff_records([second, first], [first, second])
        self.assertTrue(problems)
        self.assertTrue(
            any("order" in p.lower() or "index 0" in p for p in problems),
            problems,
        )

    def test_diff_records_empty_when_ordered_equal(self):
        rec = {"file": {"path": "Desktop/My Computer"}, "n": 1}
        self.assertEqual(diff_records([rec], [rec]), [])

    def test_reversed_committed_goldens_fail_ordered_diff(self):
        samples = list_samples()
        self.assertGreaterEqual(len(samples), 1)
        for sample in samples:
            with self.subTest(sample_id=sample["id"]):
                golden = load_golden_jsonl(golden_path_for_sample(sample))
                self.assertGreater(
                    len(golden),
                    1,
                    f"{sample['id']} golden needs at least two records to test order",
                )
                reversed_golden = list(reversed(golden))
                self.assertNotEqual(golden, reversed_golden)
                problems = diff_records(reversed_golden, golden)
                self.assertTrue(
                    problems,
                    f"reversed golden for {sample['id']} must fail ordered comparison",
                )

    def test_require_https_rejects_http(self):
        with self.assertRaises(ValueError):
            require_https_url("http://example.invalid/hive", "ez-usrclass-deleted-bags")

    def test_cache_path_rejects_traversal_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                cache_path_for_sample("../escape", Path(tmp))

    def test_hash_mismatch_is_not_a_skip(self):
        sample = {
            "id": "ez-usrclass-deleted-bags",
            "url": "https://example.invalid/hive",
            "sha256": "0" * 64,
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            with patch(
                "processor.parsers.shellitems.shellbags.public_samples.fetch_samples._open_https"
            ) as mock_open:
                mock_open.return_value.__enter__.return_value.read.return_value = b"hive"
                with self.assertRaises(ValueError):
                    fetch_sample(sample, cache, quiet=True)
                with self.assertRaises(ValueError):
                    ensure_sample(sample, cache_dir=cache)
                self.assertFalse(
                    issubclass(ValueError, SampleFetchError),
                )
