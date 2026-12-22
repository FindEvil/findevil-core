"""Unit tests for footprint mapping flags and sample pins (#670)."""

from __future__ import annotations

import copy
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.es_footprint import (
    FOOTPRINT_VARIANTS,
    VARIANT_BASELINE,
    VARIANT_CODEC,
    VARIANT_COMBINED,
    VARIANT_DROP_DUP,
    VARIANT_STORAGE,
    apply_footprint_index_options,
    footprint_codec_enabled,
    footprint_drop_duplicate_fields_enabled,
    footprint_text_storage_opts_enabled,
    prepare_index_body_for_variant,
)
from processor.parsers.es_footprint_samples import PUBLIC_SAMPLES, fetch_sample
from processor.parsers.es_index_settings import apply_default_index_settings
from processor.parsers.evtx.evtx import EVTXParser


class FootprintFlagsDefaultOffTests(SimpleTestCase):
    def setUp(self) -> None:
        for key in (
            "FE_ES_FOOTPRINT_COMBINED",
            "FE_ES_INDEX_CODEC_BEST_COMPRESSION",
            "FE_ES_FOOTPRINT_DROP_DUPLICATE_FIELDS",
            "FE_ES_FOOTPRINT_TEXT_STORAGE_OPTS",
        ):
            os.environ.pop(key, None)

    def test_flags_default_false(self) -> None:
        self.assertFalse(footprint_codec_enabled())
        self.assertFalse(footprint_drop_duplicate_fields_enabled())
        self.assertFalse(footprint_text_storage_opts_enabled())

    def test_local_evtx_defaults_untouched_without_flags(self) -> None:
        mapping: dict = copy.deepcopy(EVTXParser().get_index_mapping())
        apply_default_index_settings("evtx-v2", mapping)
        settings = mapping["settings"]
        self.assertNotIn("codec", settings)

    def test_combined_flag_enables_codec_on_new_index(self) -> None:
        with patch.dict(os.environ, {"FE_ES_FOOTPRINT_COMBINED": "1"}, clear=False):
            mapping: dict = {"mappings": {"properties": {}}}
            apply_default_index_settings("mft", mapping)
            self.assertEqual(mapping["settings"]["codec"], "best_compression")


class FootprintVariantMappingTests(SimpleTestCase):
    def test_variant_codec_adds_setting(self) -> None:
        mapping: dict = {"settings": {}, "mappings": {"properties": {}}}
        apply_footprint_index_options("evtx-v2", mapping, variant=VARIANT_CODEC)
        self.assertEqual(mapping["settings"]["codec"], "best_compression")

    def test_variant_drop_dup_disables_command_line(self) -> None:
        base = EVTXParser().get_index_mapping()
        body = prepare_index_body_for_variant("evtx-v2", base, VARIANT_DROP_DUP)
        proc = body["mappings"]["properties"]["actor"]["properties"]["process"]["properties"]
        self.assertFalse(proc["command_line"]["enabled"])

    def test_variant_storage_text_opts(self) -> None:
        base = EVTXParser().get_index_mapping()
        body = prepare_index_body_for_variant("evtx-v2", base, VARIANT_STORAGE)
        message = body["mappings"]["properties"]["message"]
        self.assertFalse(message["norms"])
        self.assertEqual(message["index_options"], "docs")

    def test_baseline_differs_from_combined(self) -> None:
        base = EVTXParser().get_index_mapping()
        baseline = prepare_index_body_for_variant("evtx-v2", base, VARIANT_BASELINE)
        combined = prepare_index_body_for_variant("evtx-v2", base, VARIANT_COMBINED)
        self.assertNotIn("codec", baseline["settings"])
        self.assertEqual(combined["settings"]["codec"], "best_compression")

    def test_all_variants_registered(self) -> None:
        self.assertEqual(len(FOOTPRINT_VARIANTS), 5)


class FootprintSamplePinTests(unittest.TestCase):
    def test_fetch_verifies_sha256(self) -> None:
        sample = PUBLIC_SAMPLES[0]
        payload = b"pinned-test-payload"
        import hashlib

        digest = hashlib.sha256(payload).hexdigest()
        patched_sample = replace(sample, sha256=digest, cache_name="tmp-sample.bin")

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"

            class _Resp:
                def read(self) -> bytes:
                    return payload

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            with patch(
                "processor.parsers.es_footprint_samples.urllib.request.urlopen",
                return_value=_Resp(),
            ):
                path = fetch_sample(patched_sample, cache_dir=cache)
                self.assertTrue(os.path.isfile(path))
