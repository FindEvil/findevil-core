"""Startup recovery for a truncated pySigma MITRE disk cache."""

from unittest.mock import patch

from django.test import SimpleTestCase

from processor.sigma_mitre_cache import ensure_sigma_mitre_cache


class SigmaMitreCacheTests(SimpleTestCase):
    def test_missing_cache_dir_does_not_load(self):
        with (
            patch("processor.sigma_mitre_cache._cache_dir") as cache_dir,
            patch("processor.sigma_mitre_cache._read_tactics") as read,
        ):
            cache_dir.return_value.exists.return_value = False
            ensure_sigma_mitre_cache()
        read.assert_not_called()

    def test_truncated_pickle_is_wiped_and_reloaded(self):
        import sigma.data.mitre_attack as mitre

        calls = {"n": 0}

        def load():
            calls["n"] += 1
            if calls["n"] == 1:
                raise EOFError("Ran out of input")
            return {"mitre_attack_tactics": {"TA0001": "initial-access"}}

        with (
            patch.object(mitre, "_load_mitre_attack_data", side_effect=load),
            patch("processor.sigma_mitre_cache._cache_dir") as cache_dir,
            patch("processor.sigma_mitre_cache._drop_empty_values", return_value=1),
            patch("processor.sigma_mitre_cache._close_cache"),
            patch("processor.sigma_mitre_cache._wipe") as wipe,
        ):
            cache_dir.return_value.exists.return_value = True
            ensure_sigma_mitre_cache()

        self.assertEqual(calls["n"], 2)
        wipe.assert_called_once()
