"""Tests for canonical artifact catalog and profile resolution."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from processor.acquisition_profiles import clear_profile_cache, get_profile, profile_to_dict
from processor.artifact_catalog import (
    _CATALOG_PATH,
    clear_catalog_cache,
    get_catalog_artifact,
    list_catalog,
    resolve_profile_catalog_refs,
)

_GOLDEN_PATH = Path(__file__).resolve().parent / "testdata" / "acquisition_profiles_golden.json"


class ArtifactCatalogGoldenTest(unittest.TestCase):
    def setUp(self) -> None:
        clear_profile_cache()

    def tearDown(self) -> None:
        clear_profile_cache()

    def test_builtin_profiles_match_golden_rows(self) -> None:
        golden = json.loads(_GOLDEN_PATH.read_text(encoding="utf-8"))
        for profile_id, expected_rows in golden.items():
            profile = get_profile(profile_id)
            self.assertIsNotNone(profile, profile_id)
            assert profile is not None
            actual = [
                {
                    "label": artifact.label,
                    "remote_path": artifact.remote_path,
                    "notes": artifact.notes,
                }
                for artifact in profile.artifacts
            ]
            self.assertEqual(actual, expected_rows, profile_id)


class ArtifactCatalogValidationTest(unittest.TestCase):
    def setUp(self) -> None:
        clear_profile_cache()

    def tearDown(self) -> None:
        clear_profile_cache()

    def test_duplicate_id_fails(self) -> None:
        import yaml

        base = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8"))
        base["artifacts"].append(dict(base["artifacts"][0]))
        temp_path = Path(tempfile.mkstemp(suffix=".yaml")[1])
        temp_path.write_text(yaml.safe_dump(base), encoding="utf-8")
        try:
            with patch("processor.artifact_catalog._CATALOG_PATH", temp_path):
                clear_catalog_cache()
                with self.assertRaises(ValueError):
                    list_catalog()
        finally:
            temp_path.unlink(missing_ok=True)

    def test_unknown_category_fails(self) -> None:
        import yaml

        base = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8"))
        base["artifacts"][0] = dict(base["artifacts"][0])
        base["artifacts"][0]["category"] = "not_a_category"
        temp_path = Path(tempfile.mkstemp(suffix=".yaml")[1])
        temp_path.write_text(yaml.safe_dump(base), encoding="utf-8")
        try:
            with patch("processor.artifact_catalog._CATALOG_PATH", temp_path):
                clear_catalog_cache()
                with self.assertRaises(ValueError):
                    list_catalog()
        finally:
            temp_path.unlink(missing_ok=True)

    def test_invalid_path_fails(self) -> None:
        import yaml

        base = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8"))
        base["artifacts"][0] = dict(base["artifacts"][0])
        base["artifacts"][0]["paths"] = [
            {"label": "bad", "remote_path": "C:\\Windows\\..\\secret", "notes": ""},
        ]
        temp_path = Path(tempfile.mkstemp(suffix=".yaml")[1])
        temp_path.write_text(yaml.safe_dump(base), encoding="utf-8")
        try:
            with patch("processor.artifact_catalog._CATALOG_PATH", temp_path):
                clear_catalog_cache()
                with self.assertRaises(ValueError):
                    list_catalog()
        finally:
            temp_path.unlink(missing_ok=True)

    def test_path_in_two_artifacts_fails(self) -> None:
        import yaml

        base = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8"))
        dup = dict(base["artifacts"][1])
        dup["id"] = "win_duplicate_path"
        base["artifacts"].append(dup)
        temp_path = Path(tempfile.mkstemp(suffix=".yaml")[1])
        temp_path.write_text(yaml.safe_dump(base), encoding="utf-8")
        try:
            with patch("processor.artifact_catalog._CATALOG_PATH", temp_path):
                clear_catalog_cache()
                with self.assertRaises(ValueError):
                    list_catalog()
        finally:
            temp_path.unlink(missing_ok=True)

    def test_unknown_os_fails(self) -> None:
        import yaml

        base = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8"))
        base["artifacts"][0] = dict(base["artifacts"][0])
        base["artifacts"][0]["os"] = "linux"
        temp_path = Path(tempfile.mkstemp(suffix=".yaml")[1])
        temp_path.write_text(yaml.safe_dump(base), encoding="utf-8")
        try:
            with patch("processor.artifact_catalog._CATALOG_PATH", temp_path):
                clear_catalog_cache()
                with self.assertRaises(ValueError):
                    list_catalog()
        finally:
            temp_path.unlink(missing_ok=True)

    def test_profile_unknown_catalog_id_fails(self) -> None:
        with self.assertRaises(ValueError):
            resolve_profile_catalog_refs(["win_does_not_exist"])

    def test_artifact_without_primary_path_fails(self) -> None:
        import yaml

        base = yaml.safe_load(_CATALOG_PATH.read_text(encoding="utf-8"))
        base["artifacts"][0] = dict(base["artifacts"][0])
        base["artifacts"][0]["paths"] = []
        base["artifacts"][0]["supporting_paths"] = [
            {
                "label": "x",
                "remote_path": "C:\\Windows\\System32\\x.dat",
                "notes": "Supporting file — x",
            },
        ]
        temp_path = Path(tempfile.mkstemp(suffix=".yaml")[1])
        temp_path.write_text(yaml.safe_dump(base), encoding="utf-8")
        try:
            with patch("processor.artifact_catalog._CATALOG_PATH", temp_path):
                clear_catalog_cache()
                with self.assertRaises(ValueError):
                    list_catalog()
        finally:
            temp_path.unlink(missing_ok=True)


class ArtifactCatalogApiTest(TestCase):
    def setUp(self) -> None:
        clear_profile_cache()
        User = get_user_model()
        self.user = User.objects.create_user(username="catalog-tester", password="pw")
        self.client = APIClient()

    def tearDown(self) -> None:
        clear_profile_cache()

    def test_requires_auth(self) -> None:
        res = self.client.get("/api/artifact-catalog/")
        self.assertEqual(res.status_code, 401)

    def test_list_windows_catalog(self) -> None:
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/artifact-catalog/?os=windows")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("categories", data)
        self.assertIn("artifacts", data)
        self.assertTrue(any(item["id"] == "win_chrome_history" for item in data["artifacts"]))
        self.assertFalse(any(item["os"] == "macos" for item in data["artifacts"]))
        sample = next(item for item in data["artifacts"] if item["id"] == "win_amcache")
        self.assertEqual(sample["file_count"], 3)
        self.assertIn("paths", sample)
        self.assertIn("supporting_paths", sample)

    def test_acquisition_profiles_unchanged_shape(self) -> None:
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/acquisition-profiles/?os=windows")
        self.assertEqual(res.status_code, 200)
        quick = next(p for p in res.json()["profiles"] if p["id"] == "windows_quick")
        profile = get_profile("windows_quick")
        assert profile is not None
        self.assertEqual(quick, {**profile_to_dict(profile), "source": "builtin"})


class ArtifactCatalogCoverageTest(unittest.TestCase):
    def setUp(self) -> None:
        clear_profile_cache()

    def test_every_golden_row_maps_to_catalog_artifact(self) -> None:
        golden = json.loads(_GOLDEN_PATH.read_text(encoding="utf-8"))
        for rows in golden.values():
            for row in rows:
                label = row["label"]
                remote_path = row["remote_path"]
                found = False
                for artifact in list_catalog():
                    for entry in (*artifact.paths, *artifact.supporting_paths):
                        if entry.label == label and entry.remote_path == remote_path:
                            found = True
                            break
                    if found:
                        break
                self.assertTrue(found, f"missing catalog mapping for {label!r}")

    def test_get_catalog_artifact(self) -> None:
        artifact = get_catalog_artifact("mac_safari_history")
        self.assertIsNotNone(artifact)
        assert artifact is not None
        self.assertEqual(artifact.os, "macos")
        self.assertEqual(artifact.category, "browser")
