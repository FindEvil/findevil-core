"""Tests for acquisition profile loading."""

from __future__ import annotations

import unittest

from processor.acquisition_profiles import clear_profile_cache, get_profile, list_profiles


class AcquisitionProfilesTest(unittest.TestCase):
    def setUp(self) -> None:
        clear_profile_cache()

    def tearDown(self) -> None:
        clear_profile_cache()

    def test_windows_full_triage_profile_loads(self) -> None:
        profile = get_profile("windows_full_triage")
        self.assertIsNotNone(profile)
        assert profile is not None
        self.assertEqual(profile.id, "windows_full_triage")
        remote_paths = [
            artifact.remote_path.replace("\\\\", "\\") for artifact in profile.artifacts
        ]
        self.assertIn("C:\\Windows\\System32\\config\\SOFTWARE", remote_paths)
        self.assertIn("C:\\Windows\\System32\\config\\SOFTWARE.LOG1", remote_paths)
        self.assertIn("C:\\Windows\\System32\\config\\RegBack\\SOFTWARE", remote_paths)
        self.assertIn("C:\\Windows\\System32\\config\\SOFTWARE.OLD", remote_paths)

    def test_windows_full_triage_listed_for_windows(self) -> None:
        profiles = list_profiles("windows")
        profile_ids = {profile.id for profile in profiles}
        self.assertIn("windows_quick", profile_ids)
        self.assertIn("windows_full_triage", profile_ids)

    def test_log_artifacts_marked_supporting(self) -> None:
        profile = get_profile("windows_full_triage")
        assert profile is not None
        log_artifacts = [
            artifact
            for artifact in profile.artifacts
            if artifact.remote_path.upper().endswith(".LOG1")
        ]
        self.assertTrue(log_artifacts)
        self.assertTrue(all("Supporting file" in artifact.notes for artifact in log_artifacts))

    def test_amcache_log_supporting_files_on_quick_and_full(self) -> None:
        log1 = "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1"
        log2 = "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG2"
        for profile_id in ("windows_quick", "windows_full_triage"):
            profile = get_profile(profile_id)
            assert profile is not None
            paths = [artifact.remote_path.replace("\\\\", "\\") for artifact in profile.artifacts]
            self.assertIn(log1, paths, profile_id)
            self.assertIn(log2, paths, profile_id)
            for suffix in (".LOG1", ".LOG2"):
                art = next(
                    artifact
                    for artifact in profile.artifacts
                    if artifact.remote_path.replace("\\\\", "\\").endswith(f"Amcache.hve{suffix}")
                )
                self.assertIn("Supporting file", art.notes, profile_id)

    def test_browser_activity_paths_on_quick_and_full(self) -> None:
        windows_quick = get_profile("windows_quick")
        windows_full = get_profile("windows_full_triage")
        macos_quick = get_profile("macos_quick")
        assert windows_quick is not None
        assert windows_full is not None
        assert macos_quick is not None
        quick_paths = [
            artifact.remote_path.replace("\\\\", "\\") for artifact in windows_quick.artifacts
        ]
        full_paths = [
            artifact.remote_path.replace("\\\\", "\\") for artifact in windows_full.artifacts
        ]
        mac_paths = [artifact.remote_path for artifact in macos_quick.artifacts]
        chrome_history = "C:\\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\*\\History"
        self.assertIn(chrome_history, quick_paths)
        self.assertIn(chrome_history, full_paths)
        self.assertTrue(
            any(path.endswith("History-wal") and "Chrome" in path for path in quick_paths)
        )
        self.assertTrue(any("WebCacheV" in path for path in quick_paths))
        self.assertTrue(any("WebCacheV" in path for path in full_paths))
        self.assertTrue(any(path.endswith("History.db") for path in mac_paths))
        self.assertTrue(
            any(path.endswith("\\Cookies") or path.endswith("/Cookies") for path in quick_paths)
        )
        self.assertTrue(any(path.endswith("logins.json") for path in quick_paths))
        self.assertTrue(any("sessionstore.jsonlz4" in path for path in quick_paths))
        self.assertTrue(any("Media History" in path for path in quick_paths))
        self.assertTrue(
            any("Network\\Cookies" in path or "/Network/Cookies" in path for path in quick_paths)
        )
        self.assertTrue(any(path.endswith("Cookies.binarycookies") for path in mac_paths))
        wal = next(
            artifact
            for artifact in windows_quick.artifacts
            if artifact.remote_path.replace("\\\\", "\\").endswith("History-wal")
        )
        self.assertIn("Supporting file", wal.notes)

    def test_activities_cache_paths_on_quick_and_full(self) -> None:
        windows_quick = get_profile("windows_quick")
        windows_full = get_profile("windows_full_triage")
        assert windows_quick is not None
        assert windows_full is not None
        db_path = "C:\\Users\\*\\AppData\\Local\\ConnectedDevicesPlatform\\*\\ActivitiesCache.db"
        for profile in (windows_quick, windows_full):
            paths = [artifact.remote_path.replace("\\\\", "\\") for artifact in profile.artifacts]
            self.assertIn(db_path, paths)
            self.assertTrue(any(path.endswith("ActivitiesCache.db-wal") for path in paths))
            self.assertTrue(any(path.endswith("ActivitiesCache.db-shm") for path in paths))
        wal = next(
            artifact
            for artifact in windows_quick.artifacts
            if artifact.remote_path.replace("\\\\", "\\").endswith("ActivitiesCache.db-wal")
        )
        self.assertIn("Supporting file", wal.notes)


if __name__ == "__main__":
    unittest.main()
