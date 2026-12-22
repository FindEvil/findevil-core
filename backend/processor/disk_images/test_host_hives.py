"""Unit tests for host registry hive path selection from listing rows."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.disk_images.host_hives import _hive_name_from_listing_path, _iter_hive_targets
from processor.disk_images.listing import ListingRow


class HostHiveTargetSelectionTests(SimpleTestCase):
    def test_canonical_windows_paths(self):
        self.assertEqual(
            _hive_name_from_listing_path("/Windows/System32/config/SYSTEM"),
            "SYSTEM",
        )
        self.assertEqual(
            _hive_name_from_listing_path("\\Windows\\System32\\config\\SOFTWARE"),
            "SOFTWARE",
        )

    def test_ignores_unrelated_system_named_files(self):
        self.assertIsNone(_hive_name_from_listing_path("/Temp/SYSTEM"))
        rows = [
            ListingRow(
                organization="contoso",
                system="WS-01",
                image_id="img-1",
                partition_index=0,
                entry_number=9,
                sequence=1,
                full_path="/Temp/SYSTEM",
                name="SYSTEM",
                type="file",
                size=10,
                is_deleted=False,
                created=None,
                modified=None,
                accessed=None,
                mft_modified=None,
                source="mft",
            )
        ]
        self.assertEqual(_iter_hive_targets(rows), [])

    def test_prefers_system_and_software_once(self):
        rows = [
            ListingRow(
                organization="contoso",
                system="WS-01",
                image_id="img-1",
                partition_index=0,
                entry_number=5,
                sequence=1,
                full_path="/Windows/System32/config/SYSTEM",
                name="SYSTEM",
                type="file",
                size=100,
                is_deleted=False,
                created=None,
                modified=None,
                accessed=None,
                mft_modified=None,
                source="mft",
            ),
            ListingRow(
                organization="contoso",
                system="WS-01",
                image_id="img-1",
                partition_index=0,
                entry_number=6,
                sequence=1,
                full_path="/Windows/System32/config/SOFTWARE",
                name="SOFTWARE",
                type="file",
                size=200,
                is_deleted=False,
                created=None,
                modified=None,
                accessed=None,
                mft_modified=None,
                source="mft",
            ),
            ListingRow(
                organization="contoso",
                system="WS-01",
                image_id="img-1",
                partition_index=1,
                entry_number=5,
                sequence=1,
                full_path="/Windows/System32/config/SYSTEM",
                name="SYSTEM",
                type="file",
                size=100,
                is_deleted=False,
                created=None,
                modified=None,
                accessed=None,
                mft_modified=None,
                source="mft",
            ),
        ]
        targets = _iter_hive_targets(rows)
        names = {t[3] for t in targets}
        self.assertEqual(names, {"SYSTEM", "SOFTWARE"})
        # First SYSTEM wins (partition 0).
        system_target = next(t for t in targets if t[3] == "SYSTEM")
        self.assertEqual(system_target[0], 0)
