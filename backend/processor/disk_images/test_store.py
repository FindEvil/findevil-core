"""Tests for disk-image listing store (#513)."""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from django.test import TestCase

from processor.disk_images.listing import (
    SOURCE_MFT,
    TYPE_FILE,
    ListingRow,
)
from processor.disk_images.store import persist_listing_jsonl, write_listing_jsonl
from processor.models import DiskImageFileListing, Organization, System


class DiskImageListingStoreTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            hostname="WS-01",
            os="Windows",
        )

    def test_persist_listing_jsonl_roundtrip(self):
        rows = [
            ListingRow(
                organization=self.org.id,
                system=self.system.id,
                image_id="sys1-cf1",
                partition_index=0,
                entry_number=20,
                sequence=1,
                full_path="/Windows/System32/cmd.exe",
                name="cmd.exe",
                type=TYPE_FILE,
                size=1234,
                is_deleted=False,
                created=datetime(2020, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
                modified=None,
                accessed=None,
                mft_modified=None,
                source=SOURCE_MFT,
            )
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "listing.jsonl"
            write_listing_jsonl(path, rows)
            count = persist_listing_jsonl(path, system=self.system, image_id="sys1-cf1")
        self.assertEqual(count, 1)
        stored = DiskImageFileListing.objects.get(system=self.system)
        self.assertEqual(stored.organization_id, self.org.id)
        self.assertEqual(stored.full_path, "/Windows/System32/cmd.exe")
        self.assertEqual(stored.name, "cmd.exe")
        self.assertFalse(stored.is_deleted)

        # Replace on re-ingest
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "listing.jsonl"
            write_listing_jsonl(path, rows[:0])
            count2 = persist_listing_jsonl(
                path, system=self.system, image_id="sys1-cf1", replace=True
            )
        self.assertEqual(count2, 0)
        self.assertEqual(DiskImageFileListing.objects.filter(system=self.system).count(), 0)
