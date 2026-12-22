"""Persist disk-image file-listing rows (#513 / Spec v3.1).

Postgres table (not Elasticsearch): tenant FKs, SQL filters, bulk JSONL load.
Listing rows stay separate from OCSF MFT search documents.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, Union

from django.db import transaction
from django.utils.dateparse import parse_datetime

from processor.disk_images.listing import ListingRow
from processor.models import DiskImageFileListing, Organization, System

logger = logging.getLogger(__name__)

LISTING_JSONL_NAME = "listing.jsonl"
_BULK_CHUNK = 1000


def write_listing_jsonl(path: Path, rows: Sequence[ListingRow]) -> Path:
    """Write listing rows as JSONL (one Spec row per line) for the parent worker."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row.as_dict(), separators=(",", ":"), default=str))
            fh.write("\n")
    return path


def _parse_ts(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    parsed = parse_datetime(str(value))
    return parsed


def _row_from_dict(
    data: dict[str, Any],
    *,
    organization: Organization,
    system: System,
) -> DiskImageFileListing:
    row_type = str(data.get("type") or DiskImageFileListing.TYPE_FILE)
    if row_type not in {
        DiskImageFileListing.TYPE_FILE,
        DiskImageFileListing.TYPE_FOLDER,
    }:
        row_type = DiskImageFileListing.TYPE_FILE
    source = str(data.get("source") or DiskImageFileListing.SOURCE_MFT)
    if source not in {
        DiskImageFileListing.SOURCE_MFT,
        DiskImageFileListing.SOURCE_DIRECTORY_WALK,
    }:
        source = DiskImageFileListing.SOURCE_MFT
    return DiskImageFileListing(
        organization=organization,
        system=system,
        image_id=str(data.get("image_id") or "")[:128],
        partition_index=int(data.get("partition_index") or 0),
        entry_number=int(data.get("entry_number") or 0),
        sequence=int(data.get("sequence") or 0),
        full_path=str(data.get("full_path") or "")[:2048],
        name=str(data.get("name") or "")[:512],
        type=row_type,
        size=int(data.get("size") or 0),
        is_deleted=bool(data.get("is_deleted")),
        created=_parse_ts(data.get("created")),
        modified=_parse_ts(data.get("modified")),
        accessed=_parse_ts(data.get("accessed")),
        mft_modified=_parse_ts(data.get("mft_modified")),
        source=source,
    )


def iter_listing_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            yield json.loads(line)


def persist_listing_jsonl(
    path: Union[str, Path],
    *,
    system: System,
    image_id: str,
    replace: bool = True,
) -> int:
    """Load JSONL into ``DiskImageFileListing``. Returns rows inserted.

    When ``replace`` is True, existing rows for this system+image_id are removed
    first so re-ingest stays idempotent.
    """
    listing_path = Path(path)
    if not listing_path.is_file():
        logger.warning("Listing JSONL missing at %s", listing_path)
        return 0

    organization = system.organization
    objects: list[DiskImageFileListing] = []
    for data in iter_listing_jsonl(listing_path):
        data.setdefault("image_id", image_id)
        objects.append(_row_from_dict(data, organization=organization, system=system))

    with transaction.atomic():
        if replace:
            DiskImageFileListing.objects.filter(system=system, image_id=image_id).delete()
        for start in range(0, len(objects), _BULK_CHUNK):
            DiskImageFileListing.objects.bulk_create(
                objects[start : start + _BULK_CHUNK],
                ignore_conflicts=True,
            )
    return len(objects)


def system_has_file_listing(system_id: int) -> bool:
    return DiskImageFileListing.objects.filter(system_id=system_id).exists()
