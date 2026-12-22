"""$MFT extraction and file-listing rows for disk images (#511 / Spec v3.1).

For each NTFS partition, extract ``$MFT`` to ``<scratch>/<image>/p<N>/$MFT``
with partition index and byte offset as provenance. Extracted bytes are capped
at ``min(claimed $MFT size, partition size, DISK_IMAGE_MAX_BYTES_PER_MFT)``;
oversized claims fail closed with :class:`MftTooLargeError` and partial scratch
files are removed. Build **one listing row per MFT entry (entry number +
sequence) per partition**. If ``$MFT`` cannot be read, walk ``$I30`` directory
indexes and emit the same row shape with ``source = directory_walk``.

Existing MFT parser (``fe-mft`` / ``mft.py``): ``get_full_path_for_entry``
fills ``FullPath`` from parent ``$FILE_NAME`` references on a standalone
``$MFT``; the OCSF mapper copies that into ``file.path``. Listing rows are a
separate store (one row per entry, not one OCSF record per timestamp) and
never change those search records. This builder still resolves full paths
from parent references via dfir-ntfs ``build_full_paths`` so listing works
without running ``fe-mft``.

Ingest (#512) extracts ``$MFT`` and counts rows; #513 persists rows via
``listing.jsonl`` + ``DiskImageFileListing``. No Sleuth Kit / pytsk3 / dfVFS.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Optional, Union

from processor.disk_images.errors import DiskImageError, MftExtractError, MftTooLargeError
from processor.disk_images.partitions import Partition, list_partitions
from processor.disk_images.stream import DiskImageStream

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO, DiskImageStream]

SOURCE_MFT = "mft"
SOURCE_DIRECTORY_WALK = "directory_walk"
TYPE_FILE = "file"
TYPE_FOLDER = "folder"

_IMAGE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CHUNK = 1024 * 1024
_PROVENANCE_NAME = "provenance.json"
_MFT_NAME = "$MFT"
_MFT_SIGNATURES = frozenset({b"FILE", b"BAAD", b"CHKD"})
# Default cap on hostile $MFT bytes copied to ingest scratch (fail closed).
DEFAULT_MAX_BYTES_PER_MFT = 1 * 1024**3
_ENV_MAX_BYTES_PER_MFT = "DISK_IMAGE_MAX_BYTES_PER_MFT"


def _require_dfir_ntfs():
    try:
        from dfir_ntfs import MFT, Attributes
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise RuntimeError(
            "dfir_ntfs is required to extract $MFT and build file listings. "
            "Install dfir-ntfs 1.1.20 (requirements.txt)."
        ) from exc
    return Attributes, MFT


@dataclass(frozen=True)
class ListingRow:
    """One file-listing row (Spec v3.1). Not an OCSF MFT search record."""

    organization: Union[str, int, None]
    system: Union[str, int, None]
    image_id: str
    partition_index: int
    entry_number: int
    sequence: int
    full_path: str
    name: str
    type: str
    size: int
    is_deleted: bool
    created: Optional[datetime]
    modified: Optional[datetime]
    accessed: Optional[datetime]
    mft_modified: Optional[datetime]
    source: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "organization": self.organization,
            "system": self.system,
            "image_id": self.image_id,
            "partition_index": self.partition_index,
            "entry_number": self.entry_number,
            "sequence": self.sequence,
            "full_path": self.full_path,
            "name": self.name,
            "type": self.type,
            "size": self.size,
            "is_deleted": self.is_deleted,
            "created": _iso(self.created),
            "modified": _iso(self.modified),
            "accessed": _iso(self.accessed),
            "mft_modified": _iso(self.mft_modified),
            "source": self.source,
        }


@dataclass(frozen=True)
class ExtractedMft:
    """Provenance for a ``$MFT`` written under scratch."""

    partition_index: int
    offset: int
    path: Path
    size: int
    provenance_path: Path


@dataclass(frozen=True)
class ImageListingResult:
    image_id: str
    extracted: tuple[ExtractedMft, ...]
    rows: tuple[ListingRow, ...]
    notes: tuple[str, ...]


def default_scratch_root() -> Path:
    """Scratch root for extracted ``$MFT`` files.

    Prefers Django ``INGEST_SCRATCH_ROOT``, then the env var, then
    ``/tmp/fe-ingest``. Listing itself does not import Django at module
    load so the library stays usable without settings.
    """
    try:
        from django.conf import settings

        root = getattr(settings, "INGEST_SCRATCH_ROOT", None)
        if root:
            return Path(root)
    except Exception:
        pass
    return Path(os.environ.get("INGEST_SCRATCH_ROOT", "/tmp/fe-ingest"))


def default_max_mft_bytes() -> int:
    """Configurable cap on extracted ``$MFT`` bytes (fail closed if exceeded).

    Prefers Django ``DISK_IMAGE_MAX_BYTES_PER_MFT``, then the env var, then 1 GiB.
    Partition size is applied separately in :func:`_extract_mft`.
    """
    raw: Any = None
    try:
        from django.conf import settings

        raw = getattr(settings, "DISK_IMAGE_MAX_BYTES_PER_MFT", None)
    except Exception:
        raw = None
    if raw is None:
        env = os.environ.get(_ENV_MAX_BYTES_PER_MFT)
        raw = env if env not in (None, "") else DEFAULT_MAX_BYTES_PER_MFT
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise MftExtractError(f"{_ENV_MAX_BYTES_PER_MFT} must be an integer") from exc
    if value <= 0:
        raise MftExtractError(f"{_ENV_MAX_BYTES_PER_MFT} must be positive")
    return value


def extract_and_list_image(
    source: Source,
    scratch_root: PathLike,
    *,
    image_id: str,
    organization: Union[str, int, None] = None,
    system: Union[str, int, None] = None,
    force_directory_walk: bool = False,
    max_mft_bytes: Optional[int] = None,
) -> ImageListingResult:
    """Extract ``$MFT`` per NTFS partition and build listing rows.

    ``source`` is a path or an open seekable media stream (stream-input
    addendum). Container formats should be opened with
    :func:`open_disk_image` first.

    ``max_mft_bytes`` caps bytes copied from each partition ``$MFT``. Default
    is :func:`default_max_mft_bytes` (1 GiB, overridable via
    ``DISK_IMAGE_MAX_BYTES_PER_MFT``). Oversized claims raise
    :class:`MftTooLargeError` and do not fall back to a directory walk.
    """
    image_id = _sanitize_image_id(image_id)
    scratch = _resolve_scratch(scratch_root)
    table = list_partitions(source)
    stream, owns = _open_media(source)
    try:
        extracted: list[ExtractedMft] = []
        rows: list[ListingRow] = []
        notes: list[str] = []
        for part in table.partitions:
            if not part.processable or part.filesystem != "ntfs":
                notes.append(
                    f"partition {part.index} filesystem={part.filesystem} "
                    "not supported in v1; skipped"
                )
                continue
            part_rows, part_extract, note = _process_partition(
                stream,
                part,
                scratch=scratch,
                image_id=image_id,
                organization=organization,
                system=system,
                force_directory_walk=force_directory_walk,
                max_mft_bytes=max_mft_bytes
                if max_mft_bytes is not None
                else default_max_mft_bytes(),
            )
            rows.extend(part_rows)
            if part_extract is not None:
                extracted.append(part_extract)
            if note:
                notes.append(note)
        return ImageListingResult(
            image_id=image_id,
            extracted=tuple(extracted),
            rows=tuple(rows),
            notes=tuple(notes),
        )
    finally:
        if owns:
            stream.close()


def build_listing_from_mft(
    mft_source: Union[PathLike, BinaryIO],
    *,
    image_id: str,
    partition_index: int,
    organization: Union[str, int, None] = None,
    system: Union[str, int, None] = None,
) -> tuple[ListingRow, ...]:
    """Build listing rows from a standalone extracted ``$MFT``."""
    Attributes, MFT = _require_dfir_ntfs()
    owns = False
    if isinstance(mft_source, (str, Path)):
        fh: BinaryIO = Path(mft_source).open("rb")
        owns = True
    else:
        fh = mft_source
    try:
        try:
            _reject_invalid_mft_header(fh, partition_index)
            parser = MFT.MasterFileTableParser(fh)
            return tuple(
                _rows_from_mft_parser(
                    parser,
                    Attributes=Attributes,
                    MFT=MFT,
                    image_id=image_id,
                    partition_index=partition_index,
                    organization=organization,
                    system=system,
                    source=SOURCE_MFT,
                )
            )
        except MftExtractError:
            raise
        except Exception as exc:
            raise MftExtractError(
                f"partition {partition_index}: cannot parse $MFT ({type(exc).__name__})"
            ) from exc
    finally:
        if owns:
            fh.close()


def _process_partition(
    stream: BinaryIO,
    part: Partition,
    *,
    scratch: Path,
    image_id: str,
    organization: Union[str, int, None],
    system: Union[str, int, None],
    force_directory_walk: bool,
    max_mft_bytes: int,
) -> tuple[list[ListingRow], Optional[ExtractedMft], Optional[str]]:
    if not force_directory_walk:
        try:
            extracted = _extract_mft(stream, part, scratch, image_id, max_mft_bytes)
            rows = list(
                build_listing_from_mft(
                    extracted.path,
                    image_id=image_id,
                    partition_index=part.index,
                    organization=organization,
                    system=system,
                )
            )
            return rows, extracted, None
        except MftTooLargeError:
            raise
        except Exception as exc:
            note = (
                f"partition {part.index}: $MFT extract failed "
                f"({type(exc).__name__}); falling back to directory walk"
            )
    else:
        note = f"partition {part.index}: directory-walk forced"

    try:
        rows = _directory_walk_rows(
            stream,
            part,
            image_id=image_id,
            organization=organization,
            system=system,
        )
    except Exception as exc:
        raise MftExtractError(
            f"image opened, no file listing produced for partition {part.index}: "
            f"{type(exc).__name__}"
        ) from exc
    if not rows:
        raise MftExtractError(f"image opened, no file listing produced for partition {part.index}")
    return rows, None, note


def _unlink_quiet(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _reject_invalid_mft_header(fh: BinaryIO, partition_index: int) -> None:
    pos = fh.tell()
    try:
        header = fh.read(4)
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
    finally:
        fh.seek(pos)
    if header not in _MFT_SIGNATURES:
        raise MftExtractError(
            f"partition {partition_index}: $MFT does not start with FILE/BAAD/CHKD"
        )
    if size < 1024:
        raise MftExtractError(f"partition {partition_index}: truncated $MFT ({size} bytes)")


def _extract_mft(
    stream: BinaryIO,
    part: Partition,
    scratch: Path,
    image_id: str,
    max_mft_bytes: int,
) -> ExtractedMft:
    _MFT_mod = _require_dfir_ntfs()[1]
    fs = _MFT_mod.FileSystemParser(stream, part.offset)
    file_size = int(fs.file_size or 0)
    if file_size <= 0:
        raise MftExtractError(f"partition {part.index}: $MFT size is 0")
    cap = min(max(int(part.size), 0), max(int(max_mft_bytes), 0))
    if cap <= 0 or file_size > cap:
        raise MftTooLargeError(
            f"partition {part.index}: $MFT claimed size {file_size} exceeds "
            f"cap {cap} (partition size {part.size}, max {max_mft_bytes})"
        )

    fs.seek(0)
    first = fs.read(min(4, file_size))
    if first not in _MFT_SIGNATURES:
        raise MftExtractError(
            f"partition {part.index}: extracted $MFT does not start with FILE/BAAD/CHKD"
        )

    dest_dir = _partition_scratch_dir(scratch, image_id, part.index)
    dest = dest_dir / _MFT_NAME
    provenance_path = dest_dir / _PROVENANCE_NAME
    written = 0
    try:
        fs.seek(0)
        with dest.open("wb") as out:
            remaining = file_size
            while remaining > 0:
                to_read = min(_CHUNK, remaining, cap - written)
                if to_read <= 0:
                    raise MftTooLargeError(
                        f"partition {part.index}: $MFT extract hit cap of {cap} bytes"
                    )
                chunk = fs.read(to_read)
                if not chunk:
                    break
                out.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
        if written < 1024:
            raise MftExtractError(
                f"partition {part.index}: extracted $MFT too small ({written} bytes)"
            )
        try:
            dest.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

        payload = {
            "image_id": image_id,
            "partition_index": part.index,
            "offset": part.offset,
            "size": part.size,
            "filesystem": part.filesystem,
            "scheme": part.scheme,
            "type_id": part.type_id,
            "extracted_bytes": written,
            "mft_path": _MFT_NAME,
        }
        provenance_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return ExtractedMft(
            partition_index=part.index,
            offset=part.offset,
            path=dest,
            size=written,
            provenance_path=provenance_path,
        )
    except Exception:
        _unlink_quiet(dest)
        _unlink_quiet(provenance_path)
        raise


def _rows_from_mft_parser(
    parser: Any,
    *,
    Attributes: Any,
    MFT: Any,
    image_id: str,
    partition_index: int,
    organization: Union[str, int, None],
    system: Union[str, int, None],
    source: str,
) -> list[ListingRow]:
    rows: list[ListingRow] = []
    seen: set[tuple[int, int]] = set()
    for file_record in parser.file_records():
        entry = int(file_record.get_master_file_table_number())
        sequence = int(file_record.get_sequence_number())
        key = (entry, sequence)
        if key in seen:
            continue
        path = _preferred_path(parser, file_record, MFT)
        if path is None:
            continue
        seen.add(key)
        name = _name_from_path(path)
        is_folder = bool(file_record.get_flags() & MFT.FILE_FILE_NAME_INDEX_PRESENT)
        created, modified, accessed, mft_modified = _timestamps(file_record, Attributes, MFT)
        rows.append(
            ListingRow(
                organization=organization,
                system=system,
                image_id=image_id,
                partition_index=partition_index,
                entry_number=entry,
                sequence=sequence,
                full_path=path,
                name=name,
                type=TYPE_FOLDER if is_folder else TYPE_FILE,
                size=_unnamed_data_size(file_record, Attributes, MFT),
                is_deleted=not bool(file_record.is_in_use()),
                created=created,
                modified=modified,
                accessed=accessed,
                mft_modified=mft_modified,
                source=source,
            )
        )
    rows.sort(key=lambda r: (r.partition_index, r.entry_number, r.sequence))
    return rows


def _directory_walk_rows(
    stream: BinaryIO,
    part: Partition,
    *,
    image_id: str,
    organization: Union[str, int, None],
    system: Union[str, int, None],
) -> list[ListingRow]:
    Attributes, MFT = _require_dfir_ntfs()
    fs = MFT.FileSystemParser(stream, part.offset)
    parser = MFT.MasterFileTableParser(fs)
    root = parser.get_file_record_by_number(MFT.FILE_NUMBER_ROOT)
    rows: list[ListingRow] = []
    seen: set[tuple[int, int]] = set()

    def emit_from_record(file_record: Any, path: str) -> None:
        entry = int(file_record.get_master_file_table_number())
        sequence = int(file_record.get_sequence_number())
        key = (entry, sequence)
        if key in seen:
            return
        seen.add(key)
        is_folder = bool(file_record.get_flags() & MFT.FILE_FILE_NAME_INDEX_PRESENT)
        created, modified, accessed, mft_modified = _timestamps(file_record, Attributes, MFT)
        rows.append(
            ListingRow(
                organization=organization,
                system=system,
                image_id=image_id,
                partition_index=part.index,
                entry_number=entry,
                sequence=sequence,
                full_path=path,
                name=_name_from_path(path),
                type=TYPE_FOLDER if is_folder else TYPE_FILE,
                size=_unnamed_data_size(file_record, Attributes, MFT),
                is_deleted=not bool(file_record.is_in_use()),
                created=created,
                modified=modified,
                accessed=accessed,
                mft_modified=mft_modified,
                source=SOURCE_DIRECTORY_WALK,
            )
        )

    emit_from_record(root, "/.")
    stack: list[tuple[Any, str]] = [(root, "")]
    while stack:
        dir_record, parent_path = stack.pop()
        for child in _iter_i30_children(
            dir_record, stream, part.offset, fs.cluster_size, Attributes, MFT
        ):
            entry, sequence, name, is_folder, fn_attr = child
            if name in {".", ".."}:
                continue
            key = (entry, sequence)
            if key in seen:
                continue
            child_path = f"{parent_path}/{name}" if parent_path else f"/{name}"
            try:
                child_record = parser.get_file_record_by_number(entry, sequence, False)
            except MFT.MasterFileTableException:
                child_record = None
            if child_record is not None:
                emit_from_record(child_record, child_path)
                if is_folder or (child_record.get_flags() & MFT.FILE_FILE_NAME_INDEX_PRESENT):
                    stack.append((child_record, child_path))
            else:
                seen.add(key)
                created = _as_utc(fn_attr.get_ctime() if fn_attr is not None else None)
                modified = _as_utc(fn_attr.get_mtime() if fn_attr is not None else None)
                accessed = _as_utc(fn_attr.get_atime() if fn_attr is not None else None)
                mft_modified = _as_utc(fn_attr.get_etime() if fn_attr is not None else None)
                size = 0
                if fn_attr is not None:
                    try:
                        size = int(fn_attr.get_file_size() or 0)
                    except Exception:
                        size = 0
                rows.append(
                    ListingRow(
                        organization=organization,
                        system=system,
                        image_id=image_id,
                        partition_index=part.index,
                        entry_number=int(entry),
                        sequence=int(sequence),
                        full_path=child_path,
                        name=name,
                        type=TYPE_FOLDER if is_folder else TYPE_FILE,
                        size=max(size, 0),
                        is_deleted=False,
                        created=created,
                        modified=modified,
                        accessed=accessed,
                        mft_modified=mft_modified,
                        source=SOURCE_DIRECTORY_WALK,
                    )
                )
    rows.sort(key=lambda r: (r.partition_index, r.entry_number, r.sequence))
    return rows


def _iter_i30_children(
    file_record: Any,
    volume: BinaryIO,
    volume_offset: int,
    cluster_size: int,
    Attributes: Any,
    MFT: Any,
) -> Iterator[tuple[int, int, str, bool, Any]]:
    """Yield (entry, sequence, name, is_folder, FileName) from ``$I30``."""
    yielded: set[tuple[int, int]] = set()
    for index_entry in _iter_i30_entries(
        file_record, volume, volume_offset, cluster_size, Attributes, MFT
    ):
        raw = index_entry.get_attribute()
        if raw is None or len(raw) <= 66:
            continue
        try:
            fn = Attributes.FileName(raw)
            name = fn.get_file_name()
        except Exception:
            continue
        entry, sequence = MFT.DecodeFileRecordSegmentReference(index_entry.get_file_reference())
        key = (int(entry), int(sequence))
        if key in yielded:
            continue
        yielded.add(key)
        is_folder = bool(fn.get_file_attributes() & Attributes.FILE_ATTR_DIRECTORY)
        yield int(entry), int(sequence), name, is_folder, fn


def _iter_i30_entries(
    file_record: Any,
    volume: BinaryIO,
    volume_offset: int,
    cluster_size: int,
    Attributes: Any,
    MFT: Any,
) -> Iterator[Any]:
    for attribute in file_record.attributes(True):
        if getattr(attribute, "name", None) != "$I30":
            continue
        if type(attribute) is MFT.AttributeRecordResident:
            decoded = attribute.value_decoded()
            if type(decoded) is Attributes.IndexRoot:
                yield from decoded.index_entries()
        elif type(attribute) is MFT.AttributeRecordNonresident:
            if attribute.type_code != Attributes.ATTR_TYPE_INDEX_ALLOCATION:
                continue
            try:
                allocation = attribute.value_decoded(volume, volume_offset, cluster_size)
            except Exception:
                continue
            for index_buffer in allocation.index_buffers():
                yield from index_buffer.index_entries()


def _preferred_path(parser: Any, file_record: Any, MFT: Any) -> Optional[str]:
    try:
        paths = parser.build_full_paths(file_record)
    except MFT.MasterFileTableException:
        return None
    if not paths:
        return None
    return str(paths[0])


def _name_from_path(path: str) -> str:
    if not path:
        return ""
    trimmed = path.rstrip("/")
    if trimmed in {"", "/."}:
        return "."
    return trimmed.rsplit("/", 1)[-1]


def _timestamps(
    file_record: Any, Attributes: Any, MFT: Any
) -> tuple[Optional[datetime], Optional[datetime], Optional[datetime], Optional[datetime]]:
    si = None
    fn = None
    for attr in file_record.attributes():
        if type(attr) is MFT.AttributeRecordNonresident:
            continue
        if attr.type_code not in {
            Attributes.ATTR_TYPE_STANDARD_INFORMATION,
            Attributes.ATTR_TYPE_FILE_NAME,
        }:
            continue
        try:
            decoded = attr.value_decoded()
        except Exception:
            continue
        if type(decoded) is Attributes.StandardInformation and si is None:
            si = decoded
        elif type(decoded) is Attributes.FileName and fn is None:
            fn = decoded
        if si is not None and fn is not None:
            break
    src = si or fn
    if src is None:
        return None, None, None, None
    return (
        _as_utc(src.get_ctime()),
        _as_utc(src.get_mtime()),
        _as_utc(src.get_atime()),
        _as_utc(src.get_etime()),
    )


def _unnamed_data_size(file_record: Any, Attributes: Any, MFT: Any) -> int:
    size = file_record.get_data_size()
    if size is not None:
        return int(size)
    for attr in file_record.attributes():
        if attr.type_code != Attributes.ATTR_TYPE_DATA:
            continue
        if attr.name:
            continue
        if type(attr) is MFT.AttributeRecordResident:
            return len(attr.value or b"")
    return 0


def _as_utc(value: Any) -> Optional[datetime]:
    if value is None or not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sanitize_image_id(image_id: str) -> str:
    value = (image_id or "").strip()
    if not value or value in {".", ".."} or not _IMAGE_ID_RE.fullmatch(value):
        raise DiskImageError(
            "image_id must be a non-empty slug of letters, digits, '.', '_' or '-'"
        )
    return value


def _resolve_scratch(scratch_root: PathLike) -> Path:
    root = Path(scratch_root)
    root.mkdir(parents=True, exist_ok=True)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    return root.resolve()


def _partition_scratch_dir(scratch: Path, image_id: str, partition_index: int) -> Path:
    dest = (scratch / image_id / f"p{partition_index}").resolve()
    if dest != scratch and scratch not in dest.parents:
        raise DiskImageError("scratch path escaped INGEST_SCRATCH_ROOT")
    dest.mkdir(parents=True, exist_ok=True)
    try:
        dest.chmod(0o700)
    except OSError:
        pass
    return dest


def _open_media(source: Source) -> tuple[BinaryIO, bool]:
    if isinstance(source, DiskImageStream):
        return source, False
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise DiskImageError(f"disk image path not found: {path}")
        return path.open("rb"), True
    if hasattr(source, "read") and hasattr(source, "seek"):
        return source, False  # type: ignore[return-value]
    raise DiskImageError("extract_and_list_image requires a path or seekable stream")
