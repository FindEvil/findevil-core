"""Container metadata reader seam (#539 / #540 / Spec v2).

``read_container_metadata`` returns a typed record with status and reason code.
E01/Ex01, raw/dd, VHD/VHDX, and VMDK container-level fields (ticket 2a / 2b).

libyal (pyewf) is opened only through file-object APIs. Path-based
libyal opens (filenames / paths) are banned in this module; the unit test
requires ``open_file_objects`` and rejects path-based open calls.
"""

from __future__ import annotations

import io
import re
import struct
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO, Mapping, Optional, Sequence, Union

from processor.disk_images.readonly_counted import (
    METADATA_READ_CAP_BYTES,
    ByteBudget,
    ReadCapExceeded,
    ReadOnlyCountedIO,
)

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO, Sequence[Union[PathLike, BinaryIO]]]

# Status / reason codes (coded errors only — never free-text messages on the record).
STATUS_OK = "ok"
STATUS_PARTIAL = "partial"
STATUS_UNAVAILABLE = "unavailable"

REASON_UNKNOWN_FORMAT = "unknown_format"
REASON_CORRUPT_HEADER = "corrupt_header"
REASON_ENCRYPTED = "encrypted"
REASON_TIMEOUT = "timeout"  # code only here; subprocess kill is ticket 5
REASON_INCOMPLETE_SET = "incomplete_set"
REASON_READ_CAP_EXCEEDED = "read_cap_exceeded"

NOTE_TIME_ZONE_NOT_RECORDED = "time zone not recorded"
NOTE_STORED_HASH_UNVERIFIED = "Recorded in image by the acquisition tool (not verified here)"
NOTE_NOT_RECORDED_IN_FORMAT = "not recorded in this format"

# E01 header keys that are sensitive (🔒 in Spec v2).
_SENSITIVE_EWF_KEYS = frozenset(
    {
        "examiner_name",
        "case_number",
        "evidence_number",
        "description",
        "notes",
        "model",
        "serial_number",
    }
)

_EWF_SUFFIXES = {".e01", ".ex01", ".s01", ".l01", ".lx01"}
_RAW_SUFFIXES = {".dd", ".raw", ".img", ".001"}
_VHDI_SUFFIXES = {".vhd", ".vhdx"}
_VMDK_SUFFIXES = {".vmdk"}

_VHD_FOOTER_COOKIE = b"conectix"
_VHDX_SIGNATURE = b"vhdxfile"
_VHDX_FILE_HEADER_OFFSET = 65536
_VHDX_HEADER_SIGNATURE = b"head"
_VMDK_SPARSE_MAGIC = b"KDMV"
_VMDK_DESCRIPTOR_MAGIC = "# Disk DescriptorFile"

_VHD_EPOCH = datetime(2000, 1, 1, tzinfo=timezone.utc)
_VHDI_DISK_TYPE_NAMES = {
    2: "fixed",
    3: "dynamic",
    4: "differencing",
}
_VMDK_PARENT_CID_RE = re.compile(r"(?im)^\s*parentCID\s*=\s*(?P<cid>[0-9a-fA-F]+)\s*$")
_VMDK_CID_RE = re.compile(r"(?im)^\s*CID\s*=\s*(?P<cid>[0-9a-fA-F]+)\s*$")
_VMDK_CREATETYPE_RE = re.compile(r'(?im)^\s*createType\s*=\s*"(?P<value>[^"]+)"\s*$')
_VMDK_EXTENT_RE = re.compile(r'(?im)^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+\S+\s+"(?P<name>[^"]+)"')
_VMDK_PARENT_HINT_RE = re.compile(r'(?im)^\s*parentFileNameHint\s*=\s*"(?P<hint>[^"]*)"\s*$')
_VMDK_DDB_ADAPTER_RE = re.compile(r'(?im)^\s*ddb\.adapterType\s*=\s*"(?P<value>[^"]*)"\s*$')
_VMDK_DDB_HWVERSION_RE = re.compile(r'(?im)^\s*ddb\.virtualHWVersion\s*=\s*"(?P<value>[^"]*)"\s*$')
_VMDK_DDB_UUID_RE = re.compile(r'(?im)^\s*ddb\.uuid\s*=\s*"(?P<value>[^"]*)"\s*$')
_VMDK_ENCRYPTION_KEY_RE = re.compile(r"(?im)^\s*encryption\.")
_VMDK_COMPRESSION_NAMES = {
    0: "none",
    1: "deflate",
    2: "zip",
}
_SPLIT_PAIR_RE = re.compile(
    r"^(?P<stem>.+\.split)\.(?P<idx>\d{2})\.(?P<ext>raw|dd|img)$",
    re.IGNORECASE,
)
_DOT_NNN_RE = re.compile(r"^(?P<stem>.+)\.(?P<idx>\d{3})$", re.IGNORECASE)

_MEDIA_TYPE_NAMES = {
    0: "removable",
    1: "fixed",
    3: "optical",
    14: "single_files",
    16: "memory",
}
_COMPRESSION_NAMES = {
    0: "none",
    1: "deflate",
    2: "bzip2",
}

# GPT signature at LBA 1 for 512-byte and 4096-byte sector sizes.
_GPT_SIGNATURE = b"EFI PART"


@dataclass(frozen=True)
class MetadataField:
    """One typed field on the container metadata record."""

    value: Any
    sensitive: bool = False
    note: Optional[str] = None


@dataclass
class ContainerMetadata:
    """Typed metadata record returned by :func:`read_container_metadata`."""

    status: str
    reason_code: Optional[str] = None
    detected_format: Optional[str] = None
    file_name: Optional[str] = None
    size_bytes: Optional[int] = None
    read_duration_seconds: float = 0.0
    bytes_read: int = 0
    fields: dict[str, MetadataField] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable view (sensitive values included for authorized API use)."""
        return {
            "status": self.status,
            "reason_code": self.reason_code,
            "detected_format": self.detected_format,
            "file_name": self.file_name,
            "size_bytes": self.size_bytes,
            "read_duration_seconds": self.read_duration_seconds,
            "bytes_read": self.bytes_read,
            "fields": {
                key: {
                    "value": field_value.value,
                    "sensitive": field_value.sensitive,
                    "note": field_value.note,
                }
                for key, field_value in self.fields.items()
            },
        }


def read_container_metadata(
    source: Source,
    *,
    format: Optional[str] = None,
    read_cap_bytes: int = METADATA_READ_CAP_BYTES,
) -> ContainerMetadata:
    """Read container-level metadata from a path or seekable stream.

    Timing and the 64 MiB byte cap are measured at this seam. Never modifies
    evidence. Errors are coded only (``reason_code``); no exception message text
    is placed on the returned record.
    """
    started = time.perf_counter()
    budget = ByteBudget(limit=read_cap_bytes)
    file_name, size_bytes = _source_identity(source)
    owned: list[ReadOnlyCountedIO] = []

    def finish(
        status: str,
        *,
        reason_code: Optional[str] = None,
        detected_format: Optional[str] = None,
        fields: Optional[Mapping[str, MetadataField]] = None,
    ) -> ContainerMetadata:
        for wrapper in owned:
            try:
                wrapper.close()
            except Exception:
                pass
        return ContainerMetadata(
            status=status,
            reason_code=reason_code,
            detected_format=detected_format,
            file_name=file_name,
            size_bytes=size_bytes,
            read_duration_seconds=time.perf_counter() - started,
            bytes_read=budget.used,
            fields=dict(fields or {}),
        )

    try:
        fmt = (format or "").strip().lower() or None
        sniffed = fmt or _sniff_format(source)
        if sniffed in {"e01", "ewf", "ex01", "s01", "l01", "lx01"}:
            detected = "ewf"
            fields, partial_reason = _read_ewf_metadata(source, budget, owned)
            if partial_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=partial_reason,
                    detected_format=detected,
                    fields=fields,
                )
            layout_reason = _attach_layout_fields(source, detected, budget, owned, fields)
            if layout_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=layout_reason,
                    detected_format=detected,
                    fields=fields,
                )
            return finish(STATUS_OK, detected_format=detected, fields=fields)

        if sniffed in {"raw", "dd", "img", "split_raw"}:
            detected = "raw"
            fields, partial_reason = _read_raw_metadata(source, budget, owned)
            if partial_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=partial_reason,
                    detected_format=detected,
                    fields=fields,
                )
            layout_reason = _attach_layout_fields(source, detected, budget, owned, fields)
            if layout_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=layout_reason,
                    detected_format=detected,
                    fields=fields,
                )
            return finish(STATUS_OK, detected_format=detected, fields=fields)

        if sniffed == "vhd":
            detected = "vhd"
            fields, partial_reason = _read_vhdi_metadata(source, budget, owned, detected="vhd")
            if partial_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=partial_reason,
                    detected_format=detected,
                    fields=fields,
                )
            return finish(STATUS_OK, detected_format=detected, fields=fields)

        if sniffed == "vhdx":
            detected = "vhdx"
            fields, partial_reason = _read_vhdi_metadata(source, budget, owned, detected="vhdx")
            if partial_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=partial_reason,
                    detected_format=detected,
                    fields=fields,
                )
            return finish(STATUS_OK, detected_format=detected, fields=fields)

        if sniffed == "vmdk":
            detected = "vmdk"
            fields, partial_reason = _read_vmdk_metadata(source, budget, owned)
            if partial_reason in {
                REASON_CORRUPT_HEADER,
                REASON_ENCRYPTED,
            }:
                return finish(
                    STATUS_UNAVAILABLE,
                    reason_code=partial_reason,
                    detected_format=detected,
                    fields=fields,
                )
            if partial_reason:
                return finish(
                    STATUS_PARTIAL,
                    reason_code=partial_reason,
                    detected_format=detected,
                    fields=fields,
                )
            return finish(STATUS_OK, detected_format=detected, fields=fields)

        return finish(
            STATUS_UNAVAILABLE,
            reason_code=REASON_UNKNOWN_FORMAT,
            detected_format=sniffed,
        )
    except _CodedMetadataError as exc:
        # incomplete_set during open still surfaces as partial when we have fields;
        # encrypted / corrupt stay unavailable.
        if exc.reason_code == REASON_INCOMPLETE_SET:
            return finish(
                STATUS_PARTIAL,
                reason_code=REASON_INCOMPLETE_SET,
                detected_format=locals().get("detected"),
            )
        return finish(
            STATUS_UNAVAILABLE,
            reason_code=exc.reason_code,
            detected_format=locals().get("detected"),
        )
    except Exception:
        # Reader crash / unexpected failure → corrupt_header, no message text.
        return finish(
            STATUS_UNAVAILABLE,
            reason_code=REASON_CORRUPT_HEADER,
            detected_format=locals().get("detected"),
        )


def _attach_layout_fields(
    source: Source,
    detected_format: str,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
    fields: dict[str, MetadataField],
) -> Optional[str]:
    from processor.disk_images.layout_metadata import attach_partition_layout

    try:
        return attach_partition_layout(
            source,
            detected_format=detected_format,
            budget=budget,
            owned=owned,
            fields=fields,
        )
    except ReadCapExceeded:
        return REASON_READ_CAP_EXCEEDED
    except Exception:
        return None


class _CodedMetadataError(Exception):
    """Internal coded failure; never carries free-text for the record."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def _require_pyewf():
    try:
        import pyewf
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise _CodedMetadataError(REASON_CORRUPT_HEADER) from exc
    return pyewf


def _is_stream(obj: object) -> bool:
    return (
        hasattr(obj, "read")
        and hasattr(obj, "seek")
        and not isinstance(obj, (str, Path, bytes, bytearray))
    )


def _source_identity(source: Source) -> tuple[Optional[str], Optional[int]]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        try:
            return path.name, int(path.stat().st_size)
        except OSError:
            return path.name, None
    if _is_stream(source):
        stream = source  # type: ignore[assignment]
        name = getattr(stream, "name", None)
        file_name = Path(name).name if isinstance(name, str) else None
        try:
            pos = stream.tell()
            stream.seek(0, io.SEEK_END)
            size = int(stream.tell())
            stream.seek(pos, io.SEEK_SET)
            return file_name, size
        except OSError:
            return file_name, None
    items = list(source)  # type: ignore[arg-type]
    if not items:
        return None, None
    names: list[str] = []
    total = 0
    have_size = True
    for item in items:
        if isinstance(item, (str, Path)):
            path = Path(item)
            names.append(path.name)
            try:
                total += int(path.stat().st_size)
            except OSError:
                have_size = False
        elif _is_stream(item):
            stream = item  # type: ignore[assignment]
            name = getattr(stream, "name", None)
            if isinstance(name, str):
                names.append(Path(name).name)
            try:
                pos = stream.tell()
                stream.seek(0, io.SEEK_END)
                total += int(stream.tell())
                stream.seek(pos, io.SEEK_SET)
            except OSError:
                have_size = False
    return (names[0] if names else None), (total if have_size else None)


def _sniff_format(source: Source) -> Optional[str]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        suffix = path.suffix.lower()
        if suffix in _EWF_SUFFIXES:
            return "ewf"
        if suffix in _RAW_SUFFIXES or _SPLIT_PAIR_RE.match(path.name):
            return "raw"
        if suffix in _VHDI_SUFFIXES:
            return "vhdx" if suffix == ".vhdx" else "vhd"
        if suffix in _VMDK_SUFFIXES:
            return "vmdk"
        header = _read_path_prefix(path, 64)
        if header.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
            return "ewf"
        if header.startswith(_VHDX_SIGNATURE):
            return "vhdx"
        if header.startswith(_VHD_FOOTER_COOKIE):
            return "vhd"
        footer = _read_path_suffix(path, 512)
        if footer.startswith(_VHD_FOOTER_COOKIE):
            return "vhd"
        if header.startswith(_VMDK_SPARSE_MAGIC) or header.lstrip().startswith(
            _VMDK_DESCRIPTOR_MAGIC.encode()
        ):
            return "vmdk"
        # Extension-less raw with a plausible MBR/GPT/boot sector.
        if _looks_like_disk_image(header, path):
            return "raw"
        return None

    if _is_stream(source):
        stream = source  # type: ignore[assignment]
        pos = stream.tell()
        header = stream.read(64) or b""
        stream.seek(pos, io.SEEK_SET)
        if header.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
            return "ewf"
        if header.startswith(_VHDX_SIGNATURE):
            return "vhdx"
        if header.startswith(_VHD_FOOTER_COOKIE):
            return "vhd"
        try:
            stream.seek(0, io.SEEK_END)
            size = stream.tell()
            if size >= 512:
                stream.seek(size - 512, io.SEEK_SET)
                footer = stream.read(512) or b""
                if footer.startswith(_VHD_FOOTER_COOKIE):
                    stream.seek(pos, io.SEEK_SET)
                    return "vhd"
        except OSError:
            pass
        stream.seek(pos, io.SEEK_SET)
        if header.startswith(_VMDK_SPARSE_MAGIC) or header.lstrip().startswith(
            _VMDK_DESCRIPTOR_MAGIC.encode()
        ):
            return "vmdk"
        stream_name = getattr(stream, "name", None)
        if isinstance(stream_name, str):
            stream_path = Path(stream_name)
            suffix = stream_path.suffix.lower()
            if suffix in _RAW_SUFFIXES or _SPLIT_PAIR_RE.match(stream_path.name):
                return "raw" if _looks_like_disk_image_stream(stream) else None
        return "raw" if _looks_like_disk_image_stream(stream) else None

    # Explicit multi-piece sequences → raw / ewf decided by caller format= or first item.
    items = list(source)  # type: ignore[arg-type]
    if not items:
        return None
    first = items[0]
    if isinstance(first, (str, Path)):
        return _sniff_format(first)
    if _is_stream(first):
        return _sniff_format(first)
    return None


def _read_path_prefix(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(size) or b""
    except OSError:
        return b""


def _read_path_suffix(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as fh:
            fh.seek(0, io.SEEK_END)
            end = fh.tell()
            if end < size:
                size = end
            fh.seek(max(0, end - size), io.SEEK_SET)
            return fh.read(size) or b""
    except OSError:
        return b""


def _mbr_signature_present(block: bytes) -> bool:
    return len(block) >= 512 and block[510:512] == b"\x55\xaa"


def _gpt_signature_at(stream: BinaryIO, offset: int) -> bool:
    try:
        stream.seek(offset, io.SEEK_SET)
        return (stream.read(8) or b"") == _GPT_SIGNATURE
    except OSError:
        return False


def _looks_like_disk_image_stream(stream: BinaryIO) -> bool:
    """True when the stream has a plausible MBR or GPT header (Spec v2 raw/dd)."""
    pos = stream.tell()
    try:
        stream.seek(0, io.SEEK_SET)
        mbr_block = stream.read(512) or b""
        if _mbr_signature_present(mbr_block):
            return True
        for offset in (512, 4096):
            if _gpt_signature_at(stream, offset):
                return True
        return False
    except OSError:
        return False
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass


def _looks_like_disk_image(header: bytes, path: Path) -> bool:
    if _mbr_signature_present(header):
        return True
    try:
        with path.open("rb") as fh:
            return _looks_like_disk_image_stream(fh)
    except OSError:
        return False


def _wrap_path(path: Path, budget: ByteBudget, owned: list[ReadOnlyCountedIO]) -> ReadOnlyCountedIO:
    fh = path.open("rb")
    wrapper = ReadOnlyCountedIO(fh, budget)
    owned.append(wrapper)
    return wrapper


def _wrap_stream(
    stream: BinaryIO, budget: ByteBudget, owned: list[ReadOnlyCountedIO]
) -> ReadOnlyCountedIO:
    wrapper = ReadOnlyCountedIO(stream, budget)
    owned.append(wrapper)
    return wrapper


def _read_ewf_metadata(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> tuple[dict[str, MetadataField], Optional[str]]:
    pyewf = _require_pyewf()
    fields: dict[str, MetadataField] = {}
    try:
        file_objects, expected_complete, known_incomplete = _ewf_file_objects(
            source, budget, owned, pyewf
        )
        handle = pyewf.handle()
        try:
            try:
                handle.open_file_objects(file_objects)
            except ReadCapExceeded:
                return fields, REASON_READ_CAP_EXCEEDED
            except OSError as exc:
                # pyewf may wrap a budget abort as OSError; prefer the cap reason.
                if budget.used >= budget.limit:
                    return fields, REASON_READ_CAP_EXCEEDED
                raise _map_ewf_oserror(exc) from exc

            if _handle_looks_encrypted(handle):
                raise _CodedMetadataError(REASON_ENCRYPTED)

            try:
                fields = _ewf_fields_from_handle(handle, segment_count=len(file_objects))
                incomplete = known_incomplete
                if expected_complete and not incomplete:
                    incomplete = not _ewf_media_fully_readable(handle)
            except ReadCapExceeded:
                fields.pop("segment_count", None)
                return fields, REASON_READ_CAP_EXCEEDED
            except OSError as exc:
                if budget.used >= budget.limit:
                    fields.pop("segment_count", None)
                    return fields, REASON_READ_CAP_EXCEEDED
                raise _map_ewf_oserror(exc) from exc
            if incomplete:
                # Spec: segment count only for complete sets.
                fields.pop("segment_count", None)
                return fields, REASON_INCOMPLETE_SET
            return fields, None
        finally:
            try:
                handle.close()
            except Exception:
                pass
    except ReadCapExceeded:
        fields.pop("segment_count", None)
        return fields, REASON_READ_CAP_EXCEEDED


def _ewf_file_objects(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
    pyewf,
) -> tuple[list[ReadOnlyCountedIO], bool, bool]:
    """Return (file_objects, expect_complete_probe, known_incomplete)."""
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        try:
            names = [Path(n) for n in pyewf.glob(str(path))]
        except OSError as exc:
            raise _map_ewf_oserror(exc) from exc
        if not names:
            names = [path]
        # Path to first segment: discover siblings via glob; if only the primary
        # path exists but its name looks like a multi-segment set start and glob
        # returned one file, still probe media completeness.
        wrappers = [_wrap_path(n, budget, owned) for n in names]
        return wrappers, True, False

    if _is_stream(source):
        return [_wrap_stream(source, budget, owned)], True, False  # type: ignore[arg-type]

    items = list(source)  # type: ignore[arg-type]
    if not items:
        raise _CodedMetadataError(REASON_CORRUPT_HEADER)

    if all(isinstance(item, (str, Path)) for item in items):
        paths = [Path(item) for item in items]
        missing = [p for p in paths if not p.is_file()]
        present = [p for p in paths if p.is_file()]
        if not present:
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        wrappers = [_wrap_path(p, budget, owned) for p in present]
        known_incomplete = bool(missing)
        return wrappers, not known_incomplete, known_incomplete

    if all(_is_stream(item) for item in items):
        wrappers = [_wrap_stream(item, budget, owned) for item in items]  # type: ignore[arg-type]
        return wrappers, True, False

    raise _CodedMetadataError(REASON_CORRUPT_HEADER)


def _map_ewf_oserror(exc: OSError) -> _CodedMetadataError:
    message = str(exc).lower()
    if "encrypt" in message or "password" in message or "key" in message:
        return _CodedMetadataError(REASON_ENCRYPTED)
    if "missing segment" in message or "segment file" in message:
        return _CodedMetadataError(REASON_INCOMPLETE_SET)
    return _CodedMetadataError(REASON_CORRUPT_HEADER)


def _handle_looks_encrypted(handle: Any) -> bool:
    getter = getattr(handle, "get_header_value", None)
    if not callable(getter):
        return False
    try:
        password = getter("password")
    except Exception:
        return False
    if password is None:
        return False
    text = str(password).strip().lower()
    return bool(text) and text not in {"", "n/a", "none"}


def _ewf_media_fully_readable(handle: Any) -> bool:
    try:
        media_size = int(handle.get_media_size())
    except OSError:
        return False
    if media_size <= 0:
        return True
    try:
        handle.seek(max(0, media_size - 1), io.SEEK_SET)
        handle.read(1)
        handle.seek(0, io.SEEK_SET)
        return True
    except OSError:
        try:
            handle.seek(0, io.SEEK_SET)
        except OSError:
            pass
        return False


def _ewf_fields_from_handle(handle: Any, *, segment_count: int) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}

    try:
        media_size = int(handle.get_media_size())
        fields["media_size"] = MetadataField(media_size)
    except OSError:
        pass

    try:
        bps = int(handle.get_bytes_per_sector())
        fields["bytes_per_sector"] = MetadataField(bps)
    except OSError:
        pass

    try:
        sectors = int(handle.get_number_of_sectors())
        fields["sector_count"] = MetadataField(sectors)
    except OSError:
        pass

    try:
        media_type = int(handle.get_media_type())
        fields["media_type"] = MetadataField(_MEDIA_TYPE_NAMES.get(media_type, str(media_type)))
    except OSError:
        pass

    try:
        compression = int(handle.get_compression_method())
        fields["compression"] = MetadataField(_COMPRESSION_NAMES.get(compression, str(compression)))
    except OSError:
        pass

    fields["segment_count"] = MetadataField(int(segment_count))

    header_values: dict[str, Any] = {}
    try:
        raw_headers = handle.get_header_values()
        if isinstance(raw_headers, dict):
            header_values = raw_headers
    except OSError:
        header_values = {}

    acquisition_date = header_values.get("acquiry_date")
    if acquisition_date:
        fields["acquisition_date"] = MetadataField(
            str(acquisition_date),
            note=NOTE_TIME_ZONE_NOT_RECORDED,
        )
    system_date = header_values.get("system_date")
    if system_date:
        fields["system_date"] = MetadataField(str(system_date))

    software = header_values.get("acquiry_software_version")
    if software:
        fields["acquisition_software_version"] = MetadataField(str(software))
    acquiry_os = header_values.get("acquiry_operating_system")
    if acquiry_os:
        fields["acquisition_operating_system"] = MetadataField(str(acquiry_os))

    for key in (
        "examiner_name",
        "case_number",
        "evidence_number",
        "description",
        "notes",
        "model",
        "serial_number",
    ):
        value = header_values.get(key)
        if value is None or value == "":
            continue
        fields[key] = MetadataField(str(value), sensitive=key in _SENSITIVE_EWF_KEYS)

    stored_hashes: dict[str, Any] = {}
    try:
        raw_hashes = handle.get_hash_values()
        if isinstance(raw_hashes, dict):
            stored_hashes = raw_hashes
    except OSError:
        stored_hashes = {}

    md5 = stored_hashes.get("MD5") or stored_hashes.get("md5")
    if md5:
        fields["stored_md5"] = MetadataField(
            str(md5).lower(),
            note=NOTE_STORED_HASH_UNVERIFIED,
        )
    sha1 = stored_hashes.get("SHA1") or stored_hashes.get("sha1")
    if sha1:
        fields["stored_sha1"] = MetadataField(
            str(sha1).lower(),
            note=NOTE_STORED_HASH_UNVERIFIED,
        )

    return fields


def _read_raw_metadata(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> tuple[dict[str, MetadataField], Optional[str]]:
    fields: dict[str, MetadataField] = {
        "embedded_creation_time": MetadataField(
            None,
            note=NOTE_NOT_RECORDED_IN_FORMAT,
        ),
    }
    try:
        pieces, incomplete = _raw_pieces(source, budget, owned)
        if not pieces:
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)

        # Sniff sector size from the logical start of the concatenated media.
        first = pieces[0]
        pos = first.tell()
        first.seek(0, io.SEEK_SET)
        sector_size = _detect_raw_sector_size(first)
        first.seek(pos, io.SEEK_SET)

        fields["sector_size"] = MetadataField(sector_size)
        if incomplete:
            return fields, REASON_INCOMPLETE_SET
        fields["piece_count"] = MetadataField(len(pieces))
        return fields, None
    except ReadCapExceeded:
        return fields, REASON_READ_CAP_EXCEEDED


def _raw_pieces(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> tuple[list[ReadOnlyCountedIO], bool]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        discovered, incomplete = _discover_raw_paths(path)
        wrappers = [_wrap_path(p, budget, owned) for p in discovered]
        return wrappers, incomplete

    if _is_stream(source):
        return [_wrap_stream(source, budget, owned)], False  # type: ignore[arg-type]

    items = list(source)  # type: ignore[arg-type]
    if not items:
        raise _CodedMetadataError(REASON_CORRUPT_HEADER)

    if all(isinstance(item, (str, Path)) for item in items):
        paths = [Path(item) for item in items]
        missing = [p for p in paths if not p.is_file()]
        present = [p for p in paths if p.is_file()]
        if not present:
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        wrappers = [_wrap_path(p, budget, owned) for p in present]
        return wrappers, bool(missing)

    if all(_is_stream(item) for item in items):
        wrappers = [_wrap_stream(item, budget, owned) for item in items]  # type: ignore[arg-type]
        return wrappers, False

    raise _CodedMetadataError(REASON_CORRUPT_HEADER)


def _discover_raw_paths(first: Path) -> tuple[list[Path], bool]:
    """Discover split pieces; flag incomplete when the name implies a set."""
    name = first.name
    parent = first.parent

    match = _SPLIT_PAIR_RE.match(name)
    if match:
        stem = match.group("stem")
        ext = match.group("ext")
        start = int(match.group("idx"))
        pieces: list[Path] = []
        index = start
        while True:
            candidate = parent / f"{stem}.{index:02d}.{ext}"
            if not candidate.is_file():
                break
            pieces.append(candidate)
            index += 1
        if not pieces:
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        # A lone first piece of a ``*.split.NN.raw`` set is incomplete.
        incomplete = len(pieces) == 1 and start == 0
        return pieces, incomplete

    match = _DOT_NNN_RE.match(name)
    if match:
        stem = match.group("stem")
        start = int(match.group("idx"))
        pieces = []
        index = start
        while True:
            candidate = parent / f"{stem}.{index:03d}"
            if not candidate.is_file():
                break
            pieces.append(candidate)
            index += 1
        if not pieces:
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        # A lone ``.001`` without ``.002`` is treated as an incomplete split set
        # for metadata (Spec v2 incomplete_set). A single non-split ``.raw`` uses
        # another branch.
        incomplete = len(pieces) == 1 and start == 1
        return pieces, incomplete

    return [first], False


def _detect_raw_sector_size(stream: BinaryIO) -> int:
    """Return 4096 when a GPT header sits at offset 4096; otherwise 512."""
    pos = stream.tell()
    try:
        stream.seek(4096, io.SEEK_SET)
        if stream.read(8) == _GPT_SIGNATURE:
            return 4096
        stream.seek(512, io.SEEK_SET)
        if stream.read(8) == _GPT_SIGNATURE:
            return 512
    except OSError:
        return 512
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass
    return 512


def _require_pyvhdi():
    try:
        import pyvhdi
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise _CodedMetadataError(REASON_CORRUPT_HEADER) from exc
    return pyvhdi


def _require_pyvmdk():
    try:
        import pyvmdk
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise _CodedMetadataError(REASON_CORRUPT_HEADER) from exc
    return pyvmdk


def _map_vhdi_oserror(exc: OSError) -> _CodedMetadataError:
    message = str(exc).lower()
    if "encrypt" in message or "password" in message:
        return _CodedMetadataError(REASON_ENCRYPTED)
    return _CodedMetadataError(REASON_CORRUPT_HEADER)


def _map_vmdk_oserror(exc: OSError) -> _CodedMetadataError:
    message = str(exc).lower()
    if "encrypt" in message or "password" in message:
        return _CodedMetadataError(REASON_ENCRYPTED)
    if "no such file" in message or "unable to open extent" in message or "missing" in message:
        return _CodedMetadataError(REASON_INCOMPLETE_SET)
    return _CodedMetadataError(REASON_CORRUPT_HEADER)


def _vhdi_open_stream(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> ReadOnlyCountedIO:
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        return _wrap_path(path, budget, owned)
    if _is_stream(source):
        return _wrap_stream(source, budget, owned)  # type: ignore[arg-type]
    raise _CodedMetadataError(REASON_CORRUPT_HEADER)


def _stream_file_size(stream: BinaryIO) -> Optional[int]:
    try:
        pos = stream.tell()
        stream.seek(0, io.SEEK_END)
        size = int(stream.tell())
        stream.seek(pos, io.SEEK_SET)
        return size
    except OSError:
        return None


def _read_vhd_footer_bytes(stream: BinaryIO, *, file_size: Optional[int]) -> Optional[bytes]:
    if file_size is None:
        file_size = _stream_file_size(stream)
    if file_size is None or file_size < 512:
        return None
    pos = stream.tell()
    try:
        stream.seek(file_size - 512, io.SEEK_SET)
        footer = stream.read(512)
        if len(footer) != 512 or not footer.startswith(_VHD_FOOTER_COOKIE):
            return None
        return footer
    except OSError:
        return None
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass


def _vhd_footer_timestamp_iso(footer: bytes) -> Optional[str]:
    if len(footer) < 28:
        return None
    seconds = struct.unpack_from(">I", footer, 24)[0]
    moment = _VHD_EPOCH + timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_vhd_footer_fields(footer: bytes) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}
    if len(footer) < 84:
        return fields
    ts = _vhd_footer_timestamp_iso(footer)
    if ts:
        fields["embedded_creation_time"] = MetadataField(ts)
    current = struct.unpack_from(">Q", footer, 48)[0]
    original = struct.unpack_from(">Q", footer, 40)[0]
    fields["current_size"] = MetadataField(int(current))
    fields["original_size"] = MetadataField(int(original))
    disk_type = struct.unpack_from(">I", footer, 60)[0]
    fields["disk_type"] = MetadataField(_VHDI_DISK_TYPE_NAMES.get(disk_type, str(disk_type)))
    if disk_type == 4:
        fields["has_parent"] = MetadataField(True)
    cylinders = struct.unpack_from(">H", footer, 56)[0]
    heads = struct.unpack_from(">H", footer, 58)[0]
    sectors_per_track = footer[60] if len(footer) > 60 else 0
    fields["chs_cylinders"] = MetadataField(int(cylinders))
    fields["chs_heads"] = MetadataField(int(heads))
    fields["chs_sectors_per_track"] = MetadataField(int(sectors_per_track))
    creator_app = footer[28:32].decode("ascii", errors="replace").strip()
    if creator_app:
        fields["creator_application"] = MetadataField(creator_app)
    creator_ver = struct.unpack_from(">I", footer, 32)[0]
    fields["creator_version"] = MetadataField(
        f"{(creator_ver >> 16) & 0xFFFF}.{(creator_ver) & 0xFFFF}"
    )
    host_os = footer[36:40].decode("ascii", errors="replace").strip()
    if host_os:
        fields["creator_host_os"] = MetadataField(host_os)
    uid = uuid.UUID(bytes=bytes(footer[68:84]))
    fields["unique_id"] = MetadataField(str(uid))
    saved = footer[84] if len(footer) > 84 else 0
    fields["saved_state"] = MetadataField(bool(saved))
    return fields


def _parse_vhd_dynamic_header(
    stream: BinaryIO, data_offset: int, *, disk_type: int
) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}
    if disk_type != 4:
        return fields
    if data_offset in (0, 0xFFFFFFFFFFFFFFFF):
        return fields
    pos = stream.tell()
    try:
        stream.seek(int(data_offset), io.SEEK_SET)
        block = stream.read(1024)
    except OSError:
        return fields
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass
    if len(block) < 584 or not block.startswith(b"cxsp"):
        return fields
    parent_ts = struct.unpack_from(">I", block, 32)[0]
    if parent_ts:
        moment = _VHD_EPOCH + timedelta(seconds=parent_ts)
        fields["parent_timestamp"] = MetadataField(moment.strftime("%Y-%m-%dT%H:%M:%SZ"))
    parent_id = uuid.UUID(bytes=bytes(block[432:448]))
    if parent_id.int != 0:
        fields["parent_identifier"] = MetadataField(str(parent_id))
        fields["has_parent"] = MetadataField(True)
    name_utf16 = block[568 : 568 + 512]
    try:
        parent_name = name_utf16.decode("utf-16-le").split("\x00", 1)[0].strip()
    except UnicodeDecodeError:
        parent_name = ""
    if parent_name:
        fields["parent_name"] = MetadataField(parent_name, sensitive=True)
    return fields


def _parse_vhdx_file_identifier(stream: BinaryIO) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}
    pos = stream.tell()
    try:
        stream.seek(0, io.SEEK_SET)
        region = stream.read(512)
    except OSError:
        return fields
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass
    if len(region) < 12 or not region.startswith(_VHDX_SIGNATURE):
        return fields
    creator_blob = region[8:512]
    try:
        creator = creator_blob.decode("utf-16-le").split("\x00", 1)[0].strip()
    except UnicodeDecodeError:
        creator = ""
    if creator:
        fields["creator_application"] = MetadataField(creator)
    return fields


def _parse_vhdx_file_header(stream: BinaryIO) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}
    pos = stream.tell()
    try:
        stream.seek(_VHDX_FILE_HEADER_OFFSET, io.SEEK_SET)
        header = stream.read(4096)
    except OSError:
        return fields
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass
    if len(header) < 68 or header[:4] != _VHDX_HEADER_SIGNATURE:
        return fields
    version = struct.unpack_from("<H", header, 66)[0]
    fields["format_version"] = MetadataField(f"{version >> 8}.{version & 0xFF}")
    sectors_per_block = struct.unpack_from("<I", header, 20)[0]
    logical_sector_size = struct.unpack_from("<I", header, 32)[0]
    if sectors_per_block and logical_sector_size:
        fields["block_size"] = MetadataField(int(sectors_per_block * logical_sector_size))
    return fields


def _parent_path_fields(path_value: str) -> dict[str, MetadataField]:
    raw = path_value.strip()
    if not raw:
        return {}
    candidate = Path(raw)
    if candidate.is_absolute():
        return {"parent_absolute_path": MetadataField(raw, sensitive=True)}
    return {"parent_relative_path": MetadataField(raw, sensitive=True)}


def _vhdi_fields_from_handle(pyvhdi, handle: Any, *, detected: str) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}
    try:
        media_size = int(handle.get_media_size())
        fields["media_size"] = MetadataField(media_size)
    except OSError:
        pass
    try:
        bps = int(handle.get_bytes_per_sector())
        fields["logical_sector_size"] = MetadataField(bps)
        fields["physical_sector_size"] = MetadataField(bps)
    except OSError:
        pass
    differential_type: Optional[int] = None
    try:
        differential_type = int(pyvhdi.disk_types.DIFFERENTIAL)
    except (AttributeError, OSError, TypeError):
        differential_type = 4
    disk_type: Optional[int] = None
    try:
        disk_type = int(handle.get_disk_type())
        name = _VHDI_DISK_TYPE_NAMES.get(disk_type)
        if name is None:
            for attr in ("FIXED", "DYNAMIC", "DIFFERENTIAL"):
                if hasattr(pyvhdi.disk_types, attr) and disk_type == int(
                    getattr(pyvhdi.disk_types, attr)
                ):
                    name = attr.lower().replace("differential", "differencing")
                    break
        fields["disk_type"] = MetadataField(name or str(disk_type))
        if disk_type == differential_type:
            fields["has_parent"] = MetadataField(True)
    except OSError:
        disk_type = None
    try:
        ident = handle.get_identifier()
        if ident is not None:
            if isinstance(ident, (bytes, bytearray)) and len(ident) == 16:
                fields["virtual_disk_id"] = MetadataField(str(uuid.UUID(bytes=bytes(ident))))
            else:
                fields["virtual_disk_id"] = MetadataField(str(ident))
    except OSError:
        pass
    is_differencing = disk_type is not None and disk_type == differential_type
    try:
        parent_id = handle.get_parent_identifier()
        if parent_id is not None and is_differencing:
            if isinstance(parent_id, (bytes, bytearray)) and len(parent_id) == 16:
                uid = uuid.UUID(bytes=bytes(parent_id))
                if uid.int != 0:
                    fields["parent_linkage_id"] = MetadataField(str(uid))
                    fields["has_parent"] = MetadataField(True)
            else:
                fields["parent_linkage_id"] = MetadataField(str(parent_id))
                fields["has_parent"] = MetadataField(True)
    except OSError:
        pass
    try:
        parent = handle.get_parent_filename()
        if parent and is_differencing:
            fields.update(_parent_path_fields(str(parent)))
    except OSError:
        pass
    if detected == "vhdx":
        try:
            fmt_ver = handle.get_format_version()
            if fmt_ver is not None:
                fields.setdefault(
                    "format_version",
                    MetadataField(str(fmt_ver)),
                )
        except OSError:
            pass
    return fields


def _read_vhdi_metadata(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
    *,
    detected: str,
) -> tuple[dict[str, MetadataField], Optional[str]]:
    pyvhdi = _require_pyvhdi()
    fields: dict[str, MetadataField] = {}
    if detected == "vhdx":
        fields["embedded_creation_time"] = MetadataField(
            None,
            note=NOTE_NOT_RECORDED_IN_FORMAT,
        )
    try:
        wrapper = _vhdi_open_stream(source, budget, owned)
        _, size_bytes = _source_identity(source)

        if detected == "vhd":
            footer = _read_vhd_footer_bytes(wrapper, file_size=size_bytes)
            if footer:
                fields.update(_parse_vhd_footer_fields(footer))
            else:
                fields["embedded_creation_time"] = MetadataField(
                    None,
                    note=NOTE_NOT_RECORDED_IN_FORMAT,
                )
            if footer:
                data_offset = struct.unpack_from(">Q", footer, 16)[0]
                disk_type = struct.unpack_from(">I", footer, 60)[0]
                fields.update(
                    _parse_vhd_dynamic_header(wrapper, int(data_offset), disk_type=int(disk_type))
                )
        else:
            fields.update(_parse_vhdx_file_identifier(wrapper))
            fields.update(_parse_vhdx_file_header(wrapper))

        handle = pyvhdi.file()
        try:
            try:
                handle.open_file_object(wrapper)
            except ReadCapExceeded:
                return fields, REASON_READ_CAP_EXCEEDED
            except OSError as exc:
                if budget.used >= budget.limit:
                    return fields, REASON_READ_CAP_EXCEEDED
                raise _map_vhdi_oserror(exc) from exc
            fields.update(_vhdi_fields_from_handle(pyvhdi, handle, detected=detected))
            return fields, None
        finally:
            try:
                handle.close()
            except Exception:
                pass
    except ReadCapExceeded:
        return fields, REASON_READ_CAP_EXCEEDED


def _vmdk_descriptor_peek(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> tuple[Optional[str], Optional[Path], Optional[ReadOnlyCountedIO]]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise _CodedMetadataError(REASON_CORRUPT_HEADER)
        wrapper = _wrap_path(path, budget, owned)
        wrapper.seek(0, io.SEEK_SET)
        peek = wrapper.read(8192) or b""
        wrapper.seek(0, io.SEEK_SET)
        text = peek.decode("utf-8", errors="replace")
        return text if _VMDK_DESCRIPTOR_MAGIC in text else None, path, wrapper
    if _is_stream(source):
        stream = source  # type: ignore[assignment]
        wrapper = _wrap_stream(stream, budget, owned)
        pos = wrapper.tell()
        wrapper.seek(0, io.SEEK_SET)
        peek = wrapper.read(8192) or b""
        wrapper.seek(pos, io.SEEK_SET)
        text = peek.decode("utf-8", errors="replace")
        is_descriptor = text.lstrip().startswith(_VMDK_DESCRIPTOR_MAGIC)
        return (text if is_descriptor else None), None, wrapper
    raise _CodedMetadataError(REASON_CORRUPT_HEADER)


def _vmdk_fields_from_descriptor(text: str) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {}
    fields["embedded_creation_time"] = MetadataField(
        None,
        note=NOTE_NOT_RECORDED_IN_FORMAT,
    )
    match = _VMDK_CREATETYPE_RE.search(text)
    if match:
        fields["create_type"] = MetadataField(match.group("value"))
    match = _VMDK_CID_RE.search(text)
    if match:
        fields["content_identifier"] = MetadataField(match.group("cid").lower())
    match = _VMDK_PARENT_CID_RE.search(text)
    if match:
        cid = match.group("cid").lower()
        fields["parent_content_identifier"] = MetadataField(cid)
        if cid != "ffffffff":
            fields["has_parent"] = MetadataField(True)
    hint = _VMDK_PARENT_HINT_RE.search(text)
    if hint and hint.group("hint").strip():
        fields["parent_file_name_hint"] = MetadataField(hint.group("hint"), sensitive=True)
    extent_names = _VMDK_EXTENT_RE.findall(text)
    if extent_names:
        fields["extent_file_names"] = MetadataField(list(extent_names), sensitive=True)
    fields["encrypted"] = MetadataField(False)
    for pattern, key in (
        (_VMDK_DDB_ADAPTER_RE, "adapter_type"),
        (_VMDK_DDB_HWVERSION_RE, "virtual_hardware_version"),
        (_VMDK_DDB_UUID_RE, "uuid"),
    ):
        match = pattern.search(text)
        if match:
            fields[key] = MetadataField(match.group("value"))
    return fields


def _vmdk_extent_paths(descriptor_path: Path, extent_names: Sequence[str]) -> list[Path]:
    parent = descriptor_path.parent
    paths: list[Path] = []
    for name in extent_names:
        candidate = Path(name)
        paths.append(candidate if candidate.is_absolute() else parent / candidate)
    return paths


def _vmdk_incomplete_extents(descriptor_path: Path, extent_names: Sequence[str]) -> bool:
    external = [name for name in extent_names if Path(name).name != descriptor_path.name]
    if not external:
        return False
    for name in external:
        path = descriptor_path.parent / name
        if not path.is_file():
            return True
    return False


def _vmdk_open_file_objects(
    descriptor_path: Optional[Path],
    descriptor_wrapper: ReadOnlyCountedIO,
    extent_names: Sequence[str],
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> tuple[list[ReadOnlyCountedIO], bool]:
    """Return extent streams for ``open_extent_data_files_as_file_objects``."""
    if not extent_names or descriptor_path is None:
        return [descriptor_wrapper], False
    external = [name for name in extent_names if Path(name).name != descriptor_path.name]
    if not external:
        return [descriptor_wrapper], False
    paths = _vmdk_extent_paths(descriptor_path, external)
    missing = [p for p in paths if not p.is_file()]
    present = [p for p in paths if p.is_file()]
    wrappers = [_wrap_path(p, budget, owned) for p in present]
    return wrappers, bool(missing)


def _vmdk_fields_from_handle(pyvmdk, handle: Any, *, complete: bool) -> dict[str, MetadataField]:
    fields: dict[str, MetadataField] = {"encrypted": MetadataField(False)}
    try:
        media_size = int(handle.get_media_size())
        fields["capacity"] = MetadataField(media_size)
    except OSError:
        pass
    try:
        grain = int(handle.get_grain_size())
        fields["grain_size"] = MetadataField(grain)
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    try:
        compression = int(handle.get_compression_method())
        fields["compression"] = MetadataField(
            _VMDK_COMPRESSION_NAMES.get(compression, str(compression))
        )
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    try:
        adapter = handle.get_disk_adapter_type()
        if adapter is not None:
            fields.setdefault("adapter_type", MetadataField(str(adapter)))
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    try:
        disk_type = int(handle.get_disk_type())
        fields["disk_type"] = MetadataField(str(disk_type))
    except OSError:
        pass
    try:
        cid = handle.get_content_identifier()
        if cid is not None:
            fields.setdefault("content_identifier", MetadataField(f"{int(cid) & 0xFFFFFFFF:08x}"))
    except OSError:
        pass
    try:
        parent_cid = handle.get_parent_content_identifier()
        if parent_cid is not None:
            masked = int(parent_cid) & 0xFFFFFFFF
            fields["parent_content_identifier"] = MetadataField(f"{masked:08x}")
            if masked != 0xFFFFFFFF:
                fields["has_parent"] = MetadataField(True)
    except OSError:
        pass
    try:
        parent = handle.get_parent_filename()
        if parent:
            fields["parent_file_name_hint"] = MetadataField(str(parent), sensitive=True)
    except OSError:
        pass
    if complete:
        try:
            count = int(handle.get_number_of_extents())
            fields["extent_count"] = MetadataField(count)
            sizes: list[int] = []
            for index in range(count):
                try:
                    sizes.append(int(handle.get_extent_size(index)))
                except (AttributeError, OSError, TypeError, ValueError):
                    break
            if sizes and len(sizes) == count:
                fields["extent_sizes"] = MetadataField(sizes)
        except OSError:
            pass
    return fields


def _read_vmdk_metadata(
    source: Source,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
) -> tuple[dict[str, MetadataField], Optional[str]]:
    pyvmdk = _require_pyvmdk()
    text, descriptor_path, descriptor_wrapper = _vmdk_descriptor_peek(source, budget, owned)
    fields: dict[str, MetadataField] = {}
    if text is not None:
        if _VMDK_ENCRYPTION_KEY_RE.search(text):
            raise _CodedMetadataError(REASON_ENCRYPTED)
        fields = _vmdk_fields_from_descriptor(text)
        extent_names = _VMDK_EXTENT_RE.findall(text)
        if descriptor_path is not None and _vmdk_incomplete_extents(descriptor_path, extent_names):
            fields.pop("extent_count", None)
            return fields, REASON_INCOMPLETE_SET
    else:
        fields["embedded_creation_time"] = MetadataField(
            None,
            note=NOTE_NOT_RECORDED_IN_FORMAT,
        )

    handle = pyvmdk.handle()
    try:
        try:
            handle.open_file_object(descriptor_wrapper)
        except ReadCapExceeded:
            return fields, REASON_READ_CAP_EXCEEDED
        except OSError as exc:
            if budget.used >= budget.limit:
                return fields, REASON_READ_CAP_EXCEEDED
            mapped = _map_vmdk_oserror(exc)
            if mapped.reason_code == REASON_INCOMPLETE_SET:
                return fields, REASON_INCOMPLETE_SET
            raise mapped

        extent_names = _VMDK_EXTENT_RE.findall(text or "")
        extent_streams, known_missing = _vmdk_open_file_objects(
            descriptor_path,
            descriptor_wrapper,
            extent_names,
            budget,
            owned,
        )
        try:
            descriptor_name = descriptor_path.name if descriptor_path else ""
            external = [name for name in extent_names if Path(name).name != descriptor_name]
            if external:
                handle.open_extent_data_files_as_file_objects(extent_streams)
            else:
                descriptor_wrapper.seek(0, io.SEEK_SET)
                handle.open_extent_data_files_as_file_objects([descriptor_wrapper])
        except ReadCapExceeded:
            return fields, REASON_READ_CAP_EXCEEDED
        except OSError as exc:
            if budget.used >= budget.limit:
                return fields, REASON_READ_CAP_EXCEEDED
            mapped = _map_vmdk_oserror(exc)
            if mapped.reason_code == REASON_INCOMPLETE_SET:
                return fields, REASON_INCOMPLETE_SET
            raise mapped

        complete = not known_missing
        fields.update(_vmdk_fields_from_handle(pyvmdk, handle, complete=complete))
        if known_missing:
            fields.pop("extent_count", None)
            return fields, REASON_INCOMPLETE_SET
        return fields, None
    except _CodedMetadataError as exc:
        return fields, exc.reason_code
    finally:
        try:
            handle.close()
        except Exception:
            pass
