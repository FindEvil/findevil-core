import hashlib
import logging
import os
import tarfile
import zipfile

from django.conf import settings

logger = logging.getLogger(__name__)


def _env_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


# Guard archive ingest against decompression bombs (member count + declared uncompressed bytes).
MAX_ZIP_ARCHIVE_MEMBERS = _env_positive_int("MAX_ZIP_ARCHIVE_MEMBERS", 10_000)
MAX_ZIP_UNCOMPRESSED_BYTES = _env_positive_int(
    "MAX_ZIP_UNCOMPRESSED_BYTES", 50 * 1024 * 1024 * 1024
)  # 50 GiB per archive
MAX_7Z_ARCHIVE_MEMBERS = _env_positive_int("MAX_7Z_ARCHIVE_MEMBERS", 10_000)
MAX_7Z_UNCOMPRESSED_BYTES = _env_positive_int(
    "MAX_7Z_UNCOMPRESSED_BYTES", 50 * 1024 * 1024 * 1024
)  # 50 GiB per archive


class ArchiveSafetyError(ValueError):
    """Archive validation failure with a stable error code and user-facing message."""

    def __init__(self, message: str, *, code: str = "archive_safety_error"):
        self.code = code
        super().__init__(message)


def _format_size_for_user(num_bytes: int) -> str:
    gib = num_bytes / (1024 * 1024 * 1024)
    if num_bytes >= 1024 * 1024 * 1024:
        return f"{gib:.0f} GiB" if num_bytes % (1024 * 1024 * 1024) == 0 else f"{gib:.2f} GiB"
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MiB"
    return f"{num_bytes:,} bytes"


def _resolved_member_path(dest_dir: str, member_name: str) -> str:
    dest_root = os.path.realpath(dest_dir)
    member_path = os.path.realpath(os.path.join(dest_dir, member_name))
    if member_path != dest_root and not member_path.startswith(dest_root + os.sep):
        raise ArchiveSafetyError(
            "Archive contains an unsafe file path and cannot be extracted.",
            code="unsafe_archive_path",
        )
    return member_path


def _validate_zip_archive_members(zip_ref: zipfile.ZipFile) -> None:
    members = zip_ref.infolist()
    if len(members) > MAX_ZIP_ARCHIVE_MEMBERS:
        raise ArchiveSafetyError(
            f"ZIP archive has too many files ({len(members):,}); "
            f"the extraction limit is {MAX_ZIP_ARCHIVE_MEMBERS:,}.",
            code="archive_too_many_files",
        )
    total_uncompressed = sum(int(info.file_size or 0) for info in members)
    if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
        raise ArchiveSafetyError(
            f"ZIP archive expands to {_format_size_for_user(total_uncompressed)}, "
            f"exceeding the {_format_size_for_user(MAX_ZIP_UNCOMPRESSED_BYTES)} extraction limit.",
            code="archive_uncompressed_too_large",
        )


def safe_extract_zip_archive(zip_ref: zipfile.ZipFile, dest_dir: str) -> None:
    """Extract zip members only when each resolves under dest_dir."""
    _validate_zip_archive_members(zip_ref)
    for member in zip_ref.namelist():
        _resolved_member_path(dest_dir, member)
    zip_ref.extractall(dest_dir)


def safe_extract_tar_archive(tar_ref: tarfile.TarFile, dest_dir: str) -> None:
    """Extract tar members only when each resolves under dest_dir."""
    for member in tar_ref.getmembers():
        if member.issym() or member.islnk():
            raise ValueError(f"Unsafe tar symlink or hardlink member: {member.name}")
        if not member.isfile() and not member.isdir():
            raise ValueError(f"Unsupported tar member type: {member.name}")
        _resolved_member_path(dest_dir, member.name)
    extract_kwargs: dict = {}
    if hasattr(tarfile, "data_filter"):
        extract_kwargs["filter"] = "data"
    tar_ref.extractall(dest_dir, **extract_kwargs)


def _validate_7z_archive_members(archive) -> None:
    members = archive.list()
    if len(members) > MAX_7Z_ARCHIVE_MEMBERS:
        raise ArchiveSafetyError(
            f"7z archive has too many files ({len(members):,}); "
            f"the extraction limit is {MAX_7Z_ARCHIVE_MEMBERS:,}.",
            code="archive_too_many_files",
        )
    total_uncompressed = sum(
        int(info.uncompressed or 0) for info in members if not info.is_directory
    )
    if total_uncompressed > MAX_7Z_UNCOMPRESSED_BYTES:
        raise ArchiveSafetyError(
            f"7z archive expands to {_format_size_for_user(total_uncompressed)}, "
            f"exceeding the {_format_size_for_user(MAX_7Z_UNCOMPRESSED_BYTES)} extraction limit.",
            code="archive_uncompressed_too_large",
        )


def safe_extract_7z_archive(
    archive_path: str,
    dest_dir: str,
    *,
    password: str | None = None,
) -> None:
    """Extract 7z members only when each resolves under dest_dir."""
    import py7zr

    with py7zr.SevenZipFile(archive_path, mode="r", password=password) as archive:
        _validate_7z_archive_members(archive)
        for name in archive.getnames():
            _resolved_member_path(dest_dir, name)
        archive.extractall(path=dest_dir)


def safe_extract_rar_archive(rar_ref, dest_dir: str) -> None:
    """Extract rar members only when each resolves under dest_dir."""
    for member_name in rar_ref.namelist():
        _resolved_member_path(dest_dir, member_name)
    rar_ref.extractall(dest_dir)


def _count_extracted_files(raw_folder: str) -> list[str]:
    extracted_files = []
    for root, _, files in os.walk(raw_folder):
        for file in files:
            if not file.startswith("._") and file != ".DS_Store":
                rel_path = os.path.relpath(os.path.join(root, file), raw_folder)
                extracted_files.append(rel_path)
    return extracted_files


def extract_archive_to_folder(
    archive_path: str,
    raw_folder: str,
    *,
    system=None,
    progress_start: int = 0,
    progress_end: int = 80,
    on_progress=None,
) -> list[str]:
    """Extract a zip archive into raw_folder. Returns list of relative extracted paths."""
    logger.info(f"Creating raw folder at: {raw_folder}")
    os.makedirs(raw_folder, exist_ok=True)
    logger.info(f"Extracting {archive_path} to {raw_folder}")

    if system is not None:
        system.processing_progress = progress_start
        system.save(update_fields=["processing_progress"])

    with zipfile.ZipFile(archive_path, "r") as zip_ref:
        members = zip_ref.infolist()
        logger.info("Files in archive: %s", [info.filename for info in members])

        _validate_zip_archive_members(zip_ref)

        total_bytes = sum(int(info.file_size or 0) for info in members) or 1
        progress_span = max(progress_end - progress_start, 0)
        bytes_done = 0
        for info in members:
            _resolved_member_path(raw_folder, info.filename)
            zip_ref.extract(info, raw_folder)
            bytes_done += int(info.file_size or 0)
            if on_progress is not None:
                on_progress(bytes_done, total_bytes)
            if system is not None and progress_span:
                progress = progress_start + int((bytes_done / total_bytes) * progress_span)
                system.processing_progress = min(progress, progress_end)
                system.save(update_fields=["processing_progress"])

    extracted_files = _count_extracted_files(raw_folder)
    logger.info(f"Successfully extracted files: {extracted_files}")
    return extracted_files


def extract_files(
    compressed_file,
    system=None,
    *,
    progress_start=0,
    progress_end=80,
    archive_path: str | None = None,
    raw_folder: str | None = None,
    on_progress=None,
):
    """Extract files from a compressed archive to a raw folder."""
    try:
        if raw_folder is None:
            raw_folder = os.path.join(
                settings.MEDIA_ROOT,
                compressed_file.system.organization.folder_path,
                compressed_file.system.folder_path,
                "raw",
            )

        if archive_path is None:
            if compressed_file.file and compressed_file.file.name:
                archive_path = compressed_file.file.path
            else:
                raise ValueError("No local file path and archive_path was not provided.")

        extracted_files = extract_archive_to_folder(
            archive_path,
            raw_folder,
            system=system,
            progress_start=progress_start,
            progress_end=progress_end,
            on_progress=on_progress,
        )

        compressed_file.status = "Extracted"
        compressed_file.extracted_file_count = len(extracted_files)
        compressed_file.save(update_fields=["status", "extracted_file_count"])

        return raw_folder

    except Exception as e:
        logger.error(f"Error extracting files: {str(e)}")
        raise


def verify_file_sha256(path: str, expected: str) -> bool:
    if not expected:
        return True
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest() == expected.strip().lower()
