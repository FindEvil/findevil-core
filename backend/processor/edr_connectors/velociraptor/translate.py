"""Pure Velociraptor profile → Generic.Collectors.File translation (Spec v3 C1).

No network, no DB. Paths are normalized for ``collectionSpec`` CSV + Root.
``Accessor=ntfs`` is used for Windows because ``auto`` is unverified against a
real server in this ticket; Unix roots keep ``auto``.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import Iterable, Literal, Sequence

ARTIFACT_GENERIC_COLLECTORS_FILE = "Generic.Collectors.File"
DEFAULT_TIMEOUT_SECONDS = 1800
MAX_TIMEOUT_SECONDS = 14400
UPLOAD_IS_RESUMABLE = "Y"

# Windows extended-length / device prefixes (literal backslash characters).
# Longest first: YAML stores doubled backslashes, so \\\\?\\ is the doubled
# form of \\?\ (four backslashes, ?, two backslashes).
_WIN_PREFIXES = (
    "\\\\\\\\?\\\\",
    "\\\\\\\\.\\\\",
    "\\\\?\\",
    "\\\\.\\",
)
_DRIVE_RE = re.compile(r"^([A-Za-z]:)([\\/].*)?$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

StepStatus = Literal["ok", "unsupported"]

SECOND_DRIVE_REASON = "only one drive per collection"
EMPTY_PATH_REASON = "Path is empty after normalization."
DOTDOT_REASON = "Path must not contain '..'."
CONTROL_REASON = "Path must not contain control characters."
NO_DEVICE_REASON = "Windows path is missing a drive letter."
UNSUPPORTED_ROOT_REASON = "Could not determine a collection root for this path."


@dataclass(frozen=True)
class NormalizedPath:
    """One profile path after strip / collapse / device split."""

    original: str
    root: str
    glob: str
    status: StepStatus
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"


@dataclass(frozen=True)
class CollectorFileSpec:
    """Parameters for Generic.Collectors.File (env values, not VQL text)."""

    root: str
    accessor: str
    collection_spec_csv: str
    max_file_size: int
    upload_is_resumable: str = UPLOAD_IS_RESUMABLE
    globs: tuple[str, ...] = ()

    def env_dict(self) -> dict[str, str]:
        return {
            "collectionSpec": self.collection_spec_csv,
            "Root": self.root,
            "Accessor": self.accessor,
            "MaxFileSize": str(int(self.max_file_size)),
            "UPLOAD_IS_RESUMABLE": self.upload_is_resumable,
        }


def clamp_timeout_seconds(timeout: int | None) -> int:
    value = DEFAULT_TIMEOUT_SECONDS if timeout is None else int(timeout)
    if value < 1:
        value = DEFAULT_TIMEOUT_SECONDS
    return min(value, MAX_TIMEOUT_SECONDS)


def _strip_win_prefix(path: str) -> str:
    for prefix in _WIN_PREFIXES:
        if path.startswith(prefix):
            return path[len(prefix) :]
    return path


def _collapse_backslashes(path: str) -> str:
    # Collapse runs of backslashes; keep a single separator. Forward slashes
    # on Unix paths are left alone except duplicate collapse for hygiene.
    collapsed = re.sub(r"\\+", r"\\", path)
    if "/" in collapsed and "\\" not in collapsed:
        collapsed = re.sub(r"/+", "/", collapsed)
    return collapsed


def _has_dotdot(path: str) -> bool:
    parts = re.split(r"[\\/]", path)
    return any(part == ".." for part in parts)


def _has_control(path: str) -> bool:
    return bool(_CONTROL_RE.search(path))


def normalize_profile_path(remote_path: str) -> NormalizedPath:
    """Normalize one acquisition-profile path into Root + Glob.

    Shipped YAML stores Windows paths with doubled backslashes (and sometimes
    a doubled ``\\\\?\\`` prefix). Strip extended-length prefixes (including
    the doubled form) before collapsing runs of backslashes, so ``\\\\?\\``
    is not turned into ``\\?\\`` and missed.
    """
    original = remote_path if isinstance(remote_path, str) else ""
    raw = original.strip()
    if not raw:
        return NormalizedPath(
            original=original,
            root="",
            glob="",
            status="unsupported",
            reason=EMPTY_PATH_REASON,
        )

    stripped = _strip_win_prefix(raw)
    collapsed = _collapse_backslashes(stripped).strip()
    if not collapsed:
        return NormalizedPath(
            original=original,
            root="",
            glob="",
            status="unsupported",
            reason=EMPTY_PATH_REASON,
        )
    if _has_dotdot(collapsed):
        return NormalizedPath(
            original=original,
            root="",
            glob="",
            status="unsupported",
            reason=DOTDOT_REASON,
        )
    if _has_control(collapsed):
        return NormalizedPath(
            original=original,
            root="",
            glob="",
            status="unsupported",
            reason=CONTROL_REASON,
        )

    # Unix absolute path
    if collapsed.startswith("/"):
        glob = collapsed.lstrip("/")
        if not glob:
            return NormalizedPath(
                original=original,
                root="",
                glob="",
                status="unsupported",
                reason=EMPTY_PATH_REASON,
            )
        return NormalizedPath(
            original=original,
            root="/",
            glob=glob,
            status="ok",
        )

    drive_match = _DRIVE_RE.match(collapsed)
    if drive_match:
        root = drive_match.group(1).upper()
        remainder = drive_match.group(2) or ""
        glob = remainder.lstrip("\\/")
        if not glob:
            return NormalizedPath(
                original=original,
                root="",
                glob="",
                status="unsupported",
                reason=EMPTY_PATH_REASON,
            )
        # Keep Windows separators in the glob (Generic.Collectors.File expects them).
        glob = glob.replace("/", "\\")
        return NormalizedPath(
            original=original,
            root=root,
            glob=glob,
            status="ok",
        )

    # Relative / ambiguous Windows-style path without a drive.
    if "\\" in collapsed:
        return NormalizedPath(
            original=original,
            root="",
            glob="",
            status="unsupported",
            reason=NO_DEVICE_REASON,
        )

    return NormalizedPath(
        original=original,
        root="",
        glob="",
        status="unsupported",
        reason=UNSUPPORTED_ROOT_REASON,
    )


def build_collection_spec_csv(globs: Iterable[str]) -> str:
    """CSV with header Glob; values quoted via the csv module."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Glob"])
    for glob in globs:
        writer.writerow([glob])
    return buf.getvalue()


def accessor_for_root(root: str) -> str:
    """Windows uses ntfs (auto unverified); Unix keeps auto."""
    if re.fullmatch(r"[A-Z]:", (root or "").upper()):
        return "ntfs"
    return "auto"


def translate_paths(
    remote_paths: Sequence[str],
    *,
    max_file_size: int,
) -> tuple[CollectorFileSpec | None, list[NormalizedPath]]:
    """Translate many profile paths into one collector spec + per-path results.

    Items on a second drive letter are unsupported. When every path is
    unsupported, the collector spec is None.
    """
    normalized = [normalize_profile_path(path) for path in remote_paths]
    chosen_root = ""
    ok_globs: list[str] = []
    results: list[NormalizedPath] = []

    for item in normalized:
        if not item.ok:
            results.append(item)
            continue
        if not chosen_root:
            chosen_root = item.root
        elif item.root.upper() != chosen_root.upper():
            results.append(
                NormalizedPath(
                    original=item.original,
                    root=item.root,
                    glob=item.glob,
                    status="unsupported",
                    reason=SECOND_DRIVE_REASON,
                )
            )
            continue
        ok_globs.append(item.glob)
        results.append(item)

    if not ok_globs or not chosen_root:
        return None, results

    spec = CollectorFileSpec(
        root=chosen_root,
        accessor=accessor_for_root(chosen_root),
        collection_spec_csv=build_collection_spec_csv(ok_globs),
        max_file_size=int(max_file_size),
        globs=tuple(ok_globs),
    )
    return spec, results
