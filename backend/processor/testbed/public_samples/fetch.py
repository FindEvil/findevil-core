"""Fetch + SHA-256 verify public samples into a gitignored cache (#387).

Samples are public plaso / DFIR Artifact Museum binaries only. Nothing here is
customer evidence. Binaries are never committed.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlparse

MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.json"
DEFAULT_CACHE_DIRNAME = ".cache/testbed-public-samples"


def _repo_root() -> Path:
    # backend/processor/testbed/public_samples/fetch.py → repo root is parents[4]
    return Path(__file__).resolve().parents[4]


def default_cache_dir() -> Path:
    env = (os.environ.get("TESTBED_PUBLIC_SAMPLES_CACHE") or "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (_repo_root() / DEFAULT_CACHE_DIRNAME).resolve()


def load_manifest(path: Path | None = None) -> dict[str, Any]:
    manifest_path = path or MANIFEST_PATH
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    samples = doc.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError(f"manifest has no samples: {manifest_path}")
    for sample in samples:
        for key in ("id", "url", "sha256", "license", "commit", "stage_corpus_name"):
            if not sample.get(key):
                raise ValueError(f"sample missing {key}: {sample.get('id')}")
        require_https_url(str(sample["url"]))
        # Reject path escapes at manifest load, before any download.
        name_root = Path("/tmp/fe-public-sample-name-check")
        contained_join(name_root, str(sample["id"]), label="sample id")
        contained_join(
            name_root,
            str(sample["stage_corpus_name"]),
            label="stage_corpus_name",
        )
    return doc


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def require_https_url(url: str) -> str:
    """Reject anything that is not an ``https://`` URL before a fetch."""
    parsed = urlparse(str(url).strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"sample URL must be https:// with a host: {url!r}")
    return str(url).strip()


def contained_join(root: Path, name: str, *, label: str) -> Path:
    """Join ``name`` under ``root`` and reject escapes.

    ``name`` must be a single path segment: no ``..``, no ``/`` or ``\\``, and
    not an absolute path. The resolved result must stay inside ``root``.
    """
    raw = str(name)
    if not raw or raw in (".", ".."):
        raise ValueError(f"{label} is empty or not a file name: {name!r}")
    if raw.startswith(("/", "\\")) or Path(raw).is_absolute():
        raise ValueError(f"{label} must not be an absolute path: {name!r}")
    if "/" in raw or "\\" in raw or ".." in Path(raw).parts:
        raise ValueError(f"{label} must be a single path segment: {name!r}")
    root_resolved = root.resolve()
    # normpath does not follow a staging symlink, so a link to the verified
    # blob is allowed while ``..`` still collapses and is rejected.
    dest = Path(os.path.normpath(str(root_resolved / raw)))
    try:
        dest.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"{label} escapes {root_resolved}: {name!r}") from exc
    if dest.parent != root_resolved:
        raise ValueError(f"{label} must stay directly under {root_resolved}: {name!r}")
    resolved = dest.resolve()
    # A path that does not exist yet resolves to itself. An existing symlink
    # used to stage a verified blob may point at the cache; the join itself
    # must still be a direct child of root (checked above).
    if not dest.is_symlink():
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError(f"{label} escapes {root_resolved}: {name!r}") from exc
    return dest


def blob_path(cache_dir: Path, sample_id: str) -> Path:
    blobs = (cache_dir / "blobs").resolve()
    return contained_join(blobs, sample_id, label="sample id")


def ensure_sample(
    sample: Mapping[str, Any],
    cache_dir: Path,
    *,
    force_download: bool = False,
    opener: Any = None,
) -> Path:
    """Return a local blob path for one manifest sample, downloading if needed."""
    sample_id = str(sample["id"])
    expected = str(sample["sha256"]).lower()
    url = require_https_url(str(sample["url"]))
    dest = blob_path(cache_dir, sample_id)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if dest.is_file() and not force_download:
        actual = _sha256_file(dest)
        if actual.lower() != expected:
            raise ValueError(
                f"cached sha256 mismatch for {sample_id}: got {actual}, expected {expected}"
            )
        return dest

    open_url = opener or urllib.request.urlopen
    tmp = dest.with_suffix(".partial")
    try:
        with open_url(url, timeout=180) as response:
            data = response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"failed to fetch {sample_id} from {url}: {exc}") from exc

    actual = _sha256_bytes(data)
    if actual.lower() != expected:
        raise ValueError(
            f"downloaded sha256 mismatch for {sample_id}: got {actual}, expected {expected}"
        )
    tmp.write_bytes(data)
    tmp.replace(dest)
    return dest


def fetch_all(
    cache_dir: Path | None = None,
    *,
    manifest_path: Path | None = None,
    force_download: bool = False,
    sample_ids: Optional[Iterable[str]] = None,
    opener: Any = None,
) -> list[Path]:
    """Fetch/verify every (or selected) sample; return blob paths."""
    cache = (cache_dir or default_cache_dir()).resolve()
    doc = load_manifest(manifest_path)
    wanted = {s.strip() for s in (sample_ids or []) if str(s).strip()}
    paths: list[Path] = []
    for sample in doc["samples"]:
        if wanted and sample["id"] not in wanted:
            continue
        paths.append(
            ensure_sample(
                sample,
                cache,
                force_download=force_download,
                opener=opener,
            )
        )
    return paths


def stage_corpus(
    cache_dir: Path | None = None,
    *,
    corpus_dir: Path | None = None,
    manifest_path: Path | None = None,
    sample_ids: Optional[Iterable[str]] = None,
    link: bool = True,
) -> Path:
    """Copy/hardlink verified blobs into a flat corpus directory for ``./scripts/testbed``.

    Uses each sample's ``stage_corpus_name`` so signature / name routing works.
    When ``link`` is true, prefers ``os.link`` (same inode) then falls back to
    ``copy2``. Absolute symlinks into sibling ``blobs/`` are never staged — they
    break under a corpus-only Docker bind mount and yield 0 file-steps.
    """
    cache = (cache_dir or default_cache_dir()).resolve()
    corpus = (corpus_dir or (cache / "corpus")).resolve()
    doc = load_manifest(manifest_path)
    wanted = {s.strip() for s in (sample_ids or []) if str(s).strip()}
    corpus.mkdir(parents=True, exist_ok=True)

    for sample in doc["samples"]:
        if wanted and sample["id"] not in wanted:
            continue
        blob = blob_path(cache, sample["id"])
        if not blob.is_file():
            raise FileNotFoundError(f"missing blob for {sample['id']}; run fetch first: {blob}")
        actual = _sha256_file(blob)
        if actual.lower() != str(sample["sha256"]).lower():
            raise ValueError(
                f"blob sha256 mismatch for {sample['id']}: got {actual}, "
                f"expected {sample['sha256']}"
            )
        dest = contained_join(corpus, str(sample["stage_corpus_name"]), label="stage_corpus_name")
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        # Prefer hardlink (same inode survives a corpus-only Docker bind mount).
        # Never stage absolute symlinks into sibling blobs/ — those break inside
        # the container when only TESTBED_CORPUS is mounted (0 file-steps).
        if link:
            try:
                os.link(blob, dest)
            except OSError:
                shutil.copy2(blob, dest)
        else:
            shutil.copy2(blob, dest)
        if not dest.is_file() or dest.stat().st_size <= 0:
            raise RuntimeError(
                f"staged corpus entry is not a readable file: {dest.name} "
                f"(symlink targets outside the corpus mount are invisible in Docker)"
            )
    return corpus
