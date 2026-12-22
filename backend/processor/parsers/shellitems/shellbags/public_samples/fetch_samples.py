#!/usr/bin/env python3
"""Fetch public ShellBags hive samples listed in manifest.json.

Verifies SHA-256 for each sample. Binaries land in a gitignored cache and are
never committed. Public samples only — no client / engagement evidence.

Usage:
  python3 fetch_samples.py
  python3 fetch_samples.py --cache-dir /tmp/shellbags-cache
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


ROOT = pathlib.Path(__file__).resolve().parent
DEFAULT_MANIFEST = ROOT / "manifest.json"
DEFAULT_CACHE = ROOT / "cache"

_SAFE_SAMPLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def require_https_url(url: str, sample_id: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(
            f"sample {sample_id}: URL must be https with a host, got {url!r}"
        )


def cache_path_for_sample(sample_id: str, cache_dir: pathlib.Path) -> pathlib.Path:
    """Return cache_dir / sample_id after rejecting path-traversal ids."""
    if not _SAFE_SAMPLE_ID.match(sample_id):
        raise ValueError(f"unsafe sample id: {sample_id!r}")
    dest = (cache_dir / sample_id).resolve()
    cache_root = cache_dir.resolve()
    if dest.parent != cache_root:
        raise ValueError(f"sample id escapes cache dir: {sample_id!r}")
    return dest


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that leave HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or not parsed.netloc:
            raise urllib.error.URLError(
                f"refusing non-HTTPS redirect to {newurl!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_https(url: str, timeout: float):
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler)
    return opener.open(url, timeout=timeout)


def fetch_sample(
    sample: dict,
    cache_dir: pathlib.Path,
    *,
    force: bool = False,
    timeout: float = 120.0,
    quiet: bool = False,
) -> pathlib.Path:
    """Download one sample into cache_dir/<id>, verifying SHA-256."""
    sample_id = sample["id"]
    url = sample["url"]
    expected = sample["sha256"].lower()
    require_https_url(url, sample_id)
    dest = cache_path_for_sample(sample_id, cache_dir)

    def _log(msg: str) -> None:
        if not quiet:
            print(msg)

    if dest.is_file() and not force:
        actual = _sha256_file(dest).lower()
        if actual == expected:
            _log(f"ok (cached) {sample_id}")
            return dest
        # Tampered or stale cache: re-fetch. Do not treat mismatch as offline.
        print(f"re-fetch {sample_id}: cache hash mismatch", file=sys.stderr)

    _log(f"fetch {sample_id}")
    try:
        with _open_https(url, timeout) as resp:
            data = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"failed to fetch {sample_id} from {url}: {exc}") from exc

    actual = _sha256_bytes(data).lower()
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {sample_id}\n"
            f"  expected {expected}\n"
            f"  got      {actual}"
        )

    cache_dir.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".partial")
    tmp.write_bytes(data)
    tmp.replace(dest)
    _log(f"ok {sample_id} ({len(data)} bytes)")
    return dest


def fetch_all(
    manifest_path: pathlib.Path,
    cache_dir: pathlib.Path,
    *,
    force: bool = False,
    quiet: bool = False,
) -> list[pathlib.Path]:
    doc = load_manifest(manifest_path)
    samples = doc.get("samples") or []
    if not samples:
        raise SystemExit("error: manifest has no samples")

    paths: list[pathlib.Path] = []
    for sample in samples:
        paths.append(fetch_sample(sample, cache_dir, force=force, quiet=quiet))

    if not quiet:
        for item in doc.get("unavailable") or []:
            print(f"note: {item['id']}: {item.get('status', 'unavailable')}")
        print(f"fetched/verified {len(paths)}/{len(samples)} samples into {cache_dir}")
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=DEFAULT_MANIFEST,
        help="Path to manifest.json",
    )
    parser.add_argument(
        "--cache-dir",
        type=pathlib.Path,
        default=DEFAULT_CACHE,
        help="Directory for fetched hive binaries",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download even when a matching cache file exists",
    )
    args = parser.parse_args(argv)

    if not args.manifest.is_file():
        print(f"error: manifest not found at {args.manifest}", file=sys.stderr)
        return 1

    try:
        fetch_all(args.manifest, args.cache_dir, force=args.force)
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
