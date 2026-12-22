"""Mixed-channel public EVTX corpus recipe (#556).

Downloads the public files named by ``experiments/rust-parsers/scripts/fetch-samples.sh``
and writes a corpus directory that mixes Security, System, and Sysmon with
size-parameterized Security amplifiers (48 MiB and about 200 MiB).

Generated files are never committed. Point ``--dest`` at a gitignored cache
(default ``.cache/evtx-measure/corpus``).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path
from typing import Callable, Final, Mapping, Sequence
from urllib.parse import urlparse

from processor.testbed.evtx_amplifier import (
    TARGET_48_MIB,
    TARGET_200_MIB,
    amplify_evtx_bytes,
)

# Public samples only. Filenames here are the local corpus names, not evidence.
PUBLIC_EVTX_SAMPLES: Final[tuple[dict[str, str], ...]] = (
    {
        "filename": "security.evtx",
        "url": (
            "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/"
            "Credential%20Access/kerberos_pwd_spray_4771.evtx"
        ),
        "channel": "Security",
    },
    {
        "filename": "system.evtx",
        "url": (
            "https://raw.githubusercontent.com/log2timeline/plaso/"
            "34d63daad1beee52006f93de75ff17934700e3af/test_data/evtx/System.evtx"
        ),
        "channel": "System",
    },
    {
        "filename": "attack-sysmon.evtx",
        "url": (
            "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/"
            "Execution/exec_sysmon_1_ftp.evtx"
        ),
        "channel": "Microsoft-Windows-Sysmon/Operational",
    },
)

# (source filename, target size, output filename). Security-only amplifiers.
AMPLIFIED_EVTX: Final[tuple[tuple[str, int, str], ...]] = (
    ("security.evtx", TARGET_48_MIB, "security-48mib.evtx"),
    ("security.evtx", TARGET_200_MIB, "security-200mib.evtx"),
)

Fetch = Callable[[str], bytes]


def _repo_root() -> Path:
    # backend/processor/testbed/evtx_corpus.py → repo root
    return Path(__file__).resolve().parents[3]


def default_corpus_dir() -> Path:
    return _repo_root() / ".cache" / "evtx-measure" / "corpus"


def default_cache_dir() -> Path:
    return _repo_root() / ".cache" / "evtx-measure" / "blobs"


def require_https_url(url: str) -> str:
    parsed = urlparse(str(url).strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"sample URL must be https:// with a host: {url!r}")
    return str(url).strip()


def _safe_evtx_name(name: str) -> str:
    raw = str(name)
    if not raw.endswith(".evtx") or raw.startswith(".") or "/" in raw or "\\" in raw:
        raise ValueError(f"EVTX corpus name must be a single *.evtx segment: {name!r}")
    if Path(raw).name != raw:
        raise ValueError(f"EVTX corpus name must be a single *.evtx segment: {name!r}")
    return raw


class _HttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that leaves https://."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_https(url: str) -> bytes:
    target = require_https_url(url)
    request = urllib.request.Request(target, headers={"User-Agent": "fe-evtx-corpus"})
    opener = urllib.request.build_opener(_HttpsRedirectHandler)
    with opener.open(request, timeout=60) as response:
        data = response.read()
    if not isinstance(data, bytes) or not data:
        raise ValueError(f"empty response for {target}")
    return data


def _cached_fetch(url: str, cache_dir: Path, fetch: Fetch) -> bytes:
    cache_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(require_https_url(url).encode("utf-8")).hexdigest()
    dest = cache_dir / digest
    if dest.is_file() and dest.stat().st_size > 0:
        return dest.read_bytes()
    payload = fetch(url)
    partial = dest.with_suffix(".partial")
    partial.write_bytes(payload)
    partial.replace(dest)
    return payload


def materialize_mixed_channel_corpus(
    dest: Path,
    *,
    cache_dir: Path,
    fetch: Fetch | None = None,
    samples: Sequence[Mapping[str, str]] | None = None,
    amplified: Sequence[tuple[str, int, str]] | None = None,
) -> list[Path]:
    """Write the mixed-channel corpus under ``dest``. Returns written paths.

    ``fetch`` defaults to an HTTPS GET. Tests pass a stub. Binaries stay in
    ``dest`` / ``cache_dir`` and are not committed by this function.
    """
    getter = fetch or _fetch_https
    spec = tuple(samples) if samples is not None else PUBLIC_EVTX_SAMPLES
    amplify_spec = tuple(amplified) if amplified is not None else AMPLIFIED_EVTX
    dest.mkdir(parents=True, exist_ok=True)

    written: dict[str, Path] = {}
    by_name: dict[str, bytes] = {}
    channels: set[str] = set()
    for sample in spec:
        filename = _safe_evtx_name(str(sample["filename"]))
        url = require_https_url(str(sample["url"]))
        channel = str(sample.get("channel") or "").strip()
        if not channel:
            raise ValueError(f"sample missing channel: {filename}")
        channels.add(channel)
        payload = _cached_fetch(url, cache_dir, getter)
        path = dest / filename
        path.write_bytes(payload)
        written[filename] = path
        by_name[filename] = payload

    if "Security" not in channels or "System" not in channels:
        raise ValueError("mixed-channel corpus requires Security and System samples")
    if not any("Sysmon" in channel for channel in channels):
        raise ValueError("mixed-channel corpus requires a Sysmon sample")

    paths = list(written.values())
    for source_name, target_size, output_name in amplify_spec:
        source = by_name.get(source_name)
        if source is None:
            raise ValueError(f"amplifier source is not in the corpus: {source_name}")
        out_name = _safe_evtx_name(output_name)
        out_path = dest / out_name
        out_path.write_bytes(amplify_evtx_bytes(source, int(target_size)))
        paths.append(out_path)
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Download the public mixed-channel EVTX set and write amplified "
            "Security files. Nothing is committed."
        )
    )
    parser.add_argument("--dest", type=Path, default=default_corpus_dir())
    parser.add_argument("--cache-dir", type=Path, default=default_cache_dir())
    args = parser.parse_args(argv)
    paths = materialize_mixed_channel_corpus(args.dest, cache_dir=args.cache_dir)
    for path in paths:
        print(f"{path.name}\t{path.stat().st_size}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
