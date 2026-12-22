"""Pinned public EVTX and MFT samples for index footprint measurement (#670)."""

from __future__ import annotations

import hashlib
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CACHE_DIR: Final[Path] = REPO_ROOT / ".cache" / "es-footprint-measure"


@dataclass(frozen=True)
class PublicSample:
    artifact: str  # evtx | mft
    sample_id: str
    url: str
    sha256: str
    cache_name: str


PUBLIC_SAMPLES: Final[tuple[PublicSample, ...]] = (
    PublicSample(
        artifact="evtx",
        sample_id="plaso-evtx-system",
        url=(
            "https://raw.githubusercontent.com/log2timeline/plaso/"
            "34d63daad1beee52006f93de75ff17934700e3af/test_data/evtx/System.evtx"
        ),
        sha256="d67fe3d1c56e0dcdd4c0d8d3512f74dd500cc2bff52686a0be52b182547e6470",
        cache_name="System.evtx",
    ),
    PublicSample(
        artifact="mft",
        sample_id="plaso-public-mft",
        url=(
            "https://raw.githubusercontent.com/log2timeline/plaso/"
            "34d63daad1beee52006f93de75ff17934700e3af/test_data/MFT"
        ),
        sha256="c78f4968345b70783fbf6573d86c4bf300295ae26ddde4033dd1037b802e13c1",
        cache_name="public.mft",
    ),
    PublicSample(
        artifact="mft",
        sample_id="kokino-testfs1-mft",
        url=(
            "https://raw.githubusercontent.com/zeroscience/Kokino/"
            "f3a9c8afa7c2edd586dca288c94373861168e8a1/tests/fixtures/testfs1-win"
        ),
        sha256="e10540e4373f95b665b7e9ee56a22e38628bf6f6a964806450ee690873b746b1",
        cache_name="testfs1-win.volume",
        # Volume fixture; extract $MFT with icat when sleuthkit is available.
    ),
)

_KOKINO_MFT_SHA256: Final[str] = "f0e29fb287cd41ae832bfcafdb180a2393ee74d118236f4cdd57657d9b07d385"


def require_https_url(url: str) -> str:
    parsed = urlparse(str(url).strip())
    if parsed.scheme != "https":
        raise ValueError(f"sample URL must be https: {url!r}")
    return str(url).strip()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_sample(
    sample: PublicSample,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    *,
    force: bool = False,
) -> Path:
    """Download and verify one sample into cache_dir."""
    require_https_url(sample.url)
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / sample.cache_name
    if dest.is_file() and not force:
        digest = _sha256_file(dest)
        if digest.lower() != sample.sha256.lower():
            raise ValueError(
                f"SHA-256 mismatch for cached {sample.sample_id}: expected {sample.sha256}, got {digest}"
            )
        return dest

    with urllib.request.urlopen(sample.url, timeout=120) as resp:
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest.lower() != sample.sha256.lower():
        raise ValueError(
            f"SHA-256 mismatch for {sample.sample_id}: expected {sample.sha256}, got {digest}"
        )
    dest.write_bytes(data)
    return dest


def resolve_mft_sample_path(cache_dir: Path = DEFAULT_CACHE_DIR) -> Path:
    """Return a verified public $MFT file (plaso sample preferred)."""
    plaso = next(s for s in PUBLIC_SAMPLES if s.sample_id == "plaso-public-mft")
    return fetch_sample(plaso, cache_dir)


def resolve_evtx_sample_path(cache_dir: Path = DEFAULT_CACHE_DIR) -> Path:
    evtx = next(s for s in PUBLIC_SAMPLES if s.sample_id == "plaso-evtx-system")
    return fetch_sample(evtx, cache_dir)


def try_extract_kokino_mft(volume_path: Path, cache_dir: Path) -> Path | None:
    """Extract $MFT from Kokino volume when icat is installed; verify pinned hash."""
    import shutil
    import subprocess
    import tempfile

    if not shutil.which("icat"):
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    out = cache_dir / "kokino-MFT"
    if out.is_file() and _sha256_file(out).lower() == _KOKINO_MFT_SHA256.lower():
        return out
    with tempfile.TemporaryDirectory() as tmp:
        mft_tmp = Path(tmp) / "MFT"
        proc = subprocess.run(
            ["icat", str(volume_path), "0"],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            return None
        mft_tmp.write_bytes(proc.stdout)
        digest = _sha256_file(mft_tmp)
        if digest.lower() != _KOKINO_MFT_SHA256.lower():
            return None
        out.write_bytes(proc.stdout)
        return out
