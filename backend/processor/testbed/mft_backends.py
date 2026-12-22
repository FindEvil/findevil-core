"""MFT backends for the local parser testbed.

Routing chooses ``mft2es`` for ``FILE``/``FILE0`` signatures. The testbed
expands that into two logical ``fe-mft`` interchange modes on the same files:

- ``mft`` — Find Evil Rust ``fe-mft`` bulk-source stream (``ocsf-bulk``;
  supports ``--threads`` → multi-core). Falls back to CSV when the binary
  lacks the mode or ``FE_MFT_INTERCHANGE=csv`` is set.
- ``mft-csv`` — Find Evil Rust ``fe-mft`` forced onto the CSV interchange
  (multi-core).
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from processor.fe_env import legacy_env_name

# Logical parser label → backend kind.
MFT_FE_PARSER = "mft"
MFT_CSV_PARSER = "mft-csv"
MFT_COMPARE_PARSERS: tuple[str, ...] = (
    MFT_FE_PARSER,
    MFT_CSV_PARSER,
)

_FE_DUMP_CANDIDATES = (Path("/usr/local/bin/fe-mft"),)

# Env keys the MFT backend context may mutate (FE_* plus legacy aliases).
_MFT_ENV_KEYS = (
    "FE_MFT_PATH",
    "FE_MFT_INTERCHANGE",
    legacy_env_name("FE_MFT_INTERCHANGE"),
)


def is_mft_routed_parser(parser_name: Optional[str]) -> bool:
    return parser_name in (*MFT_COMPARE_PARSERS, "mft2es")


def registry_parser_name(parser_name: str) -> str:
    """Map a logical testbed label to a ``parser_registry`` key."""
    if parser_name == MFT_CSV_PARSER:
        return MFT_FE_PARSER
    return parser_name


def expand_testbed_parsers(parser_name: Optional[str]) -> list[Optional[str]]:
    """Expand a routed parser into the list of logical parsers to measure."""
    if parser_name is None:
        return [None]
    if is_mft_routed_parser(parser_name):
        return list(MFT_COMPARE_PARSERS)
    return [parser_name]


def _first_existing(candidates: tuple[Path, ...]) -> Optional[Path]:
    for path in candidates:
        if path.is_file():
            return path
    return None


def _pin_fe_mft(previous: dict[str, Optional[str]]) -> None:
    """Pin FE ``fe-mft`` path the same way for ``mft`` and ``mft-csv``."""
    fe = _first_existing(_FE_DUMP_CANDIDATES)
    env_fe = os.environ.get("TESTBED_FE_MFT_PATH", "").strip()
    if fe is not None:
        os.environ["FE_MFT_PATH"] = str(fe)
    elif env_fe and Path(env_fe).is_file():
        os.environ["FE_MFT_PATH"] = env_fe
    elif previous.get("FE_MFT_PATH") and Path(previous["FE_MFT_PATH"]).is_file():
        os.environ["FE_MFT_PATH"] = previous["FE_MFT_PATH"]
    else:
        os.environ.pop("FE_MFT_PATH", None)


@contextmanager
def mft_backend_environment(parser_name: str) -> Iterator[None]:
    """Pin ``fe-mft`` binary + CSV flags for one MFT backend measurement.

    Clears ``FE_MFT_PATH`` when the preferred image path is missing so
    ``_resolve_fe_mft_path`` can still fall back to PATH.
    """
    previous = {key: os.environ.get(key) for key in _MFT_ENV_KEYS}
    try:
        if parser_name == MFT_FE_PARSER:
            _pin_fe_mft(previous)
            # Leave FE_MFT_INTERCHANGE alone so T5 can select stream by default.
            os.environ.pop("FE_MFT_INTERCHANGE", None)
            os.environ.pop(legacy_env_name("FE_MFT_INTERCHANGE"), None)
        elif parser_name == MFT_CSV_PARSER:
            _pin_fe_mft(previous)
            # Force CSV interchange for the temporary FE-csv head-to-head label.
            os.environ["FE_MFT_INTERCHANGE"] = "csv"
            os.environ.pop(legacy_env_name("FE_MFT_INTERCHANGE"), None)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
