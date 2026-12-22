"""CLI for public ShellBags samples.

  python -m processor.parsers.shellitems.shellbags.public_samples fetch
  python -m processor.parsers.shellitems.shellbags.public_samples regenerate-goldens
"""

from __future__ import annotations

import argparse
import sys

from .fetch_samples import DEFAULT_CACHE, DEFAULT_MANIFEST, main as fetch_main
from .golden_diff import regenerate_goldens


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    fetch_p = sub.add_parser("fetch", help="Fetch and verify public hive samples")
    fetch_p.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    fetch_p.add_argument("--cache-dir", default=str(DEFAULT_CACHE))
    fetch_p.add_argument("--force", action="store_true")

    regen_p = sub.add_parser(
        "regenerate-goldens",
        help="Run today's ShellBags CLI and rewrite committed golden JSONL",
    )
    regen_p.add_argument("--cache-dir", default=str(DEFAULT_CACHE))

    args = parser.parse_args(argv)
    if args.cmd == "fetch":
        return fetch_main(
            [
                "--manifest",
                args.manifest,
                "--cache-dir",
                args.cache_dir,
                *(["--force"] if args.force else []),
            ]
        )
    if args.cmd == "regenerate-goldens":
        from pathlib import Path

        regenerate_goldens(cache_dir=Path(args.cache_dir))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
