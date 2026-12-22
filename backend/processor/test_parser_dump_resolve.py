"""Path resolution for Find Evil EVTX and MFT parser binaries."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from processor.parsers.evtx import evtx as evtx_mod
from processor.parsers.mft import mft2es as mft_mod


class ParserDumpResolveTests(unittest.TestCase):
    def tearDown(self) -> None:
        for key in (
            "FE_EVTX_PATH",
            "FE_MFT_PATH",
        ):
            os.environ.pop(key, None)

    def test_explicit_env_overrides(self) -> None:
        with tempfile.NamedTemporaryFile(prefix="fe-evtx-", delete=False) as handle:
            path = Path(handle.name)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        os.environ["FE_EVTX_PATH"] = str(path)
        self.assertEqual(evtx_mod._resolve_fe_evtx_path(), path)

        with tempfile.NamedTemporaryFile(prefix="fe-mft-", delete=False) as handle:
            mpath = Path(handle.name)
        self.addCleanup(lambda: mpath.unlink(missing_ok=True))
        os.environ["FE_MFT_PATH"] = str(mpath)
        self.assertEqual(mft_mod._resolve_fe_mft_path(), mpath)

    def test_resolves_fe_evtx_from_path_when_image_binary_absent(self) -> None:
        with tempfile.NamedTemporaryFile(prefix="fe-evtx-", delete=False) as handle:
            fe_bin = Path(handle.name)
        self.addCleanup(lambda: fe_bin.unlink(missing_ok=True))
        os.environ.pop("FE_EVTX_PATH", None)

        def which(name: str) -> str | None:
            if name == "fe-evtx":
                return str(fe_bin)
            return None

        real_is_file = Path.is_file

        def fake_is_file(self: Path) -> bool:
            if str(self) == "/usr/local/bin/fe-evtx":
                return False
            return real_is_file(self)

        with (
            mock.patch.object(evtx_mod.shutil, "which", side_effect=which),
            mock.patch.object(Path, "is_file", fake_is_file),
        ):
            self.assertEqual(evtx_mod._resolve_fe_evtx_path(), fe_bin)


if __name__ == "__main__":
    unittest.main()
