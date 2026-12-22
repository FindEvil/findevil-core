"""Unit tests for scripts/host/bootstrap.sh format guard (#664)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FORMAT_GUARD = Path(__file__).resolve().parent / "host" / "lib" / "format_guard.sh"


def _run_format_guard_on_loop(file_path: Path) -> tuple[subprocess.CompletedProcess[str], str]:
    setup = subprocess.run(
        ["sudo", "losetup", "-f", "--show", str(file_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    loop = setup.stdout.strip()
    script = f"""
set -euo pipefail
source {FORMAT_GUARD}
format_data_device_if_needed "{loop}"
"""
    result = subprocess.run(
        ["sudo", "bash", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    return result, loop


class BootstrapFormatGuardTests(unittest.TestCase):
    def test_refuses_already_formatted_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "fake-disk"
            subprocess.check_call(["truncate", "-s", "1G", str(disk)])
            loop = subprocess.check_output(
                ["sudo", "losetup", "-f", "--show", str(disk)], text=True
            ).strip()
            try:
                subprocess.check_call(["sudo", "mkfs.ext4", "-F", loop])
                fstype = subprocess.check_output(
                    ["sudo", "blkid", "-o", "value", "-s", "TYPE", loop], text=True
                ).strip()
                self.assertEqual(fstype, "ext4")
                script = f"set -euo pipefail; source {FORMAT_GUARD}; format_data_device_if_needed '{loop}'"
                result = subprocess.run(
                    ["sudo", "bash", "-c", script],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                combined = result.stdout + result.stderr
                self.assertIn("Refusing to format", combined)
            finally:
                subprocess.run(["sudo", "losetup", "-d", loop], check=False)

    @unittest.skipUnless(shutil.which("mkfs.xfs"), "mkfs.xfs required")
    def test_formats_empty_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "empty-disk"
            subprocess.check_call(["truncate", "-s", "1G", str(disk)])
            result, loop = _run_format_guard_on_loop(disk)
            try:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Formatting", result.stdout + result.stderr)
                probe = subprocess.run(
                    ["sudo", "blkid", "-o", "value", "-s", "TYPE", loop],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(probe.returncode, 0)
                self.assertIn("xfs", probe.stdout)
            finally:
                subprocess.run(["sudo", "losetup", "-d", loop], check=False)


if __name__ == "__main__":
    unittest.main()