"""Unit tests for ELF machine detection in check_arm64_native."""

from __future__ import annotations

import struct
import unittest

from check_arm64_native import EM_AARCH64, elf_machine


def _minimal_elf64(e_machine: int) -> bytes:
    # ELF64 LE header with e_machine at 0x12.
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2
    hdr[5] = 1
    struct.pack_into("<H", hdr, 0x12, e_machine)
    return bytes(hdr)


class ElfMachineTests(unittest.TestCase):
    def test_aarch64(self) -> None:
        self.assertEqual(elf_machine(_minimal_elf64(EM_AARCH64)), EM_AARCH64)

    def test_x86_64_rejected(self) -> None:
        self.assertEqual(elf_machine(_minimal_elf64(62)), 62)


if __name__ == "__main__":
    unittest.main()