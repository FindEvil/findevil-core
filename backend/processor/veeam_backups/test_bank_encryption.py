"""Unit tests for bank-level encryption detection (#522)."""

from __future__ import annotations

import unittest

from processor.veeam_backups.bank_encryption import bank_has_encryption_signal


class BankEncryptionSignalTest(unittest.TestCase):
    def test_format9_ignores_flags_without_keyset(self) -> None:
        self.assertFalse(bank_has_encryption_signal(9, flags=0x2, keyset_id=b"\x00" * 16))
        self.assertFalse(bank_has_encryption_signal(9, flags=0x2, keyset_id=None))

    def test_format9_keyset_only(self) -> None:
        self.assertTrue(bank_has_encryption_signal(9, flags=0, keyset_id=b"\x01" + b"\x00" * 15))

    def test_format13_requires_flags_and_keyset(self) -> None:
        self.assertFalse(bank_has_encryption_signal(13, flags=0x2, keyset_id=b"\x00" * 16))
        self.assertFalse(bank_has_encryption_signal(13, flags=0, keyset_id=b"\x01" + b"\x00" * 15))
        self.assertTrue(bank_has_encryption_signal(13, flags=0x2, keyset_id=b"\x01" + b"\x00" * 15))
