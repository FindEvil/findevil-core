"""Bank-level encryption signals for Veeam backups (#522 / Spec v2).

Encryption is inferred from snapshot **bank** ``Flags`` and ``KeySetId`` only
(not the crypto-store root page). ``dissect.archive`` parses every bank with
``BankHeader``, which omits ``KeySetId`` on older formats; for format 12+
we also read ``BankHeaderV71`` at the bank offset when needed.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from dissect.archive.c_vbk import c_vbk

if TYPE_CHECKING:
    from dissect.archive.vbk import VBK, Bank

# Veeam uses the v71 bank header layout from format 12 onward (see c_vbk notes).
_BANK_V71_MIN_FORMAT = 12


def read_bank_keyset_id(vbk: "VBK", bank: "Bank") -> bytes | None:
    """Return the 16-byte key-set id for this bank, or ``None`` if unavailable."""
    if hasattr(bank.header, "KeySetId"):
        return bytes(bank.header.KeySetId)
    fmt = int(vbk.format_version)
    if fmt >= _BANK_V71_MIN_FORMAT and fmt != 0x10008:
        vbk.fh.seek(bank.offset)
        try:
            header_v71 = c_vbk.BankHeaderV71(vbk.fh)
        except Exception:
            return None
        return bytes(header_v71.KeySetId)
    return None


def bank_has_encryption_signal(format_version: int, flags: int, keyset_id: bytes | None) -> bool:
    """Return whether this bank indicates backup encryption.

    - **Format 9 (and older layouts without key-set fields):** never treat
      ``Flags & 2`` alone as encryption (public ``test9`` is unencrypted with
      ``Flags=0x2`` on one bank). Use a non-empty key-set id only when present.
    - **Format 12+ (including 13):** require **both** ``Flags & 2`` and a
      non-empty key-set id, matching Veeam's v71 bank header semantics.
    """
    has_keyset = bool(keyset_id and any(keyset_id))
    if format_version >= _BANK_V71_MIN_FORMAT and format_version != 0x10008:
        return bool(flags & 2) and has_keyset
    return has_keyset


def count_encrypted_banks(vbk: "VBK") -> int:
    fmt = int(vbk.format_version)
    count = 0
    for bank in vbk.active_slot.banks:
        flags = int(bank.header.Flags)
        keyset = read_bank_keyset_id(vbk, bank)
        if bank_has_encryption_signal(fmt, flags, keyset):
            count += 1
    return count
