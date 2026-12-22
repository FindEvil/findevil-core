"""Central forensic file-type detection from magic bytes / headers.

Signature matches are the primary routing signal. Filename and extension are
hints used to break ties between parsers that share a signature (for example
``regf`` → registry vs shellbags) and to recover when a signature is absent.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional

# LNK Shell Link header: 4C 00 00 00 + CLSID {00021401-0000-0000-C000-000000000046}
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_OLE_CFB = bytes.fromhex("d0cf11e0a1b11ae1")
_ESE_MAGIC = bytes.fromhex("efcdab89")
_SQLITE_MAGIC = b"SQLite format 3\x00"
_EVTX_MAGIC = b"ElfFile\x00"
_REGF_MAGIC = b"regf"
_MFT_FILE = b"FILE"
_PREFETCH_SCCA = b"SCCA"
_PREFETCH_MAM = b"MAM\x04"
# Disk image containers (#509). No ingest parser yet — detect only.
_EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
_VHDX_MAGIC = b"vhdxfile"
_VHD_COOKIE = b"conectix"
_VMDK_SPARSE_MAGIC = b"KDMV"
_VMDK_DESCRIPTOR_MAGIC = b"# Disk DescriptorFile"
_RAW_DISK_EXTS = (".dd", ".raw", ".img", ".001")

_SHELLBAGS_NAME_RE = re.compile(r"(?i)(UsrClass\.dat|NTUSER\.DAT)$")
_REGISTRY_NAME_RE = re.compile(
    r"^(?i:SAM|SOFTWARE|SYSTEM|SECURITY|DEFAULT|ntuser\.dat|usrclass\.dat|Amcache\.hve)(\.OLD)?$"
)
_AUTOMATIC_DEST_RE = re.compile(r"(?i)automaticDestinations-ms$")
_CUSTOM_DEST_RE = re.compile(r"(?i)customDestinations-ms$")
_WEBCACHE_RE = re.compile(r"(?i)^WebCacheV\d+\.dat$")
_UAL_MDB_RE = re.compile(r"(?i)\.mdb$")
_SRUDB_RE = re.compile(r"(?i)SRUDB\.dat")
_ACTIVITIES_RE = re.compile(r"(?i)^ActivitiesCache\.db$")
_MPENGINEDB_RE = re.compile(r"(?i)^mpenginedb\.db$")
_BROWSER_SQLITE_RE = re.compile(
    r"(?i)^(History|Archived History|places\.sqlite|History\.db|Cookies|Login Data|"
    r"Media History|cookies\.sqlite)$"
)
_EVTX_EXT_RE = re.compile(r"(?i)\.evtx$")
_PF_EXT_RE = re.compile(r"(?i)\.pf$")
_LNK_EXT_RE = re.compile(r"(?i)\.lnk$")


@dataclass(frozen=True)
class SignatureMatch:
    """Result of reading a file header."""

    detected_type: str
    confidence: float
    candidate_parsers: tuple[str, ...]
    method: str = "signature"


@dataclass
class RoutingDecision:
    """How a file was assigned to a parser."""

    chosen_parser: Optional[str]
    method: str  # signature | name | extension | none
    confidence: float
    detected_type: Optional[str]
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    name_hint_parsers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chosen_parser": self.chosen_parser,
            "method": self.method,
            "confidence": self.confidence,
            "detected_type": self.detected_type,
            "conflicts": list(self.conflicts),
            "name_hint_parsers": list(self.name_hint_parsers),
        }


def read_file_header(file_path: str, size: int = 512) -> bytes:
    """Read up to ``size`` leading bytes; empty on error.

    Default 512 covers MBR / NTFS boot sector checks for raw disk images.
    """
    try:
        with open(file_path, "rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _read_file_footer(file_path: str, size: int = 512) -> bytes:
    """Read up to ``size`` trailing bytes; empty on error."""
    try:
        with open(file_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            length = handle.tell()
            if length <= 0:
                return b""
            handle.seek(max(0, length - size), os.SEEK_SET)
            return handle.read(size)
    except OSError:
        return b""


def _has_mbr_signature(sector: bytes) -> bool:
    return len(sector) >= 512 and sector[510:512] == b"\x55\xaa"


def _has_gpt_protective_mbr(sector: bytes) -> bool:
    if not _has_mbr_signature(sector):
        return False
    # Partition entry 0 type at offset 446+4 within the 512-byte MBR.
    return sector[450] == 0xEE


def _has_ntfs_boot_sector(sector: bytes) -> bool:
    return len(sector) >= 512 and sector[3:11] == b"NTFS    " and sector[510:512] == b"\x55\xaa"


def _looks_like_raw_disk(header: bytes) -> bool:
    """True when the leading sector looks like MBR, protective GPT, or bare NTFS."""
    if _has_ntfs_boot_sector(header):
        return True
    if _has_gpt_protective_mbr(header):
        return True
    if _has_mbr_signature(header):
        return True
    return False


def detect_signature(header: bytes) -> Optional[SignatureMatch]:
    """Map raw header bytes to a forensic type and candidate parsers."""
    if len(header) < 4:
        return None

    if header.startswith(_REGF_MAGIC):
        return SignatureMatch(
            detected_type="registry_hive",
            confidence=0.98,
            candidate_parsers=("registry", "shellbags2es"),
        )

    if header.startswith(_EVTX_MAGIC):
        return SignatureMatch(
            detected_type="evtx",
            confidence=0.98,
            candidate_parsers=("evtx",),
        )

    if header.startswith(_MFT_FILE):
        # FILE / FILE0 NTFS MFT record
        return SignatureMatch(
            detected_type="mft",
            confidence=0.95,
            candidate_parsers=("mft2es",),
        )

    if len(header) >= 20 and header[:4] == b"\x4c\x00\x00\x00" and header[4:20] == _LNK_CLSID:
        return SignatureMatch(
            detected_type="lnk",
            confidence=0.98,
            candidate_parsers=("lnk2es",),
        )

    if header.startswith(_OLE_CFB):
        return SignatureMatch(
            detected_type="ole_cfb",
            confidence=0.9,
            candidate_parsers=(),  # name hint selects jumplist / office; no dedicated parser yet
        )

    if header.startswith(_ESE_MAGIC):
        return SignatureMatch(
            detected_type="ese",
            confidence=0.95,
            candidate_parsers=("browser_activity2es", "ual2es", "srum2es"),
        )

    if header.startswith(_SQLITE_MAGIC):
        return SignatureMatch(
            detected_type="sqlite",
            confidence=0.95,
            candidate_parsers=(
                "browser_activity2es",
                "activities_cache2es",
                "mpenginedb2es",
            ),
        )

    if header.startswith(_PREFETCH_MAM) or header.startswith(_PREFETCH_SCCA):
        return SignatureMatch(
            detected_type="prefetch",
            confidence=0.98,
            candidate_parsers=("prefetch2es",),
        )

    # Disk image containers (#509). candidate_parsers empty until ingest wiring.
    if header.startswith(_EWF_MAGIC):
        return SignatureMatch(
            detected_type="ewf",
            confidence=0.98,
            candidate_parsers=(),
        )

    if header.startswith(_VHDX_MAGIC):
        return SignatureMatch(
            detected_type="vhdx",
            confidence=0.98,
            candidate_parsers=(),
        )

    if header.startswith(_VHD_COOKIE):
        return SignatureMatch(
            detected_type="vhd",
            confidence=0.98,
            candidate_parsers=(),
        )

    if header.startswith(_VMDK_SPARSE_MAGIC) or header.lstrip().startswith(_VMDK_DESCRIPTOR_MAGIC):
        return SignatureMatch(
            detected_type="vmdk",
            confidence=0.98,
            candidate_parsers=(),
        )

    from processor.veeam_backups.constants import DETECTED_TYPE_VEEAM_VBK
    from processor.veeam_backups.detection import storage_header_looks_like_vbk

    if storage_header_looks_like_vbk(header):
        return SignatureMatch(
            detected_type=DETECTED_TYPE_VEEAM_VBK,
            confidence=0.95,
            candidate_parsers=(),
        )

    return None


def detect_file_signature(file_path: str) -> Optional[SignatureMatch]:
    """Read the file header (and VHD footer / raw boot sector) and detect type."""
    header = read_file_header(file_path)
    hit = detect_signature(header)
    if hit is not None:
        return hit

    file_name = os.path.basename(file_path)
    lower = file_name.lower()

    # Fixed VHD: "conectix" cookie lives in the 512-byte footer.
    if lower.endswith(".vhd"):
        footer = _read_file_footer(file_path, 512)
        if footer.startswith(_VHD_COOKIE):
            return SignatureMatch(
                detected_type="vhd",
                confidence=0.95,
                candidate_parsers=(),
            )

    # Raw disk: extension plus valid MBR / GPT protective MBR / NTFS boot.
    if any(lower.endswith(ext) for ext in _RAW_DISK_EXTS) and _looks_like_raw_disk(header):
        return SignatureMatch(
            detected_type="raw_disk_image",
            confidence=0.9,
            candidate_parsers=(),
        )

    return None


def name_hint_parsers(file_name: str) -> list[str]:
    """Parsers suggested by basename alone (fallback / tie-break)."""
    hints: list[str] = []
    if _SHELLBAGS_NAME_RE.search(file_name):
        hints.append("shellbags2es")
    if _REGISTRY_NAME_RE.search(file_name):
        hints.append("registry")
    if _EVTX_EXT_RE.search(file_name):
        hints.append("evtx")
    if _PF_EXT_RE.search(file_name):
        hints.append("prefetch2es")
    if _LNK_EXT_RE.search(file_name):
        hints.append("lnk2es")
    if _WEBCACHE_RE.search(file_name):
        hints.append("browser_activity2es")
    if _UAL_MDB_RE.search(file_name):
        hints.append("ual2es")
    if _SRUDB_RE.search(file_name):
        hints.append("srum2es")
    if _ACTIVITIES_RE.search(file_name):
        hints.append("activities_cache2es")
    if _MPENGINEDB_RE.search(file_name):
        hints.append("mpenginedb2es")
    if _BROWSER_SQLITE_RE.search(file_name):
        hints.append("browser_activity2es")
    if _CUSTOM_DEST_RE.search(file_name):
        # Custom destinations are not OLE; route by file name.
        hints.append("jumplist2es")
    if _AUTOMATIC_DEST_RE.search(file_name):
        # Automatic destinations: OLE signature + name → jumplist2es.
        hints.append("jumplist2es")
    return list(dict.fromkeys(hints))


def _extension_method(file_name: str) -> bool:
    """True when the only strong signal is a file extension."""
    lower = file_name.lower()
    return lower.endswith((".evtx", ".pf", ".lnk", ".mdb", ".dat", ".db", ".sqlite"))


def choose_parser_for_signature(
    signature: SignatureMatch,
    file_name: str,
) -> tuple[Optional[str], list[dict[str, Any]], list[str]]:
    """Pick one primary parser; return conflicts and secondary name-hint parsers."""
    hints = name_hint_parsers(file_name)
    candidates = list(signature.candidate_parsers)
    conflicts: list[dict[str, Any]] = []
    secondary: list[str] = []

    if signature.detected_type == "registry_hive":
        # Primary always registry when signature is regf; shellbags is additive for user hives.
        chosen = "registry"
        if "shellbags2es" in hints or _SHELLBAGS_NAME_RE.search(file_name):
            secondary.append("shellbags2es")
        return chosen, conflicts, secondary

    if signature.detected_type == "ese":
        # SRUDB.dat (any case / collector rename) wins the ESE tie for srum2es.
        if "srum2es" in hints:
            return "srum2es", conflicts, secondary
        if "ual2es" in hints and "browser_activity2es" in hints:
            conflicts.append(
                {
                    "parsers": ["ual2es", "browser_activity2es"],
                    "reason": "ese_signature_ambiguous_name_hints",
                }
            )
        if "ual2es" in hints:
            return "ual2es", conflicts, secondary
        if "browser_activity2es" in hints:
            return "browser_activity2es", conflicts, secondary
        # No name hint: do not guess between UAL, WebCache, and SRUM
        conflicts.append(
            {
                "parsers": list(candidates),
                "reason": "ese_signature_without_name_hint",
            }
        )
        return None, conflicts, secondary

    if signature.detected_type == "sqlite":
        if "mpenginedb2es" in hints:
            return "mpenginedb2es", conflicts, secondary
        if "activities_cache2es" in hints:
            return "activities_cache2es", conflicts, secondary
        if "browser_activity2es" in hints:
            return "browser_activity2es", conflicts, secondary
        if hints:
            overlap = [h for h in hints if h in candidates]
            if len(overlap) == 1:
                return overlap[0], conflicts, secondary
            if len(overlap) > 1:
                conflicts.append(
                    {
                        "parsers": overlap,
                        "reason": "sqlite_multiple_name_hints",
                    }
                )
        conflicts.append(
            {
                "parsers": list(candidates),
                "reason": "sqlite_signature_without_name_hint",
            }
        )
        return None, conflicts, secondary

    if signature.detected_type == "ole_cfb":
        # Automatic destinations: OLE + name → jumplist2es.
        # Other OLE (Office) stays without a parser. Custom destinations are
        # not OLE and route by name instead.
        if _AUTOMATIC_DEST_RE.search(file_name) or "jumplist2es" in hints:
            return "jumplist2es", conflicts, secondary
        return None, conflicts, secondary

    if len(candidates) == 1:
        chosen = candidates[0]
        # Name disagrees with signature → conflict, signature still wins
        disagree = [h for h in hints if h not in candidates and h != chosen]
        if disagree:
            conflicts.append(
                {
                    "parsers": [chosen, *disagree],
                    "reason": "name_hint_disagrees_with_signature",
                    "winner": chosen,
                }
            )
        return chosen, conflicts, secondary

    if not candidates:
        return None, conflicts, secondary

    # Multiple candidates: prefer name intersection
    overlap = [c for c in candidates if c in hints]
    if len(overlap) == 1:
        return overlap[0], conflicts, secondary
    if len(overlap) > 1:
        conflicts.append({"parsers": overlap, "reason": "multiple_name_overlaps"})
        return overlap[0], conflicts, secondary

    conflicts.append({"parsers": candidates, "reason": "ambiguous_signature_candidates"})
    return candidates[0], conflicts, secondary


def route_file(file_path: str, *, size_bytes: int | None = None) -> RoutingDecision:
    """Decide parser routing for one file: signature wins, name breaks ties."""
    from processor.memory_routing import memory_routing_decision

    file_name = os.path.basename(file_path)
    hints = name_hint_parsers(file_name)
    signature = detect_file_signature(file_path)

    if signature is not None and signature.detected_type == "raw_disk_image":
        return RoutingDecision(
            chosen_parser=None,
            method="signature",
            confidence=signature.confidence,
            detected_type=signature.detected_type,
            conflicts=[],
            name_hint_parsers=hints,
        )

    memory_decision = memory_routing_decision(file_path, size_bytes=size_bytes)
    if memory_decision is not None:
        return memory_decision

    from processor.parsers.iis.iis_routing import (
        basename_matches_iis_name_hint,
        iis_routing_decision,
    )

    iis_decision = iis_routing_decision(file_path, size_bytes=size_bytes)
    if iis_decision is not None:
        if basename_matches_iis_name_hint(file_name):
            all_hints = list(dict.fromkeys([*hints, iis_decision.chosen_parser or ""]))
            iis_decision.name_hint_parsers = [h for h in all_hints if h]
        return iis_decision

    if signature is not None:
        chosen, conflicts, secondary = choose_parser_for_signature(signature, file_name)
        # Merge secondary shellbags into name_hint_parsers for discovery
        all_hints = list(dict.fromkeys([*hints, *secondary]))
        return RoutingDecision(
            chosen_parser=chosen,
            method="signature",
            confidence=signature.confidence if chosen else 0.4,
            detected_type=signature.detected_type,
            conflicts=conflicts,
            name_hint_parsers=all_hints,
        )

    if hints:
        # mpenginedb.db is a full basename rule, not a generic .db extension.
        if _MPENGINEDB_RE.search(file_name):
            method = "name"
        else:
            method = "extension" if _extension_method(file_name) and len(hints) == 1 else "name"
        conflicts: list[dict[str, Any]] = []
        if len(hints) > 1 and not (set(hints) <= {"registry", "shellbags2es"}):
            conflicts.append({"parsers": hints, "reason": "multiple_name_hints_no_signature"})
        # Prefer registry over shellbags as primary when both; discovery adds both.
        primary = "registry" if "registry" in hints else hints[0]
        return RoutingDecision(
            chosen_parser=primary,
            method=method,
            confidence=0.7 if method == "name" else 0.6,
            detected_type=None,
            conflicts=conflicts,
            name_hint_parsers=hints,
        )

    return RoutingDecision(
        chosen_parser=None,
        method="none",
        confidence=0.0,
        detected_type=None,
    )


def parsers_for_discovery(decision: RoutingDecision) -> list[str]:
    """Parsers that discovery should enqueue for this file."""
    parsers: list[str] = []
    if decision.chosen_parser:
        parsers.append(decision.chosen_parser)
    for hint in decision.name_hint_parsers:
        if hint not in parsers:
            # For signature registry hits, include shellbags secondary
            if decision.detected_type == "registry_hive" and hint == "shellbags2es":
                parsers.append(hint)
            elif decision.method in ("name", "extension") and hint not in parsers:
                parsers.append(hint)
    return parsers
