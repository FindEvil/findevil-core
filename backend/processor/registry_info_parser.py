#!/usr/bin/env python3
"""
Windows Registry Information Parser

Extracts system information from Windows registry hives using the yarp library.
Used by SystemInfoExtractor for Windows triage packages.
"""

import logging
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from processor.hostname_history import (
    extract_evtx_6011_from_es,
    extract_evtx_observed_hostnames_from_es,
    merge_hostname_history_entries,
    normalize_utc_iso,
)

try:
    from yarp import Registry, RegistryFile
except ImportError:
    logger = logging.getLogger(__name__)
    logger.error("yarp library not available. Windows registry parsing will not work.")
    Registry = None
    RegistryFile = None

logger = logging.getLogger(__name__)


def sanitize_registry_text(value: Any) -> str:
    """Strip embedded null bytes and whitespace from registry string values."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = (
                value.decode("utf-16le")
                if b"\x00" in value[1::2]
                else value.decode("utf-8", errors="ignore")
            )
        except Exception:
            value = value.decode("utf-8", errors="ignore")
    elif not isinstance(value, str):
        value = str(value)
    return value.replace("\x00", "").strip()


_HEXDUMP_LINE_RE = re.compile(r"^[0-9a-fA-F]{8}\s+([0-9a-fA-F]{2}(?:[\s\-]+[0-9a-fA-F]{2})*)")
_BUILDLAB_ARCH_RE = re.compile(r"\b(amd64|x64|arm64|aarch64|x86|i386|ia64)(?:fre|chk)?\b", re.I)
_DN_DC_RE = re.compile(r"\bDC=([^,\s]+)", re.I)


def parse_hexdump_bytes(text: str) -> bytes:
    """Parse ``00000000  12 00 14 00 ...`` registry hexdump text into raw bytes."""
    if not text or not isinstance(text, str):
        return b""
    out = bytearray()
    for line in text.splitlines():
        match = _HEXDUMP_LINE_RE.match(line.strip())
        if not match:
            continue
        hex_part = match.group(1)
        for token in re.split(r"[\s\-]+", hex_part):
            if len(token) == 2:
                try:
                    out.append(int(token, 16))
                except ValueError:
                    return bytes(out)
    return bytes(out)


def _to_raw_bytes(raw: Any) -> bytes:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return b""
        hd = parse_hexdump_bytes(stripped)
        if hd:
            return hd
    return b""


def decode_lsa_unicode_string(raw: Any) -> str:
    """Decode ``SECURITY\\Policy\\PolPrDmN`` / ``PolDnDmN`` LSA_UNICODE_STRING values.

    Accepts raw bytes (from yarp) or hexdump strings (from Elasticsearch).
    """
    if raw is None:
        return ""
    data = _to_raw_bytes(raw)
    if not data:
        if isinstance(raw, str):
            return sanitize_registry_text(raw)
        return ""

    # Standard LSA_UNICODE_STRING header: uint16 Length, uint16 MaxLength, uint32 Buffer.
    if len(data) >= 8:
        length, max_length, _buf = struct.unpack_from("<HHI", data, 0)
        payload_len = len(data) - 8
        if 0 < length <= max_length and length % 2 == 0 and length <= payload_len:
            try:
                return sanitize_registry_text(
                    data[8 : 8 + length].decode("utf-16le", errors="ignore")
                )
            except Exception:
                pass
        if length == 0 and max_length == 0:
            return ""

    # Fallback: plain UTF-16LE when even length with embedded null bytes, else UTF-8.
    try:
        if len(data) >= 2 and len(data) % 2 == 0 and b"\x00" in data[1::2]:
            return sanitize_registry_text(data.decode("utf-16le", errors="ignore"))
        return sanitize_registry_text(data.decode("utf-8", errors="ignore"))
    except Exception:
        return ""


def normalize_os_architecture(raw: Any) -> str:
    """Normalize registry/BuildLabEx/EDR architecture strings to canonical labels."""
    text = sanitize_registry_text(raw)
    if not text:
        return ""
    lower = text.lower()
    if lower in {"amd64", "x86_64", "x64", "64 bit", "64-bit", "intel64", "em64t"}:
        return "x64"
    if lower in {"arm64", "aarch64", "armv8", "armv8a"}:
        return "ARM64"
    if lower in {"x86", "i386", "i486", "i586", "i686", "32 bit", "32-bit"}:
        return "x86"
    if lower in {"ia64", "itanium"}:
        return "IA64"

    # Parse tokens from BuildLabEx (e.g. "20348.6016.amd64fre.fe_release...") or PROCESSOR_IDENTIFIER.
    match = _BUILDLAB_ARCH_RE.search(text)
    if match:
        token = match.group(1).lower()
        if token in {"amd64", "x64"}:
            return "x64"
        if token in {"arm64", "aarch64"}:
            return "ARM64"
        if token in {"x86", "i386"}:
            return "x86"
        if token == "ia64":
            return "IA64"
    return ""


def domain_from_distinguished_name(dn: str) -> str:
    """Extract dotted DNS domain from an AD Distinguished Name (``DC=`` RDNs)."""
    text = sanitize_registry_text(dn)
    if not text:
        return ""
    parts = [p.strip() for p in _DN_DC_RE.findall(text) if p.strip()]
    return ".".join(parts)


def _find_subkey_ci(parent: Any, name: str) -> Any:
    if parent is None:
        return None
    target = name.lower()
    try:
        for subkey in parent.subkeys():
            if subkey.name().lower() == target:
                return subkey
    except Exception:
        return None
    return None


def _get_subkey_path(root: Any, parts: List[str]) -> Any:
    current = root
    for part in parts:
        current = _find_subkey_ci(current, part)
        if current is None:
            return None
    return current


def _get_values_ci(key: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if key is None:
        return out
    try:
        for value in key.values():
            out[value.name().lower()] = value.data()
    except Exception:
        return out
    return out


def _resolve_domain_info(
    *,
    tcpip_domain: str = "",
    tcpip_nv_domain: str = "",
    dhcp_domain: str = "",
    netlogon_domain: str = "",
    distinguished_name: str = "",
    dc_name: str = "",
    default_domain: str = "",
    cached_primary_domain: str = "",
    pol_pr_dmn: str = "",
    pol_dn_dmn: str = "",
    has_domain_sid: Optional[bool] = None,
    hostname: str = "",
) -> Dict[str, Any]:
    """Combine signals from SYSTEM, SOFTWARE, and SECURITY into authoritative domain_info."""
    tcpip_domain = sanitize_registry_text(tcpip_domain)
    tcpip_nv_domain = sanitize_registry_text(tcpip_nv_domain)
    dhcp_domain = sanitize_registry_text(dhcp_domain)
    netlogon_domain = sanitize_registry_text(netlogon_domain)
    distinguished_name = sanitize_registry_text(distinguished_name)
    dc_name = sanitize_registry_text(dc_name).lstrip("\\")
    default_domain = sanitize_registry_text(default_domain)
    cached_primary_domain = sanitize_registry_text(cached_primary_domain)
    pol_pr_dmn = sanitize_registry_text(pol_pr_dmn)
    pol_dn_dmn = sanitize_registry_text(pol_dn_dmn)
    host_upper = sanitize_registry_text(hostname).split(".", 1)[0].upper()

    def _non_host(val: str) -> str:
        if not val:
            return ""
        if host_upper and val.upper() == host_upper:
            return ""
        return val

    dn_domain = domain_from_distinguished_name(distinguished_name)
    dns_domain = tcpip_domain or tcpip_nv_domain or pol_dn_dmn or dn_domain
    netbios_domain = (
        netlogon_domain or _non_host(cached_primary_domain) or _non_host(default_domain)
    )

    # Strong AD join evidence: non-empty domain SID, DNS domain, AD DN with DC=, or DCName.
    has_ad_evidence = bool(has_domain_sid is True or dns_domain or dn_domain or dc_name)

    domain_info: Dict[str, Any] = {
        "domain": "",
        "workgroup": "",
        "dns_domain": dns_domain,
        "netbios_domain": "",
        "dhcp_domain": dhcp_domain,
        "is_domain_joined": False,
        "domain_controller": dc_name,
        "distinguished_name": distinguished_name,
    }

    if has_ad_evidence:
        domain_info["is_domain_joined"] = True
        domain_info["netbios_domain"] = pol_pr_dmn or netbios_domain
        domain_info["domain"] = dns_domain or domain_info["netbios_domain"]
    elif has_domain_sid is False or pol_pr_dmn:
        domain_info["is_domain_joined"] = False
        domain_info["workgroup"] = pol_pr_dmn or "WORKGROUP"
        domain_info["domain"] = ""
    else:
        domain_info["is_domain_joined"] = False
        domain_info["domain"] = ""

    return domain_info


class WindowsSystemInfoParser:
    """Parser for extracting system information from Windows registry hives."""

    def __init__(self, raw_folder: Path):
        """
        Initialize the parser with the raw folder path.

        Args:
            raw_folder: Path to the folder containing extracted registry files
        """
        self.raw_folder = raw_folder
        self.system_hive = None
        self.software_hive = None
        self.security_hive = None
        self._system_handles: list = []
        self._software_handles: list = []
        self._security_handles: list = []
        self._load_hives()

    def _load_hives(self):
        """Load the SYSTEM, SOFTWARE, and optional SECURITY registry hives."""
        if Registry is None:
            logger.error("yarp library not available")
            return

        try:
            from processor.parsers.registry.registry_recovery import open_hive_with_recovery_state

            system_path = self._find_hive("SYSTEM")
            if system_path:
                state = open_hive_with_recovery_state(Path(system_path))
                self.system_hive = state.hive
                self._system_handles = state.handles
                logger.info(f"Loaded SYSTEM hive from {system_path}")

            software_path = self._find_hive("SOFTWARE")
            if software_path:
                state = open_hive_with_recovery_state(Path(software_path))
                self.software_hive = state.hive
                self._software_handles = state.handles
                logger.info(f"Loaded SOFTWARE hive from {software_path}")

            security_path = self._find_hive("SECURITY")
            if security_path:
                state = open_hive_with_recovery_state(Path(security_path))
                self.security_hive = state.hive
                self._security_handles = state.handles
                logger.info(f"Loaded SECURITY hive from {security_path}")

        except Exception as e:
            logger.error(f"Error loading registry hives: {e}")

    def __del__(self):
        """Clean up file handles when the object is destroyed."""
        from processor.parsers.registry.registry_recovery import close_hive_handles

        close_hive_handles(self._system_handles)
        close_hive_handles(self._software_handles)
        close_hive_handles(self._security_handles)

    def _find_hive(self, hive_name: str) -> Optional[Path]:
        """
        Find a registry hive file by name using multiple detection strategies.

        Args:
            hive_name: Name of the hive file to find

        Returns:
            Path to the hive file if found, None otherwise
        """
        logger.info(f"Searching for {hive_name} hive in {self.raw_folder}")

        # Strategy 1: Common triage tool locations
        common_paths = [
            # KAPE structure
            self.raw_folder / "Registry" / hive_name,
            self.raw_folder / "Registry" / hive_name.lower(),
            # Velociraptor structure
            self.raw_folder / "Registry" / hive_name,
            # FTK Imager / Direct Windows structure
            self.raw_folder / "Windows" / "System32" / "config" / hive_name,
            self.raw_folder / "Windows" / "System32" / "config" / "RegBack" / hive_name,
            # Root level (some tools)
            self.raw_folder / hive_name,
            self.raw_folder / hive_name.lower(),
            # Custom collection scripts
            self.raw_folder / "C_System_Registry" / hive_name,
            self.raw_folder / "System_Registry" / hive_name,
            self.raw_folder / "Registry_Files" / hive_name,
            # Alternative naming conventions
            self.raw_folder / "Registry" / f"{hive_name}.reg",
            self.raw_folder / "Registry" / f"{hive_name.lower()}.reg",
        ]

        for path in common_paths:
            if path.exists():
                logger.info(f"Found {hive_name} hive at: {path}")
                return path

        # Strategy 2: Smart recursive search with filtering
        logger.info(f"Common paths failed, searching recursively for {hive_name}")

        # Look for files that match the hive name (case-insensitive)
        candidates = []
        for file_path in self.raw_folder.rglob("*"):
            if file_path.is_file():
                filename = file_path.name.upper()
                hive_upper = hive_name.upper()

                # Exact match
                if filename == hive_upper:
                    candidates.append(file_path)
                # Match with common extensions
                elif filename in [f"{hive_upper}.REG", f"{hive_upper}.HIV"]:
                    candidates.append(file_path)

        if candidates:
            # Prefer files in Registry-related folders
            registry_candidates = [c for c in candidates if "registry" in str(c).lower()]
            if registry_candidates:
                selected = registry_candidates[0]
                logger.info(f"Found {hive_name} hive in Registry folder: {selected}")
                return selected

            # Fall back to first candidate
            selected = candidates[0]
            logger.info(f"Found {hive_name} hive at: {selected}")
            return selected

        # Strategy 3: Look for registry-like files by content signature
        logger.info("No exact matches found, checking for registry file signatures")
        for file_path in self.raw_folder.rglob("*"):
            if file_path.is_file() and self._is_registry_file(file_path, hive_name):
                logger.info(f"Found {hive_name} hive by signature: {file_path}")
                return file_path

        logger.warning(f"Could not find {hive_name} hive in any location")
        return None

    def _is_registry_file(self, file_path: Path, expected_hive: str) -> bool:
        """
        Check if a file is a registry hive by reading its signature.

        Args:
            file_path: Path to the file to check
            expected_hive: Expected hive name (SYSTEM, SOFTWARE, etc.)

        Returns:
            True if the file appears to be the expected registry hive
        """
        try:
            # Registry files start with specific signatures
            with open(file_path, "rb") as f:
                header = f.read(4)

            # Registry file signature
            if header == b"regf":
                # Read more to check hive type
                f.seek(0x70)  # Offset where hive name is stored
                hive_name_bytes = f.read(8)
                hive_name_str = hive_name_bytes.decode("utf-16le", errors="ignore").strip("\x00")

                if hive_name_str.upper() == expected_hive.upper():
                    return True

        except Exception as e:
            logger.debug(f"Error checking registry signature for {file_path}: {e}")

        return False

    def extract_all_info(self) -> Dict[str, Any]:
        """
        Extract all available system information.

        Returns:
            Dictionary containing all extracted system information
        """
        info = {
            "hostname": "",
            "os_version": "",
            "os_display_name": "",
            "ip_addresses": [],
            "domain": "",
            "metadata": {
                "extraction_method": "windows_registry",
                "hives_available": {
                    "system": self.system_hive is not None,
                    "software": self.software_hive is not None,
                    "security": self.security_hive is not None,
                },
            },
        }

        try:
            # Extract computer name
            info["hostname"] = self.parse_computer_name()

            # Extract OS install date anchor (SOFTWARE\...\CurrentVersion)
            os_install_date = self.parse_os_install_date()
            if os_install_date:
                info["metadata"]["os_install_date"] = os_install_date

            # Extract hostname history (always includes current hostname when known)
            info["hostname_history"] = self.parse_hostname_history(
                current_hostname=info["hostname"],
                os_install_date=os_install_date,
            )

            # Extract OS version information
            os_info = self.parse_os_version()
            info.update(os_info)

            # Extract OS/CPU architecture
            arch_info = self.parse_architecture()
            if arch_info.get("os_arch"):
                info["metadata"]["os_arch"] = arch_info["os_arch"]
                info["metadata"]["processor_architecture"] = arch_info.get("raw", "")

            # Extract network interfaces and IP addresses
            network_info = self.parse_network_interfaces()
            info["ip_addresses"] = network_info["ip_addresses"]
            info["network_interfaces"] = network_info["interfaces"]

            # Extract domain information (authoritative across SYSTEM, SOFTWARE, SECURITY)
            domain_info = self.parse_domain(hostname=info["hostname"])
            info["domain"] = domain_info.get("domain", "")
            info["domain_info"] = domain_info

            # Extract VPN/RAS configuration
            info["vpn_config"] = self.parse_ras_vpn_config()

            # Extract NetworkList profiles (includes VPN, wired, wireless)
            info["network_profiles"] = self.parse_network_list_profiles()

        except Exception as e:
            logger.error(f"Error extracting system information: {e}")

        return info

    def parse_computer_name(self) -> str:
        """
        Get current computer name from SYSTEM hive.

        Returns:
            Current computer name if found, empty string otherwise
        """
        if not self.system_hive:
            return ""

        try:
            # Try different control sets
            control_sets = ["ControlSet001", "ControlSet002", "CurrentControlSet"]

            for control_set in control_sets:
                try:
                    logger.debug(f"Trying control set: {control_set}")
                    # Navigate to the computer name key
                    root = self.system_hive.root_key()
                    if not root:
                        logger.debug(f"No root key for {control_set}")
                        continue

                    # Try to find the control set key
                    control_set_key = None
                    for subkey in root.subkeys():
                        if subkey.name() == control_set:
                            control_set_key = subkey
                            break

                    if not control_set_key:
                        logger.debug(f"Control set {control_set} not found")
                        continue

                    logger.debug(f"Found control set {control_set}")

                    # Navigate to ComputerName key
                    computer_name_key = None
                    for subkey in control_set_key.subkeys():
                        if subkey.name() == "Control":
                            logger.debug(
                                f"Found Control key with {len(list(subkey.subkeys()))} subkeys"
                            )
                            for control_subkey in subkey.subkeys():
                                if control_subkey.name() == "ComputerName":
                                    computer_name_key = control_subkey
                                    break
                            break

                    if not computer_name_key:
                        logger.debug(f"ComputerName key not found in {control_set}")
                        continue

                    logger.debug(
                        f"Found ComputerName key with {len(list(computer_name_key.values()))} values and {len(list(computer_name_key.subkeys()))} subkeys"
                    )

                    # Check if ComputerName value is directly in the key
                    for value in computer_name_key.values():
                        if value.name() == "ComputerName":
                            logger.debug(f"Found ComputerName value directly: {value.data()}")
                            return sanitize_registry_text(value.data())

                    # Check if ComputerName value is in a subkey
                    for subkey in computer_name_key.subkeys():
                        if subkey.name() == "ComputerName":
                            logger.debug(
                                f"Found ComputerName subkey with {len(list(subkey.values()))} values"
                            )
                            for value in subkey.values():
                                if value.name() == "ComputerName":
                                    logger.debug(
                                        f"Found ComputerName value in subkey: {value.data()}"
                                    )
                                    return sanitize_registry_text(value.data())

                except Exception as e:
                    logger.debug(f"Exception in {control_set}: {e}")
                    continue

            logger.warning("Could not find computer name in registry")
            return ""

        except Exception as e:
            logger.error(f"Error parsing computer name: {e}")
            return ""

    def parse_os_install_date(self) -> str:
        """Extract OS install timestamp from SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion."""
        if not self.software_hive:
            return ""
        try:
            root = self.software_hive.root_key()
            cv_key = _get_subkey_path(root, ["Microsoft", "Windows NT", "CurrentVersion"])
            vals = _get_values_ci(cv_key)
            for key_name in ("installtime", "installdate"):
                raw = vals.get(key_name)
                if raw is None:
                    continue
                iso = normalize_utc_iso(raw)
                if iso != "Unknown":
                    return iso
        except Exception as exc:
            logger.debug("Could not parse OS install date from SOFTWARE hive: %s", exc)
        return ""

    def parse_hostname_history(
        self,
        current_hostname: str = "",
        os_install_date: str = "",
    ) -> List[Dict[str, Any]]:
        """Extract hostname history with honest timestamps from Windows registry hives.

        Always emits an entry for the current hostname when available:
        1. ``ComputerName`` key ``LastWriteTime`` (never ``ActiveComputerName``, which
           Windows rewrites on every boot).
        2. Fallback to ``os_install_date`` (``InstallTime`` / ``InstallDate``) if key
           timestamp is unavailable.
        3. Also detects pending renames (``ActiveComputerName``, ``Tcpip\\Parameters``)
           and alternate control sets with their key ``LastWriteTime``.
        """
        history: List[Dict[str, Any]] = []
        clean_current_hint = sanitize_registry_text(current_hostname)
        install_iso = normalize_utc_iso(os_install_date) if os_install_date else "Unknown"

        try:
            configured_name = ""
            configured_ts = "Unknown"
            control_set_entries: Dict[str, tuple[str, str]] = {}

            if self.system_hive:
                for control_set in ("ControlSet001", "ControlSet002", "ControlSet003"):
                    name, ts = self._get_computer_name_entry_from_path(
                        f"{control_set}\\Control\\ComputerName\\ComputerName"
                    )
                    if name:
                        control_set_entries[control_set] = (name, ts)
                        if not configured_name:
                            configured_name, configured_ts = name, ts

                if not configured_name:
                    name, ts = self._get_computer_name_entry_from_path(
                        "CurrentControlSet\\Control\\ComputerName\\ComputerName"
                    )
                    if name:
                        configured_name, configured_ts = name, ts

            primary_name = configured_name or clean_current_hint
            if primary_name:
                if configured_ts != "Unknown":
                    history.append(
                        {
                            "hostname": primary_name,
                            "date": configured_ts,
                            "source": "registry_computer_name",
                            "event_type": "set",
                        }
                    )
                elif install_iso != "Unknown":
                    history.append(
                        {
                            "hostname": primary_name,
                            "date": install_iso,
                            "source": "registry_install_date",
                            "event_type": "installed",
                        }
                    )
                else:
                    history.append(
                        {
                            "hostname": primary_name,
                            "date": "Unknown",
                            "source": "registry_computer_name",
                            "event_type": "set",
                        }
                    )

            if self.system_hive:
                # ActiveComputerName differs from ComputerName when a rename awaits reboot.
                # Intentionally ignore ActiveComputerName's LastWriteTime (noisy per boot).
                active_name, _ = self._get_computer_name_entry_from_path(
                    "ControlSet001\\Control\\ComputerName\\ActiveComputerName"
                )
                if active_name and primary_name and active_name.lower() != primary_name.lower():
                    history.append(
                        {
                            "hostname": active_name,
                            "date": "Unknown",
                            "source": "registry_active_vs_current",
                            "event_type": "pending_rename",
                        }
                    )

                # Alternate control sets with different names and their real key LastWriteTime.
                for control_set, (cs_name, cs_ts) in control_set_entries.items():
                    if primary_name and cs_name.lower() != primary_name.lower():
                        history.append(
                            {
                                "hostname": cs_name,
                                "date": cs_ts,
                                "source": f"registry_{control_set.lower()}",
                                "event_type": "alternate_control_set",
                            }
                        )

                # Tcpip\Parameters Hostname / NV Hostname diff (name-only; key timestamp is noisy).
                root = self.system_hive.root_key()
                for control_set in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
                    tcpip_key = _get_subkey_path(
                        root, [control_set, "Services", "Tcpip", "Parameters"]
                    )
                    if not tcpip_key:
                        continue
                    vals = _get_values_ci(tcpip_key)
                    for key_name in ("nv hostname", "hostname"):
                        candidate = sanitize_registry_text(vals.get(key_name))
                        if candidate and primary_name and candidate.lower() != primary_name.lower():
                            history.append(
                                {
                                    "hostname": candidate,
                                    "date": "Unknown",
                                    "source": "registry_tcpip_hostname",
                                    "event_type": "pending_rename",
                                }
                            )
                    break

            merged = merge_hostname_history_entries([], history)
            logger.info("Found %d hostname history entries", len(merged))
            return merged

        except Exception as e:
            logger.error("Error parsing hostname history: %s", e)
            return []

    def _get_computer_name_entry_from_path(self, key_path: str) -> tuple[Optional[str], str]:
        """Read ``(computer_name, last_write_iso)`` from a SYSTEM registry key path."""
        if not self.system_hive:
            return None, "Unknown"
        key = None
        try:
            if hasattr(self.system_hive, "open"):
                key = self.system_hive.open(key_path)
        except Exception:
            key = None
        if key is None:
            try:
                root = self.system_hive.root_key()
                parts = [p for p in key_path.replace("/", "\\").split("\\") if p]
                key = _get_subkey_path(root, parts)
            except Exception:
                key = None
        if key is None:
            return None, "Unknown"

        name: Optional[str] = None
        try:
            vals = _get_values_ci(key)
            cleaned = sanitize_registry_text(vals.get("computername"))
            if cleaned:
                name = cleaned
        except Exception:
            pass
        if name is None:
            try:
                val = key.value("ComputerName")
                if val:
                    cleaned = sanitize_registry_text(val.data())
                    if cleaned:
                        name = cleaned
            except Exception:
                pass

        ts = "Unknown"
        ts_fn = getattr(key, "last_written_timestamp", None)
        if not callable(ts_fn):
            ts_fn = getattr(key, "timestamp", None)
        if callable(ts_fn):
            try:
                ts = normalize_utc_iso(ts_fn())
            except Exception:
                ts = "Unknown"
        return name, ts

    def _get_computer_name_from_path(self, key_path: str) -> Optional[str]:
        """Helper method to get computer name from a specific registry path."""
        name, _ = self._get_computer_name_entry_from_path(key_path)
        return name

    def parse_network_interfaces(self) -> Dict[str, Any]:
        """
        Get network interface information from SYSTEM hive.

        Returns:
            Dictionary with 'ip_addresses' list and 'interfaces' list
        """
        if not self.system_hive:
            return {"ip_addresses": [], "interfaces": []}

        ip_addresses = []
        network_interfaces = []

        try:
            # Try different control sets
            control_sets = ["ControlSet001", "ControlSet002", "CurrentControlSet"]

            for control_set in control_sets:
                try:
                    logger.debug(f"Trying control set {control_set} for IP addresses")

                    # Navigate to the network interfaces
                    root = self.system_hive.root_key()
                    if not root:
                        continue

                    # Find the control set key
                    control_set_key = None
                    for subkey in root.subkeys():
                        if subkey.name() == control_set:
                            control_set_key = subkey
                            break

                    if not control_set_key:
                        logger.debug(f"Control set {control_set} not found")
                        continue

                    # Navigate to Services\Tcpip\Parameters\Interfaces
                    services_key = None
                    for subkey in control_set_key.subkeys():
                        if subkey.name() == "Services":
                            services_key = subkey
                            break

                    if not services_key:
                        continue

                    # Find Tcpip service
                    tcpip_key = None
                    for subkey in services_key.subkeys():
                        if subkey.name() == "Tcpip":
                            tcpip_key = subkey
                            break

                    if not tcpip_key:
                        continue

                    # Find Parameters key
                    parameters_key = None
                    for subkey in tcpip_key.subkeys():
                        if subkey.name() == "Parameters":
                            parameters_key = subkey
                            break

                    if not parameters_key:
                        continue

                    # Find Interfaces key
                    interfaces_key = None
                    for subkey in parameters_key.subkeys():
                        if subkey.name() == "Interfaces":
                            interfaces_key = subkey
                            break

                    if not interfaces_key:
                        continue

                    logger.debug(
                        f"Found Interfaces key with {len(list(interfaces_key.subkeys()))} network interfaces"
                    )

                    # Iterate through each network interface GUID
                    for interface_guid in interfaces_key.subkeys():
                        interface_name = interface_guid.name()
                        logger.debug(f"Processing interface: {interface_name}")

                        # Initialize interface data
                        interface_data = {
                            "guid": interface_name,
                            "description": "",
                            "mac_address": "",
                            "ip_addresses": [],
                            "dhcp_ip_addresses": [],
                            "subnet_masks": [],
                            "default_gateways": [],
                            "dns_servers": [],
                            "dhcp_enabled": False,
                            "dhcp_server": "",
                            "domain": "",
                        }

                        # Get all values for this interface
                        for value in interface_guid.values():
                            value_name = value.name()
                            value_data = value.data()

                            if value_name == "IPAddress" and value_data:
                                if isinstance(value_data, list):
                                    for ip in value_data:
                                        if ip:
                                            clean_ip = ip.strip("\x00").strip()
                                            if clean_ip and self._is_valid_ip(clean_ip):
                                                interface_data["ip_addresses"].append(clean_ip)
                                                if clean_ip not in ip_addresses:
                                                    ip_addresses.append(clean_ip)
                                                logger.debug(f"Found static IP: {clean_ip}")
                                else:
                                    clean_ip = value_data.strip("\x00").strip()
                                    if clean_ip and self._is_valid_ip(clean_ip):
                                        interface_data["ip_addresses"].append(clean_ip)
                                        if clean_ip not in ip_addresses:
                                            ip_addresses.append(clean_ip)
                                        logger.debug(f"Found static IP: {clean_ip}")

                            elif value_name == "DhcpIPAddress" and value_data:
                                if isinstance(value_data, list):
                                    for ip in value_data:
                                        if ip:
                                            clean_ip = ip.strip("\x00").strip()
                                            if clean_ip and self._is_valid_ip(clean_ip):
                                                interface_data["dhcp_ip_addresses"].append(clean_ip)
                                                if clean_ip not in ip_addresses:
                                                    ip_addresses.append(clean_ip)
                                                logger.debug(f"Found DHCP IP: {clean_ip}")
                                else:
                                    clean_ip = value_data.strip("\x00").strip()
                                    if clean_ip and self._is_valid_ip(clean_ip):
                                        interface_data["dhcp_ip_addresses"].append(clean_ip)
                                        if clean_ip not in ip_addresses:
                                            ip_addresses.append(clean_ip)
                                        logger.debug(f"Found DHCP IP: {clean_ip}")

                            elif value_name == "SubnetMask" and value_data:
                                if isinstance(value_data, list):
                                    for mask in value_data:
                                        if mask:
                                            clean_mask = mask.strip("\x00").strip()
                                            if clean_mask:
                                                interface_data["subnet_masks"].append(clean_mask)
                                else:
                                    clean_mask = value_data.strip("\x00").strip()
                                    if clean_mask:
                                        interface_data["subnet_masks"].append(clean_mask)

                            elif value_name == "DefaultGateway" and value_data:
                                if isinstance(value_data, list):
                                    for gateway in value_data:
                                        if gateway:
                                            clean_gateway = gateway.strip("\x00").strip()
                                            if clean_gateway:
                                                interface_data["default_gateways"].append(
                                                    clean_gateway
                                                )
                                else:
                                    clean_gateway = value_data.strip("\x00").strip()
                                    if clean_gateway:
                                        interface_data["default_gateways"].append(clean_gateway)

                            elif value_name == "NameServer" and value_data:
                                clean_dns = value_data.strip("\x00").strip()
                                if clean_dns:
                                    interface_data["dns_servers"] = [
                                        dns.strip() for dns in clean_dns.split(",") if dns.strip()
                                    ]

                            elif value_name == "EnableDHCP" and value_data:
                                interface_data["dhcp_enabled"] = bool(value_data)

                            elif value_name == "DhcpServer" and value_data:
                                interface_data["dhcp_server"] = value_data.strip("\x00").strip()

                            elif value_name == "Domain" and value_data:
                                interface_data["domain"] = value_data.strip("\x00").strip()

                        # Try to get adapter description from the network adapter class
                        adapter_description = self._get_adapter_description(
                            interface_name, control_set_key
                        )
                        if adapter_description:
                            interface_data["description"] = adapter_description

                        # Only add interface if it has meaningful data
                        if (
                            interface_data["ip_addresses"]
                            or interface_data["dhcp_ip_addresses"]
                            or interface_data["description"]
                            or interface_data["mac_address"]
                        ):
                            network_interfaces.append(interface_data)
                            logger.debug(
                                f"Added interface: {interface_name} with {len(interface_data['ip_addresses'])} IPs"
                            )

                    # If we found IPs in this control set, we can stop
                    if ip_addresses:
                        break

                except Exception as e:
                    logger.debug(f"Exception in control set {control_set}: {e}")
                    continue

            logger.info(
                f"Extracted {len(ip_addresses)} IP addresses and {len(network_interfaces)} network interfaces"
            )

        except Exception as e:
            logger.error(f"Error extracting network interfaces: {e}")

        return {"ip_addresses": ip_addresses, "interfaces": network_interfaces}

    def _get_adapter_description(self, interface_guid: str, control_set_key) -> str:
        """
        Get network adapter description from the network adapter class registry.

        Args:
            interface_guid: The GUID of the network interface
            control_set_key: The control set key to search in

        Returns:
            Adapter description string or empty string if not found
        """
        try:
            # Navigate to Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}
            # This is the network adapter class GUID
            control_key = None
            for subkey in control_set_key.subkeys():
                if subkey.name() == "Control":
                    control_key = subkey
                    break

            if not control_key:
                return ""

            class_key = None
            for subkey in control_key.subkeys():
                if subkey.name() == "Class":
                    class_key = subkey
                    break

            if not class_key:
                return ""

            # Find the network adapter class GUID
            network_class_key = None
            for subkey in class_key.subkeys():
                if subkey.name() == "{4d36e972-e325-11ce-bfc1-08002be10318}":
                    network_class_key = subkey
                    break

            if not network_class_key:
                return ""

            # Search through all adapter instances to find the one with matching NetCfgInstanceId
            for adapter_instance in network_class_key.subkeys():
                for value in adapter_instance.values():
                    if value.name() == "NetCfgInstanceId" and value.data() == interface_guid:
                        # Found the matching adapter, get its description
                        for desc_value in adapter_instance.values():
                            if desc_value.name() == "DriverDesc":
                                return desc_value.data().strip("\x00").strip()
                        break

        except Exception as e:
            logger.debug(f"Error getting adapter description for {interface_guid}: {e}")

        return ""

    def parse_os_version(self) -> Dict[str, str]:
        """
        Get OS version details from SOFTWARE hive.

        Returns:
            Dictionary containing OS version information
        """
        if not self.software_hive:
            return {"os_version": "", "os_display_name": ""}

        os_info = {"os_version": "", "os_display_name": ""}

        try:
            # Navigate to Microsoft\Windows NT\CurrentVersion
            root = self.software_hive.root_key()
            if not root:
                return os_info

            # Find Microsoft key
            microsoft_key = None
            for subkey in root.subkeys():
                if subkey.name() == "Microsoft":
                    microsoft_key = subkey
                    break

            if not microsoft_key:
                return os_info

            # Find Windows NT key
            windows_nt_key = None
            for subkey in microsoft_key.subkeys():
                if subkey.name() == "Windows NT":
                    windows_nt_key = subkey
                    break

            if not windows_nt_key:
                return os_info

            # Find CurrentVersion key
            current_version_key = None
            for subkey in windows_nt_key.subkeys():
                if subkey.name() == "CurrentVersion":
                    current_version_key = subkey
                    break

            if not current_version_key:
                return os_info

            # Extract values
            for value in current_version_key.values():
                if value.name() == "ProductName":
                    os_info["os_display_name"] = sanitize_registry_text(value.data())
                elif value.name() == "CurrentVersion":
                    current_version = sanitize_registry_text(value.data())
                elif value.name() == "CurrentBuild":
                    current_build = sanitize_registry_text(value.data())
                elif value.name() == "UBR":
                    ubr = sanitize_registry_text(value.data())

            # Build version string
            if "current_version" in locals() and "current_build" in locals():
                version_parts = [str(current_version), str(current_build)]
                if "ubr" in locals():
                    version_parts.append(str(ubr))
                os_info["os_version"] = ".".join(version_parts)

        except Exception as e:
            logger.error(f"Error parsing OS version: {e}")

        return os_info

    def parse_architecture(self) -> Dict[str, str]:
        """Extract OS/CPU architecture from SYSTEM and SOFTWARE registry hives."""
        candidates: List[str] = []

        if self.system_hive:
            try:
                root = self.system_hive.root_key()
                for control_set in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
                    env_key = _get_subkey_path(
                        root, [control_set, "Control", "Session Manager", "Environment"]
                    )
                    vals = _get_values_ci(env_key)
                    proc_arch = sanitize_registry_text(vals.get("processor_architecture"))
                    if proc_arch:
                        candidates.append(proc_arch)
                        norm = normalize_os_architecture(proc_arch)
                        if norm:
                            return {"os_arch": norm, "raw": proc_arch}
                    proc_id = sanitize_registry_text(vals.get("processor_identifier"))
                    if proc_id:
                        candidates.append(proc_id)
                        norm = normalize_os_architecture(proc_id)
                        if norm:
                            return {"os_arch": norm, "raw": proc_id}
            except Exception as e:
                logger.debug(f"Could not parse architecture from SYSTEM hive: {e}")

        if self.software_hive:
            try:
                root = self.software_hive.root_key()
                cv_key = _get_subkey_path(root, ["Microsoft", "Windows NT", "CurrentVersion"])
                vals = _get_values_ci(cv_key)
                build_lab = sanitize_registry_text(vals.get("buildlabex") or vals.get("buildlab"))
                if build_lab:
                    norm = normalize_os_architecture(build_lab)
                    if norm:
                        return {"os_arch": norm, "raw": build_lab}
            except Exception as e:
                logger.debug(f"Could not parse architecture from SOFTWARE hive: {e}")

        if self.system_hive:
            try:
                root = self.system_hive.root_key()
                sw_ms = _get_subkey_path(root, ["Software", "Microsoft"])
                vals = _get_values_ci(sw_ms)
                build_lab = sanitize_registry_text(vals.get("buildlabex"))
                if build_lab:
                    norm = normalize_os_architecture(build_lab)
                    if norm:
                        return {"os_arch": norm, "raw": build_lab}
            except Exception as e:
                logger.debug(f"Could not parse BuildLabEx from SYSTEM hive: {e}")

        return {"os_arch": "", "raw": candidates[0] if candidates else ""}

    def parse_domain(self, hostname: str = "") -> Dict[str, Any]:
        """Extract authoritative domain/workgroup status across SYSTEM, SOFTWARE, and SECURITY."""
        if not self.system_hive and not self.software_hive and not self.security_hive:
            return {}

        tcpip_domain = ""
        tcpip_nv_domain = ""
        dhcp_domain = ""
        netlogon_domain = ""
        distinguished_name = ""
        dc_name = ""
        default_domain = ""
        cached_primary_domain = ""
        pol_pr_dmn = ""
        pol_dn_dmn = ""
        has_domain_sid: Optional[bool] = None

        try:
            # 1. SYSTEM hive: Tcpip\Parameters & Netlogon\Parameters.
            if self.system_hive:
                root = self.system_hive.root_key()
                for control_set in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
                    tcp_key = _get_subkey_path(
                        root, [control_set, "Services", "Tcpip", "Parameters"]
                    )
                    tcp_vals = _get_values_ci(tcp_key)
                    if tcp_vals:
                        tcpip_domain = tcpip_domain or sanitize_registry_text(
                            tcp_vals.get("domain")
                        )
                        tcpip_nv_domain = tcpip_nv_domain or sanitize_registry_text(
                            tcp_vals.get("nv domain")
                        )
                        dhcp_domain = dhcp_domain or sanitize_registry_text(
                            tcp_vals.get("dhcpdomain")
                        )

                    nl_key = _get_subkey_path(
                        root, [control_set, "Services", "Netlogon", "Parameters"]
                    )
                    nl_vals = _get_values_ci(nl_key)
                    if nl_vals:
                        netlogon_domain = netlogon_domain or sanitize_registry_text(
                            nl_vals.get("domainname")
                        )

                    if tcpip_domain or tcpip_nv_domain or netlogon_domain:
                        break

            # 2. SOFTWARE hive: Group Policy State/History & Winlogon.
            if self.software_hive:
                root = self.software_hive.root_key()
                ad_info = self._parse_active_directory_info()
                distinguished_name = sanitize_registry_text(ad_info.get("distinguished_name"))

                gp_hist = _get_subkey_path(
                    root, ["Microsoft", "Windows", "CurrentVersion", "Group Policy", "History"]
                )
                gp_hist_vals = _get_values_ci(gp_hist)
                dc_name = sanitize_registry_text(gp_hist_vals.get("dcname"))

                winlogon = _get_subkey_path(
                    root, ["Microsoft", "Windows NT", "CurrentVersion", "Winlogon"]
                )
                wl_vals = _get_values_ci(winlogon)
                default_domain = sanitize_registry_text(wl_vals.get("defaultdomainname"))
                cached_primary_domain = sanitize_registry_text(wl_vals.get("cacheprimarydomain"))

            # 3. SECURITY hive: authoritative LSA primary domain/workgroup and domain SID.
            if self.security_hive:
                root = self.security_hive.root_key()
                pr_dmn_key = _get_subkey_path(root, ["Policy", "PolPrDmN"])
                pr_dmn_vals = _get_values_ci(pr_dmn_key)
                if "" in pr_dmn_vals:
                    pol_pr_dmn = decode_lsa_unicode_string(pr_dmn_vals[""])

                dn_dmn_key = _get_subkey_path(root, ["Policy", "PolDnDmN"])
                dn_dmn_vals = _get_values_ci(dn_dmn_key)
                if "" in dn_dmn_vals:
                    pol_dn_dmn = decode_lsa_unicode_string(dn_dmn_vals[""])

                sid_key = _get_subkey_path(root, ["Policy", "PolPrDmS"])
                sid_vals = _get_values_ci(sid_key)
                if "" in sid_vals:
                    sid_raw = sid_vals[""]
                    sid_bytes = _to_raw_bytes(sid_raw)
                    # A valid domain SID is at least 12 bytes (rev + count + auth + subauth).
                    has_domain_sid = len(sid_bytes) >= 12

            domain_info = _resolve_domain_info(
                tcpip_domain=tcpip_domain,
                tcpip_nv_domain=tcpip_nv_domain,
                dhcp_domain=dhcp_domain,
                netlogon_domain=netlogon_domain,
                distinguished_name=distinguished_name,
                dc_name=dc_name,
                default_domain=default_domain,
                cached_primary_domain=cached_primary_domain,
                pol_pr_dmn=pol_pr_dmn,
                pol_dn_dmn=pol_dn_dmn,
                has_domain_sid=has_domain_sid,
                hostname=hostname,
            )
            logger.info(f"Extracted domain info: {domain_info}")
            return domain_info
        except Exception as e:
            logger.error(f"Error parsing domain information: {e}")
            return {}

    def _parse_active_directory_info(self) -> Dict[str, str]:
        """
        Parse Active Directory information from SOFTWARE hive.

        Returns:
            Dictionary containing Active Directory information
        """
        ad_info = {}

        try:
            if not self.software_hive:
                return ad_info

            # Navigate to Group Policy state
            root = self.software_hive.root_key()
            if not root:
                return ad_info

            # Find Microsoft key
            microsoft_key = None
            for subkey in root.subkeys():
                if subkey.name() == "Microsoft":
                    microsoft_key = subkey
                    break

            if not microsoft_key:
                return ad_info

            # Find Windows key
            windows_key = None
            for subkey in microsoft_key.subkeys():
                if subkey.name() == "Windows":
                    windows_key = subkey
                    break

            if not windows_key:
                return ad_info

            # Find CurrentVersion key
            current_version_key = None
            for subkey in windows_key.subkeys():
                if subkey.name() == "CurrentVersion":
                    current_version_key = subkey
                    break

            if not current_version_key:
                return ad_info

            # Find Group Policy key
            group_policy_key = None
            for subkey in current_version_key.subkeys():
                if subkey.name() == "Group Policy":
                    group_policy_key = subkey
                    break

            if not group_policy_key:
                return ad_info

            # Find State key
            state_key = None
            for subkey in group_policy_key.subkeys():
                if subkey.name() == "State":
                    state_key = subkey
                    break

            if not state_key:
                return ad_info

            # Find Machine key
            machine_key = None
            for subkey in state_key.subkeys():
                if subkey.name() == "Machine":
                    machine_key = subkey
                    break

            if not machine_key:
                return ad_info

            # Look for Distinguished-Name value
            for value in machine_key.values():
                if value.name() == "Distinguished-Name" and value.data():
                    ad_info["distinguished_name"] = value.data().strip("\x00").strip()
                    logger.debug(f"Found AD distinguished name: {ad_info['distinguished_name']}")
                    break

        except Exception as e:
            logger.debug(f"Error parsing Active Directory info: {e}")

        return ad_info

    def parse_ras_vpn_config(self) -> Dict[str, Any]:
        """
        Extract RAS/VPN configuration from RasMan Parameters (SYSTEM hive).

        Returns:
            Dictionary with logging, medias, and raw_values
        """
        if not self.system_hive:
            return {"logging": False, "medias": [], "raw_values": {}}

        result = {"logging": False, "medias": [], "raw_values": {}}

        try:
            control_sets = ["ControlSet001", "ControlSet002", "CurrentControlSet"]
            root = self.system_hive.root_key()
            if not root:
                return result

            for control_set in control_sets:
                try:
                    control_set_key = None
                    for subkey in root.subkeys():
                        if subkey.name() == control_set:
                            control_set_key = subkey
                            break
                    if not control_set_key:
                        continue

                    services_key = None
                    for subkey in control_set_key.subkeys():
                        if subkey.name() == "Services":
                            services_key = subkey
                            break
                    if not services_key:
                        continue

                    rasman_key = None
                    for subkey in services_key.subkeys():
                        if subkey.name() == "RasMan":
                            rasman_key = subkey
                            break
                    if not rasman_key:
                        continue

                    parameters_key = None
                    for subkey in rasman_key.subkeys():
                        if subkey.name() == "Parameters":
                            parameters_key = subkey
                            break
                    if not parameters_key:
                        continue

                    for value in parameters_key.values():
                        name = value.name()
                        data = value.data()
                        if name == "Logging" and data is not None:
                            result["logging"] = bool(data)
                        elif name == "Medias" and data is not None:
                            if isinstance(data, list):
                                result["medias"] = [m.strip("\x00").strip() for m in data if m]
                            elif isinstance(data, str):
                                result["medias"] = (
                                    [data.strip("\x00").strip()] if data.strip() else []
                                )
                            else:
                                result["medias"] = []
                        else:
                            if data is not None:
                                if isinstance(data, (int, bool)):
                                    result["raw_values"][name] = data
                                else:
                                    result["raw_values"][name] = str(data).strip("\x00").strip()

                    if result["medias"] or result["raw_values"]:
                        break
                except Exception as e:
                    logger.debug(f"Exception parsing RasMan in {control_set}: {e}")
                    continue

            logger.info(
                f"Extracted RasMan config: logging={result['logging']}, medias={result['medias']}"
            )
        except Exception as e:
            logger.error(f"Error parsing RasMan config: {e}")

        return result

    def parse_network_list_profiles(self) -> List[Dict[str, Any]]:
        """
        Extract network profiles from NetworkList (SOFTWARE hive).
        Includes VPN, wired, and wireless profiles.

        Returns:
            List of profile dicts with profile_guid, profile_name, category,
            date_created, date_last_connected, inferred_type
        """
        if not self.software_hive:
            return []

        profiles = []
        vpn_patterns = (
            "vpn",
            "l2tp",
            "pptp",
            "ikev2",
            "sstp",
            "wireguard",
            "openvpn",
            "forticlient",
            "fortinet",
            "anyconnect",
            "globalprotect",
            "zscaler",
            "sonicwall",
            "corporate",
            "remote",
        )

        try:
            root = self.software_hive.root_key()
            if not root:
                return []

            microsoft_key = None
            for subkey in root.subkeys():
                if subkey.name() == "Microsoft":
                    microsoft_key = subkey
                    break
            if not microsoft_key:
                return []

            windows_nt_key = None
            for subkey in microsoft_key.subkeys():
                if subkey.name() == "Windows NT":
                    windows_nt_key = subkey
                    break
            if not windows_nt_key:
                return []

            current_version_key = None
            for subkey in windows_nt_key.subkeys():
                if subkey.name() == "CurrentVersion":
                    current_version_key = subkey
                    break
            if not current_version_key:
                return []

            network_list_key = None
            for subkey in current_version_key.subkeys():
                if subkey.name() == "NetworkList":
                    network_list_key = subkey
                    break
            if not network_list_key:
                return []

            profiles_key = None
            for subkey in network_list_key.subkeys():
                if subkey.name() == "Profiles":
                    profiles_key = subkey
                    break
            if not profiles_key:
                return []

            for profile_guid_key in profiles_key.subkeys():
                profile_guid = profile_guid_key.name()
                profile_data = {
                    "profile_guid": profile_guid,
                    "profile_name": "",
                    "category": 0,
                    "date_created": None,
                    "date_last_connected": None,
                    "inferred_type": "unknown",
                }

                for value in profile_guid_key.values():
                    name = value.name()
                    data = value.data()
                    if name == "ProfileName" and data:
                        profile_data["profile_name"] = str(data).strip("\x00").strip()
                    elif name == "Category" and data is not None:
                        profile_data["category"] = (
                            int(data) if isinstance(data, (int, float)) else 0
                        )
                    elif name == "DateCreated" and data:
                        profile_data["date_created"] = self._filetime_to_iso(data)
                    elif name == "DateLastConnected" and data:
                        profile_data["date_last_connected"] = self._filetime_to_iso(data)

                name_lower = profile_data["profile_name"].lower()
                if any(p in name_lower for p in vpn_patterns):
                    profile_data["inferred_type"] = "vpn"

                profiles.append(profile_data)

            logger.info(f"Extracted {len(profiles)} network profiles")
        except Exception as e:
            logger.error(f"Error parsing NetworkList profiles: {e}")

        return profiles

    def _filetime_to_iso(self, data: Any) -> Optional[str]:
        """Convert Windows FILETIME (bytes or int) to ISO8601 string."""
        try:
            if isinstance(data, bytes) and len(data) >= 8:
                filetime = struct.unpack("<Q", data[:8])[0]
            elif isinstance(data, int):
                filetime = data
            else:
                return None
            if filetime == 0 or filetime == 0x7FFFFFFFFFFFFFFF:
                return None
            epoch_offset = 116444736000000000
            seconds = (filetime - epoch_offset) / 10000000.0
            dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
            return dt.isoformat()
        except (struct.error, ValueError, OSError):
            return None

    def _is_valid_ip(self, ip: str) -> bool:
        """
        Check if a string is a valid IP address.

        Args:
            ip: String to check

        Returns:
            True if valid IP, False otherwise
        """
        if not isinstance(ip, str):
            return False

        # Simple IP validation regex
        ip_pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
        if not re.match(ip_pattern, ip):
            return False
        # Registry may list placeholder / loopback values on inactive interfaces.
        return ip not in ("0.0.0.0", "127.0.0.1", "255.255.255.255")


def backfill_system_info_from_es(system: Any, es: Any) -> Dict[str, Any]:
    """Backfill domain, workgroup, and OS architecture from parsed ``registry*`` ES docs.

    Preserves existing ``system_metadata`` keys while updating ``os_arch`` /
    ``processor_architecture`` and replacing ``domain`` / ``domain_info`` with
    sanitized, authoritative values.
    """
    from processor.identity_artifacts import get_case_name_for_es

    case_name = get_case_name_for_es(system.organization)
    system_name = (
        getattr(system, "es_system_name", "") or system.folder_path or system.name or ""
    ).strip()
    if not system_name:
        return {"updated": False, "reason": "missing_system_name"}

    value_names = [
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
        "BuildLabEx",
        "Domain",
        "NV Domain",
        "DhcpDomain",
        "DomainName",
        "Distinguished-Name",
        "DCName",
        "DefaultDomainName",
        "CachePrimaryDomain",
        "ComputerName",
        "InstallDate",
        "InstallTime",
        "Hostname",
        "NV Hostname",
    ]
    key_paths_default = [
        r"Policy\PolPrDmN",
        r"Policy\PolDnDmN",
        r"Policy\PolPrDmS",
    ]

    body = {
        "size": 200,
        "_source": ["@timestamp", "hive_type", "key_path", "value_name", "data"],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {
                        "bool": {
                            "should": [
                                {"terms": {"value_name": value_names}},
                                {
                                    "bool": {
                                        "filter": [
                                            {"term": {"hive_type": "SECURITY"}},
                                            {"terms": {"key_path": key_paths_default}},
                                        ]
                                    }
                                },
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
    }

    resp = es.search(index="registry*", body=body)
    hits = resp.get("hits", {}).get("hits", [])

    tcpip_domain = ""
    tcpip_nv_domain = ""
    dhcp_domain = ""
    netlogon_domain = ""
    distinguished_name = ""
    dc_name = ""
    default_domain = ""
    cached_primary_domain = ""
    pol_pr_dmn = ""
    pol_dn_dmn = ""
    has_domain_sid: Optional[bool] = None
    os_arch = ""
    raw_arch = ""
    os_install_time = ""
    os_install_date = ""
    computer_name_entries: Dict[str, tuple[str, str]] = {}
    active_computer_name = ""
    tcpip_hostname = ""
    tcpip_nv_hostname = ""

    for hit in hits:
        src = hit.get("_source") or {}
        hive = str(src.get("hive_type") or "").upper()
        kp = str(src.get("key_path") or "").lower()
        vn = str(src.get("value_name") or "").lower()
        raw_data = src.get("data")
        text = sanitize_registry_text(raw_data)
        key_ts = normalize_utc_iso(src.get("@timestamp"))

        if hive == "SYSTEM" and kp.endswith(r"control\computername\computername"):
            if vn == "computername" and text:
                cs_label = kp.split("\\", 1)[0] if "\\" in kp else "controlset001"
                prev = computer_name_entries.get(cs_label)
                if prev is None or (prev[1] == "Unknown" and key_ts != "Unknown"):
                    computer_name_entries[cs_label] = (text, key_ts)
        elif hive == "SYSTEM" and kp.endswith(r"control\computername\activecomputername"):
            if vn == "computername" and text and not active_computer_name:
                active_computer_name = text
        elif hive == "SYSTEM" and kp.endswith(r"control\session manager\environment"):
            if vn == "processor_architecture" and text and not os_arch:
                norm = normalize_os_architecture(text)
                if norm:
                    os_arch, raw_arch = norm, text
            elif vn == "processor_identifier" and text and not os_arch:
                norm = normalize_os_architecture(text)
                if norm:
                    os_arch, raw_arch = norm, text
        elif hive == "SOFTWARE" and kp.endswith(r"windows nt\currentversion"):
            if vn == "installtime" and raw_data is not None and not os_install_time:
                iso = normalize_utc_iso(raw_data)
                if iso != "Unknown":
                    os_install_time = iso
            elif vn == "installdate" and raw_data is not None and not os_install_date:
                iso = normalize_utc_iso(raw_data)
                if iso != "Unknown":
                    os_install_date = iso
        elif vn == "buildlabex" and text and not os_arch:
            norm = normalize_os_architecture(text)
            if norm:
                os_arch, raw_arch = norm, text
        elif hive == "SYSTEM" and kp.endswith(r"services\tcpip\parameters"):
            if vn == "domain" and text:
                tcpip_domain = tcpip_domain or text
            elif vn == "nv domain" and text:
                tcpip_nv_domain = tcpip_nv_domain or text
            elif vn == "dhcpdomain" and text:
                dhcp_domain = dhcp_domain or text
            elif vn == "hostname" and text and not tcpip_hostname:
                tcpip_hostname = text
            elif vn == "nv hostname" and text and not tcpip_nv_hostname:
                tcpip_nv_hostname = text
        elif hive == "SYSTEM" and kp.endswith(r"services\netlogon\parameters"):
            if vn == "domainname" and text:
                netlogon_domain = netlogon_domain or text
        elif hive == "SOFTWARE" and kp.endswith(r"group policy\state\machine"):
            if vn == "distinguished-name" and text:
                distinguished_name = distinguished_name or text
        elif hive == "SOFTWARE" and kp.endswith(r"group policy\history"):
            if vn == "dcname" and text:
                dc_name = dc_name or text
        elif hive == "SOFTWARE" and kp.endswith(r"windows nt\currentversion\winlogon"):
            if vn == "defaultdomainname" and text:
                default_domain = default_domain or text
            elif vn == "cacheprimarydomain" and text:
                cached_primary_domain = cached_primary_domain or text
        elif hive == "SECURITY" and vn == "":
            if kp.endswith(r"policy\polprdmn") and raw_data is not None and not pol_pr_dmn:
                pol_pr_dmn = decode_lsa_unicode_string(raw_data)
            elif kp.endswith(r"policy\poldndmn") and raw_data is not None and not pol_dn_dmn:
                pol_dn_dmn = decode_lsa_unicode_string(raw_data)
            elif kp.endswith(r"policy\polprdms") and raw_data is not None:
                sid_bytes = _to_raw_bytes(raw_data)
                if len(sid_bytes) >= 12:
                    has_domain_sid = True
                elif has_domain_sid is None:
                    has_domain_sid = False

    resolved_install_date = os_install_time or os_install_date
    evtx_observed = extract_evtx_observed_hostnames_from_es(es, case_name, system_name)
    evtx_6011 = extract_evtx_6011_from_es(es, case_name, system_name)

    if not hits and not evtx_observed and not evtx_6011:
        return {"updated": False, "reason": "no_registry_or_evtx_docs"}

    discovered_history: List[Dict[str, Any]] = []
    primary_name = ""
    primary_ts = "Unknown"
    for cs_key in ("controlset001", "controlset002", "controlset003", "currentcontrolset"):
        if cs_key in computer_name_entries:
            primary_name, primary_ts = computer_name_entries[cs_key]
            break
    if not primary_name and computer_name_entries:
        first_cs = sorted(computer_name_entries.keys())[0]
        primary_name, primary_ts = computer_name_entries[first_cs]
    resolved_hostname = primary_name or sanitize_registry_text(system.hostname or system.name)

    if resolved_hostname:
        if primary_ts != "Unknown":
            discovered_history.append(
                {
                    "hostname": resolved_hostname,
                    "date": primary_ts,
                    "source": "registry_computer_name",
                    "event_type": "set",
                }
            )
        elif resolved_install_date:
            discovered_history.append(
                {
                    "hostname": resolved_hostname,
                    "date": resolved_install_date,
                    "source": "registry_install_date",
                    "event_type": "installed",
                }
            )
        elif hits:
            discovered_history.append(
                {
                    "hostname": resolved_hostname,
                    "date": "Unknown",
                    "source": "registry_computer_name",
                    "event_type": "set",
                }
            )

    if (
        active_computer_name
        and resolved_hostname
        and active_computer_name.lower() != resolved_hostname.lower()
    ):
        discovered_history.append(
            {
                "hostname": active_computer_name,
                "date": "Unknown",
                "source": "registry_active_vs_current",
                "event_type": "pending_rename",
            }
        )

    for cs_label, (cs_name, cs_ts) in computer_name_entries.items():
        if resolved_hostname and cs_name.lower() != resolved_hostname.lower():
            discovered_history.append(
                {
                    "hostname": cs_name,
                    "date": cs_ts,
                    "source": f"registry_{cs_label}",
                    "event_type": "alternate_control_set",
                }
            )

    for candidate in (tcpip_nv_hostname, tcpip_hostname):
        if candidate and resolved_hostname and candidate.lower() != resolved_hostname.lower():
            discovered_history.append(
                {
                    "hostname": candidate,
                    "date": "Unknown",
                    "source": "registry_tcpip_hostname",
                    "event_type": "pending_rename",
                }
            )

    discovered_history.extend(evtx_6011)
    discovered_history.extend(evtx_observed)

    merged_history = merge_hostname_history_entries(
        system.hostname_history,
        discovered_history,
    )

    meta = dict(system.system_metadata) if isinstance(system.system_metadata, dict) else {}
    update_fields: List[str] = ["hostname_history"]
    system.hostname_history = merged_history

    if os_arch:
        meta["os_arch"] = os_arch
        meta["processor_architecture"] = raw_arch
    if resolved_install_date:
        meta["os_install_date"] = resolved_install_date
    if os_arch or resolved_install_date:
        system.system_metadata = meta
        update_fields.append("system_metadata")

    domain_info: Dict[str, Any] = (
        dict(system.domain_info) if isinstance(system.domain_info, dict) else {}
    )
    if hits:
        domain_info = _resolve_domain_info(
            tcpip_domain=tcpip_domain,
            tcpip_nv_domain=tcpip_nv_domain,
            dhcp_domain=dhcp_domain,
            netlogon_domain=netlogon_domain,
            distinguished_name=distinguished_name,
            dc_name=dc_name,
            default_domain=default_domain,
            cached_primary_domain=cached_primary_domain,
            pol_pr_dmn=pol_pr_dmn,
            pol_dn_dmn=pol_dn_dmn,
            has_domain_sid=has_domain_sid,
            hostname=resolved_hostname,
        )
        system.domain = domain_info.get("domain", "")
        system.domain_info = domain_info
        update_fields.extend(["domain", "domain_info"])

    system.save(update_fields=update_fields)

    return {
        "updated": True,
        "domain": system.domain,
        "workgroup": domain_info.get("workgroup", ""),
        "is_domain_joined": domain_info.get("is_domain_joined", False),
        "os_arch": os_arch,
        "os_install_date": resolved_install_date,
        "hostname_history_count": len(merged_history),
    }
