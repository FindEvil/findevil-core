#!/usr/bin/env python3
"""
System Information Extractor

Extracts system information from triage packages (offline collections) to enrich
System records with hostname, IP addresses, OS details, and other metadata.
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class SystemInfoExtractor:
    """Base class for extracting system information from triage packages."""

    def __init__(self, raw_folder_path: str):
        """
        Initialize the extractor with the path to the extracted triage package.

        Args:
            raw_folder_path: Path to the folder containing extracted files
        """
        self.raw_folder = Path(raw_folder_path)
        if not self.raw_folder.exists():
            raise ValueError(f"Raw folder does not exist: {raw_folder_path}")

    def extract_info(self) -> Dict[str, Any]:
        """
        Main method to extract system info based on detected OS.

        Returns:
            Dictionary containing extracted system information
        """
        try:
            os_type = self._detect_os()
            logger.info(f"Detected OS type: {os_type}")

            if os_type == "Windows":
                return self._extract_windows_info()
            elif os_type == "Linux":
                return self._extract_linux_info()
            elif os_type == "macOS":
                return self._extract_macos_info()
            else:
                logger.warning(f"Unknown OS type detected: {os_type}")
                return self._get_default_info()

        except Exception as e:
            logger.error(f"Error extracting system info: {e}")
            return self._get_default_info()

    def _detect_os(self) -> str:
        """
        Detect OS from folder structure and file presence.

        Returns:
            String indicating the detected OS type
        """
        # Check for Windows registry files
        if self._find_registry_hives():
            return "Windows"

        # Check for Linux system files
        if (self.raw_folder / "etc").exists():
            return "Linux"

        # Check for macOS system files
        if (self.raw_folder / "Library").exists() or (self.raw_folder / "System").exists():
            return "macOS"

        # Additional checks for common triage tool outputs
        if self._find_windows_artifacts():
            return "Windows"

        return "Unknown"

    def _find_registry_hives(self) -> bool:
        """Check for Windows registry hive files."""
        registry_files = ["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "NTUSER.DAT"]
        for reg_file in registry_files:
            if self._find_file(reg_file):
                return True
        return False

    def _find_windows_artifacts(self) -> bool:
        """Check for other Windows-specific artifacts."""
        windows_indicators = ["Windows", "Program Files", "ProgramData", "Users", "System32"]

        for indicator in windows_indicators:
            if (self.raw_folder / indicator).exists():
                return True
        return False

    def _find_file(self, filename: str) -> Optional[Path]:
        """
        Find a file by name in the raw folder (case-insensitive).

        Args:
            filename: Name of the file to find

        Returns:
            Path to the file if found, None otherwise
        """
        for file_path in self.raw_folder.rglob("*"):
            if file_path.is_file() and file_path.name.upper() == filename.upper():
                return file_path
        return None

    def _extract_windows_info(self) -> Dict[str, Any]:
        """
        Extract system information from Windows registry files.

        Returns:
            Dictionary containing Windows system information
        """
        logger.info("Extracting Windows system information")

        # Import here to avoid circular imports
        from .registry_info_parser import WindowsSystemInfoParser

        try:
            parser = WindowsSystemInfoParser(self.raw_folder)
            return parser.extract_all_info()
        except Exception as e:
            logger.error(f"Error parsing Windows registry: {e}")
            return self._get_default_info()

    def _extract_linux_info(self) -> Dict[str, Any]:
        """
        Extract system information from Linux system files.

        Returns:
            Dictionary containing Linux system information
        """
        logger.info("Extracting Linux system information")

        info = self._get_default_info()

        try:
            # Parse /etc/hostname
            hostname_file = self.raw_folder / "etc" / "hostname"
            if hostname_file.exists():
                with open(hostname_file, "r") as f:
                    info["hostname"] = f.read().strip()

            # Parse /etc/os-release
            os_release_file = self.raw_folder / "etc" / "os-release"
            if os_release_file.exists():
                with open(os_release_file, "r") as f:
                    for line in f:
                        if "=" in line:
                            key, value = line.strip().split("=", 1)
                            value = value.strip('"')
                            if key == "PRETTY_NAME":
                                info["os_display_name"] = value
                            elif key == "VERSION_ID":
                                info["os_version"] = value

            # Parse network interfaces (simplified)
            info["ip_addresses"] = self._extract_linux_ips()

        except Exception as e:
            logger.error(f"Error parsing Linux system files: {e}")

        return info

    def _extract_macos_info(self) -> Dict[str, Any]:
        """
        Extract system information from macOS system files.

        Returns:
            Dictionary containing macOS system information
        """
        logger.info("Extracting macOS system information")

        info = self._get_default_info()

        try:
            # Parse system version from plist files
            # This is a simplified implementation
            system_version_file = (
                self.raw_folder / "System" / "Library" / "CoreServices" / "SystemVersion.plist"
            )
            if system_version_file.exists():
                # Would need plist parsing library for full implementation
                info["os_display_name"] = "macOS"

            # Parse hostname
            hostname_file = self.raw_folder / "etc" / "hostname"
            if hostname_file.exists():
                with open(hostname_file, "r") as f:
                    info["hostname"] = f.read().strip()

        except Exception as e:
            logger.error(f"Error parsing macOS system files: {e}")

        return info

    def _extract_linux_ips(self) -> List[str]:
        """Extract IP addresses from Linux network configuration."""
        ip_addresses = []

        try:
            # Check /proc/net/route equivalent in triage
            # This is a simplified implementation
            # In a real implementation, you'd parse network interface files
            pass
        except Exception as e:
            logger.error(f"Error extracting Linux IP addresses: {e}")

        return ip_addresses

    def _get_default_info(self) -> Dict[str, Any]:
        """
        Return default system information structure.

        Returns:
            Dictionary with default values
        """
        return {
            "hostname": "",
            "os_version": "",
            "os_display_name": "",
            "ip_addresses": [],
            "domain": "",
            "metadata": {"extraction_method": "default", "extraction_timestamp": None},
        }
