#!/usr/bin/env python3
"""
EDR Connector Base Class

Base class for EDR (Endpoint Detection and Response) API integrations.
Provides a common interface for connecting to various EDR platforms
and enriching system information.
"""

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

import requests

logger = logging.getLogger(__name__)


class EDRConnectorBase(ABC):
    """Base class for EDR API connectors."""

    def __init__(self, base_url: str, credentials: Dict[str, str]):
        """
        Initialize the EDR connector.

        Args:
            base_url: Base URL for the EDR API
            credentials: Dictionary containing authentication credentials
        """
        self.base_url = base_url.rstrip("/")
        self.credentials = credentials
        self.session = requests.Session()
        self.authenticated = False

    @abstractmethod
    def authenticate(self) -> bool:
        """
        Authenticate with the EDR API.

        Returns:
            True if authentication successful, False otherwise
        """
        pass

    @abstractmethod
    def get_system_info(self, system_identifier: str) -> Dict[str, Any]:
        """
        Fetch system information from EDR API.

        Args:
            system_identifier: Hostname, IP, or other identifier for the system

        Returns:
            Dictionary containing system information
        """
        pass

    def enrich_system(self, system, api_credentials: Optional[Dict[str, str]] = None) -> bool:
        """
        Update System model with EDR data.

        Args:
            system: Django System model instance
            api_credentials: Optional credentials to override default

        Returns:
            True if enrichment successful, False otherwise
        """
        try:
            if api_credentials:
                self.credentials.update(api_credentials)

            # Authenticate if not already authenticated
            if not self.authenticated:
                if not self.authenticate():
                    logger.error(f"Failed to authenticate with {self.__class__.__name__}")
                    return False

            # Get system info from EDR
            system_info = self.get_system_info(system.name)

            if not system_info:
                logger.warning(
                    f"No system info found for {system.name} in {self.__class__.__name__}"
                )
                return False

            # Update system with EDR data
            system.hostname = system_info.get("hostname", system.hostname or system.name)
            system.os_version = system_info.get("os_version", system.os_version)
            system.os_display_name = system_info.get("os_display_name", system.os_display_name)
            system.ip_addresses = system_info.get("ip_addresses", system.ip_addresses or [])
            system.domain = system_info.get("domain", system.domain)
            system.system_info_source = "edr_api"
            system.system_info_extracted = True

            # Store EDR-specific metadata
            edr_metadata = system.system_metadata or {}
            edr_metadata.update(
                {
                    "edr_platform": self.__class__.__name__.replace("Connector", ""),
                    "edr_system_id": system_info.get("system_id"),
                    "last_edr_sync": system_info.get("last_seen"),
                    "edr_status": system_info.get("status"),
                }
            )
            system.system_metadata = edr_metadata

            # Keep first IP in legacy field for backward compatibility
            if system.ip_addresses and not system.ip_address:
                system.ip_address = system.ip_addresses[0]

            system.save()
            logger.info(
                f"Successfully enriched system {system.name} with {self.__class__.__name__} data"
            )
            return True

        except Exception as e:
            logger.error(
                f"Error enriching system {system.name} with {self.__class__.__name__}: {e}"
            )
            return False

    def _make_request(self, method: str, endpoint: str, **kwargs) -> Optional[requests.Response]:
        """
        Make an authenticated request to the EDR API.

        Args:
            method: HTTP method (GET, POST, etc.)
            endpoint: API endpoint (relative to base_url)
            **kwargs: Additional arguments for requests

        Returns:
            Response object if successful, None otherwise
        """
        try:
            if endpoint.startswith("http://") or endpoint.startswith("https://"):
                url = endpoint
            else:
                url = f"{self.base_url}/{endpoint.lstrip('/')}"
            response = self.session.request(method, url, **kwargs)
            response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            logger.error(f"API request failed: {e}")
            return None

    def _standardize_system_info(self, raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Standardize system information from EDR-specific format to common format.

        Args:
            raw_data: Raw system data from EDR API

        Returns:
            Standardized system information dictionary
        """
        return {
            "hostname": raw_data.get("hostname", ""),
            "os_version": raw_data.get("os_version", ""),
            "os_display_name": raw_data.get("os_display_name", ""),
            "ip_addresses": raw_data.get("ip_addresses", []),
            "domain": raw_data.get("domain", ""),
            "system_id": raw_data.get("system_id", ""),
            "last_seen": raw_data.get("last_seen", ""),
            "status": raw_data.get("status", ""),
        }
