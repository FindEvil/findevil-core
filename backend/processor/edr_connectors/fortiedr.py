#!/usr/bin/env python3
"""
FortiEDR Connector

Connects to FortiEDR REST API to enrich system information.
"""

import logging
from typing import Any, Dict, List

from .base import EDRConnectorBase

logger = logging.getLogger(__name__)


class FortiEDRConnector(EDRConnectorBase):
    """FortiEDR REST API connector."""

    def __init__(self, base_url: str, credentials: Dict[str, str]):
        """
        Initialize FortiEDR connector.

        Args:
            base_url: FortiEDR API base URL (e.g., https://your-fortiedr-server:8443)
            credentials: Dictionary containing 'username' and 'password'
        """
        super().__init__(base_url, credentials)
        self.username = credentials.get("username")
        self.password = credentials.get("password")
        self.session_token = None

    def authenticate(self) -> bool:
        """
        Authenticate with FortiEDR API using username/password.

        Returns:
            True if authentication successful, False otherwise
        """
        try:
            if not self.username or not self.password:
                logger.error("Username and password required for FortiEDR")
                return False

            auth_url = f"{self.base_url}/management-rest/login"
            auth_data = {"username": self.username, "password": self.password}

            response = self.session.post(auth_url, json=auth_data)
            response.raise_for_status()

            auth_result = response.json()
            self.session_token = auth_result.get("sessionToken")

            if self.session_token:
                # Set authorization header for future requests
                self.session.headers.update({"Authorization": f"Bearer {self.session_token}"})
                self.authenticated = True
                logger.info("Successfully authenticated with FortiEDR API")
                return True
            else:
                logger.error("No session token received from FortiEDR API")
                return False

        except Exception as e:
            logger.error(f"FortiEDR authentication failed: {e}")
            return False

    def get_system_info(self, system_identifier: str) -> Dict[str, Any]:
        """
        Fetch system information from FortiEDR API.

        Args:
            system_identifier: Hostname, computer name, or IP address

        Returns:
            Dictionary containing system information
        """
        try:
            # Search for collectors (endpoints) by hostname or IP
            search_url = f"{self.base_url}/management-rest/collectors"
            search_params = {"hostname": system_identifier, "limit": 1}

            response = self._make_request("GET", search_url, params=search_params)
            if not response:
                # Try searching by IP if hostname search failed
                search_params = {"ipAddress": system_identifier, "limit": 1}
                response = self._make_request("GET", search_url, params=search_params)

            if not response:
                logger.warning(f"No collectors found for identifier: {system_identifier}")
                return {}

            collectors_result = response.json()
            collectors = collectors_result.get("data", [])

            if not collectors:
                return {}

            # Use the first matching collector
            collector = collectors[0]

            # Extract system information
            system_info = {
                "hostname": collector.get("hostname", ""),
                "os_version": collector.get("osVersion", ""),
                "os_display_name": collector.get("osName", ""),
                "ip_addresses": self._extract_ip_addresses(collector),
                "domain": collector.get("domain", ""),
                "system_id": collector.get("id", ""),
                "last_seen": collector.get("lastSeen", ""),
                "status": collector.get("status", ""),
            }

            return self._standardize_system_info(system_info)

        except Exception as e:
            logger.error(f"Error fetching FortiEDR system info for {system_identifier}: {e}")
            return {}

    def _extract_ip_addresses(self, collector: Dict[str, Any]) -> List[str]:
        """
        Extract IP addresses from FortiEDR collector data.

        Args:
            collector: FortiEDR collector data

        Returns:
            List of IP addresses
        """
        ip_addresses = []

        # Add primary IP
        primary_ip = collector.get("ipAddress")
        if primary_ip:
            ip_addresses.append(primary_ip)

        # Add network interfaces
        network_interfaces = collector.get("networkInterfaces", [])
        for interface in network_interfaces:
            ip = interface.get("ipAddress")
            if ip and ip not in ip_addresses:
                ip_addresses.append(ip)

        return ip_addresses
