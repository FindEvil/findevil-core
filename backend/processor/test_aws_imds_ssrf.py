"""Block AWS instance metadata via outbound private-network guards (#665 AC-7)."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.edr_connectors.velociraptor.address_policy import (
    AddressPolicyError,
    resolve_and_check_endpoint,
)
from processor.osint.egress import is_public_ip_address


class AwsImdsBlockTests(SimpleTestCase):
    def test_velociraptor_blocks_imds_ipv4(self) -> None:
        with self.assertRaises(AddressPolicyError):
            resolve_and_check_endpoint("169.254.169.254", 80, block_private=True)

    def test_velociraptor_blocks_imds_ipv6(self) -> None:
        with self.assertRaises(AddressPolicyError):
            resolve_and_check_endpoint("fd00:ec2::254", 80, block_private=True)

    def test_osint_egress_rejects_imds_ips(self) -> None:
        self.assertFalse(is_public_ip_address("169.254.169.254"))
        self.assertFalse(is_public_ip_address("fd00:ec2::254"))
