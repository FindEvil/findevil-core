"""Unit tests for FirewallRules REG_SZ decoder."""

from django.test import SimpleTestCase

from processor.parsers.registry.firewall_rules import (
    control_set_from_key_path,
    firewall_enrichment_fields,
    is_firewall_rules_key,
    parse_firewall_rule_sz,
    parse_profile_value,
    profile_name_from_key_path,
    protocol_name,
)


SAMPLE_ALLOW = (
    "v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|"
    "App=C:\\ProgramData\\ExampleRMM\\agent.exe|Name=ExampleRMM|\x00"
)

SAMPLE_BLOCK = (
    "v2.32|Action=Block|Active=FALSE|Dir=Out|Protocol=6|LPort=445|"
    "Name=Block SMB Out|Desc=Synthetic block rule|"
)


class FirewallRulesDecoderTest(SimpleTestCase):
    def test_parse_allow_inbound_udp_app(self):
        parsed = parse_firewall_rule_sz(
            SAMPLE_ALLOW,
            value_name="{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
            key_path=(
                "ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
            ),
        )
        self.assertEqual(parsed["version"], "v2.29")
        self.assertEqual(parsed["action"], "Allow")
        self.assertTrue(parsed["active"])
        self.assertEqual(parsed["direction"], "In")
        self.assertEqual(parsed["protocol"], 17)
        self.assertEqual(parsed["protocol_name"], "UDP")
        self.assertEqual(parsed["profile"], "Private")
        self.assertEqual(parsed["app"], "C:\\ProgramData\\ExampleRMM\\agent.exe")
        self.assertEqual(parsed["name"], "ExampleRMM")
        self.assertEqual(parsed["control_set"], "ControlSet001")
        self.assertEqual(parsed["rule_id"], "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}")

    def test_parse_block_inactive_tcp(self):
        parsed = parse_firewall_rule_sz(
            SAMPLE_BLOCK, value_name="{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}"
        )
        self.assertEqual(parsed["action"], "Block")
        self.assertFalse(parsed["active"])
        self.assertEqual(parsed["direction"], "Out")
        self.assertEqual(parsed["protocol"], 6)
        self.assertEqual(parsed["protocol_name"], "TCP")
        self.assertEqual(parsed["lport"], "445")
        self.assertEqual(parsed["desc"], "Synthetic block rule")

    def test_protocol_name_and_key_helpers(self):
        self.assertEqual(protocol_name(6), "TCP")
        self.assertEqual(protocol_name(17), "UDP")
        self.assertEqual(protocol_name(1), "ICMP")
        self.assertTrue(
            is_firewall_rules_key(
                "ControlSet002\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
            )
        )
        self.assertTrue(
            is_firewall_rules_key(
                "ControlSet001\\Services\\SharedAccess\\Defaults\\FirewallPolicy\\FirewallRules"
            )
        )
        self.assertFalse(
            is_firewall_rules_key("ControlSet001\\Control\\ComputerName\\ComputerName")
        )
        self.assertEqual(
            control_set_from_key_path(
                "ControlSet002\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
            ),
            "ControlSet002",
        )
        self.assertEqual(
            profile_name_from_key_path(
                "ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile"
            ),
            "Public",
        )

    def test_enrichment_and_profile_values(self):
        parsed = parse_firewall_rule_sz(SAMPLE_ALLOW, value_name="{guid}")
        enrich = firewall_enrichment_fields(parsed)
        self.assertEqual(enrich["fw_action"], "Allow")
        self.assertEqual(enrich["fw_dir"], "In")
        self.assertTrue(enrich["fw_app"].endswith("agent.exe"))
        self.assertEqual(parse_profile_value("EnableFirewall", "1"), ("enabled", True))
        self.assertEqual(
            parse_profile_value("DefaultInboundAction", "0"), ("default_inbound", "Block")
        )
        self.assertEqual(
            parse_profile_value("DefaultOutboundAction", "1"), ("default_outbound", "Allow")
        )
