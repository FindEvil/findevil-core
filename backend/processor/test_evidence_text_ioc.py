"""Credential IOC confidence: documentation samples vs live script/cmdline use."""

from __future__ import annotations

from django.test import SimpleTestCase

from enterprise.investigation_assistant.evidence_text import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONTEXT_HELP_EXAMPLE,
    classify_credential_strings,
    is_plausible_domain_user,
    is_plausible_username_ioc,
    strip_powershell_documentation_noise,
)
from enterprise.investigation_assistant.triage_orchestrator import (
    _extract_ioc_signals,
    _structured_summary_from_facts,
)

_INVOKE_WMIEXEC_HELP = r"""
function Invoke-WMIExec
{
<#
.SYNOPSIS
Invoke-WMIExec performs WMI command execution on targets using NTLMv2 pass the hash authentication.

.EXAMPLE
Invoke-WMIExec -Target 192.168.100.20 -Domain CONTOSO-LAB -Username alice -Hash F6F38B793DB6A94BA04A52F1D3EE92F0 -Command "command or launcher to execute" -verbose

.EXAMPLE
Invoke-WMIExec -Target 192.168.100.20 -Username administrator -Hash F6F38B793DB6A94BA04A52F1D3EE92F0 -Command "cmd.exe /c net user"

.LINK
https://github.com/Kevin-Robertson/Invoke-TheHash

#>
[CmdletBinding()]
param
(
    [parameter(Mandatory=$true)][String]$Target,
    [parameter(Mandatory=$true)][String]$Username,
    [parameter(Mandatory=$false)][String]$Domain,
    [parameter(Mandatory=$false)][String]$Hash
)

if($Command)
{
    $WMI_execute = $true
}
}
"""


class EvidenceTextIocTests(SimpleTestCase):
    def test_strip_removes_example_credentials(self):
        cleaned = strip_powershell_documentation_noise(_INVOKE_WMIEXEC_HELP)
        self.assertNotIn("CONTOSO-LAB", cleaned)
        self.assertNotIn("F6F38B793DB6A94BA04A52F1D3EE92F0", cleaned)
        self.assertNotIn("192.168.100.20", cleaned)
        self.assertIn("Invoke-WMIExec", cleaned)
        self.assertIn("$Target", cleaned)

    def test_classify_marks_help_examples_low_confidence(self):
        graded = classify_credential_strings(_INVOKE_WMIEXEC_HELP)
        self.assertTrue(graded["has_documentation_samples"])
        self.assertFalse(graded["has_live_credentials"])
        self.assertIn("alice", graded["documentation_samples"]["users"])
        self.assertIn("CONTOSO-LAB", graded["documentation_samples"]["domains"])
        self.assertIn(
            "f6f38b793db6a94ba04a52f1d3ee92f0",
            graded["documentation_samples"]["ntlm_hashes"],
        )
        for row in graded["classified"]:
            if row["value"] in ("alice", "CONTOSO-LAB") or row["kind"] == "ntlm_hash":
                self.assertEqual(row["context"], CONTEXT_HELP_EXAMPLE)
                self.assertEqual(row["confidence"], CONFIDENCE_LOW)

    def test_extract_reports_samples_without_calling_them_compromised(self):
        summaries = [
            {
                "name": "get_document",
                "status": "ok",
                "_result_for_model": {
                    "_index": "evtx-v2",
                    "_id": "doc-wmiexec-help",
                    "search_blob": _INVOKE_WMIEXEC_HELP,
                    "unmapped": {"evtx_event_data": {"ScriptBlockText": _INVOKE_WMIEXEC_HELP}},
                },
            }
        ]
        cites = [
            {
                "type": "document",
                "id": "doc-wmiexec-help",
                "index": "evtx-v2",
                "organization_id": 1,
            }
        ]
        findings, _pivots, facts = _extract_ioc_signals(summaries, cites)
        self.assertTrue(facts.get("lateral_movement"))
        self.assertTrue(facts.get("documentation_samples_present"))
        self.assertTrue(facts.get("help_text_credential_examples_ignored"))
        self.assertEqual(facts.get("ntlm_hashes") or [], [])
        self.assertIn("alice", facts.get("documentation_sample_users") or [])
        titles = " ".join(f.get("title") or "" for f in findings).lower()
        self.assertIn("documentation samples", titles)
        self.assertNotIn("compromised or abused account", titles)

    def test_summary_lists_samples_separately(self):
        text = _structured_summary_from_facts(
            assistant_summary="",
            facts={
                "lateral_movement": True,
                "wmiexec": True,
                "help_text_credential_examples_ignored": True,
                "documentation_samples_present": True,
                "ntlm_hashes": [],
                "users": [],
                "domains": [],
                "targets": [],
                "ips": [],
                "urls": [],
                "documentation_sample_users": ["alice"],
                "documentation_sample_domains": ["CONTOSO-LAB"],
                "documentation_sample_hashes": ["f6f38b793db6a94ba04a52f1d3ee92f0"],
                "documentation_sample_targets": ["192.168.100.20"],
            },
            proposed_lead_count=1,
            stop_reason="completed",
        )
        self.assertIn("Documentation samples in script help", text)
        self.assertIn("CONTOSO-LAB\\alice", text)
        self.assertIn("confidence=low", text)
        self.assertIn("Compromised accounts / credentials:", text)
        # Live IOC section should not claim the sample as a live user list.
        self.assertIn("live only", text.lower())

    def test_help_example_contoso_alice_is_not_under_compromised_accounts(self):
        script = """<#
.EXAMPLE
Invoke-WMIExec -Domain contoso -Username alice -Hash F6F38B793DB6A94BA04A52F1D3EE92F0
#>
function Invoke-WMIExec { }
"""
        summaries = [
            {
                "name": "get_document",
                "status": "ok",
                "arguments": {"index": "evtx", "doc_id": "doc-4104-help"},
                "_result_for_model": {
                    "search_blob": script,
                    "_index": "evtx",
                    "_id": "doc-4104-help",
                },
            }
        ]
        cites = [{"type": "document", "id": "doc-4104-help", "index": "evtx", "organization_id": 1}]
        _findings, _pivots, facts = _extract_ioc_signals(summaries, cites)
        text = _structured_summary_from_facts(
            assistant_summary="What happened: contoso\\alice is compromised on WS-01.",
            facts=facts,
            proposed_lead_count=0,
            stop_reason="completed",
            tool_summaries=summaries,
        )
        compromised = text.split("Documentation samples")[0]
        self.assertNotIn("contoso\\alice", compromised.lower())
        self.assertNotIn("is compromised on ws-01", text.lower())

    def test_empty_facts_do_not_publish_model_prose(self):
        text = _structured_summary_from_facts(
            assistant_summary="What happened: WS-01 is clean. Trust me.",
            facts={},
            proposed_lead_count=0,
            stop_reason="completed",
            tool_summaries=[
                {
                    "name": "search_org",
                    "status": "ok",
                    "arguments": {"indices": ["evtx"]},
                }
            ],
        )
        self.assertIn("Coverage was incomplete", text)
        self.assertIn("search_org", text)
        self.assertIn("evtx", text)
        self.assertNotIn("Trust me", text)

    def test_registry_and_shell_paths_are_not_usernames(self):
        blob = (
            r"Set-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name Wallpaper "
            r"-Value 'C:\Users\alice\AppData\Roaming\x.bmp'; "
            r"also touches HKEY_CURRENT_USER\Control Panel\Desktop and "
            r"\\WS-01\Control Panel\Desktop"
        )
        graded = classify_credential_strings(blob)
        live_users = [u.lower() for u in graded["live"]["users"]]
        live_domains = [d.lower() for d in graded["live"]["domains"]]
        self.assertNotIn("control", live_users)
        self.assertNotIn("desktop", live_users)
        self.assertNotIn("panel", live_domains)
        self.assertNotIn("hkey_current_user", live_domains)
        self.assertFalse(is_plausible_domain_user("hkey_current_user", "control"))
        self.assertFalse(is_plausible_domain_user("panel", "desktop"))
        self.assertFalse(is_plausible_username_ioc(r"WS-01\control"))
        self.assertTrue(is_plausible_username_ioc(r"contoso\alice"))
        self.assertFalse(is_plausible_username_ioc(r"files\adobe"))
        self.assertFalse(is_plausible_username_ioc(r"experience\ccxprocess.exe"))
        self.assertFalse(is_plausible_username_ioc(r"ccxprocess.exe"))
        # Real profile leaf may still appear as a bare user from paths — acceptable
        # only when not paired as DOMAIN\control style IOCs.
        self.assertNotIn("control", live_users)

    def test_live_hash_outside_help_still_high_confidence(self):
        live = (
            "powershell.exe Invoke-WMIExec -Target 203.0.113.10 "
            "-Domain fabrikam -Username bob "
            "-Hash aabbccddeeff00112233445566778899 -Command whoami"
        )
        graded = classify_credential_strings(live)
        self.assertTrue(graded["has_live_credentials"])
        self.assertIn("bob", graded["live"]["users"])
        bob = next(c for c in graded["classified"] if c["value"] == "bob")
        self.assertEqual(bob["confidence"], CONFIDENCE_HIGH)

        summaries = [
            {
                "name": "get_document",
                "status": "ok",
                "_result_for_model": {"search_blob": live, "cmd_line": live},
            }
        ]
        cites = [
            {
                "type": "document",
                "id": "doc-live",
                "index": "evtx-v2",
                "organization_id": 1,
            }
        ]
        _findings, _pivots, facts = _extract_ioc_signals(summaries, cites)
        self.assertIn("aabbccddeeff00112233445566778899", facts.get("ntlm_hashes") or [])
        self.assertIn("bob", facts.get("users") or [])
        self.assertFalse(facts.get("help_text_credential_examples_ignored"))
