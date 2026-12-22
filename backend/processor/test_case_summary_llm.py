"""LLM-grounded case summary path with stub/keep fallback (no rich template)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, override_settings

from enterprise.investigation_assistant.case_narrative import (
    _ENTITY_MARKER_PROTECT_RE,
    apply_entity_markers_to_summary,
    build_case_fact_sheet,
    build_case_summary_evidence_pack,
    build_mdr_case_summary,
    collect_case_summary_evidence,
    minimal_case_summary_stub,
    refresh_case_mdr_summary,
    repair_case_summary_prose,
    summary_is_usable,
    try_llm_case_summary,
)
from enterprise.investigation_assistant.providers.base import LLMResponse


class _Lead:
    def __init__(self, title: str, summary: str):
        self.title = title
        self.summary = summary


class CaseSummaryLlmTests(SimpleTestCase):
    def test_collect_evidence_includes_command_hits(self):
        leads = [
            _Lead(
                "Invoke-WMIExec tooling on WS-01",
                "Observed tooling via VirusTotal.",
            )
        ]
        tools = [
            {
                "name": "search_org",
                "_result_for_model": {
                    "hits": [
                        {
                            "search_blob": (
                                "Invoke-WMIExec -Target 10.10.10.11 -Domain CONTOSO "
                                "-Username Administrator -Hash aabbccddeeff00112233445566778899 "
                                "-Command powershell EncodedCommand AAA"
                            )
                        }
                    ]
                },
            }
        ]
        text = collect_case_summary_evidence(leads, tool_summaries=tools)
        self.assertIn("Invoke-WMIExec -Target 10.10.10.11", text)
        self.assertIn("LEAD", text)

    def test_fact_sheet_roles_for_pth_and_c2(self):
        leads = [
            _Lead(
                "Invoke-WMIExec tooling on WS-01",
                "Invoke-WMIExec -Target 10.0.0.55 -Hash aabbccdd "
                "C2 https://203.0.113.50/a/load.php",
            )
        ]
        sheet = build_case_fact_sheet(
            leads,
            pivot_facts={
                "host": "WS-01",
                "tool": "Invoke-WMIExec",
                "targets": ["10.0.0.55"],
                "users": ["contoso\\Administrator"],
                "ntlm_hashes": ["aabbccddeeff00112233445566778899"],
                "has_pass_the_hash": True,
                "live_use_found": True,
            },
            member_facts={
                "identity_labels": ["contoso\\Administrator"],
                "ioc_ips": ["203.0.113.50"],
                "ioc_urls": ["https://203.0.113.50/a/load.php"],
            },
        )
        self.assertEqual(sheet.get("host"), "WS-01")
        self.assertTrue(sheet.get("has_pass_the_hash"))
        self.assertIn("10.0.0.55", sheet.get("targets_lateral") or [])

    def test_evidence_pack_includes_fact_sheet_and_fallback_leads(self):
        leads = [
            _Lead(
                "Invoke-WMIExec on WS-01",
                "Invoke-WMIExec -Target 10.10.10.11 as CONTOSO\\Administrator",
            )
        ]
        pack = build_case_summary_evidence_pack(
            leads=leads,
            pivot_facts={"host": "WS-01", "tool": "Invoke-WMIExec"},
            tool_summaries=[
                {
                    "name": "search_org",
                    "_result_for_model": {
                        "hits": [
                            {
                                "search_blob": (
                                    "Invoke-WMIExec -Target 10.10.10.11 -Domain CONTOSO "
                                    "-Username Administrator -Hash aabbccddeeff00112233445566778899"
                                )
                            }
                        ]
                    },
                }
            ],
        )
        self.assertIn("FACT_SHEET", pack)
        self.assertIn("Invoke-WMIExec -Target 10.10.10.11", pack)

    def test_evidence_pack_uses_mocked_citation_bodies(self):
        cites = [
            {
                "type": "document",
                "id": "doc-a",
                "index": "evtx-v2",
                "organization_id": 1,
            }
        ]
        bodies = [
            {
                "id": "doc-a",
                "index": "evtx-v2",
                "time": "2024-06-01T10:00:00Z",
                "host": "WS-01",
                "event_code": "4104",
                "excerpt": (
                    "Invoke-WMIExec -Target 10.10.10.11 -Domain CONTOSO "
                    "-Username Administrator -Hash aabbccddeeff00112233445566778899"
                ),
            }
        ]
        with patch(
            "enterprise.investigation_assistant.case_narrative.fetch_citation_evidence_bodies",
            return_value=bodies,
        ):
            pack = build_case_summary_evidence_pack(
                leads=[_Lead("t", "s" * 40)],
                organization=object(),
                evidence_citations=cites,
            )
        self.assertIn("DOC id=doc-a", pack)
        self.assertIn("Invoke-WMIExec -Target 10.10.10.11", pack)

    @override_settings(INVESTIGATION_AI_CASE_SUMMARY_LLM=True)
    def test_try_llm_case_summary_uses_model_and_markers(self):
        leads = [
            _Lead(
                "Invoke-WMIExec on WS-01",
                "Invoke-WMIExec -Target 10.10.10.11 as CONTOSO\\Administrator",
            )
        ]
        mock_resp = LLMResponse(
            content=(
                "An attacker on WS-01 used Invoke WMIExec to perform a Pass the Hash "
                "attack against target host 10.10.10.11 as CONTOSO\\Administrator. "
                "This remote connection spawned an obfuscated PowerShell second stage."
            )
        )
        provider = MagicMock()
        provider.chat.return_value = mock_resp
        with (
            patch(
                "enterprise.investigation_assistant.providers.config.platform_provider_configured",
                return_value=True,
            ),
            patch(
                "enterprise.investigation_assistant.providers.get_provider",
                return_value=provider,
            ),
        ):
            note = try_llm_case_summary(
                leads,
                pivot_facts={
                    "host": "WS-01",
                    "tool": "Invoke-WMIExec",
                    "targets": ["10.10.10.11"],
                    "users": ["CONTOSO\\Administrator"],
                    "live_use_found": True,
                    "has_pass_the_hash": True,
                },
                member_facts={
                    "identity_labels": ["CONTOSO\\Administrator"],
                    "identity_refs": [{"identity_id": 9, "label": "CONTOSO\\Administrator"}],
                },
            )
        self.assertIsNotNone(note)
        assert note is not None
        self.assertIn("[host:WS-01]", note)
        self.assertIn("10.10.10", note)
        self.assertIn("Pass the Hash", note)
        self.assertNotIn("Assessment:", note)
        scrubbed = _ENTITY_MARKER_PROTECT_RE.sub("", note)
        self.assertNotRegex(scrubbed, r"[-–—]")
        provider.chat.assert_called_once()

    def test_build_mdr_falls_back_to_stub_when_llm_unavailable(self):
        leads = [_Lead("Invoke-WMIExec tooling on WS-01", "Observed tooling.")]
        with patch(
            "enterprise.investigation_assistant.case_narrative.try_llm_case_summary",
            return_value=None,
        ):
            summary = build_mdr_case_summary(
                leads,
                pivot_facts={"host": "WS-01", "tool": "Invoke-WMIExec"},
                use_llm=True,
            )
        self.assertIn("WS-01", summary)
        self.assertIn("evidence citation", summary.lower())
        self.assertNotIn("Assessment:", summary)

    def test_build_mdr_keeps_existing_usable_summary_on_llm_fail(self):
        existing = (
            "An attacker on WS-01 used Invoke WMIExec against 10.10.10.11 "
            "as CONTOSO\\Administrator with clear pass the hash arguments."
        )
        with patch(
            "enterprise.investigation_assistant.case_narrative.try_llm_case_summary",
            return_value=None,
        ):
            summary = build_mdr_case_summary(
                [_Lead("t", "s")],
                use_llm=True,
                existing_summary=existing,
            )
        self.assertEqual(summary, existing)

    def test_summary_is_usable(self):
        self.assertTrue(
            summary_is_usable("An attacker on WS-01 used Invoke WMIExec against an internal host.")
        )
        self.assertFalse(summary_is_usable("short"))
        self.assertFalse(summary_is_usable("Observed: tooling on host."))

    def test_minimal_stub(self):
        stub = minimal_case_summary_stub(
            fact_sheet={"host": "WS-01", "tool_prose": "Invoke WMIExec"},
            member_facts={"ioc_ips": ["203.0.113.10"]},
            citation_count=3,
        )
        self.assertIn("[host:WS-01]", stub)
        self.assertIn("3 evidence", stub)
        self.assertNotIn("Assessment:", stub)

    def test_repair_replaces_the_tool_and_empty_hash(self):
        fixed = repair_case_summary_prose(
            "An attacker used the tool on WS-01. The NTLM hash used was ''. "
            "Another instance of was executed from WS-01.",
            {"tool_prose": "Invoke WMIExec"},
        )
        self.assertIn("Invoke WMIExec", fixed)
        self.assertNotIn("the tool", fixed.lower())
        self.assertNotIn("hash used was", fixed.lower())
        self.assertIn("another instance of Invoke WMIExec was", fixed)

    @override_settings(INVESTIGATION_AI_CASE_SUMMARY_LLM=True)
    def test_refresh_uses_llm_path(self):
        case = MagicMock()
        case.organization_id = 1
        case.linked_lead_ids = []
        case.summary = ""
        case.evidence_citations = []
        case.identity_refs = []
        case.iocs = []
        case.organization = None
        with patch(
            "enterprise.investigation_assistant.case_narrative.build_mdr_case_summary",
            return_value="LLM note about WS-01 lateral movement with enough length here.",
        ) as mock_build:
            out = refresh_case_mdr_summary(
                case,
                leads=[_Lead("Invoke-WMIExec on WS-01", "x" * 40)],
                pivot_facts={"host": "WS-01"},
            )
        self.assertIsNotNone(out)
        kwargs = mock_build.call_args.kwargs
        self.assertTrue(kwargs.get("use_llm"))
        case.save.assert_called()

    def test_apply_entity_markers_hosts_and_accounts(self):
        marked = apply_entity_markers_to_summary(
            "Attacker on WS-01 targeted 10.0.0.55 as CONTOSO\\alice.",
            host="WS-01",
            targets=["10.0.0.55"],
            accounts=["CONTOSO\\alice"],
            identity_refs=[{"identity_id": 3, "label": "CONTOSO\\alice"}],
        )
        self.assertIn("[host:WS-01]", marked)
        self.assertIn("[host:10.0.0[.]55]", marked)
        self.assertIn("[identity:3:CONTOSO\\alice]", marked)
