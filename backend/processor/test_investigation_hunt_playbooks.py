"""Spec 177 / #178: Hunt-step Playbooks at the playbook loader seam."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.playbook_loader import (
    PLAYBOOK_DIR,
    PlaybookLoadError,
    default_playbook_id,
    default_playbook_version,
    load_playbook,
    validate_all_shipped_playbooks,
)


def _envelope(**overrides) -> dict:
    data = {
        "playbook_id": "platform-dfir-hunt",
        "version": "9.9.9",
        "title": "Test envelope",
        "description": "Synthetic playbook for Hunt step loader tests (contoso placeholders only).",
        "hunt_focus": {
            "source_filters": ["detection_findings", "evtx_events"],
            "index_hints": ["evtx"],
            "severity_floor": "medium",
        },
        "review_severity_threshold": "high",
        "allowed_tools": [
            "search_org",
            "get_document",
            "describe_capability",
            "propose_lead",
        ],
        "budget_ceilings": {
            "max_steps": 40,
            "max_wall_clock_seconds": 300,
            "max_docs_fetched": 100,
            "max_propose_lead_per_job": 10,
        },
        "forbidden_actions": [
            "shell_exec",
            "parser_cli",
            "evidence_acquire",
            "evidence_mutate",
            "rtr_isolate",
            "outbound_ioc_enrichment",
            "auto_accept_lead",
            "index_es_findings",
            "auto_enable_sigma",
            "malware_detonation",
        ],
        "org_binding": {"scope": "platform_default"},
    }
    data.update(overrides)
    return data


def _load_from_dir(directory: Path, playbook_id: str, version: str):
    with patch(
        "enterprise.investigation_assistant.playbook_loader.PLAYBOOK_DIR",
        directory,
    ):
        return load_playbook(playbook_id, version)


class HuntStepPlaybookLoaderTests(TestCase):
    def test_existing_playbooks_load_without_hunt_steps(self):
        validate_all_shipped_playbooks()
        dfir = load_playbook("platform-dfir-hunt", "1.0.0")
        self.assertEqual(dfir.data.get("hunt_steps") or [], [])
        stager = load_playbook("platform-malware-stager-hunt", "1.0.0")
        self.assertEqual(stager.data.get("hunt_steps") or [], [])

    def test_default_pin_remains_platform_dfir_hunt(self):
        self.assertEqual(default_playbook_id(), "platform-dfir-hunt")
        self.assertEqual(default_playbook_version(), "1.1.0")

    def test_ransomware_triage_playbook_loads_with_required_hunt_steps(self):
        pb = load_playbook("ransomware-triage", "1.0.0")
        ids = {step["id"] for step in pb.data["hunt_steps"]}
        self.assertGreaterEqual(
            ids,
            {
                "shadow-copy-deletion",
                "extension-change-storm",
                "extension-burst",
                "ransom-note-like-files",
                "tamper-tool-execution",
                "session-pivot",
            },
        )
        blob = json.dumps(pb.data).lower()
        self.assertIn("vssadmin", blob)
        self.assertIn("wbadmin", blob)
        self.assertIn("bcdedit", blob)
        self.assertIn("cipher", blob)
        self.assertNotIn(".lockbit", blob)
        self.assertNotIn(".encrypted", blob)
        pivot = next(s for s in pb.data["hunt_steps"] if s["id"] == "session-pivot")
        joined = " ".join(pivot["pivot_conditions"]).lower()
        self.assertIn("identity", joined)
        self.assertIn("session", joined)

    def test_apt_lateral_movement_playbook_loads_with_required_hunt_steps(self):
        pb = load_playbook("apt-lateral-movement", "1.0.0")
        ids = {step["id"] for step in pb.data["hunt_steps"]}
        self.assertGreaterEqual(
            ids,
            {
                "remote-logons",
                "explicit-credentials",
                "admin-tool-process-creates",
                "host-to-host-network",
                "session-pivot",
            },
        )
        blob = json.dumps(pb.data)
        self.assertIn("4624", blob)
        self.assertIn("4625", blob)
        self.assertIn("4648", blob)
        admin = next(s for s in pb.data["hunt_steps"] if s["id"] == "admin-tool-process-creates")
        hyp = admin["hypothesis"].lower()
        self.assertTrue(
            any(token in hyp for token in ("psexec", "wmi", "winrm", "schtasks", "net use"))
        )

    def test_shipped_playbooks_use_synthetic_placeholders_only(self):
        for path in Path(PLAYBOOK_DIR).glob("*.json"):
            if path.name.endswith(".schema.json"):
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"S-1-5-21-\d{8,}")
            self.assertNotRegex(text, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

    def test_hunt_step_tool_outside_allowed_tools_fails_load(self):
        data = _envelope(
            playbook_id="test-hunt-invalid",
            hunt_steps=[
                {
                    "id": "bad-tool-step",
                    "hypothesis": "Uses a tool not on this Playbook allowlist.",
                    "tool_call_template": {
                        "tool_name": "decode_base64_blob",
                        "indices": ["evtx"],
                    },
                    "pivot_conditions": ["none"],
                    "citation_expectations": ["document"],
                }
            ],
        )
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory / "test-hunt-invalid.v9.9.9.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(PlaybookLoadError) as raised:
                _load_from_dir(directory, "test-hunt-invalid", "9.9.9")
        self.assertIn("allowed_tools", str(raised.exception).lower())

    def test_envelope_with_valid_hunt_steps_loads(self):
        data = _envelope(
            playbook_id="test-hunt-valid",
            hunt_steps=[
                {
                    "id": "evtx-logon-hunt",
                    "hypothesis": "Remote logons on WS-01-class hosts.",
                    "tool_call_template": {
                        "tool_name": "search_org",
                        "indices": ["evtx"],
                        "event_codes": ["4624"],
                    },
                    "pivot_conditions": ["earliest remote logon -> Session"],
                    "citation_expectations": ["document"],
                }
            ],
        )
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "test-hunt-valid.v9.9.9.json").write_text(
                json.dumps(data), encoding="utf-8"
            )
            loaded = _load_from_dir(directory, "test-hunt-valid", "9.9.9")
        self.assertEqual(loaded.playbook_id, "test-hunt-valid")
        self.assertEqual(len(loaded.data["hunt_steps"]), 1)


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class HuntStepPlaybookInvalidSkipTests(TestCase):
    def test_auto_enqueue_skips_when_pinned_playbook_cannot_load(self):
        from unittest.mock import patch as _patch

        from enterprise.investigation_assistant.auto_triage_hook import (
            maybe_enqueue_auto_triage_after_detection_run,
        )
        from enterprise.investigation_assistant.auto_triage_settings import (
            get_or_create_auto_triage_settings,
        )
        from processor.models import (
            DetectionRun,
            InvestigationAutoTriageSkip,
            InvestigationTriageJob,
            Organization,
            ProcessedFile,
            System,
        )

        org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        system = System.objects.create(organization=org, name="WS-01", folder_path="WS-01")
        pf = ProcessedFile.objects.create(
            system=system,
            file_path="/tmp/contoso/WS-01/Security.evtx",
            parser_name="evtx",
        )
        settings = get_or_create_auto_triage_settings(org)
        settings.ai_auto_triage_enabled = True
        settings.org_playbook_id = "missing-playbook"
        settings.org_playbook_version = "0.0.1"
        settings.save()
        run = DetectionRun.objects.create(
            organization=org,
            system=system,
            processed_file=pf,
            status="completed",
            idempotency_key="run-playbook-invalid-001",
            rules_total=1,
        )
        with _patch(
            "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
            return_value=(True, "qwen2.5"),
        ):
            maybe_enqueue_auto_triage_after_detection_run(run)
        skip = InvestigationAutoTriageSkip.objects.filter(organization=org).latest("skipped_at")
        self.assertEqual(skip.skip_reason, InvestigationAutoTriageSkip.SKIP_PLAYBOOK_INVALID)
        self.assertEqual(InvestigationTriageJob.objects.filter(organization=org).count(), 0)
