"""Sigma ↔ EVTX field mapping parity and 4624 class expansion tests."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path

from processor.parsers.ocsf_field_mappings import SIGMA_SECURITY_EVENTDATA_TO_OCSF
from processor.parsers.sigma_evtx_query import expand_evtx_4624_class_uid_filters


class SigmaEvtxParityTest(unittest.TestCase):
    def test_shared_mapping_imported_by_ocsf_pipeline(self) -> None:
        from processor.parsers import ocsf as ocsf_mod

        pipeline = ocsf_mod.ocsf_pipeline()
        security_items = [
            item
            for item in pipeline.items
            if item.identifier == "ocsf_field_mappings_windows_security"
        ]
        self.assertEqual(len(security_items), 1)
        transformation = security_items[0].transformation
        self.assertEqual(transformation.mapping, SIGMA_SECURITY_EVENTDATA_TO_OCSF)

    def test_provider_name_maps_to_metadata_log_provider(self) -> None:
        self.assertEqual(
            SIGMA_SECURITY_EVENTDATA_TO_OCSF["Provider_Name"],
            "metadata.log_provider",
        )

    def test_expand_4624_class_uid_filter(self) -> None:
        query = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4624"}},
                    {"term": {"class_uid": 3002}},
                ]
            }
        }
        expanded = expand_evtx_4624_class_uid_filters(query)
        must = expanded["bool"]["must"]
        self.assertEqual(must[0], {"term": {"metadata.event_code": "4624"}})
        self.assertIn("bool", must[1])
        should = must[1]["bool"]["should"]
        self.assertEqual(
            should,
            [{"term": {"class_uid": 3002}}, {"term": {"class_uid": 4005}}],
        )

    def test_no_expand_without_4624_event_code(self) -> None:
        query = {"bool": {"must": [{"term": {"class_uid": 3002}}]}}
        expanded = expand_evtx_4624_class_uid_filters(query)
        self.assertEqual(expanded, query)

    def test_ps_module_type_uid_matches_evtx_4103(self) -> None:
        from processor.parsers.ocsf import ocsf_generic_logsource_category_mapping

        self.assertEqual(
            ocsf_generic_logsource_category_mapping["ps_module"]["type_uid"],
            100999,
        )

    def test_ps_script_type_uid_matches_evtx_4104(self) -> None:
        from processor.parsers.ocsf import ocsf_generic_logsource_category_mapping

        self.assertEqual(
            ocsf_generic_logsource_category_mapping["ps_script"]["type_uid"],
            100901,
        )


def _load_evtx_ocsf():
    _PROC = Path(__file__).resolve().parents[2]
    sys.modules.setdefault("processor", types.ModuleType("processor"))
    sys.modules.setdefault("processor.parsers", types.ModuleType("processor.parsers"))
    spec_ua = importlib.util.spec_from_file_location(
        "processor.user_artifacts", _PROC / "user_artifacts.py"
    )
    mod_ua = importlib.util.module_from_spec(spec_ua)
    sys.modules["processor.user_artifacts"] = mod_ua
    assert spec_ua.loader
    spec_ua.loader.exec_module(mod_ua)

    spec = importlib.util.spec_from_file_location(
        "processor.parsers.evtx.evtx_ocsf",
        Path(__file__).resolve().parent / "evtx_ocsf.py",
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["processor.parsers.evtx.evtx_ocsf"] = mod
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


class SigmaEvtxIngestParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._evtx = _load_evtx_ocsf()

    def test_evtx_uses_same_sigma_table(self) -> None:
        from processor.parsers.evtx import evtx_ocsf

        self.assertIs(evtx_ocsf.SIGMA_SECURITY_EVENTDATA_TO_OCSF, SIGMA_SECURITY_EVENTDATA_TO_OCSF)


class SigmaEvtxE2EQueryTest(unittest.TestCase):
    """Representative Sigma-style ES queries must hit EVTX OCSF fixture fields."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._evtx = _load_evtx_ocsf()
        from processor.parsers.evtx import tier1_fixtures as fx

        cls._fixtures = fx

    def _doc(self, raw):
        return self._evtx.evtx_to_ocsf(raw)

    def _matches(self, doc: dict, query: dict) -> bool:
        expanded = expand_evtx_4624_class_uid_filters(query)
        return _doc_matches_query(doc, expanded)

    def test_4624_network_logon_sigma_query(self) -> None:
        doc = self._doc(self._fixtures.raw_4624_network())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4624"}},
                    {"term": {"class_uid": 3002}},
                    {"term": {"logon_type_id": 3}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4624_rdp_sigma_query_expanded(self) -> None:
        raw = self._fixtures.raw_4624_network()
        raw["Event"]["EventData"]["LogonType"] = 10
        doc = self._doc(raw)
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4624"}},
                    {"term": {"class_uid": 3002}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4625_failed_logon_query(self) -> None:
        doc = self._doc(self._fixtures.raw_4625())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4625"}},
                    {"term": {"class_uid": 3002}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4697_service_install_query(self) -> None:
        doc = self._doc(self._fixtures.raw_4697())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4697"}},
                    {"term": {"class_uid": 201004}},
                    {"term": {"win_service.name": "BadSvc"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4648_explicit_credentials_query(self) -> None:
        doc = self._doc(self._fixtures.raw_4648())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4648"}},
                    {"term": {"class_uid": 3002}},
                    {"term": {"actor.user.name": "admin"}},
                    {"term": {"actor.user.domain": "example"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_7045_service_install_query(self) -> None:
        doc = self._doc(self._fixtures.raw_7045())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "7045"}},
                    {"term": {"class_uid": 201004}},
                    {"term": {"win_service.name": "BadSvc"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_1102_audit_clear_query(self) -> None:
        doc = self._doc(self._fixtures.raw_1102())
        q = {"bool": {"must": [{"term": {"metadata.event_code": "1102"}}]}}
        self.assertTrue(self._matches(doc, q))

    def test_4104_ps_script_sigma_query(self) -> None:
        """ps_script rules add class/type 1009/100901 and map ScriptBlockText → script.script_content."""
        doc = self._doc(self._fixtures.raw_powershell_4104_userid())
        q = {
            "bool": {
                "must": [
                    {"term": {"class_uid": 1009}},
                    {"term": {"type_uid": 100901}},
                    {"match_phrase": {"script.script_content": "Get-Process"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4104_user_hunt_query(self) -> None:
        """UserId → actor.user.name with domain-stripped user.name mirror."""
        doc = self._doc(self._fixtures.raw_powershell_4104_userid())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4104"}},
                    {"term": {"user.name": "jdoe"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4103_ps_module_sigma_query(self) -> None:
        """ps_module rules add class/type 1009/100999 and map Payload → script.script_content."""
        doc = self._doc(self._fixtures.raw_powershell_4103_context())
        q = {
            "bool": {
                "must": [
                    {"term": {"class_uid": 1009}},
                    {"term": {"type_uid": 100999}},
                    {"match_phrase": {"script.script_content": "CommandStarted"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_4103_context_info_user_query(self) -> None:
        doc = self._doc(self._fixtures.raw_powershell_4103_context())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "4103"}},
                    {"term": {"actor.user.name": "admin"}},
                    {"term": {"actor.user.domain": "example"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_400_engine_start_query(self) -> None:
        doc = self._doc(self._fixtures.raw_powershell_400_user_blob())
        q = {
            "bool": {
                "must": [
                    {"term": {"metadata.event_code": "400"}},
                    {"term": {"class_uid": 1007}},
                    {"term": {"process.command_line": "powershell.exe"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_1116_defender_detection_sigma_query(self) -> None:
        """antivirus category rules add class_uid 2004; EVTX maps Threat/Path to finding_info/file."""
        doc = self._doc(self._fixtures.raw_defender_1116())
        q = {
            "bool": {
                "must": [
                    {"term": {"class_uid": 2004}},
                    {"term": {"metadata.event_code": "1116"}},
                    {"term": {"finding_info.title": "Trojan:Win32/Example.A"}},
                    {"term": {"file.path": "C:\\Users\\jdoe\\malware.exe"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_1116_defender_user_query(self) -> None:
        doc = self._doc(self._fixtures.raw_defender_1116())
        q = {
            "bool": {
                "must": [
                    {"term": {"class_uid": 2004}},
                    {"term": {"user.name": "jdoe"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))

    def test_1117_defender_remediation_sigma_query(self) -> None:
        doc = self._doc(self._fixtures.raw_defender_1117())
        q = {
            "bool": {
                "must": [
                    {"term": {"class_uid": 2004}},
                    {"term": {"metadata.event_code": "1117"}},
                    {"term": {"activity_id": 2}},
                    {"term": {"unmapped.defender_action": "Quarantine"}},
                ]
            }
        }
        self.assertTrue(self._matches(doc, q))


def _doc_matches_query(doc: dict, query: dict) -> bool:
    """Minimal ES bool/term matcher for unit tests (no Elasticsearch required)."""

    def eval_clause(clause: dict) -> bool:
        if "bool" in clause:
            b = clause["bool"]
            must = b.get("must") or []
            should = b.get("should") or []
            if must and not all(eval_clause(c) for c in must):
                return False
            if should:
                return any(eval_clause(c) for c in should)
            return True
        if "term" in clause:
            for field, expected in clause["term"].items():
                val = _get_path(doc, field)
                if str(val) != str(expected):
                    return False
            return True
        if "match_phrase" in clause:
            for field, expected in clause["match_phrase"].items():
                val = _get_path(doc, field)
                if val is None or str(expected) not in str(val):
                    return False
            return True
        return True

    return eval_clause(query)


def _get_path(doc: dict, path: str):
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


if __name__ == "__main__":
    unittest.main()
