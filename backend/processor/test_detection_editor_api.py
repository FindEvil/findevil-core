"""Detection editor HTTP seams: compile, create/update, Test, pack-run selection."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Detection, DetectionRun, Organization, System, UserProfile
from processor.parsers.detection.sigma_esql import PLATFORM_PACK_SOURCE_REPO

VALID_SIGMA = (
    "title: Suspicious PowerShell Script Block\n"
    "id: 11111111-2222-3333-4444-555555555555\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: ps_script\n"
    "detection:\n"
    "  selection:\n"
    "    ScriptBlockText|contains: 'Invoke-WMIExec'\n"
    "  condition: selection\n"
    "level: high\n"
)

INVALID_SIGMA = "title: Draft\nthis is not: [valid: yaml: :\n"

LINUX_SIGMA = (
    "title: Modifying Crontab\n"
    "id: 22222222-3333-4444-5555-666666666666\n"
    "logsource:\n"
    "  product: linux\n"
    "  service: cron\n"
    "detection:\n"
    "  keywords:\n"
    "    - 'REPLACE'\n"
    "  condition: keywords\n"
    "level: medium\n"
)

FILE_EVENT_SIGMA = (
    "title: Generic File Event\n"
    "id: 44444444-5555-6666-7777-888888888888\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: file_event\n"
    "detection:\n"
    "  selection:\n"
    "    Image|endswith: '\\\\evil.exe'\n"
    "  condition: selection\n"
    "level: medium\n"
)

EMPTY_CATEGORY_SIGMA = (
    "title: Windows Product Only\n"
    "id: 55555555-6666-7777-8888-999999999999\n"
    "logsource:\n"
    "  product: windows\n"
    "detection:\n"
    "  selection:\n"
    "    EventID: 1\n"
    "  condition: selection\n"
    "level: low\n"
)

MFT_SIGMA = (
    "title: ADS in Downloads\n"
    "id: 33333333-4444-5555-6666-777777777777\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: mft\n"
    "  definition: keep me\n"
    "detection:\n"
    "  selection:\n"
    "    file.path|contains: '\\\\Downloads\\\\'\n"
    "    unmapped.is_ads: true\n"
    "    EventID: 7\n"
    "  condition: selection\n"
    "level: high\n"
)

MFT_CORRELATION_SIGMA = (
    "title: MFT mass file Update\n"
    "id: 77777777-7777-4777-8777-777777777777\n"
    "name: mft-file-update\n"
    "description: >\n"
    "  Mass LastModified file bursts (encryption-like). MFT has no process/user,\n"
    "  so group-by is host plus last suffix after compile. Timespan documents the\n"
    "  intended burst; compile also requires a compact first-to-last window.\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: mft\n"
    "detection:\n"
    "  selection:\n"
    "    class_uid: 1001\n"
    "    activity_id: 3\n"
    "    file.type_id: 1\n"
    "  filter_ntfs_meta:\n"
    "    file.name|startswith: '$'\n"
    "  filter_os_paths:\n"
    "    file.path|contains:\n"
    "      - '/Windows/'\n"
    "      - '/windows/'\n"
    "      - '/Program Files'\n"
    "      - '/program files'\n"
    "      - '/WinSxS/'\n"
    "      - '/winsxs/'\n"
    "      - '/Servicing/'\n"
    "      - '/servicing/'\n"
    "      - 'microsoft-windows-'\n"
    "  filter_benign_suffix:\n"
    "    file.name|endswith:\n"
    "      - '.mum'\n"
    "      - '.cat'\n"
    "      - '.mui'\n"
    "      - '.dll'\n"
    "      - '.sys'\n"
    "      - '.exe'\n"
    "      - '.js'\n"
    "      - '.ts'\n"
    "      - '.jsx'\n"
    "      - '.tsx'\n"
    "      - '.css'\n"
    "      - '.map'\n"
    "      - '.json'\n"
    "      - '.gz'\n"
    "      - '.tgz'\n"
    "      - '.br'\n"
    "      - '.zip'\n"
    "      - '.7z'\n"
    "      - '.rar'\n"
    "      - '.woff'\n"
    "      - '.woff2'\n"
    "      - '.ttf'\n"
    "      - '.eot'\n"
    "      - '.wasm'\n"
    "      - '.svg'\n"
    "      - '.nupkg'\n"
    "      - '.pdb'\n"
    "      - '.obj'\n"
    "      - '.lib'\n"
    "      - '.log'\n"
    "      - '.tmp'\n"
    "      - '.cache'\n"
    "      - '.patch'\n"
    "      - '.xrm-ms'\n"
    "  condition: selection and not filter_ntfs_meta and not filter_os_paths and not filter_benign_suffix\n"
    "level: high\n"
    "---\n"
    "title: MFT mass LastModified burst\n"
    "id: 88888888-8888-4888-8888-888888888888\n"
    "description: >\n"
    "  One STATS row per last suffix per host. Process/account grouping is not\n"
    "  available on MFT File System Activity events.\n"
    "correlation:\n"
    "  type: event_count\n"
    "  rules:\n"
    "    - mft-file-update\n"
    "  group-by:\n"
    "    - system_name\n"
    "  timespan: 10m\n"
    "  condition:\n"
    "    gte: 500\n"
)

UAL_ALIAS_SIGMA = (
    "title: UAL Alias\n"
    "id: 66666666-7777-8888-9999-aaaaaaaaaaaa\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: ual\n"
    "detection:\n"
    "  selection:\n"
    "    class_uid: 1001\n"
    "  condition: selection\n"
    "level: low\n"
)


def _family_sigma(index: str) -> str:
    return (
        f"title: Fixture {index}\n"
        f"id: 77777777-7777-7777-7777-777777777777\n"
        "logsource:\n"
        "  product: windows\n"
        f"  category: {index}\n"
        "detection:\n"
        "  selection:\n"
        "    class_uid: 1001\n"
        "  condition: selection\n"
        "level: low\n"
    )


HAYABUSA_SIGMA = VALID_SIGMA.replace(
    "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)


def _assign_org(user: User, org: Organization) -> None:
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])


class DetectionEditorCompileApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="analyst_compile", password="pass")
        self.client = APIClient()

    def test_compile_requires_authentication(self):
        res = self.client.post(
            "/api/detections/compile/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 401)

    def test_compile_valid_sigma_returns_esql_for_evtx(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"])
        self.assertEqual(body["errors"], [])
        self.assertIsNotNone(body["esql"])
        self.assertIn("from evtx", body["esql"].lower())
        self.assertNotIn("from *", body["esql"])
        self.assertNotIn("from _all", body["esql"].lower())
        self.assertEqual(body["index"], "evtx")
        self.assertEqual((body.get("logsource") or {}).get("product"), "windows")

    def test_compile_invalid_yaml_is_invalid_without_esql(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": INVALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertFalse(body["valid"])
        self.assertTrue(body["errors"])
        self.assertIsNone(body["esql"])

    def test_compile_unmapped_logsource_fails(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": LINUX_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertFalse(body["valid"])
        self.assertTrue(body["errors"])
        self.assertIsNone(body["esql"])

    def test_compile_log_source_dropdown_writes_windows_logsource(self):
        self.client.force_authenticate(user=self.user)
        yaml_no_ls = (
            "title: No Logsource Yet\n"
            "detection:\n"
            "  selection:\n"
            "    Image|endswith: '\\\\powershell.exe'\n"
            "  condition: selection\n"
        )
        res = self.client.post(
            "/api/detections/compile/",
            {"content": yaml_no_ls, "log_source": "evtx"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"])
        self.assertEqual((body.get("logsource") or {}).get("product"), "windows")
        self.assertEqual(body["index"], "evtx")

    def test_compile_log_source_evtx_writes_category_evtx(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": VALID_SIGMA, "log_source": "evtx"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"])
        logsource = body.get("logsource") or {}
        self.assertEqual(logsource.get("product"), "windows")
        self.assertEqual(logsource.get("category"), "evtx")
        self.assertEqual(body["index"], "evtx")

    def test_compile_without_log_source_keeps_ps_script_and_maps_to_evtx(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"])
        self.assertEqual(body["index"], "evtx")
        self.assertEqual((body.get("logsource") or {}).get("category"), "ps_script")

    def test_compile_sigmahq_file_event_and_empty_category_map_to_evtx(self):
        self.client.force_authenticate(user=self.user)
        for content in (FILE_EVENT_SIGMA, EMPTY_CATEGORY_SIGMA):
            res = self.client.post(
                "/api/detections/compile/",
                {"content": content},
                format="json",
            )
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertTrue(body["valid"], body.get("errors"))
            self.assertEqual(body["index"], "evtx")
            self.assertIn("from evtx", body["esql"].lower())

    def test_compile_mft_uses_ocsf_paths_and_skips_hayabusa_aliases(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": MFT_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"], body.get("errors"))
        self.assertEqual(body["index"], "mft")
        esql = (body["esql"] or "").lower()
        self.assertIn("from mft", esql)
        self.assertNotIn("from *", body["esql"])
        self.assertNotIn("from _all", esql)
        self.assertIn("file.path", esql)
        self.assertIn("unmapped.is_ads", esql)
        self.assertNotIn("metadata.event_code", esql)

    def test_compile_mft_event_count_correlation_uses_seconds_stats(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": MFT_CORRELATION_SIGMA, "log_source": "mft"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"], body.get("errors"))
        self.assertEqual(body["index"], "mft")
        self.assertEqual((body.get("logsource") or {}).get("category"), "mft")
        esql = body["esql"] or ""
        esql_l = esql.lower()
        self.assertIn("from mft", esql_l)
        self.assertNotIn("from *", esql_l)
        self.assertNotIn("date_trunc", esql_l)
        self.assertIn("first_seen=min(@timestamp)", esql_l)
        self.assertIn("last_seen=max(@timestamp)", esql_l)
        self.assertIn("by last_ext, system_name", esql_l)
        self.assertIn("duration_min <= 120", esql_l)
        self.assertIn("event_count >= 500", esql_l)
        self.assertIn('starts_with(file.name, "$")', esql)
        self.assertIn("microsoft-windows-", esql_l)
        self.assertNotIn("file.name rlike", esql_l)
        self.assertNotRegex(esql, r"\|\s*\|")

    def test_compile_ual_alias_maps_to_useraccesslogging(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": UAL_ALIAS_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"], body.get("errors"))
        self.assertEqual(body["index"], "useraccesslogging")
        self.assertIn("from useraccesslogging", (body["esql"] or "").lower())

    def test_compile_eventlog_alias_maps_to_evtx(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": UAL_ALIAS_SIGMA.replace("ual", "eventlog")},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"], body.get("errors"))
        self.assertEqual(body["index"], "evtx")
        self.assertIn("from evtx", (body["esql"] or "").lower())

    def test_compile_log_source_mft_writes_category_mft(self):
        self.client.force_authenticate(user=self.user)
        yaml_no_ls = (
            "title: No Logsource Yet\n"
            "detection:\n"
            "  selection:\n"
            "    class_uid: 1001\n"
            "  condition: selection\n"
        )
        res = self.client.post(
            "/api/detections/compile/",
            {"content": yaml_no_ls, "log_source": "mft"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"], body.get("errors"))
        self.assertEqual((body.get("logsource") or {}).get("product"), "windows")
        self.assertEqual((body.get("logsource") or {}).get("category"), "mft")
        self.assertEqual(body["index"], "mft")
        self.assertIn("from mft", (body["esql"] or "").lower())
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/detections/compile/",
            {"content": MFT_SIGMA, "log_source": "usnjrnl"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["valid"], body.get("errors"))
        logsource = body.get("logsource") or {}
        self.assertEqual(logsource.get("product"), "windows")
        self.assertEqual(logsource.get("category"), "usnjrnl")
        self.assertEqual(logsource.get("definition"), "keep me")
        self.assertEqual(body["index"], "usnjrnl")

    def test_compile_each_canonical_family_from_that_index(self):
        from enterprise.investigation_assistant.tools.registry import PRODUCT_ARTIFACT_INDICES

        self.client.force_authenticate(user=self.user)
        for index in sorted(PRODUCT_ARTIFACT_INDICES):
            res = self.client.post(
                "/api/detections/compile/",
                {"content": _family_sigma(index)},
                format="json",
            )
            self.assertEqual(res.status_code, 200, index)
            body = res.json()
            self.assertTrue(body["valid"], f"{index}: {body.get('errors')}")
            self.assertEqual(body["index"], index)
            esql = body["esql"] or ""
            self.assertIn(f"from {index}", esql.lower(), index)
            self.assertNotIn("from *", esql, index)
            self.assertNotIn("from _all", esql.lower(), index)

    def test_compile_missing_content_is_400(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post("/api/detections/compile/", {}, format="json")
        self.assertEqual(res.status_code, 400)


class DetectionEditorLogSourceApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="analyst_ls", password="pass")
        self.client = APIClient()

    def test_log_sources_requires_authentication(self):
        res = self.client.get("/api/detections/log-sources/")
        self.assertEqual(res.status_code, 401)

    def test_log_sources_covers_canonical_artifact_indexes(self):
        from enterprise.investigation_assistant.tools.registry import PRODUCT_ARTIFACT_INDICES

        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/detections/log-sources/")
        self.assertEqual(res.status_code, 200)
        rows = res.json()["log_sources"]
        ids = [row["id"] for row in rows]
        self.assertEqual(ids[-1], "evtx")
        self.assertEqual(
            [row["label"] for row in rows[:-1]],
            sorted((row["label"] for row in rows[:-1]), key=str.casefold),
        )
        self.assertEqual(set(ids), set(PRODUCT_ARTIFACT_INDICES))
        self.assertNotIn("ual", ids)
        self.assertNotIn("eventlog", ids)
        self.assertNotIn("network", ids)
        self.assertNotIn("identity", ids)
        self.assertNotIn("findings", ids)
        self.assertNotIn("detection-findings", ids)
        by_id = {row["id"]: row for row in rows}
        for index, row in by_id.items():
            self.assertEqual(row["index"], index)
            self.assertTrue(row["label"])
        self.assertIn("Console History", by_id["powershell"]["label"])
        self.assertIn("MPLog", by_id["defender"]["label"])
        self.assertIn("hive parser", by_id["registry"]["label"].lower())


class DetectionEditorWriteApiTests(TestCase):
    def setUp(self):
        self.analyst = User.objects.create_user(username="analyst_write", password="pass")
        self.staff = User.objects.create_user(
            username="staff_write", password="pass", is_staff=True
        )
        self.client = APIClient()
        self.hayabusa = Detection.objects.create(
            name="hayabusa_ps",
            description="Imported hayabusa rule",
            type="sigma",
            content=HAYABUSA_SIGMA,
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
            source_path="builtin/powershell/test.yml",
            category="windows",
            is_enabled=True,
        )

    def test_create_requires_staff(self):
        self.client.force_authenticate(user=self.analyst)
        res = self.client.post(
            "/api/detections/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_staff_can_create_invalid_yaml_draft(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            "/api/detections/",
            {"content": INVALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        body = res.json()["detection"]
        self.assertEqual(body["type"], "sigma")
        self.assertTrue(body["is_enabled"])
        self.assertEqual(body["source_repo"], PLATFORM_PACK_SOURCE_REPO)
        self.assertEqual(body["content"], INVALID_SIGMA)
        self.assertTrue(Detection.objects.filter(id=body["id"]).exists())

    def test_staff_create_uses_sigma_title_and_joins_platform_pack(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            "/api/detections/",
            {"content": VALID_SIGMA, "log_source": "evtx"},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        body = res.json()["detection"]
        self.assertEqual(body["name"], "Suspicious PowerShell Script Block")
        self.assertEqual(body["source_repo"], PLATFORM_PACK_SOURCE_REPO)
        self.assertEqual(body["type"], "sigma")
        self.assertIn("product: windows", body["content"])
        self.assertIn("category: evtx", body["content"])

    def test_list_still_omits_content_after_create(self):
        self.client.force_authenticate(user=self.staff)
        created = self.client.post(
            "/api/detections/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(created.status_code, 201)
        self.client.force_authenticate(user=self.analyst)
        res = self.client.get("/api/detections/")
        self.assertEqual(res.status_code, 200)
        for row in res.json()["detections"]:
            self.assertNotIn("content", row)
            self.assertNotIn("rule_id", row)

    def test_put_hayabusa_is_forbidden(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.put(
            f"/api/detections/{self.hayabusa.id}/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        self.hayabusa.refresh_from_db()
        self.assertEqual(self.hayabusa.content, HAYABUSA_SIGMA)

    def test_staff_can_update_platform_pack(self):
        self.client.force_authenticate(user=self.staff)
        created = self.client.post(
            "/api/detections/",
            {"content": VALID_SIGMA},
            format="json",
        )
        detection_id = created.json()["detection"]["id"]
        updated_yaml = VALID_SIGMA.replace("Invoke-WMIExec", "Invoke-Mimikatz")
        res = self.client.put(
            f"/api/detections/{detection_id}/",
            {"content": updated_yaml},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("Invoke-Mimikatz", res.json()["detection"]["content"])

    def test_update_requires_staff(self):
        self.client.force_authenticate(user=self.staff)
        created = self.client.post(
            "/api/detections/",
            {"content": VALID_SIGMA},
            format="json",
        )
        detection_id = created.json()["detection"]["id"]
        self.client.force_authenticate(user=self.analyst)
        res = self.client.put(
            f"/api/detections/{detection_id}/",
            {"content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 403)


class DetectionEditorTestApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.other = Organization.objects.create(name="Fabrikam", folder_path="Fabrikam")
        self.host = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="WS-01",
            hostname="WS-01",
        )
        self.analyst = User.objects.create_user(username="analyst_test", password="pass")
        _assign_org(self.analyst, self.org)
        self.outsider = User.objects.create_user(username="outsider_test", password="pass")
        _assign_org(self.outsider, self.other)
        self.client = APIClient()

    def test_test_requires_authentication(self):
        res = self.client.post(
            "/api/detections/test/",
            {"organization_id": self.org.id, "host": "WS-01", "content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 401)

    def test_test_forbidden_when_not_assigned_to_organization(self):
        self.client.force_authenticate(user=self.outsider)
        with patch("processor.views_detection_editor.execute_esql_query") as mock_esql:
            res = self.client.post(
                "/api/detections/test/",
                {"organization_id": self.org.id, "host": "WS-01", "content": VALID_SIGMA},
                format="json",
            )
        self.assertEqual(res.status_code, 403)
        mock_esql.assert_not_called()

    def test_test_invalid_sigma_is_400_without_query(self):
        self.client.force_authenticate(user=self.analyst)
        with patch("processor.views_detection_editor.execute_esql_query") as mock_esql:
            res = self.client.post(
                "/api/detections/test/",
                {"organization_id": self.org.id, "host": "WS-01", "content": INVALID_SIGMA},
                format="json",
            )
        self.assertEqual(res.status_code, 400)
        body = res.json()
        self.assertTrue(body.get("errors") or body.get("error"))
        mock_esql.assert_not_called()

    def test_test_returns_capped_records_and_does_not_write_findings(self):
        self.client.force_authenticate(user=self.analyst)
        esql_result = {
            "columns": [
                {"name": "_id"},
                {"name": "_index"},
                {"name": "system_name"},
                {"name": "case_name"},
                {"name": "time"},
                {"name": "search_blob"},
            ],
            "values": [
                ["doc-1", "evtx", "WS-01", "Acme", "2026-01-01T00:00:00Z", "Invoke-WMIExec"],
            ],
        }
        with (
            patch(
                "processor.views_detection_editor.execute_esql_query",
                return_value=esql_result,
            ) as mock_esql,
            patch("processor.parsers.detection.findings_es.bulk_upsert_findings") as mock_upsert,
        ):
            res = self.client.post(
                "/api/detections/test/",
                {
                    "organization_id": self.org.id,
                    "host": "WS-01",
                    "content": VALID_SIGMA,
                    "size": 50,
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(len(body["records"]), 1)
        self.assertEqual(body["records"][0]["_id"], "doc-1")
        self.assertEqual(body["records"][0]["index"], "evtx")
        self.assertEqual(body["index"], "evtx")
        self.assertIn("case_name", body["esql"])
        self.assertIn("system_name", body["esql"])
        self.assertTrue(body["capped"] in (True, False))
        mock_esql.assert_called_once()
        mock_upsert.assert_not_called()

    def test_test_correlation_stats_rows_use_timebucket_and_count(self):
        self.client.force_authenticate(user=self.analyst)
        esql_result = {
            "columns": [
                {"name": "last_ext"},
                {"name": "system_name"},
                {"name": "event_count"},
                {"name": "first_seen"},
                {"name": "last_seen"},
                {"name": "duration_min"},
            ],
            "values": [
                [
                    "INC",
                    "WS-01",
                    84,
                    "2026-08-27T11:54:23.231Z",
                    "2026-08-27T13:08:25.289Z",
                    74,
                ],
            ],
        }
        with (
            patch(
                "processor.views_detection_editor.execute_esql_query",
                return_value=esql_result,
            ) as mock_esql,
            patch("processor.parsers.detection.findings_es.bulk_upsert_findings") as mock_upsert,
        ):
            res = self.client.post(
                "/api/detections/test/",
                {
                    "organization_id": self.org.id,
                    "host": "WS-01",
                    "content": MFT_CORRELATION_SIGMA,
                    "log_source": "mft",
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200, res.json())
        body = res.json()
        self.assertEqual(body["index"], "mft")
        self.assertEqual(len(body["records"]), 1)
        row = body["records"][0]
        self.assertEqual(row["system_name"], "WS-01")
        self.assertEqual(row["time"], "2026-08-27T11:54:23.231Z")
        self.assertIn("84", row["search_blob"])
        self.assertIn("INC", row["search_blob"])
        self.assertIn("last_seen", row["search_blob"])
        mock_esql.assert_called_once()
        mock_upsert.assert_not_called()

    def test_test_all_hosts_scopes_organization_only(self):
        self.client.force_authenticate(user=self.analyst)
        esql_result = {"columns": [{"name": "_id"}], "values": []}
        with (
            patch(
                "processor.views_detection_editor.execute_esql_query",
                return_value=esql_result,
            ) as mock_esql,
            patch("processor.parsers.detection.findings_es.bulk_upsert_findings") as mock_upsert,
        ):
            res = self.client.post(
                "/api/detections/test/",
                {
                    "organization_id": self.org.id,
                    "host": "*",
                    "content": VALID_SIGMA,
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertIn("case_name", body["esql"])
        self.assertNotIn("system_name ==", body["esql"])
        mock_esql.assert_called_once()
        mock_upsert.assert_not_called()

    def test_test_unknown_host_is_400(self):
        self.client.force_authenticate(user=self.analyst)
        res = self.client.post(
            "/api/detections/test/",
            {"organization_id": self.org.id, "host": "NO-SUCH-HOST", "content": VALID_SIGMA},
            format="json",
        )
        self.assertEqual(res.status_code, 400)

    def test_test_elasticsearch_regex_error_is_400_with_reason(self):
        from elasticsearch.exceptions import RequestError

        from processor.parsers.detection.sigma_esql import format_esql_query_error

        self.client.force_authenticate(user=self.analyst)
        exc = RequestError(
            400,
            "illegal_argument_exception",
            {
                "error": {
                    "type": "illegal_argument_exception",
                    "reason": r"invalid character class \117",
                }
            },
        )
        with patch(
            "processor.views_detection_editor.execute_esql_query",
            side_effect=exc,
        ) as mock_esql:
            res = self.client.post(
                "/api/detections/test/",
                {
                    "organization_id": self.org.id,
                    "host": "WS-01",
                    "content": VALID_SIGMA,
                },
                format="json",
            )
        self.assertEqual(res.status_code, 400)
        body = res.json()
        message = body.get("error") or ""
        self.assertIn("\\u", message)
        self.assertIn("Lucene", message)
        self.assertEqual(body.get("errors"), [message])
        mock_esql.assert_called_once()
        self.assertIn("\\uXXXX", format_esql_query_error(exc))

    def test_test_mft_empty_table_queries_and_does_not_write_findings(self):
        self.client.force_authenticate(user=self.analyst)
        esql_result = {"columns": [{"name": "_id"}, {"name": "_index"}], "values": []}
        with (
            patch(
                "processor.views_detection_editor.execute_esql_query",
                return_value=esql_result,
            ) as mock_esql,
            patch("processor.parsers.detection.findings_es.bulk_upsert_findings") as mock_upsert,
        ):
            res = self.client.post(
                "/api/detections/test/",
                {
                    "organization_id": self.org.id,
                    "host": "WS-01",
                    "content": MFT_SIGMA,
                    "size": 50,
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["records"], [])
        self.assertEqual(body["index"], "mft")
        self.assertIn("from mft", body["esql"].lower())
        mock_esql.assert_called_once()
        mock_upsert.assert_not_called()


class DetectionEditorPackRunTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.host = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="WS-01",
            hostname="WS-01",
        )
        self.staff = User.objects.create_user(username="staff_pack", password="pass", is_staff=True)
        self.analyst = User.objects.create_user(username="analyst_pack", password="pass")
        _assign_org(self.analyst, self.org)
        self.client = APIClient()
        self.platform = Detection.objects.create(
            name="platform_ps",
            type="sigma",
            content=VALID_SIGMA,
            source_repo="https://find-evil.app/pack/platform",
            source_path="platform/11111111-2222-3333-4444-555555555555.yml",
            is_enabled=True,
        )
        self.draft = Detection.objects.create(
            name="platform_draft",
            type="sigma",
            content=INVALID_SIGMA,
            source_repo="https://find-evil.app/pack/platform",
            source_path="platform/draft.yml",
            is_enabled=True,
        )
        self.hayabusa = Detection.objects.create(
            name="hayabusa_ps",
            type="sigma",
            content=HAYABUSA_SIGMA,
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
            source_path="builtin/powershell/test.yml",
            is_enabled=True,
        )

    def test_classic_autorun_does_not_select_platform_pack(self):
        from processor.parsers.detection.autorun import select_autorun_rules
        from processor.parsers.detection.esql_pack import select_platform_pack_rules

        classic = select_autorun_rules(self.org.id)
        self.assertIn(self.hayabusa, classic)
        self.assertNotIn(self.platform, classic)
        pack = select_platform_pack_rules()
        self.assertIn(self.platform, pack)
        self.assertIn(self.draft, pack)
        self.assertNotIn(self.hayabusa, pack)

    def test_pack_run_skips_invalid_and_tags_esql_findings(self):
        from processor.parsers.detection.esql_pack import run_esql_pack_for_host

        esql_result = {
            "columns": [{"name": "_id"}, {"name": "_index"}, {"name": "time"}],
            "values": [["src-1", "evtx", 1704192686000]],
        }
        upserted = []

        def fake_upsert(_es, docs):
            upserted.extend(docs)
            return len(docs), 0

        with (
            patch(
                "processor.parsers.detection.esql_pack.execute_esql_query",
                return_value=esql_result,
            ),
            patch(
                "processor.parsers.detection.esql_pack.host_index_has_data",
                return_value=True,
            ),
            patch(
                "processor.parsers.detection.esql_pack.elasticsearch_client_from_settings",
                return_value=MagicMock(),
            ),
            patch(
                "processor.parsers.detection.esql_pack.ensure_findings_index_and_alias",
            ),
            patch(
                "processor.parsers.detection.esql_pack.bulk_upsert_findings",
                side_effect=fake_upsert,
            ),
        ):
            run = run_esql_pack_for_host(
                organization_id=self.org.id,
                system_id=self.host.id,
            )
        self.assertEqual(run.status, "completed")
        self.assertIsNone(run.processed_file_id)
        self.assertEqual(len(upserted), 1)
        self.assertEqual(upserted[0]["unmapped"]["rule_engine"], "esql")
        self.assertEqual(upserted[0]["unmapped"].get("engine"), "esql")

    def test_pack_run_http_requires_staff(self):
        self.client.force_authenticate(user=self.analyst)
        res = self.client.post(
            f"/api/organizations/{self.org.id}/systems/{self.host.id}/esql-pack-run/"
        )
        self.assertEqual(res.status_code, 403)

    def test_pack_run_http_staff_starts_run(self):
        self.client.force_authenticate(user=self.staff)
        with patch("processor.tasks.run_esql_pack.delay") as mock_delay:
            res = self.client.post(
                f"/api/organizations/{self.org.id}/systems/{self.host.id}/esql-pack-run/"
            )
        self.assertEqual(res.status_code, 200)
        body = res.json()["run"]
        self.assertEqual(body["status"], "queued")
        self.assertTrue(body["id"])
        run = DetectionRun.objects.get(id=body["id"])
        self.assertEqual(run.status, "queued")
        self.assertIsNone(run.processed_file_id)
        mock_delay.assert_called_once()
        self.assertEqual(mock_delay.call_args.kwargs["run_id"], run.id)

    def test_esql_pack_task_registered(self):
        from processor import tasks

        self.assertTrue(hasattr(tasks, "run_esql_pack"))
        self.assertEqual(tasks.run_esql_pack.queue, "detections")

    def test_pack_run_skips_mft_when_host_has_no_mft_data(self):
        from processor.parsers.detection.esql_pack import run_esql_pack_for_host

        Detection.objects.create(
            name="platform_mft",
            type="sigma",
            content=MFT_SIGMA,
            source_repo="https://find-evil.app/pack/platform",
            source_path="platform/mft.yml",
            is_enabled=True,
        )

        def fake_has_data(_es, *, index, case_name, system_name):
            del _es, case_name, system_name
            return index != "mft"

        with (
            patch(
                "processor.parsers.detection.esql_pack.execute_esql_query",
                return_value={"columns": [], "values": []},
            ) as mock_esql,
            patch(
                "processor.parsers.detection.esql_pack.host_index_has_data",
                side_effect=fake_has_data,
            ),
            patch(
                "processor.parsers.detection.esql_pack.elasticsearch_client_from_settings",
                return_value=MagicMock(),
            ),
            patch("processor.parsers.detection.esql_pack.ensure_findings_index_and_alias"),
            patch(
                "processor.parsers.detection.esql_pack.bulk_upsert_findings",
                return_value=(0, 0),
            ) as mock_upsert,
        ):
            run = run_esql_pack_for_host(
                organization_id=self.org.id,
                system_id=self.host.id,
            )
        self.assertEqual(run.status, "completed")
        self.assertEqual(mock_esql.call_count, 1)
        query = mock_esql.call_args.args[0]
        self.assertIn("from evtx", query.lower())
        self.assertNotIn("from mft", query.lower())
        mock_upsert.assert_not_called()
