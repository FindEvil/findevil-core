"""Tests for Core vs. Forensics edition boundary and Core limits (#687)."""

from __future__ import annotations

import ast
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth.models import User
from django.test import TestCase
from django.test.runner import DiscoverRunner
from rest_framework import status
from rest_framework.test import APIClient

from processor import edition, es_indices, tenant_es
from processor.models import Organization
from processor.test_runner import FindEvilTestRunner


class SharedEsIndicesTests(TestCase):
    def test_tenant_es_reexports_shared_indices(self) -> None:
        self.assertIs(tenant_es.CASE_ARTIFACT_ES_INDICES, es_indices.CASE_ARTIFACT_ES_INDICES)
        self.assertIn("mft", es_indices.CASE_ARTIFACT_ES_INDICES)
        self.assertIn("evtx-v2", es_indices.CASE_ARTIFACT_ES_INDICES)


class EditionResolutionTests(TestCase):
    @unittest.skipUnless(
        "enterprise" in settings.INSTALLED_APPS,
        "Requires proprietary enterprise app",
    )
    def test_forensics_edition_active_by_default_in_full_repo(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_EDITION", None)
            self.assertEqual(edition.get_edition(), edition.Edition.FORENSICS)
            self.assertTrue(edition.is_forensics_edition())
            self.assertFalse(edition.is_core_edition())
            self.assertIsNone(edition.core_organization_limit())
            self.assertIsNone(edition.core_teammate_limit())
            self.assertEqual(
                edition.edition_capabilities(),
                {
                    "edition": "forensics",
                    "multi_org_enabled": True,
                    "max_organizations": None,
                    "max_teammates": None,
                },
            )

    @unittest.skipUnless(
        "enterprise" in settings.INSTALLED_APPS,
        "Requires proprietary enterprise app",
    )
    def test_forensics_allows_multiple_orgs_and_more_than_three_users(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_EDITION", None)
            org1 = Organization.objects.create(name="Org One")
            org2 = Organization.objects.create(name="Org Two")
            self.assertNotEqual(org1.id, org2.id)
            for idx in range(4):
                User.objects.create_user(username=f"forensics_user_{idx}", password="pass")
            self.assertEqual(User.objects.filter(is_active=True).count(), 4)

    def test_fe_edition_core_switches_to_core_caps(self) -> None:
        with patch.dict(os.environ, {"FE_EDITION": "core"}):
            self.assertEqual(edition.get_edition(), edition.Edition.CORE)
            self.assertTrue(edition.is_core_edition())
            self.assertFalse(edition.is_forensics_edition())
            self.assertEqual(edition.core_organization_limit(), 1)
            self.assertEqual(edition.core_teammate_limit(), 3)
            self.assertFalse(edition.get_cluster_config().is_clustered)
            self.assertEqual(
                edition.edition_capabilities(),
                {
                    "edition": "core",
                    "multi_org_enabled": False,
                    "max_organizations": 1,
                    "max_teammates": 3,
                },
            )

    def test_missing_enterprise_provider_fails_closed_to_core(self) -> None:
        previous = edition._registered_provider
        try:
            edition.clear_edition_provider()
            with patch.dict(os.environ, {"FE_EDITION": "forensics"}):
                self.assertEqual(edition.get_edition(), edition.Edition.CORE)
                self.assertTrue(edition.is_core_edition())
                self.assertEqual(edition.core_organization_limit(), 1)
                self.assertEqual(edition.core_teammate_limit(), 3)
        finally:
            if previous is not None:
                edition.register_edition_provider(previous)
            else:
                edition.clear_edition_provider()

    def test_test_runner_respects_explicit_core_edition(self) -> None:
        previous = edition._registered_provider
        runner = FindEvilTestRunner(verbosity=0)
        try:
            edition.clear_edition_provider()
            with (
                patch.object(DiscoverRunner, "setup_test_environment"),
                patch.object(DiscoverRunner, "teardown_test_environment"),
            ):
                with patch.dict(os.environ, {"FE_EDITION": "core"}, clear=False):
                    runner.setup_test_environment()
                    self.assertTrue(edition.is_core_edition())
                    self.assertFalse(runner._installed_test_provider)
                    runner.teardown_test_environment()

                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("FE_EDITION", None)
                    runner.setup_test_environment()
                    self.assertTrue(edition.is_forensics_edition())
                    self.assertTrue(runner._installed_test_provider)
                    runner.teardown_test_environment()
                    self.assertTrue(edition.is_core_edition())
                    self.assertFalse(runner._installed_test_provider)
        finally:
            if previous is not None:
                edition.register_edition_provider(previous)
            else:
                edition.clear_edition_provider()


class CoreSingleOrganizationLimitTests(TestCase):
    def setUp(self) -> None:
        self.staff = User.objects.create_user(
            username="staff_admin", password="pass", is_staff=True
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.staff)

    def test_core_allows_one_org_and_blocks_second_via_api_and_orm(self) -> None:
        with patch.dict(os.environ, {"FE_EDITION": "core"}):
            first = self.client.post("/api/organizations/", {"name": "Primary Org"}, format="json")
            self.assertEqual(first.status_code, status.HTTP_201_CREATED)

            # Updating the existing single organization remains allowed.
            org = Organization.objects.get()
            org.name = "Primary Org Renamed"
            org.save()

            second = self.client.post("/api/organizations/", {"name": "Second Org"}, format="json")
            self.assertEqual(second.status_code, status.HTTP_403_FORBIDDEN)
            self.assertEqual(second.json()["code"], edition.CORE_ORGANIZATION_LIMIT_CODE)

            legacy_second = self.client.post("/create_case/", {"name": "Second Org"}, format="json")
            self.assertEqual(legacy_second.status_code, status.HTTP_403_FORBIDDEN)
            self.assertEqual(legacy_second.json()["code"], edition.CORE_ORGANIZATION_LIMIT_CODE)

            with self.assertRaises(edition.CoreLimitExceeded) as ctx:
                Organization.objects.create(name="Orm Second Org")
            self.assertEqual(ctx.exception.limit_code, edition.CORE_ORGANIZATION_LIMIT_CODE)

            with self.assertRaises(edition.CoreLimitExceeded) as explicit_ctx:
                Organization.objects.create(id=org.id + 100, name="Explicit PK Org")
            self.assertEqual(
                explicit_ctx.exception.limit_code, edition.CORE_ORGANIZATION_LIMIT_CODE
            )


class CoreTeammateLimitTests(TestCase):
    def test_core_enforces_three_active_teammates_cap(self) -> None:
        with patch.dict(os.environ, {"FE_EDITION": "core"}):
            u1 = User.objects.create_user(username="alice", password="pass")
            u2 = User.objects.create_user(username="bob", password="pass")
            u3 = User.objects.create_user(username="carol", password="pass")

            # Updating existing active users succeeds at the 3-user cap.
            u1.first_name = "Alice"
            u1.save()
            u2.save(update_fields=["last_login"])

            # A 4th active user is blocked.
            with self.assertRaises(edition.CoreLimitExceeded) as ctx:
                User.objects.create_user(username="dave", password="pass")
            self.assertEqual(ctx.exception.limit_code, edition.CORE_TEAMMATE_LIMIT_CODE)

            # An inactive user may still exist, but activating it at cap is blocked.
            u4 = User.objects.create_user(
                username="dave_inactive", password="pass", is_active=False
            )
            u4.is_active = True
            with self.assertRaises(edition.CoreLimitExceeded):
                u4.save()

            # Deactivating an existing active user frees a seat.
            u3.is_active = False
            u3.save(update_fields=["is_active"])
            u4.is_active = True
            u4.save()
            self.assertEqual(User.objects.filter(is_active=True).count(), 3)


class ProcessorEnterpriseBoundaryTests(TestCase):
    def test_processor_never_imports_enterprise(self) -> None:
        processor_dir = Path(__file__).resolve().parent
        offenders: list[str] = []
        for py_file in sorted(processor_dir.rglob("*.py")):
            if py_file.name.startswith("test_"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "enterprise" or alias.name.startswith("enterprise."):
                            offenders.append(f"{py_file.relative_to(processor_dir)}:{node.lineno}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "enterprise" or mod.startswith("enterprise."):
                        offenders.append(f"{py_file.relative_to(processor_dir)}:{node.lineno}")
        self.assertEqual(offenders, [])
