"""seed_smoke_data must leave Contoso ready for signed-in e2e (AI + investigation case)."""

from __future__ import annotations

import os
import unittest
from io import StringIO
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase, override_settings

from processor.management.commands.seed_smoke_data import SMOKE_CASE_ID, SMOKE_CASE_TITLE
from processor.models import InvestigationCase, Organization


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class SeedSmokeDataTests(TestCase):
    @unittest.skipIf(
        os.environ.get("FE_EDITION", "").strip().lower() == "core",
        "Investigation AI is Forensics-only",
    )
    def test_seed_enables_ai_and_creates_contoso_case(self):
        out = StringIO()
        call_command(
            "seed_smoke_data",
            username="e2e_seed_user",
            password="unused-in-assert",
            skip_elasticsearch=True,
            stdout=out,
        )

        org = Organization.objects.get(folder_path="contoso")
        self.assertTrue(org.investigation_ai_enabled)

        case = InvestigationCase.objects.get(id=SMOKE_CASE_ID)
        self.assertEqual(case.organization_id, org.id)
        self.assertEqual(case.title, SMOKE_CASE_TITLE)
        self.assertEqual(case.status, InvestigationCase.STATUS_OPEN)

        user = get_user_model().objects.get(username="e2e_seed_user")
        self.assertTrue(user.is_staff)

        # Idempotent second run
        call_command(
            "seed_smoke_data",
            username="e2e_seed_user",
            password="unused-in-assert",
            skip_elasticsearch=True,
            stdout=StringIO(),
        )
        self.assertEqual(InvestigationCase.objects.filter(id=SMOKE_CASE_ID).count(), 1)

    def test_seed_succeeds_in_core_single_org_mode(self):
        out = StringIO()
        with patch.dict(os.environ, {"FE_EDITION": "core"}, clear=False):
            call_command(
                "seed_smoke_data",
                username="core_seed_user",
                password="unused-in-assert",
                skip_elasticsearch=True,
                stdout=out,
            )

        self.assertEqual(Organization.objects.count(), 1)
        self.assertEqual(Organization.objects.get().folder_path, "contoso")
        self.assertIn("Fabrikam skipped", out.getvalue())
