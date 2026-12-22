"""The product model sees the playbook allowlist, without duplicate search tools."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.playbook_loader import load_playbook
from enterprise.investigation_assistant.tools.registry import (
    MODEL_ALIAS_TOOLS,
    MODEL_PACKAGE_TOOLS,
    chat_tool_schemas,
    chat_tool_schemas_for_names,
    model_visible_tool_names,
)
from processor.models import Organization
from processor.test_tenant_permissions import make_tenant


class ModelVisibleToolNameTests(TestCase):
    def test_aliases_are_hidden_and_case_writes_stay_server_side_only(self):
        playbook = load_playbook("platform-dfir-hunt", "1.1.0")
        visible = model_visible_tool_names(playbook.allowed_tools)
        self.assertTrue(MODEL_ALIAS_TOOLS.isdisjoint(visible))
        self.assertIn("search_org", visible)
        self.assertIn("inspect_record", visible)
        self.assertIn("get_timeline_window", visible)
        self.assertIn("pivot_entity", visible)
        self.assertIn("propose_lead", visible)
        self.assertNotIn("create_investigation_case", visible)
        self.assertIn("pivot_entity", visible)
        self.assertIn("get_timeline_window", visible)
        schemas = chat_tool_schemas_for_names(visible)
        names = {item["function"]["name"] for item in schemas}
        self.assertEqual(names, set(visible))
        self.assertLess(len(schemas), len(chat_tool_schemas()))

    def test_without_a_playbook_packaging_tools_are_omitted(self):
        visible = model_visible_tool_names(None)
        self.assertTrue(MODEL_PACKAGE_TOOLS.isdisjoint(visible))
        self.assertTrue(MODEL_ALIAS_TOOLS.isdisjoint(visible))
        self.assertIn("search_org", visible)

    @override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True, INVESTIGATION_AI_API_KEY="test-key")
    def test_side_chat_offers_playbook_tools_without_aliases(self):
        from unittest.mock import patch

        from enterprise.investigation_assistant.orchestrator import run_message_turn
        from enterprise.investigation_assistant.providers.base import LLMResponse
        from processor.models import InvestigationConversation

        org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        user = make_tenant("tool_list_user", org)
        conversation = InvestigationConversation.objects.create(
            id="conv_tools_001",
            organization=org,
            created_by=user,
            title="WS-01",
        )
        seen: dict = {}

        class _Provider:
            def chat(self, *, messages, tools, max_tokens):
                seen["tools"] = tools
                return LLMResponse(content="No new evidence on WS-01.", finish_reason="stop")

        with (
            patch(
                "enterprise.investigation_assistant.orchestrator.get_provider_for_organization",
                return_value=_Provider(),
            ),
            patch(
                "enterprise.investigation_assistant.orchestrator.provider_configured",
                return_value=True,
            ),
        ):
            run_message_turn(conversation=conversation, user_content="Anything on WS-01?")

        names = {item["function"]["name"] for item in seen["tools"]}
        self.assertTrue(MODEL_ALIAS_TOOLS.isdisjoint(names))
        self.assertIn("search_org", names)
        self.assertIn("propose_lead", names)
        self.assertNotIn("decode_base64_blob", names)
        self.assertNotIn("emulate_shellcode_speakeasy", names)
