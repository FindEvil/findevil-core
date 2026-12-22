"""Chat-completions LLM client (Ollama / platform gateway)."""

from __future__ import annotations

from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from enterprise.investigation_assistant.providers import (
    ChatCompletionsProvider,
    ChatMessage,
    get_provider,
)
from enterprise.investigation_assistant.providers.chat_completions import (
    _parse_completion,
    _serialize_message,
)
from enterprise.investigation_assistant.providers.config import (
    resolve_api_key,
    resolve_base_url,
    resolve_model,
    resolve_platform_llm,
)


@override_settings(
    LLM_ENVIRONMENT="local",
    INVESTIGATION_AI_API_KEY="",
    INVESTIGATION_AI_BASE_URL="",
    INVESTIGATION_AI_MODEL="",
)
class LocalOllamaConfigTests(SimpleTestCase):
    def test_local_defaults(self):
        cfg = resolve_platform_llm()
        self.assertEqual(cfg.environment, "local")
        self.assertEqual(cfg.provider, "chat_completions")
        self.assertEqual(resolve_api_key(), "ollama")
        self.assertEqual(resolve_model(), "llama3.1")
        self.assertIn("11434", resolve_base_url())
        self.assertIsInstance(get_provider(), ChatCompletionsProvider)


@override_settings(
    LLM_ENVIRONMENT="production",
    INVESTIGATION_AI_API_KEY="prod-key",
    INVESTIGATION_AI_BASE_URL="https://llm.example/v1",
    INVESTIGATION_AI_MODEL="findevil-assistant",
)
class ProductionConfigTests(SimpleTestCase):
    def test_production_env_overrides(self):
        cfg = resolve_platform_llm()
        self.assertEqual(cfg.environment, "production")
        self.assertEqual(cfg.api_key, "prod-key")
        self.assertEqual(cfg.model, "findevil-assistant")
        self.assertEqual(cfg.base_url, "https://llm.example/v1")


class ChatCompletionsAdapterTests(SimpleTestCase):
    def test_serialize_tool_message(self):
        from enterprise.investigation_assistant.providers.base import ToolCallRequest

        msg = _serialize_message(
            ChatMessage(
                role="assistant",
                content=None,
                tool_calls=[ToolCallRequest(id="c1", name="search_events", arguments={"q": "foo"})],
            )
        )
        self.assertEqual(msg["role"], "assistant")
        self.assertEqual(msg["tool_calls"][0]["function"]["name"], "search_events")

    def test_parse_completion_with_tools(self):
        resp = _parse_completion(
            {
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "t1",
                                    "type": "function",
                                    "function": {
                                        "name": "list_findings",
                                        "arguments": '{"limit": 5}',
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 3},
            }
        )
        self.assertEqual(len(resp.tool_calls), 1)
        self.assertEqual(resp.tool_calls[0].name, "list_findings")
        self.assertEqual(resp.tool_calls[0].arguments, {"limit": 5})
        self.assertEqual(resp.tokens_in, 10)
        self.assertEqual(resp.tokens_out, 3)

    def test_parse_completion_strips_non_english_scripts(self):
        resp = _parse_completion(
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "List findings for WS-01. 范冰春",
                            "tool_calls": [
                                {
                                    "id": "t1",
                                    "type": "function",
                                    "function": {
                                        "name": "propose_lead",
                                        "arguments": (
                                            '{"title": "Lateral on WS-01 测试",'
                                            '"summary": "English summary",'
                                            '"citations": []}'
                                        ),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {},
            }
        )
        self.assertEqual(resp.content, "List findings for WS-01.")
        self.assertNotIn("范", resp.content or "")
        self.assertEqual(resp.tool_calls[0].arguments["title"], "Lateral on WS-01")
        self.assertEqual(resp.tool_calls[0].arguments["summary"], "English summary")

    @patch("enterprise.investigation_assistant.providers.chat_completions.http_json_request")
    def test_chat_posts_to_completions(self, mock_http):
        mock_http.return_value = {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": "hello"},
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }
        provider = ChatCompletionsProvider(
            api_key="k",
            base_url="http://localhost:11434/v1",
            model="llama3.1",
        )
        out = provider.chat(
            messages=[ChatMessage(role="user", content="hi")],
            tools=[],
            max_tokens=64,
        )
        self.assertEqual(out.content, "hello")
        url = mock_http.call_args.kwargs["url"]
        self.assertTrue(url.endswith("/chat/completions"))
        self.assertEqual(mock_http.call_args.kwargs["payload"]["temperature"], 0.0)
