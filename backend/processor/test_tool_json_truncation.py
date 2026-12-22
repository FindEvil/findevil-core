"""Tool payloads sent to the model stay valid JSON when they are shortened."""

from __future__ import annotations

import json

from django.test import SimpleTestCase

from enterprise.investigation_assistant.tools.executors import (
    ToolExecutionResult,
    _maybe_truncate,
    clip_json_for_model,
)
from enterprise.investigation_assistant.triage_orchestrator import (
    _MAX_TOOL_MESSAGE_CHARS,
    _tool_payload_for_model,
)


class ClipJsonForModelTests(SimpleTestCase):
    def test_get_document_scriptblock_stays_parseable(self):
        script = "Write-Host 'WS-01 contoso\\alice'\n" + ("A" * 20000)
        payload = {
            "_index": "evtx",
            "_id": "doc-4104-ws01",
            "_source": {
                "search_blob": script,
                "unmapped": {"evtx_event_data": {"ScriptBlockText": script}},
            },
        }
        text = _tool_payload_for_model(payload)
        self.assertLessEqual(len(text), _MAX_TOOL_MESSAGE_CHARS)
        parsed = json.loads(text)
        self.assertTrue(parsed.get("truncated"))
        block = parsed["_source"]["unmapped"]["evtx_event_data"]["ScriptBlockText"]
        self.assertIn("WS-01", block)
        self.assertLess(len(block), len(script))
        self.assertNotIn("…[truncated]", text)

    def test_short_payload_is_unchanged_and_not_marked_truncated(self):
        payload = {"_id": "doc-1", "search_blob": "7045 service on WS-01"}
        text = clip_json_for_model(payload, 4000)
        self.assertEqual(json.loads(text), payload)

    def test_executor_byte_cap_returns_object_not_sliced_preview(self):
        script = "B" * 5000
        result = ToolExecutionResult(
            status="ok",
            payload={"_source": {"ScriptBlockText": script}},
        )
        clipped = _maybe_truncate(result, max_bytes=400)
        self.assertEqual(clipped.status, "truncated")
        self.assertIsInstance(clipped.payload, dict)
        encoded = json.dumps(clipped.payload)
        json.loads(encoded)
        self.assertTrue(clipped.payload.get("truncated"))
        self.assertLess(len(clipped.payload["_source"]["ScriptBlockText"]), len(script))
