"""apply_parsers must resolve systems by media folder_path segments."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from processor.models import Organization, System


@override_settings(MEDIA_ROOT="/tmp/fe-test-media")
class ApplyParsersFolderPathTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Contoso",
            folder_path="contoso",
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS-PROOF-NEW",
            folder_path="WS-PROOF-NEW",
            os="Windows",
        )

    @patch("processor.file_identification.current_app")
    @patch("processor.parser_registry.resolve_parser")
    def test_lookup_uses_folder_path_not_display_name(self, _resolve, mock_app):
        mock_app.send_task.return_value = MagicMock(id="task-1")
        from processor.file_identification import apply_parsers

        stats, _ = apply_parsers(
            "/tmp/fe-test-media/media/contoso/WS-PROOF-NEW/raw/$MFT",
            "MFT",
            {"parser": "mft2es", "parser_params": ""},
            "/tmp/fe-test-media/media/contoso/WS-PROOF-NEW",
        )
        self.assertEqual(stats["task_id"], "task-1")
        mock_app.send_task.assert_called_once()
        kwargs = mock_app.send_task.call_args.kwargs["kwargs"]
        self.assertEqual(kwargs["system_id"], self.system.id)
