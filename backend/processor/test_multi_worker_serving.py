"""Multi-worker ASGI serving, Gunicorn config, and WebSocket fan-out tests (#720 T7)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from channels.testing import WebsocketCommunicator
from django.conf import settings
from django.contrib.auth.models import User
from django.test import SimpleTestCase, TransactionTestCase, override_settings
from rest_framework_simplejwt.tokens import AccessToken

from file_processor.asgi import application
from file_processor.settings import _postgres_config
from processor.fe_env import legacy_env_name
from processor.models import Organization, System, UserProfile
from processor.tenant_permissions import progress_group_for_system

REPO_ROOT = Path(__file__).resolve().parents[2]
GUNICORN_CONF_PATH = REPO_ROOT / "backend" / "gunicorn.conf.py"


def _load_gunicorn_conf():
    spec = importlib.util.spec_from_file_location("fe_gunicorn_conf", GUNICORN_CONF_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GunicornConfigTests(SimpleTestCase):
    def test_defaults_and_worker_sizing(self):
        conf = _load_gunicorn_conf()
        self.assertEqual(conf.bind, "0.0.0.0:8000")
        self.assertEqual(conf.worker_class, "uvicorn_worker.UvicornWorker")
        self.assertFalse(conf.preload_app)
        self.assertGreaterEqual(conf.timeout, 120)
        self.assertGreater(conf.max_requests, 0)

        self.assertEqual(conf.resolve_workers({}), 2)
        self.assertEqual(conf.resolve_workers({"FE_SMALL": "0"}), 2)
        self.assertEqual(conf.resolve_workers({"FE_SMALL": "1"}), 1)
        self.assertEqual(conf.resolve_workers({"FE_SMALL": "true"}), 1)
        self.assertEqual(conf.resolve_workers({legacy_env_name("FE_SMALL"): "yes"}), 1)
        self.assertEqual(conf.resolve_workers({"WEB_CONCURRENCY": "4"}), 4)
        self.assertEqual(conf.resolve_workers({"FE_SMALL": "1", "WEB_CONCURRENCY": "3"}), 3)
        self.assertEqual(conf.resolve_workers({"GUNICORN_WORKERS": "3"}), 3)
        self.assertEqual(
            conf.resolve_workers({"WEB_CONCURRENCY": "0", "GUNICORN_WORKERS": "abc"}), 2
        )
        self.assertEqual(conf.resolve_workers({"WEB_CONCURRENCY": "-2"}), 2)

    def test_post_fork_closes_db_connections(self):
        conf = _load_gunicorn_conf()
        with patch("django.db.connections.close_all") as mock_close_all:
            conf.post_fork(None, None)
        mock_close_all.assert_called_once_with()

    def test_post_fork_resets_loaded_es_client_cache_if_present(self):
        conf = _load_gunicorn_conf()
        fake_called = []

        class _FakeBaseParser:
            @staticmethod
            def reset_elasticsearch_client_cache():
                fake_called.append(True)

        with (
            patch.dict(sys.modules, {"processor.parsers.base_parser": _FakeBaseParser}),
            patch("django.db.connections.close_all"),
        ):
            conf.post_fork(None, None)

        self.assertEqual(fake_called, [True])


class MultiWorkerSettingsAndPackagingTests(SimpleTestCase):
    def test_channel_layer_uses_redis_backend(self):
        self.assertEqual(
            settings.CHANNEL_LAYERS["default"]["BACKEND"],
            "channels_redis.core.RedisChannelLayer",
        )

    def test_postgres_config_enables_conn_health_checks(self):
        with patch.dict("os.environ", {"CONN_MAX_AGE": "45"}):
            cfg = _postgres_config(
                host="postgres",
                port="5432",
                name="findevil",
                user="findevil",
                password="secret",
            )
        self.assertTrue(cfg["CONN_HEALTH_CHECKS"])
        self.assertEqual(cfg["CONN_MAX_AGE"], 45)

    def test_dockerfile_and_compose_wire_gunicorn_uvicorn_worker(self):
        dockerfile = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn(
            "COPY backend/manage.py backend/docker-entrypoint.sh backend/gunicorn.conf.py /app/",
            dockerfile,
        )
        self.assertIn(
            'CMD ["gunicorn", "-c", "/app/gunicorn.conf.py", "file_processor.asgi:application"]',
            dockerfile,
        )

        for compose_name in ("docker-compose.yml", "docker-compose.core.yml"):
            compose_text = (REPO_ROOT / compose_name).read_text(encoding="utf-8")
            self.assertIn("WEB_CONCURRENCY: ${WEB_CONCURRENCY:-2}", compose_text, compose_name)
            self.assertIn("max_connections=200", compose_text, compose_name)

        requirements = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        for pkg in (
            "daphne==",
            "gunicorn==",
            "h11==",
            "uvicorn==",
            "uvicorn-worker==",
            "websockets==",
        ):
            self.assertIn(pkg, requirements)


class ProgressWebSocketFanOutTests(TransactionTestCase):
    def test_multiple_consumers_receive_group_progress_updates(self):
        org = Organization.objects.create(name="contoso", folder_path="contoso")
        system = System.objects.create(organization=org, name="WS-01", folder_path="WS-01")
        user = User.objects.create_user(username="analyst", password="pass")
        profile, _ = UserProfile.get_or_create_for_user(user)
        profile.organization = org
        profile.save(update_fields=["organization"])
        token = str(AccessToken.for_user(user))

        async def _exercise():
            path = f"/ws/progress/?token={token}&system_id={system.id}"
            comm_worker_1 = WebsocketCommunicator(application, path)
            comm_worker_2 = WebsocketCommunicator(application, path)

            connected_1, _ = await comm_worker_1.connect()
            connected_2, _ = await comm_worker_2.connect()
            self.assertTrue(connected_1)
            self.assertTrue(connected_2)

            try:
                layer = get_channel_layer()
                await layer.group_send(
                    progress_group_for_system(system.id),
                    {
                        "type": "progress_message",
                        "message": json.dumps({"system_id": system.id, "progress": 50}),
                    },
                )

                payload_1 = json.loads(await comm_worker_1.receive_from(timeout=2))
                payload_2 = json.loads(await comm_worker_2.receive_from(timeout=2))

                for payload in (payload_1, payload_2):
                    self.assertEqual(payload["type"], "parsing_progress")
                    self.assertEqual(payload["system_id"], system.id)
                    self.assertEqual(payload["progress"], 50)
            finally:
                await comm_worker_1.disconnect()
                await comm_worker_2.disconnect()

        with override_settings(
            CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
        ):
            async_to_sync(_exercise)()
