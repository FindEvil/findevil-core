"""Celery workers recycle and the containers have a memory cap."""

from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase


class WorkerMemoryCapTests(SimpleTestCase):
    def test_worker_recycles_around_one_and_a_half_gigabytes(self):
        self.assertEqual(settings.CELERY_WORKER_MAX_TASKS_PER_CHILD, 50)
        self.assertEqual(settings.CELERY_WORKER_MAX_MEMORY_PER_CHILD, 1_500_000)

    def test_compose_caps_worker_containers(self):
        compose = Path(__file__).resolve().parents[2] / "docker-compose.yml"
        text = compose.read_text(encoding="utf-8")
        self.assertGreaterEqual(text.count("mem_limit: ${CELERY_MEM_LIMIT:-2g}"), 8)
        self.assertIn("mem_limit: ${CELERY_BEAT_MEM_LIMIT:-512m}", text)
