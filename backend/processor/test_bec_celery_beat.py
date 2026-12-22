from django.test import SimpleTestCase

from file_processor.celery import app


class BecCeleryBeatTests(SimpleTestCase):
    def test_beat_schedule_has_bec_collection(self):
        entry = app.conf.beat_schedule["collect-all-bec-integrations-periodic"]
        self.assertEqual(entry["task"], "processor.tasks.collect_all_bec_integrations")
