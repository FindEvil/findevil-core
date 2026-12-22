import os

from celery import Celery

# Set the default Django settings module for the 'celery' program.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")

app = Celery("file_processor")

# Using a string here means the worker doesn't have to serialize
# the configuration object to child processes.
app.config_from_object("django.conf:settings", namespace="CELERY")

# Load task modules from all registered Django apps.
app.autodiscover_tasks(["processor"])

# Periodic Falcon host inventory sync (requires `celery beat`; see docker-compose).
app.conf.beat_schedule = {
    "sync-all-falcon-hosts-periodic": {
        "task": "processor.tasks.sync_all_falcon_integrations",
        "schedule": 1800.0,
        "options": {"expires": 1790},
    },
    # Spec v3: agent sync default interval 15 minutes.
    "sync-all-velociraptor-agents-periodic": {
        "task": "processor.tasks.sync_all_velociraptor_agents",
        "schedule": 900.0,
        "options": {"expires": 890},
    },
    # Spec v3: alerts import default interval 5 minutes (override via env).
    "import-all-velociraptor-alerts-periodic": {
        "task": "processor.tasks.import_all_velociraptor_alerts",
        "schedule": float(os.environ.get("VELOCIRAPTOR_ALERTS_SYNC_INTERVAL_SECONDS", "300")),
        "options": {"expires": 290},
    },
    "poll-all-velociraptor-collections-periodic": {
        "task": "processor.tasks.poll_all_velociraptor_collection_jobs",
        "schedule": float(os.environ.get("VELOCIRAPTOR_COLLECTION_POLL_INTERVAL_SECONDS", "300")),
        "options": {"expires": 290},
    },
    "refresh-all-sentinelone-capabilities-daily": {
        "task": "processor.tasks.refresh_all_sentinelone_capabilities",
        "schedule": 86400.0,
    },
    "refresh-org-storage-usage": {
        "task": "processor.tasks.refresh_all_org_storage_usage",
        "schedule": 86400.0,
    },
    "reconcile-stale-parsing-periodic": {
        "task": "processor.tasks.reconcile_stale_parsing_all_systems",
        "schedule": 60.0,
        "options": {"expires": 55},
    },
    "collect-all-bec-integrations-periodic": {
        "task": "processor.tasks.collect_all_bec_integrations",
        "schedule": float(os.environ.get("BEC_COLLECTION_INTERVAL_SECONDS", "3600")),
        "options": {"expires": 3500},
    },
}


@app.task(bind=True, ignore_result=True)
def debug_task(self):
    print(f"Request: {self.request!r}")
