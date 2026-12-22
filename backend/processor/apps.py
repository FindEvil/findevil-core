from django.apps import AppConfig


class ProcessorConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "processor"

    def ready(self):
        from processor.sigma_mitre_cache import ensure_sigma_mitre_cache

        ensure_sigma_mitre_cache()

        from django.db.backends.signals import connection_created

        from . import signals  # noqa: F401
        from .edr_connectors.velociraptor.address_policy import log_address_policy_at_startup

        log_address_policy_at_startup()

        try:
            from .prod_checks import run_aws_prod_startup_checks
        except ModuleNotFoundError:
            pass
        else:
            run_aws_prod_startup_checks()

        def _enable_sqlite_wal(sender, connection, **kwargs):
            if connection.vendor != "sqlite":
                return
            with connection.cursor() as cursor:
                cursor.execute("PRAGMA journal_mode=WAL;")

        connection_created.connect(_enable_sqlite_wal)
