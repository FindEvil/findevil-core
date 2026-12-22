"""Custom Django test runner allowing legacy multi-org tests when running full suite in Core."""

from __future__ import annotations

import os
from typing import Any

from django.test.runner import DiscoverRunner

from processor import edition

_TEST_MULTI_ORG_PROVIDER = edition.EditionProvider(
    edition=edition.Edition.FORENSICS,
    access_policy=edition.CoreAccessPolicy(),
    search_scoper=edition.CoreSearchScoper(),
    audit_sink=edition.CoreAuditSink(),
    storage_quota_policy=edition.CoreStorageQuotaPolicy(),
    cluster_config=edition.CoreClusterConfig(),
)


class FindEvilTestRunner(DiscoverRunner):
    """Enable multi-org setup in legacy unit tests unless FE_EDITION=core is explicit."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._installed_test_provider = False

    def setup_test_environment(self, **kwargs: Any) -> None:
        super().setup_test_environment(**kwargs)
        override = os.environ.get("FE_EDITION", "").strip().lower()
        if edition._registered_provider is None and override != edition.Edition.CORE.value:
            edition.register_edition_provider(_TEST_MULTI_ORG_PROVIDER)
            self._installed_test_provider = True

    def teardown_test_environment(self, **kwargs: Any) -> None:
        try:
            if self._installed_test_provider:
                edition.clear_edition_provider()
                self._installed_test_provider = False
        finally:
            super().teardown_test_environment(**kwargs)
