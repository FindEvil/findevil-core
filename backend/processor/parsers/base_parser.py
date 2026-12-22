import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from time import perf_counter
from typing import Any, Dict, List, Optional

from elasticsearch import Elasticsearch, helpers

from processor.elasticsearch_client import (
    elasticsearch_client_from_settings,
    reset_elasticsearch_client_cache,
)

from .bulk_limits import bulk_chunk_size, bulk_max_chunk_bytes
from .es_index_settings import apply_default_index_settings
from .es_readiness_cache import is_es_ready_cached, mark_es_ready
from .search_blob import finalize_bulk_actions, merge_search_blob_mapping

logger = logging.getLogger(__name__)

# Backward compatibility for tests/modules that imported the factory from base_parser.
__all__ = ["elasticsearch_client_from_settings", "reset_elasticsearch_client_cache"]


@dataclass
class ParserResult:
    success: bool
    output_file: Optional[str] = None
    parsed_data: Optional[Any] = None
    error: Optional[str] = None


class BaseParser(ABC):
    """Base class for all parsers with common functionality."""

    def __init__(self, es_client: Optional[Elasticsearch] = None):
        self.es = es_client or elasticsearch_client_from_settings()

    def parse(self, input_file: Path, output_file: Path) -> ParserResult:
        """Common parse method that uses Celery for all parsers."""
        try:
            # Create output directory if it doesn't exist
            output_file.parent.mkdir(parents=True, exist_ok=True)

            # Extract case and system names from input path
            case_name = input_file.parts[input_file.parts.index("media") + 1]
            system_name = input_file.parts[input_file.parts.index("media") + 2]

            # Get the parser's module path and class name
            module_path = self.__class__.__module__
            class_name = self.__class__.__name__

            # Import the task here to avoid circular import
            from ..tasks import process_parser_task

            # Start Celery task
            task = process_parser_task.delay(
                str(input_file), str(output_file), case_name, system_name, module_path, class_name
            )

            return ParserResult(
                success=True, output_file=str(output_file), parsed_data={"task_id": task.id}
            )

        except Exception as e:
            return ParserResult(success=False, error=str(e))

    def create_index_if_not_exists(self, index_name: str, mapping: Dict) -> None:
        """Create index if it doesn't exist with retry logic."""
        if is_es_ready_cached(self.es, "index", index_name):
            return
        merge_search_blob_mapping(mapping)
        apply_default_index_settings(index_name, mapping)
        max_retries = 3
        retry_delay = 5  # seconds

        for attempt in range(max_retries):
            try:
                if not self.es.indices.exists(index=index_name):
                    self.es.indices.create(index=index_name, body=mapping)
                    logger.info(f"Created index '{index_name}'")
                mark_es_ready(self.es, "index", index_name)
                return
            except Exception as e:
                if attempt == max_retries - 1:
                    raise
                logger.warning(
                    f"Attempt {attempt + 1} failed: {e}. Retrying in {retry_delay} seconds..."
                )
                time.sleep(retry_delay)

    def bulk_index_documents(self, actions: List[Dict], chunk_size: int = 500) -> tuple[int, int]:
        """Common bulk indexing functionality with error handling."""
        try:
            limited_chunk = bulk_chunk_size(chunk_size)
            success, errors = helpers.bulk(
                self.es,
                actions,
                chunk_size=limited_chunk,
                max_chunk_bytes=bulk_max_chunk_bytes(),
                request_timeout=120,
                max_retries=5,
                raise_on_error=False,
                stats_only=False,
                refresh=False,
            )

            if isinstance(errors, int):
                failed_count = errors
                failed_details: List[Dict[str, Any]] = []
            else:
                failed_details = list(errors or [])
                failed_count = len(failed_details)

            if failed_count > 0:
                logger.error("Failed to index %d documents", failed_count)
                for item in failed_details[:20]:
                    op = next(iter(item.values()), {}) if isinstance(item, dict) else {}
                    if not isinstance(op, dict):
                        op = {}
                    error = op.get("error") or {}
                    doc_id = op.get("_id", "")
                    if isinstance(error, dict):
                        logger.error(
                            "Error indexing document _id=%s: %s - %s",
                            doc_id,
                            error.get("type"),
                            error.get("reason"),
                        )
                    else:
                        logger.error("Error indexing document _id=%s: %s", doc_id, error)

            return success, failed_count

        except Exception as e:
            logger.error(f"Error during bulk indexing: {e}")
            raise

    def create_aliases(self, case_name: str, system_name: str, index_name: str) -> None:
        """Create Elasticsearch aliases for case and system."""
        cache_key = f"{index_name}|{case_name}|{system_name}"
        if is_es_ready_cached(self.es, "alias", cache_key):
            return
        safe_case_alias = re.sub(r"[^A-Za-z0-9._-]+", "_", case_name).strip("._-") or "unknown"
        safe_system_alias = re.sub(r"[^A-Za-z0-9._-]+", "_", system_name).strip("._-") or "unknown"
        aliases = [
            {
                "add": {
                    "index": index_name,
                    "alias": f"case_{safe_case_alias}",
                    "filter": {"term": {"case_name": case_name}},
                }
            },
            {
                "add": {
                    "index": index_name,
                    "alias": f"system_{safe_system_alias}",
                    "filter": {"term": {"system_name": system_name}},
                }
            },
        ]
        self.es.indices.update_aliases(body={"actions": aliases})
        mark_es_ready(self.es, "alias", cache_key)
        logger.info(f"Created aliases for case '{case_name}' and system '{system_name}'")

    def process_to_elasticsearch(
        self, data: Any, case_name: str, system_name: str, from_string: bool = False
    ) -> tuple[bool, Dict]:
        """Base implementation for processing data to Elasticsearch."""
        from .stage_timing import time_block

        total_start_time = perf_counter()

        try:
            # Create index with mapping (should be implemented by child class)
            mapping = self.get_index_mapping()
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)

            # Process records into actions (should be implemented by child class)
            with time_block("map"):
                actions = self.prepare_actions(data, case_name, system_name)
                finalize_bulk_actions(actions)

            # Bulk index the documents
            with time_block("bulk"):
                total_records, failed = self.bulk_index_documents(actions)

            # Create aliases
            self.create_aliases(case_name, system_name, self.INDEX_NAME)

            total_time = perf_counter() - total_start_time

            failed_count = failed if isinstance(failed, int) else 0
            stats = {
                "total_records": total_records,
                "failed_records": failed_count,
                "total_time": str(timedelta(seconds=total_time)),
                "records_per_second": f"{total_records / total_time:,.2f}"
                if total_time > 0
                else "0.00",
            }

            return True, stats

        except Exception as e:
            error_msg = f"Error processing to Elasticsearch after {timedelta(seconds=perf_counter() - total_start_time)}: {e}"
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    @abstractmethod
    def get_index_mapping(self) -> Dict:
        """Return the Elasticsearch mapping for this parser's index."""
        pass

    @abstractmethod
    def prepare_actions(self, data: Any, case_name: str, system_name: str) -> List[Dict]:
        """Prepare the actions for bulk indexing."""
        pass
