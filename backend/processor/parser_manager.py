import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Type

import psutil
from django.conf import settings

from .parsers.base_parser import BaseParser

logger = logging.getLogger(__name__)


@dataclass
class ParserConfig:
    case_id: str
    system_id: str
    parsers_list: List[str]
    task_id: str


@dataclass
class ParserStats:
    files_parsed: int = 0
    files_failed: int = 0
    total_files: int = 0


class ParserManager:
    """
    Manages the parsing and ingestion of files into Elasticsearch.
    Handles multiple parser types and maintains file status.
    """

    ES_CHUNK_SIZE: int = 20000  # Number of records to bulk index at once
    MEMORY_MULTIPLIER: float = 1.5  # Require 1.5x file size in available memory

    def __init__(self, config: ParserConfig):
        self.config = config
        self.stats = ParserStats()
        self.parser_registry: Dict[str, Type[BaseParser]] = {}
        self._register_parsers()

    @property
    def base_path(self) -> Path:
        """Get the base path for the case/system."""
        return Path(settings.MEDIA_ROOT) / self.config.case_id / self.config.system_id

    def get_files_to_parse(self) -> List[Path]:
        """Get list of files that need to be parsed based on parser types."""
        try:
            files_to_parse = []
            if not self.base_path.exists():
                logger.error(f"Base path does not exist: {self.base_path}")
                return []

            for file_path in self.base_path.rglob("*"):
                if file_path.is_file() and self.should_parse_file(file_path):
                    files_to_parse.append(file_path)

            self.stats.total_files = len(files_to_parse)
            return files_to_parse

        except Exception as e:
            logger.error(f"Error getting files to parse: {e}", exc_info=True)
            return []

    def should_parse_file(self, file_path: Path) -> bool:
        """Determine if a file should be parsed based on parsers list."""
        # Add logic to check file type against parser requirements
        return True  # Placeholder - implement actual logic

    def _register_parsers(self) -> None:
        """Register available parsers."""
        from .parsers.mft.mft import MFTParser

        self.parser_registry.update(
            {
                "mft": MFTParser,
                # Add other parsers here
            }
        )

    def process_files(self) -> None:
        """Process all files using appropriate parsers."""
        files = self.get_files_to_parse()

        for file_path in files:
            if self._check_memory_usage(file_path):
                logger.info(f"Waiting for memory to be available for {file_path}")
                continue

            parser_type = self._determine_parser_type(file_path)
            if parser_type and parser_type in self.parser_registry:
                parser_class = self.parser_registry[parser_type]
                parser = parser_class()

                try:
                    output_path = self._generate_output_path(file_path, parser_type)
                    result = parser.parse(file_path, output_path)

                    if result.success and result.parsed_data:
                        case_name, system_name = self._extract_case_system_info(file_path)
                        parser.process_to_elasticsearch(result.parsed_data, case_name, system_name)
                        self.stats.files_parsed += 1
                    else:
                        self.stats.files_failed += 1
                        logger.error(f"Failed to parse {file_path}: {result.error}")

                except Exception as e:
                    self.stats.files_failed += 1
                    logger.error(f"Error processing {file_path}: {e}")

    @lru_cache(maxsize=128)
    def _check_memory_usage(self, file_path: Path) -> bool:
        """Check if there's enough memory to process the file."""
        try:
            file_size = file_path.stat().st_size
            available_memory = psutil.virtual_memory().available

            return available_memory < (file_size * self.MEMORY_MULTIPLIER)

        except Exception as e:
            logger.error(f"Error checking memory usage: {e}", exc_info=True)
            return True  # Err on the side of caution
