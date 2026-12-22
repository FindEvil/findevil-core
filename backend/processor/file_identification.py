import logging
import os
import re
import traceback

import magic
from celery import current_app

logger = logging.getLogger(__name__)


def identify_file(file_path, scanner_config):
    """Identify if a file matches a scanner configuration"""
    file_name = os.path.basename(file_path)
    file_type = magic.from_file(file_path, mime=True)

    logger.info(f"Identifying file: {file_name} (mime-type: {file_type})")
    logger.info(
        f"Using scanner config: {scanner_config.get('name', 'Unknown')} ({scanner_config.get('scan_type', 'Unknown')})"
    )

    # Skip macOS specific files and directories
    if "/__MACOSX/" in file_path or file_name.startswith("._") or file_name == ".DS_Store":
        logger.debug(f"Skipping macOS system file: {file_path}")
        return None, None

    if scanner_config["scan_type"] == "NAME":
        logger.debug(f"Checking exact name match: {scanner_config['pattern']} == {file_name}")
        if scanner_config["pattern"] == file_name:
            logger.info(f"Matched {file_name} with {scanner_config['name']} (exact name)")
            return scanner_config["file_type"], {
                "parser": scanner_config["parser"],
                "parser_params": scanner_config.get("parser_params", ""),
            }

    elif scanner_config["scan_type"] == "HEX":
        try:
            with open(file_path, "rb") as f:
                header = f.read(len(scanner_config["pattern"]) // 2)
                header_hex = header.hex()
                logger.debug(
                    f"Checking hex pattern: {scanner_config['pattern'].lower()} in {header_hex}"
                )
                if header_hex.startswith(scanner_config["pattern"].lower()):
                    logger.info(f"Matched {file_name} with {scanner_config['name']} (hex pattern)")
                    return scanner_config["file_type"], {
                        "parser": scanner_config["parser"],
                        "parser_params": scanner_config.get("parser_params", ""),
                    }
        except Exception as e:
            logger.error(f"Error reading file for hex match: {str(e)}")

    elif scanner_config["scan_type"] == "REGEX":
        try:
            pattern = re.compile(scanner_config["pattern"])
            logger.debug(f"Checking regex pattern: {scanner_config['pattern']} against {file_name}")
            if pattern.search(file_name):
                logger.info(f"Matched {file_name} with {scanner_config['name']} (regex)")
                return scanner_config["file_type"], {
                    "parser": scanner_config["parser"],
                    "parser_params": scanner_config.get("parser_params", ""),
                }
        except re.error as e:
            logger.error(f"Invalid regex pattern in scanner {scanner_config['name']}: {e}")
        except Exception as e:
            logger.error(f"Error scanning file {file_name}: {e}")

    logger.debug(f"No match found for {file_name}")
    return None, None


def apply_parsers(file_path, file_type, parser_info, system_folder):
    """Apply parser to a matched file"""
    parser_name = parser_info["parser"]
    parser_params = parser_info.get("parser_params", "")

    logger.info(f"Applying parser {parser_name} to {file_path}")

    # Extract case and system names from system_folder path
    system_folder_parts = system_folder.split(os.sep)
    case_name = None
    system_name = None
    for i, part in enumerate(system_folder_parts):
        if part == "media":  # Find the media directory
            if i + 2 < len(system_folder_parts):
                case_name = system_folder_parts[i + 1]
                system_name = system_folder_parts[i + 2]
                break

    if not case_name or not system_name:
        raise ValueError(f"Could not extract case and system names from path: {system_folder}")

    # Get the system from the database. Media paths use organization/system
    # folder_path segments (e.g. contoso/WS-01), not display names.
    try:
        from processor.models import System

        system = System.objects.select_related("organization").get(
            folder_path=system_name,
            organization__folder_path=case_name,
        )
    except System.DoesNotExist:
        raise ValueError(
            f"System not found with folder_path={system_name!r} in org folder_path={case_name!r}"
        )

    # Create ProcessedFile record
    from django.utils import timezone

    from processor.models import ProcessedFile

    processed_file = ProcessedFile.objects.create(
        system=system,
        file_name=os.path.basename(file_path),
        file_path=file_path,
        file_type=parser_name,
        parser_name=parser_name,
        status="PENDING",
        started_at=timezone.now(),
    )

    from .parser_registry import resolve_parser

    resolve_parser(parser_name)

    try:
        # Start Celery task - task expects parser_name and looks up module internally
        task = current_app.send_task(
            "processor.tasks.process_parser_task",
            kwargs={
                "input_file": file_path,
                "parser_name": parser_name,
                "parser_params": parser_params,
                "system_id": system.id,
            },
        )

        logger.info(f"Started Celery task with ID: {task.id} for parser {parser_name}")

        # Return task ID and output file path
        return {"task_id": task.id}, None

    except Exception as e:
        logger.error(f"Error starting parser task: {str(e)}")
        logger.error(traceback.format_exc())
        processed_file.status = "FAILED"
        processed_file.error_message = str(e)
        processed_file.save()
        return None, None


def scan_files(file_paths, scanner_configs):
    """Scan files with deduplication."""
    results = []
    processed_files = set()

    for file_path in file_paths:
        if file_path in processed_files:
            logger.debug(f"Skipping already processed file: {file_path}")
            continue

        processed_files.add(file_path)
        logger.info(f"Scanning file: {file_path}")

        for scanner_config in scanner_configs:
            file_type, parser_info = identify_file(file_path, scanner_config)
            if file_type:
                logger.info(f"File {file_path} matched scanner {scanner_config['name']}")
                results.append(
                    {
                        "file": file_path,
                        "scanner": scanner_config["name"],
                        "file_type": file_type,
                        "parser_info": parser_info,
                    }
                )

    return results
