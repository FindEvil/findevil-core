import importlib
import logging
import os
import traceback
from dataclasses import asdict
from pathlib import Path

from .models import System
from .parser_registry import PARSER_MODULE_PATHS, resolve_parser

logger = logging.getLogger(__name__)

MODULE_PATHS = PARSER_MODULE_PATHS


def run_parser(task, input_file: str, system_folder: str, parser_name: str, parser_params: str):
    """Run a parser on a file"""
    try:
        # Get system ID from the system folder path
        system_folder_parts = system_folder.split(os.sep)

        # Get the case name and system name from the path
        case_name = None
        system_name = None
        for i, part in enumerate(system_folder_parts):
            if part == "media":  # Find the media directory
                if i + 2 < len(system_folder_parts):
                    case_name = system_folder_parts[i + 1]
                    # Find the first non-raw directory after case_name that isn't the same as case_name
                    for j in range(i + 2, len(system_folder_parts)):
                        if system_folder_parts[j] != "raw" and system_folder_parts[j] != case_name:
                            system_name = system_folder_parts[j]
                            break
                break

        if not case_name or not system_name:
            raise ValueError(f"Could not extract case and system names from path: {system_folder}")

        # Get the system from the database using case name and system name
        try:
            system = System.objects.get(name=system_name, case__name=case_name)
            system_id = system.id
            logger.info(f"Found system ID {system_id} for {system_name} in case {case_name}")
        except System.DoesNotExist:
            raise ValueError(f"System not found with name: {system_name} in case: {case_name}")

        try:
            # Import the parser module dynamically
            if parser_name.endswith(".py"):
                parser_name = parser_name[:-3]  # Remove .py extension

            module_path, parser_class_name = resolve_parser(parser_name)

            logger.info(f"Importing {module_path}.{parser_class_name}")

            # Import the module and get the parser class
            module = importlib.import_module(module_path)
            parser_class = getattr(module, parser_class_name)

            # Initialize parser and run it
            parser = parser_class()
            if parser_name == "mft" or parser_name == "mft2es":
                result = parser.parse(Path(input_file), Path(system_folder), system_id)
            else:
                result = parser.parse(Path(input_file), Path(system_folder))

            # Convert ParserResult to dictionary
            result_dict = asdict(result) if result else None

            # Update task state with progress
            if task:
                task.update_state(state="SUCCESS", meta={"progress": 100, "result": result_dict})

            return result_dict

        except Exception as e:
            logger.error(f"Exception in parser: {str(e)}")
            raise e

    except Exception as e:
        logger.error(f"Error in parser task: {e}", exc_info=True)
        if task:
            task.update_state(
                state="FAILURE", meta={"error": str(e), "traceback": str(traceback.format_exc())}
            )
        raise e
