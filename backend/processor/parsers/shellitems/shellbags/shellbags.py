import argparse
import csv
import datetime
import logging
import os
import struct
import sys

# ShellItems lives beside this package (shellitems/).
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# processor.* imports require the backend root on sys.path. shellbags2es sets
# PYTHONPATH for the product subprocess; golden/manual runs inherit it from
# Django/tests. No parent-walk bootstrap here — keep launch wiring in the
# caller so a missing PYTHONPATH fails loudly instead of masking path bugs.

import ShellItems

from processor.parsers.registry.hive_reader import (  # noqa: E402
    HiveCellError,
    HiveKey,
    HiveKeyNotFoundError,
    HiveOpenError,
    HiveValue,
    HiveValueNotFoundError,
    open_hive,
)
from processor.parsers.registry.registry_recovery import (  # noqa: E402
    REGISTRY_TRAVERSAL_ERRORS,
)

logger = logging.getLogger(__name__)
HIVE_CELL_ERRORS = (HiveCellError, struct.error, *REGISTRY_TRAVERSAL_ERRORS)

_BAGMRU_MARKER = "BAGMRU\\"
_UNRESOLVED_PATH_PREFIX = "(unresolved)"

# Cap remnant/scanner deleted rows per hive so hostile slack cannot flood JSONL/ES.
_DEFAULT_MAX_DELETED_SHELLBAGS = 10_000


def _max_deleted_shellbags() -> int:
    raw = os.environ.get("SHELLBAGS_MAX_DELETED_ENTRIES", "").strip()
    if not raw:
        return _DEFAULT_MAX_DELETED_SHELLBAGS
    try:
        value = int(raw)
    except ValueError:
        return _DEFAULT_MAX_DELETED_SHELLBAGS
    return value if value > 0 else _DEFAULT_MAX_DELETED_SHELLBAGS


def date_safe_str(d):
    """
    Convert a datetime to a string, handling None and min datetime values.
    """
    if d is None or d == datetime.datetime.min:
        return ""
    return d.strftime("%Y-%m-%d %H:%M:%S")


_SKIP_USERNAMES = frozenset({"", "unknown", "public", "default", "default user", "all users"})


def extract_username_from_path(path):
    """Best-effort Windows username from a path containing \\Users\\<name>\\."""
    if not path:
        return None
    try:
        normalized = str(path).replace("/", "\\")
        lower = normalized.lower()
        marker = "\\users\\"
        idx = lower.find(marker)
        if idx == -1:
            return None
        rest = normalized[idx + len(marker) :]
        username = rest.split("\\")[0].strip()
        if not username or username.lower() in _SKIP_USERNAMES:
            return None
        return username
    except Exception:
        return None


def resolve_shellbags_username(*paths):
    """Return the first usable username found across candidate paths."""
    for path in paths:
        username = extract_username_from_path(path)
        if username:
            return username
    return None


def safe_path_join(prefix, suffix):
    """
    Join two path components, avoiding double slashes.
    """
    if not prefix:
        return suffix
    if not suffix:
        return prefix

    # Remove trailing slashes from prefix and leading slashes from suffix
    prefix = prefix.rstrip("\\")
    suffix = suffix.lstrip("\\")

    return prefix + "\\" + suffix


def _bagmru_relative_path(key_path: str) -> str | None:
    """Return the path under BagMRU, or None when the key is not under BagMRU."""
    if not key_path:
        return None
    upper = key_path.upper()
    idx = upper.find(_BAGMRU_MARKER)
    if idx == -1:
        if upper.endswith("BAGMRU"):
            return ""
        return None
    return key_path[idx + len(_BAGMRU_MARKER) :]


def _numeric_shellbag_values(key_values) -> dict[int, HiveValue]:
    shellbag_values: dict[int, HiveValue] = {}
    for value in key_values:
        name = value.name()
        if name == "MRUListEx":
            continue
        try:
            shellbag_values[int(name)] = value
        except (TypeError, ValueError):
            continue
    return shellbag_values


def _entry_from_shell_item_value(
    *,
    entry_value: HiveValue,
    entry_index: int,
    bag_prefix: str,
    path_prefix: str,
    child_bags: int,
    mru_order,
    klwt,
    is_deleted: bool,
) -> dict | None:
    """Decode one BagMRU numeric value into a shellbag dict, or None on failure."""
    try:
        entry_data = entry_value.value()
        shell_item_list = ShellItems.SHITEMLIST(entry_data, 0, None)
        shell_item = shell_item_list.get_item(0)
    except Exception:
        return None

    current_bag_path = bag_prefix + "\\" + str(entry_index) if bag_prefix else str(entry_index)
    try:
        item_name = shell_item.name()
    except Exception:
        item_name = "??"
    current_path = safe_path_join(path_prefix, item_name)

    try:
        mtime = shell_item.m_date()
    except Exception:
        mtime = datetime.datetime.min
    try:
        atime = shell_item.a_date()
    except Exception:
        atime = datetime.datetime.min
    try:
        crtime = shell_item.cr_date()
    except Exception:
        crtime = datetime.datetime.min
    try:
        mft_entry = shell_item.mft_entry()
    except Exception:
        mft_entry = 0
    try:
        mft_sequence = shell_item.mft_sequence()
    except Exception:
        mft_sequence = 0

    mru_position = -1
    try:
        mru_position = mru_order.index(entry_index)
    except (ValueError, AttributeError, TypeError):
        pass

    return {
        "path": current_path,
        "mtime": mtime,
        "atime": atime,
        "crtime": crtime,
        "source": "BagMRU\\" + current_bag_path,
        "mft_entry": mft_entry,
        "mft_sequence": mft_sequence,
        "klwt": klwt,
        "child_bags": child_bags,
        "shell_item": shell_item,
        "mru_position": mru_position,
        "slot": entry_index,
        "is_deleted": bool(is_deleted),
    }


def _path_prefix_for_bag_key(bag_rel: str, nav_by_bag_path: dict[str, str]) -> str:
    """Resolve navigation prefix for a BagMRU key path, or mark unresolved."""
    if bag_rel == "":
        return "Desktop"
    resolved = nav_by_bag_path.get(bag_rel)
    if resolved:
        return resolved
    return _UNRESOLVED_PATH_PREFIX


def _iter_deleted_bagmru_from_scanner(
    reg,
    *,
    nav_by_bag_path: dict[str, str],
    remaining: int,
) -> list[dict]:
    """Recover deleted BagMRU keys/values via YARP RegistryRecover.Scanner.

    Uses :meth:`HiveHandle.prepare_deleted_scan` (not ``_hive``). Stops once
    ``remaining`` entries have been collected.
    """
    from yarp import Registry, RegistryRecover

    prepare = getattr(reg, "prepare_deleted_scan", None)
    if not callable(prepare):
        return []
    try:
        hive = prepare()
    except (*REGISTRY_TRAVERSAL_ERRORS, HiveCellError, AttributeError, TypeError) as exc:
        # prepare_deleted_scan is best-effort; YARP walk/cell errors and a
        # missing/broken seam method must not abort ShellBags emission.
        logger.warning("Deleted BagMRU scan prepare failed: %s", exc)
        return []
    if hive is None or remaining <= 0:
        return []

    try:
        scanner = RegistryRecover.Scanner(hive)
    except REGISTRY_TRAVERSAL_ERRORS as exc:
        logger.warning("Deleted BagMRU scanner unavailable: %s", exc)
        return []

    deleted: list[dict] = []
    try:
        for item in scanner.scan():
            if len(deleted) >= remaining:
                break
            if not isinstance(item, Registry.RegistryKey):
                continue
            try:
                key_path = item.path() or ""
            except REGISTRY_TRAVERSAL_ERRORS:
                continue
            bag_rel = _bagmru_relative_path(key_path)
            if bag_rel is None:
                continue
            key = HiveKey(item)
            try:
                mrulistex = key.value("MRUListEx")
                mru_order = mrulistex.value()
            except (HiveValueNotFoundError, *HIVE_CELL_ERRORS):
                mru_order = []
            try:
                key_values = list(key.values())
            except HIVE_CELL_ERRORS:
                continue
            shellbag_values = _numeric_shellbag_values(key_values)
            try:
                klwt = key.timestamp()
            except HIVE_CELL_ERRORS:
                klwt = datetime.datetime.min
            path_prefix = _path_prefix_for_bag_key(bag_rel, nav_by_bag_path)
            for entry_index, entry_value in shellbag_values.items():
                if len(deleted) >= remaining:
                    break
                entry = _entry_from_shell_item_value(
                    entry_value=entry_value,
                    entry_index=entry_index,
                    bag_prefix=bag_rel,
                    path_prefix=path_prefix,
                    child_bags=len(shellbag_values),
                    mru_order=mru_order,
                    klwt=klwt,
                    is_deleted=True,
                )
                if entry is not None:
                    deleted.append(entry)
    except REGISTRY_TRAVERSAL_ERRORS as exc:
        logger.warning("Deleted BagMRU scan interrupted: %s", exc)
    return deleted


def get_shellbags(reg):
    """
    Given a hive reader handle (see ``hive_reader.open_hive``), look for and
    parse shellbag entries.

    @param reg: Open hive handle with ``open`` / key ``value`` / ``values`` /
        ``timestamp`` (YARP-backed ``hive_reader`` seam).
    @rtype: generator of dict
    @return: A generator that yields dictionaries with the following keys:
        - path: The absolute path of the shellbag entry
        - mtime: The modification time
        - atime: The access time
        - crtime: The creation time
        - source: The registry path where this entry was found
        - mft_entry: MFT entry number (if available)
        - mft_sequence: MFT sequence number (if available)
        - klwt: Registry key last write time
        - child_bags: Number of child shellbag entries
        - is_deleted: True for remnant / scanner-recovered BagMRU values
    """
    try:
        bagmru_key = reg.open("Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU")
    except HiveKeyNotFoundError:
        try:
            bagmru_key = reg.open("Software\\Microsoft\\Windows\\Shell\\BagMRU")
        except HiveKeyNotFoundError:
            return
        except HIVE_CELL_ERRORS:
            # Truncated hives already warned once at CLI open; avoid a second line.
            if not getattr(reg, "is_truncated", False):
                logger.warning("Truncated or corrupt hive while opening NTUSER BagMRU")
            return
    except HIVE_CELL_ERRORS:
        if not getattr(reg, "is_truncated", False):
            logger.warning("Truncated or corrupt hive while opening UsrClass BagMRU")
        return

    remnant_queue: list[dict] = []
    seen_sources: set[tuple[str, int, bool]] = set()
    nav_by_bag_path: dict[str, str] = {}
    max_deleted = _max_deleted_shellbags()
    deleted_emitted = 0
    deleted_capped = False

    def shellbag_rec(key, bag_prefix, path_prefix):
        """
        Function to recursively parse shellbag entries.

        @param key: The registry key to parse
        @type bag_prefix: str
        @param bag_prefix: The current bag path prefix
        @type path_prefix: str
        @param path_prefix: The current absolute path prefix
        @rtype: generator of dict
        @return: A generator that yields shellbag dictionaries
        """
        nonlocal deleted_capped
        try:
            # Get the MRUListEx which contains the order of items
            mrulistex = key.value("MRUListEx")
            mru_order = mrulistex.value()
        except HiveValueNotFoundError:
            mru_order = []
        except HIVE_CELL_ERRORS:
            return

        # Get all numeric values (shellbag entries) from this key
        try:
            key_values = list(key.values())
        except HIVE_CELL_ERRORS:
            return

        shellbag_values = _numeric_shellbag_values(key_values)

        # Count child bags for this key
        child_bags = len(shellbag_values)

        try:
            klwt = key.timestamp()
        except HIVE_CELL_ERRORS:
            klwt = datetime.datetime.min

        # Process each unique shellbag entry (not each MRU position)
        for entry_index, entry_value in shellbag_values.items():
            entry = _entry_from_shell_item_value(
                entry_value=entry_value,
                entry_index=entry_index,
                bag_prefix=bag_prefix,
                path_prefix=path_prefix,
                child_bags=child_bags,
                mru_order=mru_order,
                klwt=klwt,
                is_deleted=False,
            )
            if entry is None:
                continue

            current_bag_path = (
                bag_prefix + "\\" + str(entry_index) if bag_prefix else str(entry_index)
            )
            current_path = entry["path"]
            nav_by_bag_path[current_bag_path] = current_path
            seen_sources.add((entry["source"], entry["slot"], False))
            yield entry

            # Recursively process child keys
            try:
                child_key = reg.open(
                    "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\"
                    + current_bag_path
                )
            except HiveKeyNotFoundError:
                try:
                    child_key = reg.open(
                        "Software\\Microsoft\\Windows\\Shell\\BagMRU\\" + current_bag_path
                    )
                except HiveKeyNotFoundError:
                    child_key = None
                except HIVE_CELL_ERRORS:
                    child_key = None
            except HIVE_CELL_ERRORS:
                child_key = None

            if child_key:
                for child_entry in shellbag_rec(child_key, current_bag_path, current_path):
                    yield child_entry

        # Collect remnant (slack) numeric BagMRU values for a post-pass emit so
        # active golden order stays stable (#406). Bound collection to the
        # deleted cap so hostile slack cannot spike memory before emit.
        if len(remnant_queue) >= max_deleted:
            deleted_capped = True
        else:
            try:
                remnant_values = list(key.remnant_values())
            except HIVE_CELL_ERRORS:
                remnant_values = []
            remnant_shellbags = _numeric_shellbag_values(remnant_values)
            for entry_index, entry_value in remnant_shellbags.items():
                if len(remnant_queue) >= max_deleted:
                    deleted_capped = True
                    break
                if entry_index in shellbag_values:
                    continue
                entry = _entry_from_shell_item_value(
                    entry_value=entry_value,
                    entry_index=entry_index,
                    bag_prefix=bag_prefix,
                    path_prefix=path_prefix,
                    child_bags=child_bags,
                    mru_order=mru_order,
                    klwt=klwt,
                    is_deleted=True,
                )
                if entry is not None:
                    remnant_queue.append(entry)
                    if len(remnant_queue) >= max_deleted:
                        deleted_capped = True
                        break

    # Active BagMRU walk first (existing-field / golden order).
    for entry in shellbag_rec(bagmru_key, "", "Desktop"):
        yield entry

    # Remnant values collected during the live walk (capped).
    for entry in remnant_queue:
        if deleted_emitted >= max_deleted:
            deleted_capped = True
            break
        key_id = (entry["source"], entry["slot"], True)
        if key_id in seen_sources:
            continue
        seen_sources.add(key_id)
        deleted_emitted += 1
        yield entry

    # Unallocated / deleted BagMRU keys recovered by YARP scanner (capped).
    if not deleted_capped:
        remaining = max_deleted - deleted_emitted
        for entry in _iter_deleted_bagmru_from_scanner(
            reg,
            nav_by_bag_path=nav_by_bag_path,
            remaining=remaining,
        ):
            key_id = (entry["source"], entry["slot"], True)
            live_id = (entry["source"], entry["slot"], False)
            if key_id in seen_sources or live_id in seen_sources:
                continue
            if deleted_emitted >= max_deleted:
                deleted_capped = True
                break
            seen_sources.add(key_id)
            deleted_emitted += 1
            yield entry
        if deleted_emitted >= max_deleted:
            deleted_capped = True

    if deleted_capped:
        print(
            f"Warning: deleted ShellBags emission capped at {max_deleted} "
            f"entries (set SHELLBAGS_MAX_DELETED_ENTRIES to raise)",
            file=sys.stderr,
        )


def main():
    parser = argparse.ArgumentParser(
        description="Parse shellbag entries from Windows registry files"
    )
    parser.add_argument(
        "registry_file", help="Path to the registry file (UsrClass.dat or NTUSER.DAT)"
    )
    parser.add_argument(
        "-o",
        "--output",
        choices=["csv", "json", "jsonl"],
        default="jsonl",
        help=(
            "Output format (default: jsonl). "
            "csv is for analysts only — not used on the Elasticsearch path."
        ),
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")

    args = parser.parse_args()

    try:
        with open_hive(args.registry_file) as reg:
            return _emit_shellbags(args, reg)
    except HiveOpenError as e:
        # Unusable hive (including severely truncated): no crash; one warning.
        print(f"Warning: truncated or corrupt registry hive: {e}", file=sys.stderr)
        return 0


def _attach_recovery_flags(ocsf_record: dict, reg, shellbag: dict) -> None:
    """Attach is_deleted / recovered_from_logs at top-level and under unmapped."""
    is_deleted = bool(shellbag.get("is_deleted", False))
    recovered_from_logs = bool(getattr(reg, "recovered_from_logs", False))
    ocsf_record["is_deleted"] = is_deleted
    ocsf_record["recovered_from_logs"] = recovered_from_logs
    unmapped = ocsf_record.setdefault("unmapped", {})
    unmapped["is_deleted"] = is_deleted
    unmapped["recovered_from_logs"] = recovered_from_logs


def _emit_shellbags(args, reg):
    """Format ShellBags from an open hive handle to stdout."""
    if getattr(reg, "is_truncated", False):
        # One warning for truncated/corrupt (CLI + logger consumers).
        print(
            "Warning: truncated or corrupt registry hive; emitting partial output",
            file=sys.stderr,
        )

    if args.output == "csv":
        # Enhanced CSV output matching Zimmerman's ShellBagsExplorer format
        stdoutWriter = csv.writer(sys.stdout)

        # Enhanced header with comprehensive columns
        stdoutWriter.writerow(
            [
                "BagPath",
                "Slot",
                "NodeSlot",
                "MRUPosition",
                "AbsolutePath",
                "ShellType",
                "Value",
                "ChildBags",
                "CreatedOn",
                "ModifiedOn",
                "AccessedOn",
                "LastWriteTime",
                "MFTEntry",
                "MFTSequenceNumber",
                "ExtensionBlockCount",
                "FirstInteracted",
                "LastInteracted",
                "HasExplored",
                "Miscellaneous",
            ]
        )

        for shellbag in get_shellbags(reg):
            shell_item = shellbag["shell_item"]

            # Determine shell item type
            shell_type = "Unknown"
            try:
                if hasattr(shell_item, "get_short_name"):
                    if shell_item.get_short_name() == "My Computer":
                        shell_type = "Root folder: GUID"
                    elif shell_item.get_short_name() in ["Control Panel"]:
                        shell_type = "Root folder: GUID"
                elif hasattr(shell_item, "type_name"):
                    shell_type = shell_item.type_name()
                else:
                    # Try to determine type from shell item class
                    class_name = shell_item.__class__.__name__
                    if "SHITEM_DELEGATE" in class_name or "SHITEM_USERSPROPERTVIEW" in class_name:
                        shell_type = "Variable: Users property view"
                    elif "SHITEM_COMPRESSEDFOLDER" in class_name:
                        shell_type = "Compressed folder"
                    elif "SHITEM_APPLICATION" in class_name:
                        shell_type = "Application"
                    elif "SHITEM_CDBURN" in class_name:
                        shell_type = "CD Burn"
                    elif "SHITEM_VOLUMEENTRY" in class_name:
                        shell_type = "Drive letter"
                    elif "SHITEM_UNKNOWNENTRY" in class_name:
                        shell_type = "Unknown"
                    elif "SHITEM_FOLDERENTRY" in class_name:
                        shell_type = "Directory"
                    elif "SHITEM_FILEENTRY" in class_name:
                        # Check if this file entry is actually a directory
                        try:
                            if hasattr(shell_item, "is_directory") and shell_item.is_directory():
                                shell_type = "Directory"
                            else:
                                shell_type = "File"
                        except:
                            shell_type = "File"
                    elif (
                        "SHITEM_NETWORKENTRY" in class_name
                        or "SHITEM_NETWORKLOCATIONENTRY" in class_name
                    ):
                        shell_type = "Network location"
                    elif "SHITEM_DRIVEENTRY" in class_name:
                        shell_type = "Drive letter"
                    elif "SHITEM_CONTROLPANELENTRY" in class_name:
                        shell_type = "GUID: Control panel"
                    elif "SHITEM_CONTROLPANELCATEGORY" in class_name:
                        shell_type = "Control Panel Category"
                    else:
                        # Additional type detection based on shell item properties
                        try:
                            name = shell_item.name()
                            if name in ["My Computer", "Control Panel", "Computers and Devices"]:
                                shell_type = "Root folder: GUID"
                            elif name.endswith(":"):
                                shell_type = "Drive letter"
                            elif "\\\\" in name:
                                shell_type = "Network location"
                            elif hasattr(shell_item, "is_dir") and shell_item.is_dir():
                                shell_type = "Directory"
                            elif hasattr(shell_item, "is_file") and shell_item.is_file():
                                shell_type = "File"
                        except:
                            pass
            except:
                pass

            # Get shell item name/value
            try:
                item_value = shell_item.name()
            except:
                item_value = "??"

            # Count extension blocks
            extension_block_count = 0
            try:
                if hasattr(shell_item, "extension_block") and shell_item.extension_block:
                    extension_block_count = 1
            except:
                pass

            # Determine miscellaneous info
            miscellaneous = ""
            try:
                if extension_block_count > 0:
                    miscellaneous = "NTFS file system"
            except:
                pass

            # Get node slot (this might need more sophisticated logic)
            node_slot = shellbag.get("slot", "")

            # Calculate interaction timestamps based on Zimmerman's logic
            # FirstInteracted: Only populate if this is a "leaf" entry (no child bags)
            child_bags_count = shellbag.get("child_bags", 0)
            if child_bags_count == 0:
                first_interacted = (
                    date_safe_str(shellbag["klwt"])
                    if shellbag["klwt"] != datetime.datetime.min
                    else ""
                )
            else:
                first_interacted = ""

            # LastInteracted: Leave empty for now - will fix this logic later
            last_interacted = ""

            # Write the CSV row
            stdoutWriter.writerow(
                [
                    shellbag["source"],  # BagPath
                    shellbag["slot"],  # Slot
                    node_slot,  # NodeSlot
                    shellbag["mru_position"],  # MRUPosition
                    shellbag["path"],  # AbsolutePath
                    shell_type,  # ShellType
                    item_value,  # Value
                    shellbag["child_bags"],  # ChildBags
                    date_safe_str(shellbag["crtime"]),  # CreatedOn
                    date_safe_str(shellbag["mtime"]),  # ModifiedOn
                    date_safe_str(shellbag["atime"]),  # AccessedOn
                    date_safe_str(shellbag["klwt"]),  # LastWriteTime
                    shellbag["mft_entry"],  # MFTEntry
                    shellbag["mft_sequence"],  # MFTSequenceNumber
                    extension_block_count,  # ExtensionBlockCount
                    first_interacted,  # FirstInteracted
                    last_interacted,  # LastInteracted
                    "True" if shellbag["child_bags"] > 0 else "False",  # HasExplored
                    miscellaneous,  # Miscellaneous
                ]
            )

    elif args.output == "json":
        import json

        def datetime_to_timestamp(dt):
            """Convert datetime to Unix timestamp in milliseconds"""
            if dt is None or dt == datetime.datetime.min:
                return 0
            return int(dt.timestamp() * 1000)

        def extract_clean_path(shellbag):
            """Extract clean file system path from shell bag navigation path"""
            try:
                path = shellbag["path"]

                # Look for drive letters or UNC paths in the navigation path
                # Examples: "Desktop\\My Computer\\D:\\Folder" -> "D:\Folder"
                #          "Desktop\\Computers and Devices\\reed10\\reed10\\MIS" -> "\\reed10\MIS"

                # Check for UNC paths first (network shares)
                if "\\Computers and Devices\\" in path:
                    # Extract the actual UNC path from the shell item name
                    shell_item = shellbag.get("shell_item")
                    if shell_item and hasattr(shell_item, "name"):
                        item_name = shell_item.name()
                        if item_name.startswith("\\\\"):
                            return item_name

                # Check for drive letters (C:\, D:\, etc.)
                import re

                drive_match = re.search(r"([A-Za-z]:\\.*)", path)
                if drive_match:
                    # Extract the drive path and clean it up
                    raw_path = drive_match.group(1)
                    # Replace all double backslashes with single backslashes
                    clean_path = raw_path.replace("\\\\", "\\")
                    return clean_path

                # If no drive letter or UNC found, return the original path
                return path

            except:
                return shellbag.get("path", "")

        def extract_file_extension(file_name):
            """Extract file extension without the leading dot"""
            try:
                if "." in file_name:
                    return file_name.split(".")[-1].lower()
                return ""
            except:
                return ""

        def get_shell_type_and_ocsf_type_id(shellbag):
            """Determine shell type and map to OCSF file type_id"""
            shell_item = shellbag.get("shell_item")
            if not shell_item:
                return "Unknown", 0

            # Get shell type from the existing logic
            shell_type = "Unknown"
            try:
                if hasattr(shell_item, "get_short_name"):
                    if shell_item.get_short_name() == "My Computer":
                        shell_type = "Root folder: GUID"
                    elif shell_item.get_short_name() in ["Control Panel"]:
                        shell_type = "Root folder: GUID"
                elif hasattr(shell_item, "type_name"):
                    shell_type = shell_item.type_name()
                else:
                    # Use the same logic as CSV output
                    class_name = shell_item.__class__.__name__
                    if "SHITEM_DELEGATE" in class_name or "SHITEM_USERSPROPERTVIEW" in class_name:
                        shell_type = "Variable: Users property view"
                    elif "SHITEM_COMPRESSEDFOLDER" in class_name:
                        shell_type = "Compressed folder"
                    elif "SHITEM_APPLICATION" in class_name:
                        shell_type = "Application"
                    elif "SHITEM_CDBURN" in class_name:
                        shell_type = "CD Burn"
                    elif "SHITEM_VOLUMEENTRY" in class_name:
                        shell_type = "Drive letter"
                    elif "SHITEM_UNKNOWNENTRY" in class_name:
                        shell_type = "Unknown"
                    elif "SHITEM_FOLDERENTRY" in class_name:
                        shell_type = "Directory"
                    elif "SHITEM_FILEENTRY" in class_name:
                        # Check if this file entry is actually a directory
                        try:
                            if hasattr(shell_item, "is_directory") and shell_item.is_directory():
                                shell_type = "Directory"
                            else:
                                shell_type = "File"
                        except:
                            shell_type = "File"
                    elif (
                        "SHITEM_NETWORKENTRY" in class_name
                        or "SHITEM_NETWORKLOCATIONENTRY" in class_name
                    ):
                        shell_type = "Network location"
                    elif "SHITEM_DRIVEENTRY" in class_name:
                        shell_type = "Drive letter"
                    elif "SHITEM_CONTROLPANELENTRY" in class_name:
                        shell_type = "GUID: Control panel"
                    elif "SHITEM_CONTROLPANELCATEGORY" in class_name:
                        shell_type = "Control Panel Category"
                    else:
                        # Additional type detection based on shell item properties
                        try:
                            name = shell_item.name()
                            if name in ["My Computer", "Control Panel", "Computers and Devices"]:
                                shell_type = "Root folder: GUID"
                            elif name.endswith(":"):
                                shell_type = "Drive letter"
                            elif "\\\\" in name:
                                shell_type = "Network location"
                            elif hasattr(shell_item, "is_dir") and shell_item.is_dir():
                                shell_type = "Directory"
                            elif hasattr(shell_item, "is_file") and shell_item.is_file():
                                shell_type = "File"
                        except:
                            pass
            except:
                pass

            # Map shell type to OCSF file type_id
            # Based on OCSF schema: [3,6,0,1,2,99,4,5,7,8]
            if shell_type in ["Directory", "Root folder: GUID", "Control Panel Category"]:
                ocsf_type_id = 2  # Directory/Folder
            elif shell_type == "File":
                ocsf_type_id = 1  # File
            elif shell_type in ["Drive letter", "Network location"]:
                ocsf_type_id = 3  # Volume/Drive
            elif shell_type in ["GUID: Control panel", "Variable: Users property view"]:
                ocsf_type_id = 0  # Other
            else:
                ocsf_type_id = 0  # Other/Unknown

            return shell_type, ocsf_type_id

        shellbags = []
        for shellbag in get_shellbags(reg):
            # Create MFT reference field
            mft_reference = f"{shellbag['mft_entry']}-{shellbag['mft_sequence']}"

            # Get shell type and OCSF type_id
            shell_type, ocsf_type_id = get_shell_type_and_ocsf_type_id(shellbag)

            # Extract clean file system path
            clean_path = extract_clean_path(shellbag)
            # Convert backslashes to forward slashes for JSON output
            clean_path = clean_path.replace("\\", "/")

            # Hive path (UsrClass.dat / NTUSER.DAT) is the reliable user attribution source
            # when the bag path is a GUID desktop / special folder without \\Users\\.
            username = resolve_shellbags_username(
                shellbag["path"],
                clean_path,
                args.registry_file,
            )

            # Get file name and extension
            file_name = (
                shellbag.get("shell_item", {}).name()
                if hasattr(shellbag.get("shell_item"), "name")
                else "unknown"
            )

            # Create base file object
            file_obj = {
                "name": file_name,
                "path": clean_path,
                "type_id": ocsf_type_id,
                "created_time": datetime_to_timestamp(shellbag["crtime"]),
                "modified_time": datetime_to_timestamp(shellbag["mtime"]),
                "accessed_time": datetime_to_timestamp(shellbag["atime"]),
            }

            # Only add ext field for actual files (type_id = 1)
            if ocsf_type_id == 1:
                file_extension = extract_file_extension(file_name)
                if file_extension:  # Only add if there's actually an extension
                    file_obj["ext"] = file_extension

            # Create OCSF record
            ocsf_record = {
                "type_uid": 100114,
                "time": datetime_to_timestamp(shellbag["klwt"]),
                "class_uid": 1001,
                "activity_id": 14,
                "category_uid": 1,
                "severity_id": 1,
                "device": {"name": "unknown", "type_id": 0},
                "file": file_obj,
                "unmapped": {
                    "shell_type": shell_type,
                    "navigation_path": shellbag["path"],
                    "mft_entry": shellbag["mft_entry"],
                    "mft_sequence": shellbag["mft_sequence"],
                    "mft_reference": mft_reference,
                    "mru_position": shellbag["mru_position"],
                    "child_bags_count": shellbag["child_bags"],
                    "has_extension_blocks": shellbag.get("mft_entry", 0) > 0,
                    "has_been_explored": shellbag["child_bags"] > 0,
                    "extension_block_count": 1 if shellbag.get("mft_entry", 0) > 0 else 0,
                    "miscellaneous": "NTFS file system" if shellbag.get("mft_entry", 0) > 0 else "",
                    "registry_key": shellbag["source"],
                    "registry_value": str(shellbag["slot"]),
                    "registry_data": str(shellbag["slot"]),
                    "registry_modified_time": datetime_to_timestamp(shellbag["klwt"]),
                },
            }
            _attach_recovery_flags(ocsf_record, reg, shellbag)
            if username:
                ocsf_record["actor"] = {"user": {"name": username}}

            shellbags.append(ocsf_record)

        print(json.dumps(shellbags, indent=2))

    elif args.output == "jsonl":
        import json

        def datetime_to_timestamp(dt):
            """Convert datetime to Unix timestamp in milliseconds"""
            if dt is None or dt == datetime.datetime.min:
                return 0
            return int(dt.timestamp() * 1000)

        def extract_clean_path(shellbag):
            """Extract clean file system path from shell bag navigation path"""
            try:
                path = shellbag["path"]

                # Look for drive letters or UNC paths in the navigation path
                # Examples: "Desktop\\My Computer\\D:\\Folder" -> "D:\Folder"
                #          "Desktop\\Computers and Devices\\reed10\\reed10\\MIS" -> "\\reed10\MIS"

                # Check for UNC paths first (network shares)
                if "\\Computers and Devices\\" in path:
                    # Extract the actual UNC path from the shell item name
                    shell_item = shellbag.get("shell_item")
                    if shell_item and hasattr(shell_item, "name"):
                        item_name = shell_item.name()
                        if item_name.startswith("\\\\"):
                            return item_name

                # Check for drive letters (C:\, D:\, etc.)
                import re

                drive_match = re.search(r"([A-Za-z]:\\.*)", path)
                if drive_match:
                    # Extract the drive path and clean it up
                    raw_path = drive_match.group(1)
                    # Replace all double backslashes with single backslashes
                    clean_path = raw_path.replace("\\\\", "\\")
                    return clean_path

                # If no drive letter or UNC found, return the original path
                return path

            except:
                return shellbag.get("path", "")

        def extract_file_extension(file_name):
            """Extract file extension without the leading dot"""
            try:
                if "." in file_name:
                    return file_name.split(".")[-1].lower()
                return ""
            except:
                return ""

        def get_shell_type_and_ocsf_type_id(shellbag):
            """Determine shell type and map to OCSF file type_id"""
            shell_item = shellbag.get("shell_item")
            if not shell_item:
                return "Unknown", 0

            # Get shell type from the existing logic
            shell_type = "Unknown"
            try:
                if hasattr(shell_item, "get_short_name"):
                    if shell_item.get_short_name() == "My Computer":
                        shell_type = "Root folder: GUID"
                    elif shell_item.get_short_name() in ["Control Panel"]:
                        shell_type = "Root folder: GUID"
                elif hasattr(shell_item, "type_name"):
                    shell_type = shell_item.type_name()
                else:
                    # Use the same logic as CSV output
                    class_name = shell_item.__class__.__name__
                    if "SHITEM_DELEGATE" in class_name or "SHITEM_USERSPROPERTVIEW" in class_name:
                        shell_type = "Variable: Users property view"
                    elif "SHITEM_COMPRESSEDFOLDER" in class_name:
                        shell_type = "Compressed folder"
                    elif "SHITEM_APPLICATION" in class_name:
                        shell_type = "Application"
                    elif "SHITEM_CDBURN" in class_name:
                        shell_type = "CD Burn"
                    elif "SHITEM_VOLUMEENTRY" in class_name:
                        shell_type = "Drive letter"
                    elif "SHITEM_UNKNOWNENTRY" in class_name:
                        shell_type = "Unknown"
                    elif "SHITEM_FOLDERENTRY" in class_name:
                        shell_type = "Directory"
                    elif "SHITEM_FILEENTRY" in class_name:
                        # Check if this file entry is actually a directory
                        try:
                            if hasattr(shell_item, "is_directory") and shell_item.is_directory():
                                shell_type = "Directory"
                            else:
                                shell_type = "File"
                        except:
                            shell_type = "File"
                    elif (
                        "SHITEM_NETWORKENTRY" in class_name
                        or "SHITEM_NETWORKLOCATIONENTRY" in class_name
                    ):
                        shell_type = "Network location"
                    elif "SHITEM_DRIVEENTRY" in class_name:
                        shell_type = "Drive letter"
                    elif "SHITEM_CONTROLPANELENTRY" in class_name:
                        shell_type = "GUID: Control panel"
                    elif "SHITEM_CONTROLPANELCATEGORY" in class_name:
                        shell_type = "Control Panel Category"
                    else:
                        # Additional type detection based on shell item properties
                        try:
                            name = shell_item.name()
                            if name in ["My Computer", "Control Panel", "Computers and Devices"]:
                                shell_type = "Root folder: GUID"
                            elif name.endswith(":"):
                                shell_type = "Drive letter"
                            elif "\\\\" in name:
                                shell_type = "Network location"
                            elif hasattr(shell_item, "is_dir") and shell_item.is_dir():
                                shell_type = "Directory"
                            elif hasattr(shell_item, "is_file") and shell_item.is_file():
                                shell_type = "File"
                        except:
                            pass
            except:
                pass

            # Map shell type to OCSF file type_id
            # Based on OCSF schema: [3,6,0,1,2,99,4,5,7,8]
            if shell_type in ["Directory", "Root folder: GUID", "Control Panel Category"]:
                ocsf_type_id = 2  # Directory/Folder
            elif shell_type == "File":
                ocsf_type_id = 1  # File
            elif shell_type in ["Drive letter", "Network location"]:
                ocsf_type_id = 3  # Volume/Drive
            elif shell_type in ["GUID: Control panel", "Variable: Users property view"]:
                ocsf_type_id = 0  # Other
            else:
                ocsf_type_id = 0  # Other/Unknown

            return shell_type, ocsf_type_id

        for shellbag in get_shellbags(reg):
            # Create MFT reference field
            mft_reference = f"{shellbag['mft_entry']}-{shellbag['mft_sequence']}"

            # Get shell type and OCSF type_id
            shell_type, ocsf_type_id = get_shell_type_and_ocsf_type_id(shellbag)

            # Extract clean file system path
            clean_path = extract_clean_path(shellbag)
            # Convert backslashes to forward slashes for JSON output
            clean_path = clean_path.replace("\\", "/")

            # Hive path (UsrClass.dat / NTUSER.DAT) is the reliable user attribution source
            # when the bag path is a GUID desktop / special folder without \\Users\\.
            username = resolve_shellbags_username(
                shellbag["path"],
                clean_path,
                args.registry_file,
            )

            # Get file name and extension
            file_name = (
                shellbag.get("shell_item", {}).name()
                if hasattr(shellbag.get("shell_item"), "name")
                else "unknown"
            )

            # Create base file object
            file_obj = {
                "name": file_name,
                "path": clean_path,
                "type_id": ocsf_type_id,
                "created_time": datetime_to_timestamp(shellbag["crtime"]),
                "modified_time": datetime_to_timestamp(shellbag["mtime"]),
                "accessed_time": datetime_to_timestamp(shellbag["atime"]),
            }

            # Only add ext field for actual files (type_id = 1)
            if ocsf_type_id == 1:
                file_extension = extract_file_extension(file_name)
                if file_extension:  # Only add if there's actually an extension
                    file_obj["ext"] = file_extension

            # Create OCSF record
            ocsf_record = {
                "type_uid": 100114,
                "time": datetime_to_timestamp(shellbag["klwt"]),
                "class_uid": 1001,
                "activity_id": 14,
                "category_uid": 1,
                "severity_id": 1,
                "device": {"name": "unknown", "type_id": 0},
                "file": file_obj,
                "unmapped": {
                    "shell_type": shell_type,
                    "navigation_path": shellbag["path"],
                    "mft_entry": shellbag["mft_entry"],
                    "mft_sequence": shellbag["mft_sequence"],
                    "mft_reference": mft_reference,
                    "mru_position": shellbag["mru_position"],
                    "child_bags_count": shellbag["child_bags"],
                    "has_extension_blocks": shellbag.get("mft_entry", 0) > 0,
                    "has_been_explored": shellbag["child_bags"] > 0,
                    "extension_block_count": 1 if shellbag.get("mft_entry", 0) > 0 else 0,
                    "miscellaneous": "NTFS file system" if shellbag.get("mft_entry", 0) > 0 else "",
                    "registry_key": shellbag["source"],
                    "registry_value": str(shellbag["slot"]),
                    "registry_data": str(shellbag["slot"]),
                    "registry_modified_time": datetime_to_timestamp(shellbag["klwt"]),
                },
            }
            _attach_recovery_flags(ocsf_record, reg, shellbag)
            if username:
                ocsf_record["actor"] = {"user": {"name": username}}

            # Print each OCSF record as a separate JSON line
            print(json.dumps(ocsf_record))

    return 0


if __name__ == "__main__":
    sys.exit(main())
