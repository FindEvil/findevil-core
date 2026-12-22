#########
# ryan vital parser
##########
import argparse
import sys
import os
import json
from datetime import datetime, timezone

# Try importing pyscca; fail if it doesn't import
try:
    import pyscca #Import pyscca, necessary from libscca
except ImportError:
    msg = (
        "Please install libscca with Python bindings "
        "(pip install libscca-python). Import failed for pyscca."
    )
    print(msg, file=sys.stderr)
    sys.exit(1)

# OCSF 1.7.0 Process Activity (1007) - Launch (activity_id 1)
OCSF_CLASS_UID_PROCESS_ACTIVITY = 1007
OCSF_ACTIVITY_ID_LAUNCH = 1
OCSF_CATEGORY_UID_SYSTEM_ACTIVITY = 1
OCSF_SEVERITY_ID_INFORMATIONAL = 1

output = {}

def get_windows_version(format_version):
    """Determine Windows version based on prefetch format version"""
    version_map = {
        17: "Windows XP",
        23: "Windows Vista/Windows 7",
        26: "Windows 8/Windows 8.1",
        30: "Windows 10/Windows 11",
        31: "Windows 11",
    }
    return version_map.get(format_version, f"Unknown (Version {format_version})")


# Prefetch format versions and how many last-run time slots they store.
# Unknown formats try up to 8 and stop at the first post-slot-0 error.
LAST_RUN_SLOT_COUNTS = {
    17: 1,  # Windows XP
    23: 1,  # Windows Vista / Windows 7
    26: 8,  # Windows 8 / 8.1
    30: 8,  # Windows 10 / 11
    31: 8,  # Windows 11
}


def _read_last_run_times(scca, pf_file):
    """Read last-run times for the slots this prefetch format actually has.

    Known formats: guard every slot; zero -> 'N/A'; error -> 'N/A' + stderr warning.
    Unknown formats: try up to 8; error on slot 0 -> 'N/A'; error on a later slot
    ends the loop (that slot is not appended). No libscca message matching.
    """
    format_version = getattr(scca, "format_version", None)
    known_format = format_version in LAST_RUN_SLOT_COUNTS
    max_slots = LAST_RUN_SLOT_COUNTS.get(format_version, 8)
    last_run_times = []
    for index in range(max_slots):
        try:
            if scca.get_last_run_time_as_integer(index) > 0:
                last_run_times.append(
                    scca.get_last_run_time(index).strftime("%Y-%m-%d %H:%M:%S")
                )
            else:
                last_run_times.append("N/A")
        except Exception as exc:
            if known_format:
                print(
                    f"Warning: could not read last-run time slot {index} "
                    f"from {pf_file}: {exc}",
                    file=sys.stderr,
                )
                last_run_times.append("N/A")
            elif index == 0:
                last_run_times.append("N/A")
            else:
                break
    return last_run_times


def _volume_creation_time(volume_info):
    """Return volume creation_time as a string, or None if it cannot be read."""
    try:
        return volume_info.creation_time.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def _run_time_to_unix_ms(run_time_str):
    """Convert 'YYYY-MM-DD HH:MM:SS' to Unix milliseconds."""
    if not run_time_str or run_time_str == 'N/A':
        return None
    try:
        dt = datetime.strptime(run_time_str, "%Y-%m-%d %H:%M:%S").replace(
            tzinfo=timezone.utc
        )
        return int(dt.timestamp() * 1000)
    except (ValueError, TypeError):
        return None


def record_to_ocsf(executable_name, run_time_str, prefetch_entry, source_file_path, include_volumes=False):
    """Build one OCSF 1.7.0 Process Activity (Launch) event for a single execution."""
    time_ms = _run_time_to_unix_ms(run_time_str)
    if time_ms is None:
        return None

    unmapped = {
        'prefetch_hash': prefetch_entry.get('prefetch_hash'),
        'run_count': prefetch_entry.get('run_count'),
        'version': prefetch_entry.get('version'),
        'loaded_dll_count': prefetch_entry.get('loaded_dll_count'),
        'loaded_dlls': prefetch_entry.get('loaded_dlls', []),
        'file_metrics_count': prefetch_entry.get('file_metrics_count'),
        'file_metrics': prefetch_entry.get('file_metrics', []),
        'total_block_count': prefetch_entry.get('total_block_count'),
        'directories': prefetch_entry.get('directories', {}),
        'source_file': source_file_path,
    }
    if include_volumes and 'volumes' in prefetch_entry:
        unmapped['volumes'] = prefetch_entry['volumes']
        unmapped['number_of_volumes'] = prefetch_entry.get('number_of_volumes')

    ocsf = {
        'class_uid': OCSF_CLASS_UID_PROCESS_ACTIVITY,
        'type_uid': OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH,
        'activity_id': OCSF_ACTIVITY_ID_LAUNCH,
        'category_uid': OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        'severity_id': OCSF_SEVERITY_ID_INFORMATIONAL,
        'time': time_ms,
        'process': {
            'name': executable_name,
        },
        'device': {
            'name': 'unknown',
            'type_id': 0,
        },
        'unmapped': unmapped,
        'metadata': {
            'version': '1.7.0',
            'product': {'name': 'FindEvil Prefetch Parser', 'version': '1.0'},
            'profiles': ['host'],
        },
    }
    return ocsf


# Parse individual file. Output is placed in 'output' dictionary
def parse_file(pf_file, volume_information):
    try:
        scca = pyscca.open(pf_file)
        file_stats = os.stat(pf_file)
        last_run_times = _read_last_run_times(scca, pf_file)

        # Get all unique directories referenced
        directories_referenced = set()
        for i in range(scca.number_of_volumes):
            volume_info = scca.get_volume_information(i)
            dirs = getattr(volume_info, 'directories', [])
            directories_referenced.update(str(d) for d in dirs)

        # Create more comprehensive output dictionary
        format_version = getattr(scca, 'format_version', 0)
        
        output[str(scca.executable_filename)] = {
            'file_info': {
                'path': pf_file,
                'size': file_stats.st_size,
                'uncompressed_size': getattr(scca, 'uncompressed_size', 'N/A'),
                'compressed_size': getattr(scca, 'compressed_size', 'N/A'),
                'created': datetime.fromtimestamp(file_stats.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                'modified': datetime.fromtimestamp(file_stats.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                'accessed': datetime.fromtimestamp(file_stats.st_atime).strftime("%Y-%m-%d %H:%M:%S")
            },
            'executable_name': str(scca.executable_filename),
            'prefetch_hash': format(scca.prefetch_hash, 'x').upper(),
            'run_count': str(scca.run_count),
            'last_run_times': last_run_times,
            'version': get_windows_version(format_version),
            'loaded_dll_count': scca.number_of_filenames,
            'loaded_dlls': [str(scca.get_filename(i)) for i in range(scca.number_of_filenames)],
            'file_metrics_count': scca.number_of_file_metrics_entries,
            'file_metrics': [],
            'total_block_count': getattr(scca, 'total_block_count', 'N/A'),
            'directories': {
                'count': len(directories_referenced),
                'paths': sorted(list(directories_referenced))  # Sort for consistent output
            }
        }

        # Get detailed file metrics
        for i in range(scca.number_of_file_metrics_entries):
            metric = scca.get_file_metrics_entry(i)
            file_metric_info = {
                'filename': str(metric.filename),
                'file_reference': str(getattr(metric, 'file_reference', 'N/A')),
                'flags': getattr(metric, 'flags', 'N/A')
            }
            output[str(scca.executable_filename)]['file_metrics'].append(file_metric_info)

        if volume_information:
            volumes = []
            for i in range(scca.number_of_volumes):
                volume_info = scca.get_volume_information(i)
                volume = {
                    'index': i,
                    'device_path': str(volume_info.device_path),
                    'creation_time': _volume_creation_time(volume_info),
                    'serial_number': format(volume_info.serial_number, 'x').upper(),
                    'file_refs': [str(file_ref) for file_ref in getattr(volume_info, 'file_references', [])],
                    'directories': [str(directory) for directory in getattr(volume_info, 'directories', [])],
                    'file_refs_count': len(getattr(volume_info, 'file_references', [])),
                    'directories_count': len(getattr(volume_info, 'directories', []))
                }
                volumes.append(volume)
            output[str(scca.executable_filename)]['volumes'] = volumes
            output[str(scca.executable_filename)]['number_of_volumes'] = scca.number_of_volumes

        return output
    except Exception as e:
        print(f"Error processing {pf_file}: {str(e)}", file=sys.stderr)
        return None

# Parse an entire directory of Prefetch files. Note that it searches based on .pf extension
def parse_dir(dir, volume_information):
    for item in os.listdir(dir):
        if item.lower().endswith(".pf"):
            parsed = parse_file(os.path.join(dir, item), volume_information)
            if parsed:
                output.update(parsed)
        else:
            continue
    return output

def outputResults(output, output_file=None, output_type=None, volume_information=None, jsonl=False):
    if output_type:
        for k, v in output.items():
            json_output = {
                'Executable Name': k,
                'Run Count': v['run_count'],
                'Prefetch Hash': v['prefetch_hash'],
                'Version': v['version'],
                'Run Times': {f'Run Time {i}': time for i, time in enumerate(v['last_run_times'])},
                'Files Referenced': {
                    'Count': v['file_metrics_count'],
                    'Files': v['file_metrics']
                },
                'Loaded DLLs': {
                    'Count': v['loaded_dll_count'],
                    'DLLs': v['loaded_dlls']
                },
                'Block Information': {
                    'Total Block Count': v['total_block_count']
                },
                'Directories Referenced': {
                    'Count': v['directories']['count'],
                    'Paths': v['directories']['paths']
                }
            }

            if volume_information and 'volumes' in v:
                volume_list = {}
                for i, vol in enumerate(v['volumes']):
                    volume_info = {
                        'Volume Name': vol['device_path'],
                        'Creation Time': vol['creation_time'],
                        'Serial Number': vol['serial_number'],
                        'File References': vol['file_refs'],
                        'Directories': vol['directories']
                    }
                    volume_list[f'Volume {i}'] = volume_info

                json_output['Volumes'] = {
                    'Number of Volumes': v['number_of_volumes'],
                    'Volume Information': volume_list
                }

            if output_file:
                with open(output_file, 'a' if jsonl else 'w', encoding='utf-8') as file:
                    if jsonl:
                        file.write(json.dumps(json_output) + '\n')
                    else:
                        json.dump(json_output, file, indent=4)
            else:
                if jsonl:
                    print(json.dumps(json_output))
                else:
                    print(json.dumps(json_output, indent=4, sort_keys=True))


def output_ocsf(output, output_file=None, volume_information=False):
    """Write OCSF JSONL: one line per execution (per valid last_run_time)."""
    written = 0
    if output_file:
        f = open(output_file, 'w', encoding='utf-8')
    else:
        f = None
    try:
        for executable_name, entry in output.items():
            source_path = entry.get('file_info', {}).get('path', '')
            for run_time_str in entry.get('last_run_times', []):
                if run_time_str == 'N/A':
                    continue
                ocsf = record_to_ocsf(
                    executable_name, run_time_str, entry, source_path, include_volumes=volume_information
                )
                if ocsf is None:
                    continue
                line = json.dumps(ocsf, ensure_ascii=False) + '\n'
                if f is not None:
                    f.write(line)
                else:
                    sys.stdout.write(line)
                written += 1
    finally:
        if f is not None:
            f.close()
    return written


def main():
    parser = argparse.ArgumentParser(description='Parse Win10 Prefetch files utilizing libscca.')
    # Input Options
    group = parser.add_mutually_exclusive_group()
    group.add_argument('-f','--file', metavar="FILE", help="Single prefetch file")
    group.add_argument('-d','--directory', metavar="DIRECTORY", help="Directory of prefetch files")

    #Output Options
    group = parser.add_argument_group()
    group.add_argument('-o','--output', metavar="OUTPUT", help="Output file [default is stdout]")
    output_format = group.add_mutually_exclusive_group()
    output_format.add_argument('--json', action='store_true', help="JSON format output")
    output_format.add_argument('--jsonl', action='store_true', help="JSONL (JSON Lines) format output")
    output_format.add_argument('--ocsf', action='store_true', help="OCSF 1.7.0 Process Activity (Launch) JSONL, one line per execution")

    #Parsing Option
    group.add_argument('--volumes', action="store_true", help="Include volume information")

    args = parser.parse_args()
    
    output = None

    if args.file:
        output = parse_file(args.file, args.volumes)

    if args.directory:
        output = parse_dir(args.directory, args.volumes)

    if not output:
        print("No valid prefetch files were found!", file=sys.stderr)
        sys.exit(1)
    elif args.ocsf:
        written = output_ocsf(output, args.output, args.volumes)
        if written == 0:
            print(
                "Prefetch file contained no valid last-run timestamps.",
                file=sys.stderr,
            )
            sys.exit(1)
    else:
        outputResults(output, args.output, args.json or args.jsonl, args.volumes, args.jsonl)
if __name__ == "__main__":
    main()