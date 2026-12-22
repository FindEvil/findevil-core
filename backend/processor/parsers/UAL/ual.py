#!/usr/bin/env python
# edited by rvital 12/24
'''
Initially Developed January 30, 2021

Updates
2021-06-24 - Added Python3 support
2021-04-26 - Added two new GUIDs to lookup table
2021-02-23 - Built in logic to identify multi-year entries (abnormal, but it can happen)
2021-02-13 - Processed DNS table (if available) and correlates hostname(s) to IPv4 addresses
2024-01-09 - Made small changes to line 251 and 276, changing from "(value > 0)" to "(value is not None)". Added Active Directory Lightweight Directory Service GUID 

DISCLAIMER: 

Copyright (c) 2021-2024, BriMor Labs
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the BriMor Labs nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.


THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL BRIMOR LABS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.


Many thanks to:
- Patrick Bennett
- Kevin Stokes
- Mark McKinnon and Mark Baggett (for their work on SRUM parsing scripts which helped with ESE database/field structure
- Microsoft reference material on this artifact: https://docs.microsoft.com/en-us/windows-server/administration/user-access-logging/manage-user-access-logging
'''


import pyesedb
import sys
import os
import re
import math
import uuid
import binascii
import struct
import socket
import textwrap
from datetime import timedelta, datetime, timezone
from binascii import unhexlify
from struct import unpack
import time
import json
import argparse
import glob

# Declared variables
StartTime=time.time() # Recording the start time
insertdatefourofyear = [] # We will use this later
insertdateyyyymmdd = [] # We will use this later
lastaccessfourofyear = [] # We will use this later
lastaccessyyyymmdd = [] # We will use this later
insertdatehour = None
insertdateday = [] # We will use this later
clienttablenumber = None # We will use this later
dnstablenumber = None # We will use this later
totalcountofaccesses = [] # We will use this later
badyeardetector = [] # We will use this later as a check
correlatedtwoaccessmismatchyear = "No" # We will use this later as a check
system_identity_number = None
role_ids_number = None
chained_databases_number = None
insertdateminute = None  # Add this with other global variables

def convert_windows_timezone(tz_minutes):
    """Convert Windows timezone value to human readable format"""
    try:
        tz_value = int(tz_minutes)
        # Check if value is reasonable
        if tz_value > 1000 or tz_value < -1000:
            return f"Invalid timezone value: {tz_value}"
            
        hours = tz_value // 60
        minutes = abs(tz_value % 60)
        
        if hours < 0:
            return f"UTC+{abs(hours):02d}:{minutes:02d}"
        else:
            return f"UTC-{hours:02d}:{minutes:02d}"
    except ValueError:
        return f"Invalid timezone value: {tz_minutes}"

def process_system_identity_record(record_data):
    """Convert SystemIdentity record to JSON. Parses all columns present in CSV output."""
    fields = [f.replace('\u0000', '').strip() for f in record_data.strip().split('||')]

    # Field 0: timestamp; Field 1: system info string; Field 2: model
    system_info = fields[1] if len(fields) > 1 else ''
    system_info_parts = system_info.split(',')

    system_info_dict = {}
    for part in system_info_parts:
        if part.strip():
            try:
                key, value = part.strip().split(' ', 1)
                system_info_dict[key] = value
            except ValueError:
                continue

    manufacturer = ''
    if len(fields) > 1 and len(fields[1].split(',')) > 4:
        manufacturer = fields[1].split(',')[4].replace('\u0000', '').strip()
    model = fields[2] if len(fields) > 2 else ''

    out = {
        'timestamp': fields[0] if len(fields) > 0 else '',
        'system_info': {
            'build_number': system_info_dict.get('OSBuildNumber', ''),
            'platform_id': system_info_dict.get('OSPlatformId', ''),
            'suite_mask': system_info_dict.get('OSSuiteMask', ''),
            'timezone_raw': system_info_dict.get('OSCurrentTimeZone', ''),
            'timezone': convert_windows_timezone(system_info_dict.get('OSCurrentTimeZone', '')),
        },
        'manufacturer': manufacturer,
        'model': model,
    }

    # Optional columns present in SYSTEM_IDENTITY (host identity / host-list building)
    if len(fields) > 3 and fields[3]:
        out['identity_guid'] = fields[3]
    if len(fields) > 4 and fields[4]:
        out['machine_id'] = fields[4]
    if len(fields) > 5 and fields[5]:
        out['hostname'] = fields[5]
    if len(fields) > 6 and fields[6]:
        out['domain'] = fields[6]
    if len(fields) > 7 and fields[7]:
        out['product_key_snippet'] = fields[7]
    if len(fields) > 8 and fields[8]:
        out['counter_or_flags'] = fields[8]
    if len(fields) > 9 and fields[9]:
        out['snapshot_timestamp'] = fields[9]

    return out

def check_database_health(file_path):
    """Check if the MDB file appears to be corrupted"""
    try:
        # Try to open and read the file
        with open(file_path, "rb") as test_file:
            # Check file size
            file_size = os.path.getsize(file_path)
            if file_size == 0:
                return False, "Database file is empty"
            
            # Try to read the header
            header = test_file.read(16)
            if len(header) < 16:
                return False, "Database file is truncated"
                
            # Check for ESE database signature
            if header[0:4] != b'\x00\x01\x00\x00':
                return False, "Not a valid ESE database file"
                
        return True, "Database appears healthy"
    except Exception as e:
        return False, f"Error accessing database: {str(e)}"

def _datetime_to_unix_ms(dt_str):
    """Convert datetime string (YYYY-MM-DD HH:MM:SS or ISO) to Unix milliseconds."""
    if not dt_str or not isinstance(dt_str, str) or 'UNRECOGNIZED' in dt_str:
        return None
    try:
        dt_str_clean = dt_str.strip().replace(' ', 'T')
        if len(dt_str_clean) >= 19:
            dt = datetime.strptime(dt_str_clean[:19], '%Y-%m-%dT%H:%M:%S')
            dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
    except (ValueError, TypeError):
        pass
    return None


def _parse_ip_for_ocsf(ip_str):
    """Extract ip_address, dns_hostname, mac_address from ip_address field."""
    ip_address = ip_str or ''
    dns_hostname = None
    mac_address = None
    if ' IPv6 MAC: ' in ip_address:
        parts = ip_address.split(' IPv6 MAC: ')
        ip_address = parts[0].strip()
        mac_address = parts[1].strip() if len(parts) > 1 else None
    elif ' MAC: ' in ip_address:
        # ual.py outputs "fe80:...:a376 MAC: 75:95:10:8C:A3:76" for IPv6 with MAC
        parts = ip_address.split(' MAC: ')
        ip_address = parts[0].strip()
        mac_address = parts[1].strip() if len(parts) > 1 else None
    elif ' (' in ip_address:
        parts = ip_address.split(' (')
        ip_address = parts[0].strip()
        dns_hostname = parts[1].rstrip(')').strip() if len(parts) > 1 else None
    if ip_address == 'Local Host ::1':
        ip_address = '::1'
    return ip_address, dns_hostname, mac_address


# OCSF activity_id 99 = Other (UAL is aggregated; we lack granular RDP/SMB/etc activity type)
OCSF_ACTIVITY_ID_OTHER = 99

# OCSF Device Inventory Info (5001) - used for UAL DNS table (IP↔hostname mapping) and System Identity
OCSF_CLASS_UID_DEVICE_INVENTORY = 5001
OCSF_ACTIVITY_ID_LOG = 1

# AD DNS application partition / zone names (not machine hostnames). UAL DNS table can contain these.


def _is_dns_zone_name(name):
    """Return True if name is a known AD DNS zone/partition name, not a device hostname."""
    if not name or not isinstance(name, str):
        return False
    lower = name.strip().lower()
    if not lower:
        return False
    return lower == "forestdnszones" or lower == "domaindnszones" or "dnszones" in lower


def _filetime_bytes_to_unix_ms(raw):
    """Convert Windows FILETIME (8 bytes) to Unix milliseconds. Returns None on error."""
    if not raw or len(raw) < 8:
        return None
    try:
        decimaldate = struct.unpack("<Q", raw[:8])[0]
        # FILETIME is 100-nanosecond intervals since 1601-01-01; convert to Unix ms
        unix_sec = (decimaldate / 10000000) - 11644473600
        return int(unix_sec * 1000)
    except (struct.error, ValueError, TypeError):
        return None


def _get_hostname_timeline_from_system_identity_mdb(mdb_path):
    """Read all SYSTEM_IDENTITY records and return a timeline: list of (timestamp_ms, hostname)
    sorted by timestamp_ms. Used to set device.name to the hostname in effect at event time.
    Returns empty list if not found or on error.
    """
    if not mdb_path or not os.path.isfile(mdb_path):
        return []
    hostname_column_names = (
        "computername",
        "hostname",
        "host name",
        "machinename",
        "systemdnshostname",
        "name",
    )
    timeline = []
    try:
        with open(mdb_path, "rb") as f:
            esedb = pyesedb.file()
            esedb.open_file_object(f)
            try:
                for i in range(esedb.get_number_of_tables()):
                    table = esedb.get_table(i)
                    name = table.get_name()
                    if isinstance(name, bytes):
                        name = name.decode("utf-8", "replace")
                    if name != "SYSTEM_IDENTITY":
                        continue
                    n_records = table.get_number_of_records()
                    ts_col_idx = None
                    hostname_col_idx = None
                    n_cols = table.get_number_of_columns()
                    # First record: identify column indices for timestamp and hostname
                    if n_records == 0:
                        return []
                    first = table.get_record(0)
                    for c in range(n_cols):
                        col_name = first.get_column_name(c)
                        if isinstance(col_name, bytes):
                            col_name = col_name.decode("utf-8", "replace")
                        col_type = first.get_column_type(c)
                        if col_type == 8:  # DATETIME (FILETIME)
                            if ts_col_idx is None or "time" in col_name.lower() or "creation" in col_name.lower():
                                ts_col_idx = c
                        if col_type in (10, 12) and col_name.lower() in hostname_column_names:
                            hostname_col_idx = c
                    if ts_col_idx is None:
                        ts_col_idx = 0
                    if hostname_col_idx is None:
                        return []
                    for r in range(n_records):
                        rec = table.get_record(r)
                        raw_ts = rec.get_value_data(ts_col_idx)
                        ts_ms = _filetime_bytes_to_unix_ms(raw_ts) if raw_ts else None
                        raw_host = rec.get_value_data(hostname_col_idx)
                        hostname = ""
                        if raw_host:
                            try:
                                hostname = raw_host.decode("utf-16", "ignore").replace("\x00", "").strip()
                                hostname = "".join(hostname.split())
                            except Exception:
                                pass
                        if ts_ms is not None and hostname:
                            timeline.append((ts_ms, hostname))
                    timeline.sort(key=lambda x: x[0])
                    return timeline
            finally:
                esedb.close()
    except Exception:
        pass
    return []


def _resolve_hostname_for_time(timeline, time_ms):
    """Return the hostname in effect at time_ms from the SYSTEM_IDENTITY timeline.
    timeline: list of (timestamp_ms, hostname) sorted by timestamp_ms.
    Uses last entry with timestamp_ms <= time_ms; if time_ms is before all, use first hostname.
    """
    if not timeline or time_ms is None:
        return ""
    # Last entry where entry[0] <= time_ms
    best = None
    for ts_ms, hostname in timeline:
        if ts_ms <= time_ms:
            best = hostname
        else:
            break
    if best is not None:
        return best
    return timeline[0][1] if timeline else ""


def _get_hostname_from_system_identity_mdb(mdb_path):
    """Read hostname from the first record of SYSTEM_IDENTITY table in an MDB file.
    Returns the hostname string or None if not found / error.
    Prefer _get_hostname_timeline_from_system_identity_mdb + _resolve_hostname_for_time for time-aware device name.
    """
    timeline = _get_hostname_timeline_from_system_identity_mdb(mdb_path)
    return timeline[0][1] if timeline else None


def _extract_dns_record(record, num_columns):
    """Extract one DNS table record as dict: last_seen (str or None), address (str), hostname (str)."""
    out = {"last_seen": None, "address": "", "hostname": ""}
    for x in range(num_columns):
        col_name = record.get_column_name(x)
        col_type = record.get_column_type(x)
        try:
            raw = record.get_value_data(x)
            if raw is None:
                continue
            if col_type == 7:  # Windows FILETIME
                dt = win_date_bin_to_datetime(raw)
                if dt is not None:
                    out["last_seen"] = str(dt)
            elif col_type == 9:  # Binary (IPv4 as 4 bytes)
                hexdb = binascii.hexlify(raw).decode("utf-8", "ignore")
                if len(hexdb) <= 8:
                    if len(hexdb) < 8:
                        hexdb = "0" + hexdb
                    out["address"] = "%i.%i.%i.%i" % (
                        int(hexdb[0:2], 16),
                        int(hexdb[2:4], 16),
                        int(hexdb[4:6], 16),
                        int(hexdb[6:8], 16),
                    )
            elif col_type == 12:  # LARGE_TEXT (UTF-16)
                text = raw.decode("utf-16", "ignore").replace("\x00", "").strip()
                if not text:
                    continue
                if col_name == "Address":
                    out["address"] = text
                elif col_name == "HostName":
                    out["hostname"] = text
        except Exception:
            continue
    return out


def _build_ocsf_dns_record(dns_record, system_name="", source_file=None):
    """Build OCSF Device Inventory Info (5001) record from UAL DNS table row.
    UAL DNS table is historical IP↔hostname mapping (only when DNS Server role is installed).
    We use Device Inventory Info (5001) because this is discovery/inventory data, not network activity.
    """
    last_seen_str = dns_record.get("last_seen")
    time_ms = _datetime_to_unix_ms(last_seen_str) if last_seen_str else None
    if time_ms is None:
        time_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    address = (dns_record.get("address") or "").strip()
    hostname = (dns_record.get("hostname") or "").strip()
    unmapped = {
        "last_seen": last_seen_str,
        "source_file": source_file,
        "ual_dns_table": True,
    }
    device_name = hostname or system_name or "unknown"
    device_obj = {"name": device_name, "type_id": 0}
    if address:
        device_obj["ip"] = address
    return {
        "class_uid": OCSF_CLASS_UID_DEVICE_INVENTORY,
        "type_uid": OCSF_CLASS_UID_DEVICE_INVENTORY * 100 + OCSF_ACTIVITY_ID_LOG,
        "activity_id": OCSF_ACTIVITY_ID_LOG,
        "category_uid": 5,
        "severity_id": 1,
        "time": time_ms,
        "device": device_obj,
        "unmapped": unmapped,
        "metadata": {
            "version": "1.7.0",
            "product": {"name": "FindEvil UAL Parser", "version": "1.0"},
            "profiles": ["host"],
        },
    }


def _build_ocsf_access_record(record, time_ts, system_name=''):
    """Build one OCSF record for an access event. time_ts is Unix ms for the primary time field."""
    role_desc = (record.get('role_description') or '').strip()
    class_uid = ROLE_TO_OCSF_CLASS.get(role_desc, 4001)
    type_uid = class_uid * 100 + OCSF_ACTIVITY_ID_OTHER

    ip_address, dns_hostname, mac_address = _parse_ip_for_ocsf(record.get('ip_address', ''))
    insert_ms = _datetime_to_unix_ms(record.get('insert_date'))
    last_ms = _datetime_to_unix_ms(record.get('last_access'))

    unmapped = {
        'role_guid': record.get('role_guid'),
        'role_description': role_desc,
        'insert_date': record.get('insert_date'),
        'last_access': record.get('last_access'),
        'tenant_id': record.get('tenant_id'),
        'source_file': record.get('source_file', ''),
    }
    if mac_address:
        unmapped['mac_address'] = mac_address

    src_endpoint = {'ip': ip_address}
    if dns_hostname:
        src_endpoint['hostname'] = dns_hostname

    ocsf = {
        'class_uid': class_uid,
        'type_uid': type_uid,
        'activity_id': OCSF_ACTIVITY_ID_OTHER,
        'category_uid': 4,
        'severity_id': 1,
        'time': time_ts,
        'actor': {'user': {'name': (record.get('authenticated_user') or '').replace('\u0000', '')}},
        'src_endpoint': src_endpoint,
        'device': {'name': system_name or 'unknown', 'type_id': 0},
        'count': int(record.get('total_accesses') or 0),
        'unmapped': unmapped,
        'metadata': {
            'version': '1.7.0',
            'product': {'name': 'FindEvil UAL Parser', 'version': '1.0'},
            'profiles': ['host'],
        },
    }
    if insert_ms is not None:
        ocsf['start_time'] = insert_ms
    return ocsf


def _build_ocsf_system_identity_record(record_dict, system_name='', source_file=None):
    """Build OCSF Device Inventory Info (5001) record from system identity.
    Uses hostname from the record when present for device.name (host-list building).
    """
    ts_str = record_dict.get('timestamp', '')
    time_ms = _datetime_to_unix_ms(ts_str) if ts_str else None
    if time_ms is None:
        time_ms = int(datetime.now().timestamp() * 1000)

    si = record_dict.get('system_info', {})
    unmapped = {
        'build_number': si.get('build_number'),
        'platform_id': si.get('platform_id'),
        'suite_mask': si.get('suite_mask'),
        'timezone_raw': si.get('timezone_raw'),
        'timezone': si.get('timezone'),
        'manufacturer': record_dict.get('manufacturer', ''),
        'model': record_dict.get('model', ''),
        'source_file': source_file or 'SystemIdentity.mdb',
    }
    # Host identity fields (from SYSTEM_IDENTITY table) for host-list building
    if record_dict.get('identity_guid'):
        unmapped['identity_guid'] = record_dict['identity_guid']
    if record_dict.get('machine_id'):
        unmapped['machine_id'] = record_dict['machine_id']
    if record_dict.get('hostname'):
        unmapped['hostname'] = record_dict['hostname']
    if record_dict.get('domain'):
        unmapped['domain'] = record_dict['domain']
    if record_dict.get('product_key_snippet'):
        unmapped['product_key_snippet'] = record_dict['product_key_snippet']
    if record_dict.get('counter_or_flags'):
        unmapped['counter_or_flags'] = record_dict['counter_or_flags']
    if record_dict.get('snapshot_timestamp'):
        unmapped['snapshot_timestamp'] = record_dict['snapshot_timestamp']

    # Prefer hostname from artifact for device name (host-list use case)
    device_name = (
        record_dict.get('hostname')
        or system_name
        or 'unknown'
    )

    return {
        'class_uid': 5001,
        'type_uid': 500101,
        'activity_id': 1,
        'category_uid': 5,
        'severity_id': 1,
        'time': time_ms,
        'device': {'name': device_name, 'type_id': 0},
        'unmapped': unmapped,
        'metadata': {
            'version': '1.7.0',
            'product': {'name': 'FindEvil UAL Parser', 'version': '1.0'},
            'profiles': ['host'],
        },
    }


def process_record_to_json(record_data):
    """Convert the record data to a JSON object and break out daily accesses"""
    fields = record_data.strip().split('||')
    
    # Extract the base record info
    role_info = fields[0].split(' (') if '(' in fields[0] else (fields[0], '')
    role_guid = role_info[0].strip()
    role_description = role_info[1].rstrip(')') if len(role_info) > 1 else ''
    
    # Parse IP address from the converted address field (field 6) which already contains the dotted decimal notation
    converted_address = fields[6] if len(fields) > 6 else ''
    # If there's a correlation in parentheses, strip it out
    if ' (' in converted_address:
        converted_address = converted_address.split(' (')[0]
    
    # Parse dates and accesses
    dates_accesses_str = fields[8] if len(fields) > 8 else ''
    daily_records = []
    
    if dates_accesses_str:
        entries = [e.strip() for e in dates_accesses_str.strip(' ,').split(',')]
        for entry in entries:
            try:
                if ':' in entry:
                    parts = entry.rsplit(':', 1)
                    if len(parts) == 2:
                        date = parts[0].strip()
                        count = parts[1].strip()
                        try:
                            count = int(count)
                            # Create a record for each day
                            daily_record = {
                                'date': date,
                                'count': count,
                                'role_guid': role_guid,
                                'role_description': role_description,
                                'authenticated_user': fields[7] if len(fields) > 7 else '',
                                'total_accesses': int(fields[2]) if len(fields) > 2 and fields[2].isdigit() else fields[2] if len(fields) > 2 else '',
                                'insert_date': fields[3] if len(fields) > 3 else '',
                                'last_access': fields[4] if len(fields) > 4 else '',
                                'ip_address': converted_address,
                                'tenant_id': fields[1] if len(fields) > 1 else '',
                                'source_file': os.path.basename(args.input_file)
                            }
                            daily_records.append(daily_record)
                        except ValueError:
                            # Skip entries where count isn't a valid integer
                            continue
            except Exception as e:
                # Skip malformed entries
                sys.stderr.write(f"Warning: Skipping malformed entry: {entry}\n")
                continue
    
    return daily_records


def _extract_base_access_record(record_data):
    """Extract a single access record from raw record_data (for OCSF when no daily entries)."""
    fields = record_data.strip().split('||')
    role_info = fields[0].split(' (') if len(fields) > 0 and '(' in str(fields[0]) else (fields[0] if len(fields) > 0 else '', '')
    role_guid = role_info[0].strip()
    role_description = role_info[1].rstrip(')') if len(role_info) > 1 else ''
    converted_address = fields[6] if len(fields) > 6 else ''
    return {
        'role_guid': role_guid,
        'role_description': role_description,
        'authenticated_user': fields[7] if len(fields) > 7 else '',
        'total_accesses': int(fields[2]) if len(fields) > 2 and str(fields[2]).isdigit() else 0,
        'insert_date': fields[3] if len(fields) > 3 else '',
        'last_access': fields[4] if len(fields) > 4 else '',
        'ip_address': converted_address,
        'tenant_id': fields[1] if len(fields) > 1 else '',
        'source_file': os.path.basename(args.input_file),
    }


# Add flush method to OutputCapture class
class OutputCapture:
    def __init__(self):
        self.data = []
    
    def write(self, text):
        self.data.append(text)
    
    def getvalue(self):
        result = ''.join(self.data)
        self.data = []
        return result
        
    def flush(self):
        pass

# Create argument parser
parser = argparse.ArgumentParser(description=r'''
This script will parse on-disk User Access Logging found on Windows Server 2012
and later systems under the path "\Windows\System32\LogFiles\SUM\"
''')

parser.add_argument('input_file', help='Path to the Current.mdb file')
parser.add_argument('--jsonl', action='store_true',
                   help='Output in JSON Lines format instead of CSV')
parser.add_argument('--ocsf', action='store_true',
                   help='Output in OCSF schema format (JSONL)')
parser.add_argument('--output-only', '-o', action='store_true',
                   help='Suppress all non-essential output (table info, stats, etc)')

if __name__ == '__main__':
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(1)

    args = parser.parse_args()

    # First, we figure the version of python we are running
    if sys.version_info[0] < 3:
        pythonversion=2
    else:
        pythonversion=3

    # Setup JSONL/OCSF output if requested
    if args.jsonl or args.ocsf:
        original_stdout = sys.stdout
        output_capture = OutputCapture()
        sys.stdout = output_capture

    if not args.output_only:
        sys.stderr.write("\r\nPython Version " +str(pythonversion)+" detected\r\n\r\n")

    # Replace the format check with:
    if not args.jsonl and not args.ocsf:
        sys.stdout.write("RoleGuid (RoleName)||TenantId||TotalAccesses||InsertDate||LastAccess||RawAddress||ConvertedAddress (Correlated_HostName(s))||AuthenticatedUserName||DatesAndAccesses||\r\n")

# Setup dictionary for column types (module level so Check_Column_Type can use them)
Column_Dict = {0:'NULL', 1:'Text', 2:'Integer', 3:'Integer', 4:'Integer', 5:'Integer', 6:'Real', 7:'Real', 8:'Text', 9:'Blob', \
              10:'Text', 11:'Blob', 12:'Text', 13:'Integer', 14:'Integer', 15:'Integer', 16:'Text', 17:'Integer'} #Column Type dictionary. Add to it as needed
Table_Dict = {'MSysObjects':'MSysObjects', 'MSysObjectsShadow':'MSysObjectsShadow', 'MSysObjids':'MSysObjids', 'MSysLocales':'MSysLocales', \
			  'CLIENTS':'CLIENTS','ROLE_ACCESS':'ROLE_ACCESS','VIRTUALMACHINES':'VIRTUALMACHINES','MSysObjids':'MSysObjids','DNS':'DNS', \
			  'SYSTEM_IDENTITY':'SYSTEM_IDENTITY', 'CHAINED_DATABASES':'CHAINED_DATABASES', 'ROLE_IDS':'ROLE_IDS'} #Table Dictionary. Add to it as needed
# OCSF role-to-class mapping (Windows Server Role -> OCSF Network Activity class_uid)
ROLE_TO_OCSF_CLASS = {
    "File Server": 4006,  # SMB Activity
    "Remote Desktop Services": 4005,
    "Windows ServerRemote Desktop Services": 4005,
    "Windows Server 2016 DatacenterRemote Desktop Gateway": 4005,
    "Remote Access": 4005,  # RDP Activity (remote access services)
    "Web Server": 4002,  # HTTP Activity
    "FTP Server": 4008,
    "DHCP Server": 4004,
}
# Default: 4001 (Network Activity) for AD DS, WSUS, Print, BranchCache, etc.

GUID_Dict = {'{10A9226F-50EE-49D8-A393-9A501D47CE04}':'File Server', '{4116A14D-3840-4F42-A67F-F2F9FF46EB4C}':'Windows Deployment Services', '{48EED6B2-9CDC-4358-B5A5-8DEA3B2F3F6A}':'DHCP Server', \
            '{7CC4B071-292C-4732-97A1-CF9A7301195D}':'FAX Server', '{7FB09BD3-7FE6-435E-8348-7D8AEFB6CEA3}':'Print and Document Services', '{910CBAF9-B612-4782-A21F-F7C75105434A}':'BranchCache', \
            '{952285D9-EDB7-4B6B-9D85-0C09E3DA0BBD}':'Remote Access', '{B4CDD739-089C-417E-878D-855F90081BE7}':'Active Directory Rights Management Service', '{BBD85B29-9DCC-4FD9-865D-3846DCBA75C7}':'Network Policy and Access Services', \
            '{C23F1C6A-30A8-41B6-BBF7-F266563DFCD6}':'FTP Server', '{C50FCC83-BC8D-4DF5-8A3D-89D7F80F074B}':'Active Directory Certificate Services', '{D6256CF7-98FB-4EB4-AA18-303F1DA1F770}':'Web Server', \
            '{D8DC1C8E-EA13-49CE-9A68-C9DCA8DB8B33}':'Windows Server Update Services','{AD495FC3-0EAA-413D-BA7D-8B13FA7EC598}':'Active Directory Domain Services','{BD7F7C0D-7C36-4721-AFA8-0BA700E26D9E}':'SQL Server Database Engine',\
            '{DDE30B98-449E-4B93-84A6-EA86AF0B19FE}':'MSMQ','{1479A8C1-9808-411E-9739-2D3C5923E86A}':'Windows Server 2016 DatacenterRemote Desktop Gateway','{90E64AFA-70DB-4FEF-878B-7EB8C868F091}':'Windows ServerRemote Desktop Services',\
            '{2414BC1B-1572-4CD9-9CA5-65166D8DEF3D}':'SQL Server Analysis Services','{8CC0AC85-40F7-4886-9DAB-021519800418}':'Reporting Services','{4AD13311-EC3B-447E-9056-14EDE9FA7052}':'Active Directory Lightweight Directory Services'}
	    #This is our GUID dictionary lookup. Add to it as needed
DNS_Dict = {}

def win_date_bin_to_datetime(win_date_bin): #This converts the datetime field of the CLIENTS table specificaly, it is Windows FILETIME
    decimaldate = int(struct.unpack("<Q",win_date_bin)[0]) #Seems odd, but you must unpack it this way
    try:
        windowsdt = datetime(1601,1,1,0,0,0) + timedelta(microseconds=decimaldate/10) #Yay math!
    except:
        windowsdt = "UNRECOGNIZED TIMESTAMP"
    sys.stdout.write(str(windowsdt)+"||")
    fourofyear=str(windowsdt)[0:4] #Pulling the four of the year
    fullyyyymmdd=str(windowsdt)[0:10] # Pulling the full yyyy-mm-dd
    twoofhour=str(windowsdt)[11:13] #Pulling the two of hour
    twoofdate=str(windowsdt)[8:10] #Pulling the two of date
    if ((len(fourofyear) == 4) and Column_Name == "InsertDate"):
        global insertdatefourofyear #This will be used for our date formatting later on
        global insertdatehour #This will be used for our check to ensure proper date formatting later on
        global insertdateday #This will be used for our check to ensure proper date formatting later on
        global insertdateyyyymmdd #This will be used for our insertdateyyyymmdd possible string later on
        insertdatefourofyear = fourofyear #Grabbing the year from the windowsdt string
        insertdateyyyymmdd = fullyyyymmdd # Grabbing the yyyy-mm-dd from the windowsdt string
        insertdatehour = twoofhour #Grabbing the hour from the windowsdt string
        insertdateday = twoofdate #Grabbing the day from the windowsdt string
    elif ((len(fourofyear) == 4) and Column_Name == "LastAccess"):
        global lastaccessfourofyear # This will be used for our date formatting discount double check later on
        global lastaccessyyyymmdd #This will be used for our lastaccessyyyymmdd possible string later on
        lastaccessfourofyear = fourofyear #Grabbing the year
        lastaccessyyyymmdd = fullyyyymmdd # Grabbing the yyyy-mm-dd from the windowsdt string

def Check_Column_Type(Table_Record, Column_Type, Column_Number, Record_List): #Add field clarity as needed, but most likely not needed
    if (Column_Type == 0):   # Null
       return "NULL"
    elif (Column_Type == 1): #Boolean
       if (Table_Record.get_value_data(Column_Number) == None):
          return Record_List.append('NULL')
       else:
          return Record_List.append(str(Table_Record.get_value_data(Column_Number).decode('utf-16', 'ignore')))	
    elif (Column_Type == 2): #INTEGER_8BIT_UNSIGNED
       return Record_List.append(Table_Record.get_value_data_as_integer(Column_Number))
    elif (Column_Type == 3): #INTEGER_16BIT_SIGNED
       return Record_List.append(Table_Record.get_value_data_as_integer(Column_Number))	
    elif (Column_Type == 4): #INTEGER_32BIT_SIGNED	
       return Record_List.append(Table_Record.get_value_data_as_integer(Column_Number))
    elif (Column_Type == 5): #CURRENCY
       return Record_List.append(Table_Record.get_value_data_as_integer(Column_Number))	
    elif (Column_Type == 6): #INTEGER_8BIT_UNSIGNED
       return Record_List.append(Table_Record.get_value_data_as_floating_point(Column_Number))
    elif (Column_Type == 7): #DOUBLE_64BIT
       return Record_List.append(Table_Record.get_value_data_as_floating_point(Column_Number))	
    elif (Column_Type == 8): #DATETIME	
        global insertdatehour, insertdateminute  # Move global declaration here
        if (Table_Record.get_value_data(Column_Number) == None):
            if Column_Name == "InsertDate":
                insertdatehour = 0
                insertdateminute = 0
            return Record_List.append('')
        elif (Table_name == "DNS" ):
            return Record_List.append('')
        else:
            datetime_value = win_date_bin_to_datetime(Table_Record.get_value_data(Column_Number))
            if datetime_value is not None and Column_Name == "InsertDate":
                try:
                    insertdatehour = datetime_value.hour
                    insertdateminute = datetime_value.minute
                except AttributeError:
                    insertdatehour = 0
                    insertdateminute = 0
            elif Column_Name == "InsertDate":
                insertdatehour = 0
                insertdateminute = 0
            return Record_List.append(datetime_value)
    elif (Column_Type == 9): #BINARY_DATA_TO_HEX
       if (Table_Record.get_value_data(Column_Number) == None):
          sys.stdout.write("NO BINARY_DATA_TO_HEX||NO BINARY_DATA_TO_HEX||") #Writing data out if the loop doesn't work
       else:
          hexdb = binascii.hexlify(Table_Record.get_value_data(Column_Number)) #Turning the binary data to hex
          macaddress = hexdb.decode('utf-8', 'ignore') 
          if ((len(hexdb) <= 8) and Column_Name == "Address"): 
              if (len(hexdb)< 8):
                  hexdb = ''.join(('0',hexdb))
              ipaddr = "%i.%i.%i.%i" % (int(hexdb[0:2],16),int(hexdb[2:4],16),int(hexdb[4:6],16),int(hexdb[6:8],16))
              raw_ipaddr_correlations = DNS_Dict.get(ipaddr)
              if raw_ipaddr_correlations:
                  ipaddr_correlations = str(raw_ipaddr_correlations).strip("[]")
                  sys.stdout.write(f"{str(macaddress).upper()}||{ipaddr} ({ipaddr_correlations})||")  # Keep correlations in output
              else:
                  sys.stdout.write(f"{str(macaddress).upper()}||{ipaddr}||")
          elif (((macaddress[:4] == "fe80") or (macaddress[:4] == "2001")) and (Column_Name == "Address") and (len(hexdb) == 32)): # IPv6 address formatting
              colonaddedtohexdb = ':'.join(macaddress[i:i + 4] for i in range(0, len(macaddress), 4)) #Adding colons to the IPV6 address
              ipv6Parts = colonaddedtohexdb.split(":") #Splitting for future ease
              macParts = [] #Parts for MAC address extraction
              for ipv6Part in ipv6Parts[-4:]: #Looping to build the ipv6 address
                  while len(ipv6Part) < 4:
                      ipv6Part = "0" + ipv6Part
                  macParts.append(ipv6Part[:2])
                  macParts.append(ipv6Part[-2:])
              # modify parts to match MAC value
              macParts[0] = "%02x" % (int(macParts[0], 16) ^ 2) #Formatting
              del macParts[4] #Remove extra parts
              del macParts[3] #Remove extra parts
              rawmacparts = ":".join(macParts) #Format MAC address
              finalmac = str(rawmacparts).upper() #Upper case
              sys.stdout.write(f"{str(macaddress).upper()}||{colonaddedtohexdb} MAC: {finalmac}||") #Write raw address, IPv6, and MAC
          elif ((str(macaddress) == "00000000000000000000000000000001") and (Column_Name == "Address") and (len(hexdb) == 32)): # IPv6 localhost
              sys.stdout.write(f"{str(macaddress).upper()}||Local Host ::1||")
          else:
              sys.stdout.write(f"{str(macaddress).upper()}||Unable to convert data||")
    elif (Column_Type == 10): #TEXT	
       if (Table_Record.get_value_data(Column_Number) == None):
          return Record_List.append('')
       else:
          return Record_List.append(Table_Record.get_value_data(Column_Number).decode('utf-16', 'ignore'))
    elif (Column_Type == 11): #LARGE_BINARY_DATA
       if (Table_Record.get_value_data(Column_Number) == None):
          return Record_List.append('')
       else:
          return Record_List.append(Table_Record.get_value_data(Column_Number))
    elif (Column_Type == 12): #LARGE_TEXT	
       if ((Table_Record.get_value_data(Column_Number) == None) and (Column_Name == "ClientName")):
          return Record_List.append('') #Returning Nothing for ClientName
       elif ((Table_Record.get_value_data(Column_Number) == None) and (Column_Name == "AuthenticatedUserName")):
          sys.stdout.write("<BLANK>||") #Printing the large text data
       elif ((Table_Record.get_value_data(Column_Number) == "\x00\x00") and (Column_Name == "AuthenticatedUserName")):
          sys.stdout.write("<BLANK>||") #Printing the large text data
       elif ((Table_Record.get_value_data(Column_Number) == "") and (Column_Name == "AuthenticatedUserName")):
          sys.stdout.write("<BLANK>||") #Printing the large text data
       elif ((Column_Name == "Address") and (Table_name == "DNS" )): #Pulling out IP address from DNS table
          global ip_address_from_dns #Declaring the global variable
          ip_address_from_dns = Table_Record.get_value_data(Column_Number).decode('utf-16', 'ignore').replace('\x00', '') #Assigning the IP address to the variable
       elif ((Column_Name == "HostName") and (Table_name == "DNS" )): #Pulling out Hostname from DNS table
          hostname_from_dns = Table_Record.get_value_data(Column_Number).decode('utf-16', 'ignore').replace('\x00', '') #Assigning the Hostname to the variable
          if ip_address_from_dns in DNS_Dict: #Populating DNS_Dict dictionary varaiable
              DNS_Dict[str(ip_address_from_dns)].append(str(hostname_from_dns)) #Append if value is seen
          else:
              DNS_Dict[str(ip_address_from_dns)] = [str(hostname_from_dns)] #Create new pair if value is not seen
       else:
          large_text = Table_Record.get_value_data(Column_Number).decode('utf-16', 'ignore')
          lengthoflarge_text=len(large_text) #Computing the length, as another check
          if ((lengthoflarge_text > 1) and (pythonversion == 2) ):
            sys.stdout.write(large_text.encode('utf-8')+"||") #Printing the large text data if value is greater than 1
          elif ((lengthoflarge_text > 1) and (pythonversion > 2) ):
            sys.stdout.write(large_text+"||") #Printing the large text data if value is greater than 1
          else:
            sys.stdout.write("<BLANK>||") #Printing the large text data if value is not greater than 1
    elif (Column_Type == 13): #SUPER_LARGE_VALUE
       return Record_List.append(Table_Record.get_value_data_as_integer(Column_Number))	
    elif (Column_Type == 14): #INTEGER_32BIT_UNSIGNED	
       int32bitunsigned=str(Table_Record.get_value_data_as_integer(Column_Number))
       if (Column_Name == "TotalAccesses"): #Ensuring total accesses column name is correct
           global totalcountofaccesses #Calling the global variable
           totalcountofaccesses=int32bitunsigned #Setting the global variable for a check later on
           sys.stdout.write(int32bitunsigned+"||") #Printing the number of Accesses
       else:
           sys.stdout.write(int32bitunsigned+"||") #Printing the number
    elif (Column_Type == 15): #INTEGER_64BIT_SIGNED
       return Record_List.append(Table_Record.get_value_data_as_integer(Column_Number))	
    elif (Column_Type == 16): #GUID	
       if (Table_Record.get_value_data(Column_Number) == None):
           sys.stdout.write("NO GUID DATA||") #Printing the string
       else:
          uuid_Bytes = Table_Record.get_value_data(Column_Number)
          orgguid = uuid.UUID(bytes_le=uuid_Bytes) #Turning the data into a GUID
          urnguid=orgguid.urn #Making the GUID easier to work with
          rawguid = urnguid[9:] #Stripping out unneeded formatting 
          ucrawguid=str(rawguid).upper() #Making it all upper case
          fullguid='{'+ucrawguid+'}' #Building the GUID for the table lookup
          if (Column_Name == "RoleGuid"): #Ensuring Column Name is correct
              GUID_conversion = GUID_Dict.get(fullguid, "No Match for GUID found") #Looking up value-key in GUID_Dict dictionary file above
              sys.stdout.write(fullguid+" ("+GUID_conversion+")||") #Writing the string           
          else:
              sys.stdout.write(fullguid+"||") #If it doesn't work, writing the string
    elif (Column_Type == 17): #INTEGER_16BIT_UNSIGNED
       value=Table_Record.get_value_data_as_integer(Column_Number)
       if ( (value is not None) and ( "Day" in str(Column_Name)) ): #Checking to see if Day is in the field. If so, we will do some converting
           juliandate= str(Column_Name)[3:] #Pulling out Julian Date
           #sys.stdout.write(str(juliandate)+" is Julian Date\r\n")
           global insertdatefourofyear #Pulling the insert date four of year
           global lastaccessfourofyear #Pulling the last access four of year
           global lastaccessyyyymmdd #Pulling the last access yyyymmdd
           global insertdateyyyymmdd #Pulling the insert date yyyymmdd
           global badyeardetector #Calling the global variable of badyeardetector
           global correlatedtwoaccessmismatchyear #Calling on the global variable of correlatedtwoaccessmismatchyear
           if ( (int(insertdatefourofyear)) != (int(lastaccessfourofyear)) and (Column_Name != "Day1") and (totalcountofaccesses == "2") ) : #We enter this loop if the years don't match, the day isn't Day1, and the count of accesses is two (because we can deduce what is what)
               if (correlatedtwoaccessmismatchyear != "Yes"): #A nested loop, because we need to do this
                   sys.stdout.write(str(insertdateyyyymmdd)+":1, "+str(lastaccessyyyymmdd)+":1") #Writing the string here
                   correlatedtwoaccessmismatchyear="Yes" #Setting the variable to yes
           else:
               if ( (int(insertdatefourofyear)) != (int(lastaccessfourofyear)) and (Column_Name != "Day1") and (totalcountofaccesses > "2") and (badyeardetector != "Yes") ) : #We enter this loop if the years don't match, the day isn't Day1, and the count of accesses is greater than two. Because who knows what is going on with this database here?
                   sys.stdout.write("**** WARNING: Multiple years detected, correlated \"DatesAndAccesses\" may not be accurate **** ") #Writing the WARNING string here
                   badyeardetector="Yes" #Setting the value to Yes
               import datetime #Yes, this has to happen here too
               #Checking to see if the hour is 23 and day is 31. The day should be 1, however, time skew can happen, and we are accounting for that here
               if ((Column_Name == "Day1") and (int(insertdatehour) == 23) and (int(insertdateday) == 31) ): 
                   properinsertdatefourofyear = (int(insertdatefourofyear) + 1) #Adding one to the year to make it right, and avoiding adding a variable to itself, because reasons
                   insertdatefourofyear = properinsertdatefourofyear #Setting the global variable to the proper value of +1
               testingd = datetime.datetime.strptime('{} {} {} {}'.format(
                   juliandate, 
                   insertdatefourofyear,
                   insertdatehour,
                   insertdateminute
               ),'%j %Y %H %M')  # Format including hour and minute
               fullconvjd = testingd.strftime("%Y-%m-%d %H:%M")  # Include time in output
               sys.stdout.write(f"{fullconvjd}: {str(value)}, ")  # Print with time
       elif (value is not None):
           sys.stdout.write(str(Column_Name)+" "+str(value)+",") #Printing the string
       else:
           sys.stdout.write("") #Printing the string

# Modify the main processing section:
# After opening the file but before processing:
is_healthy, health_message = check_database_health(args.input_file)
if not is_healthy and not args.output_only:
    sys.stderr.write(f"\r\nWARNING: {health_message}\r\n")
    sys.stderr.write("Attempting to process anyway...\r\n\r\n")

# Initialize record counter at the start of processing
total_records_processed = 0

# Open the input file
file_object = open(args.input_file, "rb") #Opening file
esedb_file = pyesedb.file() #ESE db needed things
esedb_file.open_file_object(file_object) #ESE db needed things
Num_Of_tables = esedb_file.get_number_of_tables() #ESE db needed things
if not args.output_only:
    sys.stderr.write ("The number of tables is "+str(Num_Of_tables)+"\r\n") #A nice message to STDERR

# Loop through tables to find DNS and CLIENTS tables
for i in range (0, Num_Of_tables): #Loop through the table names
    Table = esedb_file.get_table(i)
    Table_name = Table_Dict[Table.get_name()]
    Table_name.encode("utf-8")
    if (Table_name == "DNS"): #CLIENTS is the maing one we are interested in
       dnstablenumber = i #Saving this for later
    elif (Table_name == "CLIENTS"): #CLIENTS is the maing one we are interested in
       clienttablenumber = i #Saving this for later
    elif (Table_name == "SYSTEM_IDENTITY"):
       system_identity_number = i
    elif (Table_name == "ROLE_IDS"):
       role_ids_number = i
    elif (Table_name == "CHAINED_DATABASES"):
       chained_databases_number = i
    if not args.output_only:
        sys.stderr.write("Table "+str(i)+" Name is: "+str(Table_name)+"\r\n") #Writing data to STDERR

# When emitting OCSF access/DNS records, prefer device name from sibling SystemIdentity.mdb (time-aware).
ocsf_hostname_timeline = []
if args.ocsf and (clienttablenumber is not None or dnstablenumber is not None):
    input_dir = os.path.dirname(os.path.abspath(args.input_file))
    base_name = os.path.basename(args.input_file).lower()
    if not base_name.startswith('systemidentity'):
        for candidate in [os.path.join(input_dir, 'SystemIdentity.mdb')] + glob.glob(os.path.join(input_dir, 'SystemIdentity*.mdb')):
            if os.path.isfile(candidate) and os.path.abspath(candidate) != os.path.abspath(args.input_file):
                ocsf_hostname_timeline = _get_hostname_timeline_from_system_identity_mdb(candidate)
                if ocsf_hostname_timeline:
                    break

# Process DNS table if found
if dnstablenumber is not None:
    DNSTable = esedb_file.get_table(dnstablenumber)
    Table_name = Table_Dict[DNSTable.get_name()]
    Template_Name = DNSTable.get_template_name()
    Table_Num_Columns = DNSTable.get_number_of_columns()
    Table_Num_Records = DNSTable.get_number_of_records()
    if (Table_Num_Records > 0):
        if not args.output_only:
            sys.stderr.write(f"Processing {Table_Num_Records} DNS table records...\r\n")
        for t in range(0, Table_Num_Records):
            total_records_processed += 1
            record = DNSTable.get_record(t)
            dns_row = _extract_dns_record(record, Table_Num_Columns) if args.ocsf else None
            for x in range(0, Table_Num_Columns):
                Data_Value = []
                Table_Record = DNSTable.get_record(t)
                Column_Name = Table_Record.get_column_name(x)
                Column_Type = Table_Record.get_column_type(x)
                Check_Column_Type(Table_Record, Column_Type, x, Data_Value)
            if args.ocsf and dns_row and (dns_row.get("address") or dns_row.get("hostname")):
                # Skip AD DNS zone names (ForestDnsZones, DomainDnsZones, etc.) — not device hostnames.
                if _is_dns_zone_name(dns_row.get("hostname") or ""):
                    continue
                dns_time_ms = _datetime_to_unix_ms(dns_row.get("last_seen")) if dns_row.get("last_seen") else None
                if dns_time_ms is None:
                    dns_time_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
                dns_system_name = _resolve_hostname_for_time(ocsf_hostname_timeline, dns_time_ms)
                ocsf_dns = _build_ocsf_dns_record(
                    dns_row,
                    system_name=dns_system_name,
                    source_file=os.path.basename(args.input_file),
                )
                original_stdout.write(json.dumps(ocsf_dns) + "\n")
    elif not args.output_only:
        sys.stderr.write(f"DNS table found (Table {dnstablenumber}) but contains no records\r\n")
elif not args.output_only:
    sys.stderr.write("DNS table not found in this database\r\n")

# Process CLIENTS table if found
if clienttablenumber is not None:
    ClientsTable = esedb_file.get_table(clienttablenumber)
    Table_name = Table_Dict[ClientsTable.get_name()]
    Template_Name = ClientsTable.get_template_name()
    Table_Num_Columns = ClientsTable.get_number_of_columns()
    Table_Num_Records = ClientsTable.get_number_of_records()
    if (Table_Num_Records > 0):
        if not args.output_only:
            sys.stderr.write(f"Processing {Table_Num_Records} CLIENTS table records...\r\n")
        for t in range(0,Table_Num_Records):
            total_records_processed += 1
            for x in range(0, Table_Num_Columns):
                Data_Value=[]
                Table_Record = ClientsTable.get_record(t)
                Column_Name = Table_Record.get_column_name(x)
                Column_Type = Table_Record.get_column_type(x)
                Check_Column_Type(Table_Record, Column_Type, x, Data_Value)
            if not args.jsonl and not args.ocsf:
                sys.stdout.write("||\r\n")
            elif args.jsonl:
                record_data = output_capture.getvalue()
                if record_data:  # Skip empty records
                    daily_records = process_record_to_json(record_data)
                    for record in daily_records:
                        original_stdout.write(json.dumps(record) + '\n')
            elif args.ocsf:
                record_data = output_capture.getvalue()
                if record_data:
                    daily_records = process_record_to_json(record_data)
                    base_record = daily_records[0] if daily_records else _extract_base_access_record(record_data)
                    if base_record:
                        insert_ms = _datetime_to_unix_ms(base_record.get('insert_date'))
                        last_ms = _datetime_to_unix_ms(base_record.get('last_access'))
                        if insert_ms is not None:
                            name_at_insert = _resolve_hostname_for_time(ocsf_hostname_timeline, insert_ms)
                            ocsf1 = _build_ocsf_access_record(base_record, insert_ms, system_name=name_at_insert)
                            original_stdout.write(json.dumps(ocsf1) + '\n')
                        if last_ms is not None:
                            name_at_last = _resolve_hostname_for_time(ocsf_hostname_timeline, last_ms)
                            ocsf2 = _build_ocsf_access_record(base_record, last_ms, system_name=name_at_last)
                            original_stdout.write(json.dumps(ocsf2) + '\n')
        badyeardetector="No" #Changing it back to No
        correlatedtwoaccessmismatchyear="No" #Changing it back to No
    elif not args.output_only:
        sys.stderr.write("CLIENTS table found but contains no records\r\n")
elif not args.output_only:
    sys.stderr.write("CLIENTS table not found in this database\r\n")

# Process SYSTEM_IDENTITY table if found
if system_identity_number is not None:
    SysIdTable = esedb_file.get_table(system_identity_number)
    Table_Num_Records = SysIdTable.get_number_of_records()
    if Table_Num_Records > 0:
        if not args.jsonl and not args.ocsf:
            sys.stdout.write("Timestamp||BuildNumber||PlatformId||SuiteMask||TimeZone||Manufacturer||Model||\r\n")
            if not args.output_only:
                sys.stderr.write(f"Processing {Table_Num_Records} SYSTEM_IDENTITY records...\r\n")
        for t in range(0, Table_Num_Records):
            total_records_processed += 1
            record = SysIdTable.get_record(t)
            for x in range(0, SysIdTable.get_number_of_columns()):
                Data_Value = []
                Column_Name = record.get_column_name(x)
                Column_Type = record.get_column_type(x)
                Check_Column_Type(record, Column_Type, x, Data_Value)
            
            if args.jsonl:
                record_data = output_capture.getvalue()
                if record_data:
                    record_dict = process_system_identity_record(record_data)
                    original_stdout.write(json.dumps(record_dict) + '\n')
            elif args.ocsf:
                record_data = output_capture.getvalue()
                if record_data:
                    record_dict = process_system_identity_record(record_data)
                    ocsf_record = _build_ocsf_system_identity_record(
                        record_dict,
                        source_file=os.path.basename(args.input_file),
                    )
                    original_stdout.write(json.dumps(ocsf_record) + '\n')
            else:
                sys.stdout.write("||\r\n")

esedb_file.close() #Close db

scriptruntime=(time.time() - StartTime) #Calculating the run time
formattedscriptruntime=int(scriptruntime) #Making an integer for the result
#If it is less than 60, we print seconds. Otherwise, we format it H:MM:SS format
if args.jsonl or args.ocsf:
    sys.stdout = original_stdout

if not args.output_only:
    if (formattedscriptruntime > 60):
        import datetime #Yes, we need this here (again)
        totalruntime=str(datetime.timedelta(seconds=int(formattedscriptruntime))) #Making the string
        sys.stderr.write(f"\r\nprocessed {total_records_processed} records in {totalruntime} (H:MM:SS)\r\n\r\n") #Writing the output
    else:
        sys.stderr.write(f"\r\nprocessed {total_records_processed} records in {formattedscriptruntime} seconds\r\n\r\n") #Just seconds here

sys.exit() #A nice clean exit
