"""
Authoritative Sigma EventData → OCSF field mappings for Windows Security channel.

Imported by EVTX ingest (evtx_ocsf.py) and the pySigma reference pipeline (ocsf.py).
Parity tests in test_sigma_evtx_parity.py MUST fail if this table diverges from consumers.
"""

from __future__ import annotations

from typing import Dict

# Windows Security EventData field → OCSF path.
# Provider_Name maps to metadata.log_provider (EVTX ingest and Sigma pipeline aligned).
SIGMA_SECURITY_EVENTDATA_TO_OCSF: Dict[str, str] = {
    "AccessList": "AccessList",
    "AccessMask": "AccessMask",
    "AllowedToDelegateTo": "AllowedToDelegateTo",
    "Application": "Application",
    "AttributeLDAPDisplayName": "AttributeLDAPDisplayName",
    "AttributeValue": "AttributeValue",
    "AuditPolicyChanges": "AuditPolicyChanges",
    "AuditSourceName": "AuditSourceName",
    "AuthenticationPackageName": "AuthenticationPackageName",
    "CertThumbprint": "CertThumbprint",
    "DestAddress": "DestAddress",
    "Destination": "Destination",
    "DestPort": "DestPort",
    "EventID": "metadata.event_code",
    "FilterName": "FilterName",
    "FilterOrigin": "FilterOrigin",
    "ImpersonationLevel": "ImpersonationLevel",
    "IpAddress": "src_endpoint.ip",
    "IpPort": "IpPort",
    "KeyLength": "KeyLength",
    "Keywords": "Keywords",
    "LayerRTID": "LayerRTID",
    "LogonProcessName": "LogonProcessName",
    "LogonType": "logon_type_id",
    "NewTargetUserName": "NewTargetUserName",
    "NewTemplateContent": "NewTemplateContent",
    "NewUacValue": "NewUacValue",
    "NewValue": "NewValue",
    "ObjectClass": "ObjectClass",
    "ObjectName": "ObjectName",
    "ObjectServer": "ObjectServer",
    "ObjectType": "ObjectType",
    "ObjectValueName": "ObjectValueName",
    "OldUacValue": "OldUacValue",
    "param1": "param1",
    "PrivilegeList": "PrivilegeList",
    "ProcessName": "ProcessName",
    "CallerProcessName": "process.file.path",
    "CallerProcessId": "process.pid",
    "ClientProcessId": "process.pid",
    "ClientProcessName": "process.file.path",
    "Properties": "Properties",
    "Provider_Name": "metadata.log_provider",
    "ProviderContextName": "ProviderContextName",
    "RelativeTargetName": "RelativeTargetName",
    "SamAccountName": "SamAccountName",
    "Service": "Service",
    "ServiceFileName": "win_service.cmd_line",
    "ServiceName": "win_service.name",
    "ServicePrincipalNames": "ServicePrincipalNames",
    "ServiceStartType": "ServiceStartType",
    "ServiceType": "ServiceType",
    "ShareName": "ShareName",
    "SidHistory": "SidHistory",
    "SourceAddress": "SourceAddress",
    "SourcePort": "SourcePort",
    "Status": "Status",
    "SubcategoryGuid": "SubcategoryGuid",
    "SubjectDomainName": "SubjectDomainName",
    "SubjectLogonId": "SubjectLogonId",
    "SubjectUserName": "SubjectUserName",
    "SubjectUserSid": "SubjectUserSid",
    "TargetName": "unmapped.credential_target",
    "CountOfCredentialsReturned": "unmapped.count_of_credentials_returned",
    "ReturnCode": "unmapped.return_code",
    "Type": "unmapped.credential_read_type",
    "ReadOperation": "unmapped.read_operation",
    "TargetOutboundUserName": "TargetOutboundUserName",
    "TargetServerName": "TargetServerName",
    "TargetUserName": "user.name",
    "TargetUserSid": "actor.user.uid",
    "TargetSid": "user.uid",
    "TaskContent": "TaskContent",
    "TaskContentNew": "TaskContentNew",
    "TaskName": "TaskName",
    "TemplateContent": "TemplateContent",
    "TicketEncryptionType": "TicketEncryptionType",
    "TicketOptions": "TicketOptions",
    "Workstation": "Workstation",
    "WorkstationName": "src_endpoint.name",
}

# OCSF class_uid values used by EVTX Tier 1 dispatch.
OCSF_CLASS_UID_AUTHENTICATION = 3002
OCSF_CLASS_UID_NETWORK_ACTIVITY = 4001
OCSF_CLASS_UID_RDP_ACTIVITY = 4005
OCSF_CLASS_UID_EVENT_LOG_ACTIVITY = 1008
OCSF_CLASS_UID_PROCESS_ACTIVITY = 1007
OCSF_CLASS_UID_SCRIPT_ACTIVITY = 1009
OCSF_CLASS_UID_DETECTION_FINDING = 2004
OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY = 201004

# Security 4624 may be ingested as Authentication (3002) or RDP Activity (4005).
SIGMA_4624_CLASS_UIDS = (OCSF_CLASS_UID_AUTHENTICATION, OCSF_CLASS_UID_RDP_ACTIVITY)

EVTX_INDEX_MAPPING_VERSION = "2.11"

# Hayabusa / Windows Event Log field names → searchable EVTX index paths.
# Channel/EventID always exist; EventData keys resolve via root `event_data` (flattened).
HAYABUSA_WINDOWS_FIELD_ALIASES: Dict[str, str] = {
    "Channel": "unmapped.channel",
    "EventID": "metadata.event_code",
    "NewProcessName": "process.name",
    "ParentProcessName": "process.parent_process.name",
    "Image": "process.name",
    "CommandLine": "process.cmd_line",
    "ParentCommandLine": "process.parent_process.cmd_line",
    "ParentImage": "process.parent_process.name",
    "CallerProcessName": "process.file.path",
    "CallerProcessId": "process.pid",
    "ClientProcessId": "process.pid",
    "ScriptBlockText": "script.script_content",
    "TargetUserName": "user.name",
    "TargetSid": "user.uid",
    "IpAddress": "src_endpoint.ip",
    "WorkstationName": "src_endpoint.name",
    "ServiceName": "win_service.name",
    "ServiceFileName": "win_service.cmd_line",
    "Provider_Name": "metadata.log_provider",
}

# EventData field names that are not projected to first-class OCSF paths.
# Indexed under flattened `event_data` (see EVTX mapping v2.2).


def hayabusa_event_data_field_aliases() -> Dict[str, str]:
    """Map bare EventData fields to event_data.<Field> when not already OCSF-aliased."""
    aliases: Dict[str, str] = dict(HAYABUSA_WINDOWS_FIELD_ALIASES)
    for field, mapped in SIGMA_SECURITY_EVENTDATA_TO_OCSF.items():
        if field in aliases:
            continue
        # Self-maps and non-dotted leftovers are not present as ES fields.
        if mapped == field or "." not in mapped:
            aliases[field] = f"event_data.{field}"
    return aliases
