//! OCSF constants from ``ocsf_field_mappings`` and ``evtx_ocsf``.

pub const EVTX_INDEX_MAPPING_VERSION: &str = "2.11";

pub const OCSF_CLASS_UID_AUTHENTICATION: i64 = 3002;
pub const OCSF_CLASS_UID_NETWORK_ACTIVITY: i64 = 4001;
pub const OCSF_CLASS_UID_RDP_ACTIVITY: i64 = 4005;
pub const OCSF_CLASS_UID_EVENT_LOG_ACTIVITY: i64 = 1008;
pub const OCSF_CLASS_UID_PROCESS_ACTIVITY: i64 = 1007;
pub const OCSF_CLASS_UID_SCRIPT_ACTIVITY: i64 = 1009;
pub const OCSF_CLASS_UID_DETECTION_FINDING: i64 = 2004;
pub const OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY: i64 = 201004;

pub const OCSF_CATEGORY_UID_SYSTEM_ACTIVITY: i64 = 1;
pub const OCSF_CATEGORY_UID_FINDINGS: i64 = 2;
pub const OCSF_CATEGORY_UID_IAM: i64 = 3;
pub const OCSF_CATEGORY_UID_NETWORK: i64 = 4;
pub const OCSF_CATEGORY_UID_APPLICATION: i64 = 6;
pub const OCSF_CATEGORY_UID_OTHER: i64 = 0;

pub const OCSF_ACTIVITY_ID_LOGON: i64 = 1;
pub const OCSF_ACTIVITY_ID_LOGOFF: i64 = 2;
pub const OCSF_ACTIVITY_ID_LAUNCH: i64 = 1;
pub const OCSF_ACTIVITY_ID_TERMINATE: i64 = 2;
pub const OCSF_ACTIVITY_ID_CREATE: i64 = 1;
pub const OCSF_ACTIVITY_ID_UPDATE: i64 = 2;
pub const OCSF_ACTIVITY_ID_OTHER: i64 = 99;

pub const OCSF_TYPE_UID_AUTH_LOGON: i64 =
    OCSF_CLASS_UID_AUTHENTICATION * 100 + OCSF_ACTIVITY_ID_LOGON;
pub const OCSF_TYPE_UID_AUTH_LOGOFF: i64 =
    OCSF_CLASS_UID_AUTHENTICATION * 100 + OCSF_ACTIVITY_ID_LOGOFF;
pub const OCSF_TYPE_UID_AUTH_OTHER: i64 =
    OCSF_CLASS_UID_AUTHENTICATION * 100 + OCSF_ACTIVITY_ID_OTHER;
pub const OCSF_TYPE_UID_RDP_CONNECT: i64 = OCSF_CLASS_UID_RDP_ACTIVITY * 100 + 1;
pub const OCSF_TYPE_UID_RDP_OTHER: i64 = OCSF_CLASS_UID_RDP_ACTIVITY * 100 + 99;
pub const OCSF_TYPE_UID_EVENT_LOG_OTHER: i64 = OCSF_CLASS_UID_EVENT_LOG_ACTIVITY * 100 + 99;
pub const OCSF_TYPE_UID_WIN_SVC_CREATE: i64 = OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY * 100 + 1;
pub const OCSF_TYPE_UID_PROCESS_LAUNCH: i64 =
    OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH;
pub const OCSF_TYPE_UID_PROCESS_TERMINATE: i64 =
    OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_TERMINATE;
pub const OCSF_TYPE_UID_SCRIPT_EXECUTE: i64 =
    OCSF_CLASS_UID_SCRIPT_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH;
pub const OCSF_TYPE_UID_SCRIPT_OTHER: i64 =
    OCSF_CLASS_UID_SCRIPT_ACTIVITY * 100 + OCSF_ACTIVITY_ID_OTHER;
pub const OCSF_TYPE_UID_DETECTION_CREATE: i64 =
    OCSF_CLASS_UID_DETECTION_FINDING * 100 + OCSF_ACTIVITY_ID_CREATE;
pub const OCSF_TYPE_UID_DETECTION_UPDATE: i64 =
    OCSF_CLASS_UID_DETECTION_FINDING * 100 + OCSF_ACTIVITY_ID_UPDATE;
pub const OCSF_TYPE_UID_NETWORK_OTHER: i64 =
    OCSF_CLASS_UID_NETWORK_ACTIVITY * 100 + OCSF_ACTIVITY_ID_OTHER;

pub const OCSF_SEVERITY_ID_INFORMATIONAL: i64 = 1;
pub const OCSF_SEVERITY_ID_LOW: i64 = 2;
pub const OCSF_SEVERITY_ID_MEDIUM: i64 = 3;
pub const OCSF_SEVERITY_ID_HIGH: i64 = 4;
pub const OCSF_SEVERITY_ID_CRITICAL: i64 = 5;

pub const OCSF_DISPOSITION_ID_SUCCESS: i64 = 1;
pub const OCSF_DISPOSITION_ID_FAILURE: i64 = 2;

pub const LOGON_TYPE_RDP_NEW: i64 = 10;
pub const LOGON_TYPE_RDP_RECONNECT: i64 = 7;

pub const NAMES_4627_DATA_ORDER: &[&str] = &[
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetLogonId",
    "GroupMembership",
];

pub const NAMES_4672_DATA_ORDER: &[&str] = &[
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "PrivilegeList",
];

pub const NAMES_4624_DATA_ORDER: &[&str] = &[
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetLogonId",
    "LogonType",
    "LogonProcessName",
    "AuthenticationPackageName",
    "WorkstationName",
    "LogonGuid",
    "TransmittedServices",
    "LmPackageName",
    "KeyLength",
    "ProcessId",
    "ProcessName",
    "IpAddress",
    "IpPort",
    "ImpersonationLevel",
    "RestrictedAdminMode",
    "TargetOutboundUserName",
    "TargetOutboundDomainName",
    "VirtualAccount",
    "TargetLinkedLogonId",
    "ElevatedToken",
];

pub const NAMES_4625_DATA_ORDER: &[&str] = &[
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetLogonId",
    "LogonType",
    "LogonProcessName",
    "AuthenticationPackageName",
    "WorkstationName",
    "LogonGuid",
    "TransmittedServices",
    "LmPackageName",
    "KeyLength",
    "ProcessId",
    "ProcessName",
    "IpAddress",
    "IpPort",
    "ImpersonationLevel",
    "RestrictedAdminMode",
    "TargetOutboundUserName",
    "TargetOutboundDomainName",
    "VirtualAccount",
    "TargetLinkedLogonId",
    "ElevatedToken",
    "Status",
    "FailureReason",
    "SubStatus",
];

pub const NAMES_TS_SESSION: &[&str] = &[
    "User",
    "Source Network Address",
    "SourceAddress",
    "SessionName",
    "SessionID",
    "Reason",
];

// Keep in sync with ``ocsf_field_mappings.SIGMA_SECURITY_EVENTDATA_TO_OCSF``.
pub const SIGMA_SECURITY_EVENTDATA_TO_OCSF: &[(&str, &str)] = &[
    ("AccessList", "AccessList"),
    ("AccessMask", "AccessMask"),
    ("AllowedToDelegateTo", "AllowedToDelegateTo"),
    ("Application", "Application"),
    ("AttributeLDAPDisplayName", "AttributeLDAPDisplayName"),
    ("AttributeValue", "AttributeValue"),
    ("AuditPolicyChanges", "AuditPolicyChanges"),
    ("AuditSourceName", "AuditSourceName"),
    ("AuthenticationPackageName", "AuthenticationPackageName"),
    ("CertThumbprint", "CertThumbprint"),
    ("DestAddress", "DestAddress"),
    ("Destination", "Destination"),
    ("DestPort", "DestPort"),
    ("EventID", "metadata.event_code"),
    ("FilterName", "FilterName"),
    ("FilterOrigin", "FilterOrigin"),
    ("ImpersonationLevel", "ImpersonationLevel"),
    ("IpAddress", "src_endpoint.ip"),
    ("IpPort", "IpPort"),
    ("KeyLength", "KeyLength"),
    ("Keywords", "Keywords"),
    ("LayerRTID", "LayerRTID"),
    ("LogonProcessName", "LogonProcessName"),
    ("LogonType", "logon_type_id"),
    ("NewTargetUserName", "NewTargetUserName"),
    ("NewTemplateContent", "NewTemplateContent"),
    ("NewUacValue", "NewUacValue"),
    ("NewValue", "NewValue"),
    ("ObjectClass", "ObjectClass"),
    ("ObjectName", "ObjectName"),
    ("ObjectServer", "ObjectServer"),
    ("ObjectType", "ObjectType"),
    ("ObjectValueName", "ObjectValueName"),
    ("OldUacValue", "OldUacValue"),
    ("param1", "param1"),
    ("PrivilegeList", "PrivilegeList"),
    ("ProcessName", "ProcessName"),
    ("CallerProcessName", "process.file.path"),
    ("CallerProcessId", "process.pid"),
    ("ClientProcessId", "process.pid"),
    ("ClientProcessName", "process.file.path"),
    ("Properties", "Properties"),
    ("Provider_Name", "metadata.log_provider"),
    ("ProviderContextName", "ProviderContextName"),
    ("RelativeTargetName", "RelativeTargetName"),
    ("SamAccountName", "SamAccountName"),
    ("Service", "Service"),
    ("ServiceFileName", "win_service.cmd_line"),
    ("ServiceName", "win_service.name"),
    ("ServicePrincipalNames", "ServicePrincipalNames"),
    ("ServiceStartType", "ServiceStartType"),
    ("ServiceType", "ServiceType"),
    ("ShareName", "ShareName"),
    ("SidHistory", "SidHistory"),
    ("SourceAddress", "SourceAddress"),
    ("SourcePort", "SourcePort"),
    ("Status", "Status"),
    ("SubcategoryGuid", "SubcategoryGuid"),
    ("SubjectDomainName", "SubjectDomainName"),
    ("SubjectLogonId", "SubjectLogonId"),
    ("SubjectUserName", "SubjectUserName"),
    ("SubjectUserSid", "SubjectUserSid"),
    ("TargetName", "unmapped.credential_target"),
    (
        "CountOfCredentialsReturned",
        "unmapped.count_of_credentials_returned",
    ),
    ("ReturnCode", "unmapped.return_code"),
    ("Type", "unmapped.credential_read_type"),
    ("ReadOperation", "unmapped.read_operation"),
    ("TargetOutboundUserName", "TargetOutboundUserName"),
    ("TargetServerName", "TargetServerName"),
    ("TargetUserName", "user.name"),
    ("TargetUserSid", "actor.user.uid"),
    ("TargetSid", "user.uid"),
    ("TaskContent", "TaskContent"),
    ("TaskContentNew", "TaskContentNew"),
    ("TaskName", "TaskName"),
    ("TemplateContent", "TemplateContent"),
    ("TicketEncryptionType", "TicketEncryptionType"),
    ("TicketOptions", "TicketOptions"),
    ("Workstation", "Workstation"),
    ("WorkstationName", "src_endpoint.name"),
];

pub const CHANNEL_SECURITY: &str = "security";
pub const CHANNEL_SYSTEM: &str = "system";
pub const CHANNEL_TS_LSM: &str =
    "microsoft-windows-terminalservices-localsessionmanager/operational";
pub const CHANNEL_TS_RCM: &str =
    "microsoft-windows-terminalservices-remoteconnectionmanager/operational";
pub const CHANNEL_TS_RDP_CLIENT: &str = "microsoft-windows-terminalservices-rdpclient/operational";
pub const CHANNEL_PS_CLASSIC: &str = "windows powershell";
pub const CHANNEL_PS_OP: &str = "microsoft-windows-powershell/operational";
pub const CHANNEL_DEFENDER: &str = "microsoft-windows-windows defender/operational";

pub fn normalize_channel(ch: Option<&str>) -> String {
    match ch {
        Some(s) if !s.is_empty() => s.trim().to_lowercase(),
        _ => String::new(),
    }
}

pub fn channel_security() -> String {
    CHANNEL_SECURITY.to_string()
}

pub fn channel_system() -> String {
    CHANNEL_SYSTEM.to_string()
}

pub fn channel_ts_lsm() -> String {
    CHANNEL_TS_LSM.to_string()
}

pub fn channel_ts_rcm() -> String {
    CHANNEL_TS_RCM.to_string()
}

pub fn channel_ts_rdp_client() -> String {
    CHANNEL_TS_RDP_CLIENT.to_string()
}

pub fn channel_ps_classic() -> String {
    CHANNEL_PS_CLASSIC.to_string()
}

pub fn channel_ps_op() -> String {
    CHANNEL_PS_OP.to_string()
}

pub fn channel_defender() -> String {
    CHANNEL_DEFENDER.to_string()
}
