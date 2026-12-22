import React from 'react';
import { Server, Users } from 'lucide-react';
import { DetailFormatter, getUnmappedFields } from './types';

/** OCSF class_uid for Device Inventory Info (system identity) */
const OCSF_DEVICE_INVENTORY = 5001;

/** Map OCSF class_uid to access type badge (exported for use in UserActivityPanel event summary) */
export const UAL_CLASS_TO_ACCESS_TYPE: Record<number, string> = {
  4001: 'Network',
  4002: 'HTTP',
  4004: 'DHCP',
  4005: 'RDP',
  4006: 'SMB',
  4008: 'FTP',
};

const CLASS_TO_ACCESS_TYPE = UAL_CLASS_TO_ACCESS_TYPE;

export const ualFormatter: DetailFormatter = {
  icon: React.createElement(Users, { className: "h-3 w-3 text-blue-500" }),
  format: (source) => {
    const unmapped = getUnmappedFields(source);
    const isOcsf = typeof source.class_uid === 'number';

    // OCSF: Device Inventory Info (system identity)
    if (isOcsf && source.class_uid === OCSF_DEVICE_INVENTORY) {
      const manufacturer = String(unmapped.manufacturer ?? source.manufacturer ?? 'Unknown');
      const model = String(unmapped.model ?? source.model ?? '');
      const buildNumber = String(unmapped.build_number ?? source.build_number ?? 'Unknown');
      return React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(Server, { className: "h-3 w-3 text-blue-500" }),
        React.createElement("div", { className: "flex-1 min-w-0" },
          React.createElement("span", { className: "text-xs font-medium" },
            `System Info: ${manufacturer} ${model} (Build ${buildNumber})`
          )
        )
      );
    }

    // Legacy: system_info events
    if (source.event_type === 'system_info') {
      return React.createElement("div", { className: "flex items-center gap-2" },
        React.createElement(Server, { className: "h-3 w-3 text-blue-500" }),
        React.createElement("div", { className: "flex-1 min-w-0" },
          React.createElement("span", { className: "text-xs font-medium" },
            `System Info: ${source.manufacturer || 'Unknown'} ${source.model || ''} (Build ${source.build_number || 'Unknown'})`
          )
        )
      );
    }

    // OCSF or legacy access events
    const userName = isOcsf
      ? (source.actor?.user?.name ?? 'Unknown')
      : (source.authenticated_user || 'Unknown');
    const roleDescription = isOcsf
      ? String(unmapped.role_description ?? 'Unknown')
      : String(source.role_description || 'Unknown');
    const ipAddress = isOcsf
      ? (source.src_endpoint?.ip ?? 'Unknown IP')
      : (source.ip_address || 'Unknown IP');
    const systemName = isOcsf
      ? (source.device?.name ?? source.system_name ?? 'system')
      : (source.system_name || 'system');
    const totalAccesses = isOcsf ? source.count : source.total_accesses;

    // Format event type for legacy display
    const formatEventType = (type: string) => {
      switch (type) {
        case 'last_access':
          return 'Last Accessed';
        case 'insert_date':
          return 'Insertion Date';
        default:
          return type;
      }
    };

    const accessTypeBadge = isOcsf && source.class_uid
      ? CLASS_TO_ACCESS_TYPE[source.class_uid] || `Class ${source.class_uid}`
      : null;

    return React.createElement("div", { className: "flex items-center gap-2" },
      React.createElement(Users, { className: "h-3 w-3 text-blue-500" }),
      React.createElement("div", { className: "flex-1 min-w-0" },
        React.createElement("div", { className: "flex items-center gap-2 flex-wrap" },
          roleDescription && React.createElement("span", {
            className: "text-xs bg-blue-100 text-blue-800 px-2 py-0.5 rounded-full"
          }, roleDescription),
          accessTypeBadge && React.createElement("span", {
            className: "text-xs bg-indigo-100 text-indigo-800 px-2 py-0.5 rounded-full"
          }, accessTypeBadge),
          !isOcsf && source.event_type && React.createElement("span", {
            className: "text-xs bg-gray-100 text-gray-800 px-2 py-0.5 rounded-full"
          }, formatEventType(source.event_type)),
          totalAccesses != null && React.createElement("span", {
            className: "text-xs bg-green-100 text-green-800 px-2 py-0.5 rounded-full"
          }, `${totalAccesses} Runs`)
        ),
        React.createElement("div", { className: "text-xs text-gray-500" },
          `User ${userName} accessed ${systemName} with role ${roleDescription} from ${ipAddress}`
        )
      )
    );
  }
}; 