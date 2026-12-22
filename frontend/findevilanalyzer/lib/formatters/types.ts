import { ReactNode } from 'react';

// Base types
export interface ArtifactSource {
  '@timestamp': string;
  case_name: string;
  system_name: string;
  tags?: string[];
  actor?: { user?: { name?: string } };
  user?: { name?: string };
  process?: { command_line?: string; name?: string; pid?: string | number };
  file?: { path?: string; name?: string; size?: number; type_id?: number };
  src_endpoint?: { ip?: string; port?: number | string; hostname?: string; name?: string };
  dst_endpoint?: { ip?: string; port?: number | string; hostname?: string; name?: string };
  connection_info?: { protocol_name?: string; protocol_num?: number };
  module?: {
    name?: string;
    base_address?: string;
    file?: { path?: string; size?: number | string };
  };
  kind?: string;
  device?: { name?: string };
  message?: string;
  class_uid?: number;
  event_type?: string;
  [key: string]: unknown;
}

/** Normalize OCSF unmapped blob for safe field access in formatters. */
export function getUnmappedFields(source: ArtifactSource): Record<string, unknown> {
  const unmapped = source.unmapped;
  if (unmapped && typeof unmapped === 'object') {
    return unmapped as Record<string, unknown>;
  }
  return {};
}

export interface DetailFormatter<T extends ArtifactSource = ArtifactSource> {
  icon: ReactNode;
  format: (source: T) => ReactNode;
  /** Optional one-line summary for timelines/lists. When set, preferred over format() for compact views. */
  formatSummary?: (source: T) => string;
}

// Helper function for file size formatting
export const formatFileSize = (size: number | string): string => {
  const num = typeof size === 'string' ? parseInt(size) : size;
  if (isNaN(num)) return 'Unknown';
  
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let unitIndex = 0;
  let bytes = num;
  
  while (bytes >= 1024 && unitIndex < units.length - 1) {
    bytes /= 1024;
    unitIndex++;
  }
  
  return `${bytes.toFixed(1)} ${units[unitIndex]}`;
};

// Helper function to convert Windows file time to readable format
export const convertWindowsFileTime = (fileTime: string): string => {
  try {
    const hundred_nano = BigInt(fileTime);
    const milliseconds = Number(hundred_nano / BigInt(10000));
    const unixTimestamp = milliseconds - 11644473600000;
    const date = new Date(unixTimestamp);
    return date.toLocaleString();
  } catch (error) {
    console.error('Error converting Windows file time:', error);
    return fileTime;
  }
}; 