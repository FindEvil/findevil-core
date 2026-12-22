import React from 'react';
import { FileText, Folder } from 'lucide-react';
import { ArtifactSource, DetailFormatter, formatFileSize } from './types';

/** OCSF-shaped MFT hit (file.*, unmapped.event_types) */
interface MftOcsfSource extends ArtifactSource {
  file?: {
    path?: string;
    name?: string;
    type_id?: number;
    size?: number;
  };
  unmapped?: {
    event_types?: string[];
    is_ads?: boolean;
    has_ads?: boolean;
    stream_name?: string;
    zone_id?: string;
    host_url?: string;
    ads_names?: string[];
  };
  activity_id?: number;
}

/** Legacy flat MFT hit */
interface MftLegacySource extends ArtifactSource {
  IsADirectory?: string | boolean;
  event_types?: string[];
  FullPath?: string;
  FileSize?: string | number;
}

type MftSource = MftOcsfSource & MftLegacySource;

/** activity_id to label for single-event display */
const ACTIVITY_LABEL: Record<number, string> = {
  1: 'Created',
  2: 'Accessed',
  3: 'Modified',
};

function normalizeMftSource(source: MftSource): {
  isDirectory: boolean;
  eventTypes: string[];
  path: string;
  size?: string | number;
  isAds: boolean;
  hasAds: boolean;
  streamName: string;
  zoneId: string;
  hostUrl: string;
} {
  const isOcsf = source.file != null && (source.file.path != null || source.file.name != null);
  const isDirectory = isOcsf
    ? source.file!.type_id === 2
    : source.IsADirectory === 'true' || source.IsADirectory === true;
  const eventTypes = (isOcsf ? source.unmapped?.event_types : source.event_types) ?? [];
  const path = isOcsf
    ? (source.file!.path ?? source.file!.name ?? '')
    : (source.FullPath ?? '');
  const size = isOcsf ? source.file?.size : source.FileSize;
  const um = source.unmapped;
  return {
    isDirectory,
    eventTypes,
    path,
    size,
    isAds: !!um?.is_ads,
    hasAds: !!um?.has_ads,
    streamName: um?.stream_name ? String(um.stream_name) : '',
    zoneId: um?.zone_id != null ? String(um.zone_id) : '',
    hostUrl: um?.host_url ? String(um.host_url) : '',
  };
}

export const mftFormatter: DetailFormatter<MftSource> = {
  icon: React.createElement(FileText, { className: 'h-4 w-4 text-blue-500' }),
  format: (source) => {
    const {
      isDirectory,
      eventTypes: rawTypes,
      path,
      size,
      isAds,
      hasAds,
      streamName,
      zoneId,
      hostUrl,
    } = normalizeMftSource(source);

    const groupTimestamps = (types: string[]) => {
      const typeToLetter: Record<string, number> = {
        LastModified: 0,
        LastAccess: 1,
        Created: 2,
      };
      const siFlags = [false, false, false];
      const fnFlags = [false, false, false];
      for (const type of types) {
        if (type.startsWith('StandardInfo')) {
          const action = type.replace('StandardInfo', '');
          const pos = typeToLetter[action];
          if (pos !== undefined) siFlags[pos] = true;
        } else if (type.startsWith('FileName')) {
          const action = type.replace('FileName', '');
          const pos = typeToLetter[action];
          if (pos !== undefined) fnFlags[pos] = true;
        }
      }
      const siCount = siFlags.filter((f) => f).length;
      const fnCount = fnFlags.filter((f) => f).length;
      const totalTimestamps = siCount + fnCount;
      if (totalTimestamps === 1) {
        const siIndex = siFlags.findIndex((f) => f);
        const fnIndex = fnFlags.findIndex((f) => f);
        const index = siIndex !== -1 ? siIndex : fnIndex;
        const src = siIndex !== -1 ? 'SI' : 'FN';
        const action = ['Modified', 'Accessed', 'Created'][index];
        return `${action} (${src})`;
      }
      const arePatternsIdentical =
        siFlags.every((flag, i) => flag === fnFlags[i]) && siCount > 0;
      if (arePatternsIdentical) {
        const index = siFlags.findIndex((f) => f);
        const action = ['Modified', 'Accessed', 'Created'][index];
        return `${action} (SI/FN)`;
      }
      const parts: string[] = [];
      if (siCount > 0)
        parts.push(
          `SI: ${siFlags.map((exists, i) => (exists ? 'MAC'[i] : '*')).join('')}`
        );
      if (fnCount > 0)
        parts.push(
          `FN: ${fnFlags.map((exists, i) => (exists ? 'MAC'[i] : '*')).join('')}`
        );
      return parts.join(' | ') || 'No timestamps';
    };

    // Prefer event_types; fallback to activity_id for single-activity display
    let eventTypesDisplay: string;
    if (rawTypes.length > 0) {
      eventTypesDisplay = groupTimestamps(rawTypes);
    } else if (source.activity_id != null && ACTIVITY_LABEL[source.activity_id]) {
      eventTypesDisplay = ACTIVITY_LABEL[source.activity_id];
    } else {
      eventTypesDisplay = 'No timestamps';
    }

    const kindLabel = isAds
      ? `ADS${streamName ? ` (${streamName})` : ''}`
      : isDirectory
        ? 'Directory'
        : 'File';
    const adsHint = !isAds && hasAds ? ' | Has ADS' : '';
    const motwHint =
      isAds && (zoneId || hostUrl)
        ? ` | MotW ZoneId=${zoneId || '?'}${hostUrl ? ` HostUrl=${hostUrl}` : ''}`
        : '';

    return React.createElement(
      'div',
      { className: 'flex items-center gap-2' },
      isDirectory
        ? React.createElement(Folder, { className: 'h-4 w-4 text-blue-500' })
        : React.createElement(FileText, {
            className: isAds ? 'h-4 w-4 text-amber-600' : 'h-4 w-4 text-gray-500',
          }),
      React.createElement(
        'div',
        { className: 'flex-1 min-w-0' },
        React.createElement(
          'span',
          { className: 'font-medium break-all' },
          `${kindLabel} ${eventTypesDisplay}${adsHint}${motwHint} | `,
          React.createElement('span', { className: 'font-mono' }, path),
          size != null &&
            React.createElement('span', null, ` | Size: ${size} bytes (${formatFileSize(size)})`)
        )
      )
    );
  },
};
