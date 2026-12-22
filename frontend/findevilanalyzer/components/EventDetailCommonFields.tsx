'use client';

import * as React from 'react';
import { formatUTCTimestamp } from '@/lib/formatUTCTimestamp';
import type { HostnameFilterOp } from '@/lib/field-filters';
import { TimeRangePopover } from '@/components/TimeRangePopover';
import { HostnameFilterButton } from '@/components/HostnameFilterButton';

export interface EventDetailCommonFieldsProps {
  /** `@timestamp` from document */
  timestamp: string | undefined;
  /** When true, display "Unknown" instead of the sentinel epoch timestamp */
  executionTimeUnknown?: boolean;
  systemName: string | null | undefined;
  queryLanguageMode?: 'classic' | 'esql';
  /** Hostname rules URL `hs` — same as search table hostname column */
  onAddHostnameFilter?: (op: HostnameFilterOp, value: string) => void;
  /** Time window URL `time` + `range` */
  onApplyTimeRange?: (payload: { timestamp: string; minutes: number }) => void;
  onClearTimeRange?: () => void;
  activeTimeRange?: { timestamp: string; minutes: number } | null;
  timeInputMinutes?: string;
  onTimeInputMinutesChange?: (value: string) => void;
  /** Kept for callers; layout matches File Size / Type (equal columns). */
  variant?: 'default' | 'mft';
}

/**
 * Shared Timestamp + System Name row for event details (sidebar parity with search grid).
 */
export function EventDetailCommonFields({
  timestamp,
  executionTimeUnknown = false,
  systemName,
  queryLanguageMode,
  onAddHostnameFilter,
  onApplyTimeRange,
  onClearTimeRange,
  activeTimeRange,
  timeInputMinutes = '5',
  onTimeInputMinutesChange,
}: EventDetailCommonFieldsProps) {
  const classic = queryLanguageMode === 'classic';
  const timeHandlers =
    onApplyTimeRange &&
    onClearTimeRange &&
    onTimeInputMinutesChange;
  const showTimeFilter = classic && timeHandlers;
  const showHostFilter = classic && onAddHostnameFilter;

  const hostLabel =
    systemName != null && String(systemName).trim() !== ''
      ? String(systemName).trim()
      : '';

  const ts = timestamp?.trim() ?? '';
  const formatted = formatUTCTimestamp(ts || undefined);
  const displayTime = executionTimeUnknown
    ? 'Unknown'
    : formatted || (ts ? new Date(ts).toLocaleString() : '—');

  const isTimeActive =
    Boolean(ts && activeTimeRange?.timestamp === ts);

  return (
    <div className="grid grid-cols-2 gap-4">
      <div className="min-w-0">
        <div className="flex min-h-7 items-center gap-1.5">
          <dt className="font-medium text-gray-600 dark:text-gray-400">
            Timestamp
          </dt>
          {showTimeFilter ? (
            <TimeRangePopover
              timestamp={ts || undefined}
              timeInputMinutes={timeInputMinutes}
              onTimeInputMinutesChange={onTimeInputMinutesChange}
              onApply={onApplyTimeRange}
              onClear={onClearTimeRange}
              isActiveForThisTimestamp={isTimeActive}
            />
          ) : null}
        </div>
        <dd className="mt-1 text-gray-800 dark:text-gray-200">
          <span className="min-w-0 break-words">{displayTime}</span>
        </dd>
      </div>
      <div className="min-w-0">
        <div className="flex min-h-7 items-center gap-1.5">
          <dt className="font-medium text-gray-600 dark:text-gray-400">
            System Name
          </dt>
          {showHostFilter && hostLabel && onAddHostnameFilter ? (
            <HostnameFilterButton
              hostname={hostLabel}
              onAddHostnameFilter={onAddHostnameFilter}
            />
          ) : null}
        </div>
        <dd
          className="mt-1 min-w-0 text-gray-800 dark:text-gray-200"
          title={hostLabel || undefined}
        >
          <span className="block min-w-0 break-all">
            {hostLabel || <span className="text-muted-foreground">N/A</span>}
          </span>
        </dd>
      </div>
    </div>
  );
}
