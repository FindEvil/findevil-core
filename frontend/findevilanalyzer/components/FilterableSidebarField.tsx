'use client';

import * as React from 'react';
import { DetailFieldFilterChip } from '@/components/DetailFieldFilterChip';
import type { HostnameFilterOp } from '@/lib/field-filters';

export interface FilterableSidebarFieldFilter {
  esField: string;
  filterValue: string;
  chipLabel: string;
  pillClassName: string;
  ariaLabel: string;
  onAddFieldFilter: (field: string, op: HostnameFilterOp, value: string) => void;
}

export interface FilterableSidebarFieldProps {
  label: string;
  /** Classic mode + callback present: show filter chip */
  showFilter: boolean;
  filter?: FilterableSidebarFieldFilter;
  /** e.g. copy button beside the label */
  actions?: React.ReactNode;
  children: React.ReactNode;
}

/**
 * Overview tab row: label (+ optional actions) + optional filter chip, then content below.
 */
export function FilterableSidebarField({
  label,
  showFilter,
  filter,
  actions,
  children,
}: FilterableSidebarFieldProps) {
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <dt className="font-medium text-gray-600 dark:text-gray-400">{label}</dt>
        {actions}
        {filter && showFilter ? (
          <DetailFieldFilterChip
            showFilter
            iconOnly
            esField={filter.esField}
            filterValue={filter.filterValue}
            onAddFilter={filter.onAddFieldFilter}
            pillClassName={filter.pillClassName}
            ariaLabel={filter.ariaLabel}
          >
            {filter.chipLabel}
          </DetailFieldFilterChip>
        ) : null}
      </div>
      <dd className="mt-1 text-gray-800 dark:text-gray-200">{children}</dd>
    </div>
  );
}
