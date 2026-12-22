'use client';

import * as React from 'react';
import { Filter } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import type { HostnameFilterOp } from '@/lib/field-filters';

export interface DetailFieldFilterChipProps {
  /** When false, render children only (no filter control). */
  showFilter: boolean;
  /** ES field name for the filter rule. */
  esField: string;
  /** Value stored in the filter rule (e.g. registry value name or `"true"` for deleted). */
  filterValue: string;
  onAddFilter: (field: string, op: HostnameFilterOp, value: string) => void;
  /** Pill styling (Tailwind classes). */
  pillClassName: string;
  children: React.ReactNode;
  /** Accessible label for the filter trigger. */
  ariaLabel: string;
  /**
   * Show only the filter menu control (no text in the pill). Use when the field name
   * is already shown beside this chip (e.g. SystemSidebar `<dt>` labels).
   */
  iconOnly?: boolean;
}

export function DetailFieldFilterChip({
  showFilter,
  esField,
  filterValue,
  onAddFilter,
  pillClassName,
  children,
  ariaLabel,
  iconOnly = false,
}: DetailFieldFilterChipProps) {
  if (!showFilter) {
    return <span className={pillClassName}>{children}</span>;
  }

  if (iconOnly) {
    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className={cn(
              'inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full p-0 text-current/85 hover:text-current',
              pillClassName,
              'hover:bg-black/10 dark:hover:bg-white/15'
            )}
            aria-label={ariaLabel}
            onClick={(e) => e.stopPropagation()}
          >
            <Filter className="h-3.5 w-3.5" strokeWidth={2.25} />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-48" onClick={(e) => e.stopPropagation()}>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'eq', filterValue)}
          >
            Equals
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'ne', filterValue)}
          >
            Not equals
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'contains', filterValue)}
          >
            Contains
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'not_contains', filterValue)}
          >
            Not contains
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'regex', filterValue)}
          >
            Regex
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    );
  }

  return (
    <span className={`inline-flex items-center gap-0.5 rounded-full ${pillClassName}`}>
      <span className="pl-2 pr-0.5">{children}</span>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-6 w-6 shrink-0 rounded-full p-0 text-current/85 hover:text-current hover:bg-black/10 dark:hover:bg-white/15"
            aria-label={ariaLabel}
            onClick={(e) => e.stopPropagation()}
          >
            <Filter className="h-3.5 w-3.5" strokeWidth={2.25} />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-48" onClick={(e) => e.stopPropagation()}>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'eq', filterValue)}
          >
            Equals
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'ne', filterValue)}
          >
            Not equals
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'contains', filterValue)}
          >
            Contains
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'not_contains', filterValue)}
          >
            Not contains
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => onAddFilter(esField, 'regex', filterValue)}
          >
            Regex
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </span>
  );
}
