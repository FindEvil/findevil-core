'use client';

import * as React from 'react';
import { Filter } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import type { HostnameFilterOp } from '@/lib/field-filters';

export interface HostnameFilterButtonProps {
  hostname: string;
  onAddHostnameFilter: (op: HostnameFilterOp, value: string) => void;
}

export function HostnameFilterButton({
  hostname,
  onAddHostnameFilter,
}: HostnameFilterButtonProps) {
  const label = hostname.trim();
  if (!label) return null;

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 w-7 shrink-0 p-0 text-muted-foreground hover:text-foreground"
          aria-label={`Filter by hostname ${label}`}
          onClick={(e) => e.stopPropagation()}
        >
          <Filter className="h-4 w-4" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="end"
        className="w-48"
        onClick={(e) => e.stopPropagation()}
      >
        <DropdownMenuItem onSelect={() => onAddHostnameFilter('eq', label)}>
          Equals
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => onAddHostnameFilter('ne', label)}>
          Not equals
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => onAddHostnameFilter('contains', label)}>
          Contains
        </DropdownMenuItem>
        <DropdownMenuItem
          onSelect={() => onAddHostnameFilter('not_contains', label)}
        >
          Not contains
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => onAddHostnameFilter('regex', label)}>
          Regex
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
