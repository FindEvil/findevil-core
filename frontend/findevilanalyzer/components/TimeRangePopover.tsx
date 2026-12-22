'use client';

import * as React from 'react';
import { Timer } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover';

export interface TimeRangeEditorProps {
  /** Row/document `@timestamp` (ISO); required to apply filter */
  timestamp: string | undefined;
  /** Controlled minutes input (e.g. shared with search table). */
  timeInputMinutes: string;
  onTimeInputMinutesChange: (value: string) => void;
  onApply: (args: { timestamp: string; minutes: number }) => void;
  onClear?: () => void;
  /** Show clear when a crunch is already active for this timestamp */
  showClear?: boolean;
  /** Optional heading above the ± control */
  heading?: string;
}

/** Shared ± minutes editor used by event-row popover and search-bar crunch chip. */
export function TimeRangeEditor({
  timestamp,
  timeInputMinutes,
  onTimeInputMinutesChange,
  onApply,
  onClear,
  showClear = false,
  heading,
}: TimeRangeEditorProps) {
  const canApply =
    Boolean(timestamp && String(timestamp).trim()) &&
    !Number.isNaN(parseInt(timeInputMinutes, 10)) &&
    parseInt(timeInputMinutes, 10) > 0;

  return (
    <div className="space-y-2">
      {heading ? (
        <p className="text-xs text-muted-foreground">{heading}</p>
      ) : null}
      <div className="flex items-center gap-2">
        <div className="flex flex-1 items-center gap-1">
          <span className="text-2xl font-semibold text-muted-foreground">±</span>
          <Input
            type="number"
            value={timeInputMinutes}
            onChange={(e) => onTimeInputMinutesChange(e.target.value)}
            className="w-16"
            min="1"
            placeholder="Min"
            aria-label="Minutes around timestamp"
          />
          <span className="text-xs text-muted-foreground">min</span>
        </div>
        <Button
          size="sm"
          disabled={!canApply}
          onClick={() => {
            if (!timestamp?.trim()) return;
            const minutes = parseInt(timeInputMinutes, 10);
            if (Number.isNaN(minutes) || minutes <= 0) return;
            onApply({ timestamp, minutes });
          }}
        >
          Go
        </Button>
      </div>
      {showClear && onClear ? (
        <Button variant="ghost" size="sm" className="w-full" onClick={onClear}>
          Clear
        </Button>
      ) : null}
    </div>
  );
}

export interface TimeRangePopoverProps {
  /** Row/document `@timestamp` (ISO); required to apply filter */
  timestamp: string | undefined;
  /** Controlled minutes input (e.g. shared with search table). */
  timeInputMinutes: string;
  onTimeInputMinutesChange: (value: string) => void;
  onApply: (args: { timestamp: string; minutes: number }) => void;
  onClear: () => void;
  /** True when the global time-range filter targets this row's timestamp */
  isActiveForThisTimestamp: boolean;
  /** Custom trigger (defaults to timer icon button). */
  trigger?: React.ReactNode;
  /** Optional className for the default timer trigger button. */
  triggerClassName?: string;
  /** Seed minutes when the popover opens (e.g. active crunch value). */
  seedMinutesOnOpen?: number | null;
  contentClassName?: string;
  heading?: string;
  align?: 'start' | 'center' | 'end';
}

export function TimeRangePopover({
  timestamp,
  timeInputMinutes,
  onTimeInputMinutesChange,
  onApply,
  onClear,
  isActiveForThisTimestamp,
  trigger,
  triggerClassName,
  seedMinutesOnOpen,
  contentClassName = 'w-48 p-2',
  heading,
  align = 'start',
}: TimeRangePopoverProps) {
  const handleOpenChange = (open: boolean) => {
    if (
      open &&
      seedMinutesOnOpen != null &&
      !Number.isNaN(seedMinutesOnOpen) &&
      seedMinutesOnOpen > 0
    ) {
      onTimeInputMinutesChange(String(seedMinutesOnOpen));
    }
  };

  return (
    <Popover onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        {trigger ?? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className={
              triggerClassName ?? 'h-6 w-6 shrink-0 p-0 hover:bg-accent'
            }
            aria-label="Filter by time window around this timestamp"
          >
            <Timer className="h-4 w-4" />
          </Button>
        )}
      </PopoverTrigger>
      <PopoverContent className={contentClassName} align={align}>
        <TimeRangeEditor
          timestamp={timestamp}
          timeInputMinutes={timeInputMinutes}
          onTimeInputMinutesChange={onTimeInputMinutesChange}
          onApply={onApply}
          onClear={onClear}
          showClear={isActiveForThisTimestamp}
          heading={heading}
        />
      </PopoverContent>
    </Popover>
  );
}
