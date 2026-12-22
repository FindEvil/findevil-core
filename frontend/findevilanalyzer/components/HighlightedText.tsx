'use client';

import * as React from 'react';
import type { HighlightSpan } from '@/lib/sigma-match-highlight';
import { cn } from '@/lib/utils';

export function HighlightedText({
  text,
  spans,
  className,
}: {
  text: string;
  spans: HighlightSpan[];
  className?: string;
}) {
  if (!text) return null;
  if (!spans.length) {
    return <span className={className}>{text}</span>;
  }

  const parts: React.ReactNode[] = [];
  let cursor = 0;
  spans.forEach((span, i) => {
    if (span.start > cursor) {
      parts.push(
        <React.Fragment key={`t-${i}-${cursor}`}>
          {text.slice(cursor, span.start)}
        </React.Fragment>
      );
    }
    parts.push(
      <mark
        key={`h-${i}-${span.start}`}
        className="bg-amber-300/40 text-foreground rounded-sm px-0.5"
      >
        {text.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  });
  if (cursor < text.length) {
    parts.push(
      <React.Fragment key={`t-end-${cursor}`}>{text.slice(cursor)}</React.Fragment>
    );
  }
  return <span className={cn('whitespace-pre-wrap break-all', className)}>{parts}</span>;
}
