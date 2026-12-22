'use client';

import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Code2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  extractEventKeyFields,
  sanitizeEventForRawJson,
} from '@/lib/identity';

export function IdentityEventDetails({
  hit,
  systemDisplayName,
}: {
  hit: Record<string, unknown>;
  systemDisplayName?: string;
}) {
  const [showRawJson, setShowRawJson] = useState(false);

  const fields = useMemo(
    () => extractEventKeyFields(hit, { systemDisplayName }),
    [hit, systemDisplayName]
  );

  const unmapped = hit.unmapped as Record<string, unknown> | undefined;
  const rawEvtx =
    (hit as Record<string, unknown>).evtx_raw ?? unmapped?.raw_evtx_event;

  const cleanedJson = useMemo(
    () =>
      showRawJson
        ? JSON.stringify(
            sanitizeEventForRawJson(hit, { omitRawEvtx: rawEvtx != null }),
            null,
            2
          )
        : '',
    [showRawJson, hit, rawEvtx]
  );

  return (
    <div className="rounded-md border border-border bg-muted/20 p-3 space-y-3">
      {fields.length > 0 ? (
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2 text-xs">
          {fields.map(({ label, value }) => {
            const isFullWidth =
              label === 'Command Line' ||
              label === 'Credential Target' ||
              label === 'File / Path' ||
              label === 'Process' ||
              label === 'Message';
            const isMono =
              label === 'Actor SID' ||
              label === 'Logon ID' ||
              label === 'Command Line' ||
              label === 'Credential Target' ||
              label === 'Process' ||
              label === 'File / Path' ||
              label === 'Source IP' ||
              label === 'Return Code';
            return (
              <div
                key={label}
                className={isFullWidth ? 'sm:col-span-2 min-w-0' : 'min-w-0'}
              >
                <dt className="text-[11px] font-medium text-muted-foreground">
                  {label}
                </dt>
                <dd
                  className={
                    isMono
                      ? 'mt-0.5 font-mono text-[11px] text-foreground break-all whitespace-pre-wrap'
                      : 'mt-0.5 text-foreground break-words'
                  }
                >
                  {value}
                </dd>
              </div>
            );
          })}
        </dl>
      ) : (
        <p className="text-xs text-muted-foreground">
          No additional structured fields available.
        </p>
      )}

      <div className="pt-1 border-t border-border/60">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-[11px] text-muted-foreground hover:text-foreground gap-1.5"
          onClick={(e) => {
            e.stopPropagation();
            setShowRawJson((prev) => !prev);
          }}
        >
          {showRawJson ? (
            <ChevronDown className="h-3.5 w-3.5" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5" />
          )}
          <Code2 className="h-3.5 w-3.5" />
          {showRawJson ? 'Hide raw JSON' : 'Show raw JSON'}
        </Button>

        {showRawJson && (
          <div className="mt-2 space-y-2">
            {rawEvtx != null && (
              <div>
                <p className="text-[11px] text-muted-foreground font-medium mb-1">
                  Raw EVTX event
                </p>
                <pre className="text-[11px] font-mono bg-background border border-border rounded p-2.5 overflow-auto max-h-56 whitespace-pre-wrap break-all">
                  {typeof rawEvtx === 'object'
                    ? JSON.stringify(rawEvtx, null, 2)
                    : String(rawEvtx)}
                </pre>
              </div>
            )}
            <div>
              <p className="text-[11px] text-muted-foreground font-medium mb-1">
                Event JSON (search index copy omitted)
              </p>
              <pre className="text-[11px] font-mono bg-background border border-border rounded p-2.5 overflow-auto max-h-56 whitespace-pre-wrap break-all">
                {cleanedJson}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
