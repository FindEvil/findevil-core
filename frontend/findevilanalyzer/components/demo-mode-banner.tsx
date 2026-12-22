'use client';

import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  DEMO_BANNER_TEXT,
  EXIT_DEMO_COMMAND,
  EXIT_DEMO_HELP,
  isDemoMode,
} from '@/lib/demo-mode';

export function DemoModeBanner() {
  const [visible, setVisible] = useState(false);
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/api/health/');
        const body = await res.json().catch(() => null);
        if (!cancelled && isDemoMode(body)) setVisible(true);
      } catch {
        // Leave the banner off when health cannot be read.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  if (!visible) return null;

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(EXIT_DEMO_COMMAND);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <>
      <div
        role="status"
        className="sticky top-0 z-50 flex flex-wrap items-center justify-between gap-3 border-b border-amber-500 bg-amber-100 px-4 py-2 text-sm text-amber-950 dark:border-amber-400 dark:bg-amber-950 dark:text-amber-50"
      >
        <p>{DEMO_BANNER_TEXT}</p>
        <Button
          type="button"
          variant="outline"
          className="shrink-0 border-amber-700 bg-amber-50 text-amber-950 hover:bg-amber-200 dark:border-amber-300 dark:bg-amber-900 dark:text-amber-50 dark:hover:bg-amber-800"
          onClick={() => {
            setCopied(false);
            setOpen(true);
          }}
        >
          Exit demo mode
        </Button>
      </div>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Exit demo mode</DialogTitle>
            <DialogDescription>{EXIT_DEMO_HELP}</DialogDescription>
          </DialogHeader>
          <div className="flex items-center gap-2">
            <pre className="flex-1 overflow-x-auto rounded-md border bg-muted px-3 py-2 font-mono text-sm">
              {EXIT_DEMO_COMMAND}
            </pre>
            <Button type="button" variant="outline" onClick={() => void copyCommand()}>
              {copied ? 'Copied' : 'Copy'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
