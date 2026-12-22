"use client";

import { useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

export interface HostFact {
  label: string;
  value: ReactNode;
  copyText?: string | null;
  mono?: boolean;
  wrap?: boolean;
}

export function HostFactGrid({ facts }: { facts: HostFact[] }) {
  return (
    <div className="grid grid-cols-2 gap-x-4 gap-y-3">
      {facts.map((fact, index) => (
        <HostFactCell key={`${fact.label}-${index}`} fact={fact} />
      ))}
    </div>
  );
}

function HostFactCell({ fact }: { fact: HostFact }) {
  const [copied, setCopied] = useState(false);
  const copyText = fact.copyText?.trim() || "";

  const copy = async () => {
    if (!copyText) return;
    try {
      await navigator.clipboard.writeText(copyText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="group min-w-0">
      <div className="mb-0.5 text-[11px] text-muted-foreground">{fact.label}</div>
      <div className="flex min-w-0 items-center gap-1">
        <div
          className={cn(
            "min-w-0 text-sm text-foreground",
            fact.wrap ? "whitespace-normal break-words" : "truncate",
            fact.mono && "font-mono text-xs"
          )}
          title={typeof fact.value === "string" ? fact.value : copyText || undefined}
        >
          {fact.value}
        </div>
        {copyText ? (
          <button
            type="button"
            className="shrink-0 rounded p-0.5 text-muted-foreground opacity-0 transition-opacity hover:text-foreground group-hover:opacity-100 focus-visible:opacity-100"
            aria-label={`Copy ${fact.label}`}
            onClick={() => void copy()}
          >
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function HostSection({
  title,
  children,
  defaultOpen = true,
}: {
  title: string;
  children: ReactNode;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <section className="mb-3 rounded-md border border-border">
      <button
        type="button"
        className="flex w-full items-center justify-between px-3 py-2 text-left text-sm font-medium"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        {title}
        <span className="text-muted-foreground">{open ? "▾" : "▸"}</span>
      </button>
      {open ? <div className="border-t border-border px-3 py-3">{children}</div> : null}
    </section>
  );
}
