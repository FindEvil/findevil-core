"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { CornerDownLeft, SearchCode, Server, Sparkles, Terminal } from "lucide-react";
import { Textarea } from "@/components/ui/textarea";
import { getArtifactInfo } from "@/lib/artifacts";
import {
  buildEsqlStarterQueries,
  buildEsqlSuggestions,
  getEsqlCompletionContext,
  type EsqlHostOption,
  type EsqlSuggestion,
  type EsqlSuggestionKind,
} from "@/lib/esql-suggestions";
import { cn } from "@/lib/utils";

interface EsqlQueryInputProps {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  availableArtifacts: string[];
  artifactCounts: Record<string, number>;
  availableHosts: EsqlHostOption[];
  caseName?: string | null;
  pageSize: number;
  placeholder?: string;
}

const CONTEXT_LABELS: Record<EsqlSuggestionKind, string> = {
  index: "Artifact indexes",
  command: "ES|QL commands",
  field: "Fields",
  case_value: "Current case",
  host_value: "Hosts",
  starter: "Starter queries",
};

export function EsqlQueryInput({
  value,
  onChange,
  onSubmit,
  availableArtifacts,
  artifactCounts,
  availableHosts,
  caseName,
  pageSize,
  placeholder,
}: EsqlQueryInputProps) {
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [cursorPos, setCursorPos] = useState(value.length);
  const [isFocused, setIsFocused] = useState(false);
  const [forceOpen, setForceOpen] = useState(false);
  const [dismissedKey, setDismissedKey] = useState<string | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);

  const currentKey = `${value}::${cursorPos}`;

  const context = useMemo(
    () => getEsqlCompletionContext(value, cursorPos, forceOpen),
    [value, cursorPos, forceOpen]
  );

  const suggestions = useMemo(() => {
    if (!context) return [];
    return buildEsqlSuggestions({
      context,
      queryText: value,
      availableArtifacts,
      artifactCounts,
      availableHosts,
      caseName,
      pageSize,
    });
  }, [
    context,
    value,
    availableArtifacts,
    artifactCounts,
    availableHosts,
    caseName,
    pageSize,
  ]);

  const starterChips = useMemo(
    () => buildEsqlStarterQueries(availableArtifacts, artifactCounts, caseName, pageSize),
    [availableArtifacts, artifactCounts, caseName, pageSize]
  );

  const isOpen =
    isFocused &&
    context !== null &&
    suggestions.length > 0 &&
    dismissedKey !== currentKey;

  useEffect(() => {
    setActiveIndex(0);
  }, [context?.kind, context?.prefix, context?.replaceStart, suggestions.length]);

  useEffect(() => {
    if (!isOpen) return;
    const el = itemRefs.current[activeIndex];
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest" });
    }
  }, [activeIndex, isOpen]);

  const syncCursor = (target: HTMLTextAreaElement) => {
    setCursorPos(target.selectionStart ?? target.value.length);
  };

  const applySuggestion = (item: EsqlSuggestion) => {
    if (!context) return;
    const before = value.slice(0, context.replaceStart);
    const after = value.slice(context.replaceEnd);

    let inserted = item.insertText;
    if (item.kind === "command") {
      if (!after.startsWith(" ")) inserted += " ";
    } else if (item.kind === "index") {
      if (after.length === 0 || (!/^\s/.test(after) && !after.startsWith(","))) {
        inserted += " ";
      }
    }

    const nextValue = `${before}${inserted}${after}`;
    const nextCursor = before.length + inserted.length;

    onChange(nextValue);
    setForceOpen(false);
    setDismissedKey(null);
    setCursorPos(nextCursor);

    requestAnimationFrame(() => {
      const textarea = textareaRef.current;
      if (!textarea) return;
      textarea.focus();
      textarea.setSelectionRange(nextCursor, nextCursor);
    });
  };

  const applyStarter = (query: string) => {
    onChange(query);
    setForceOpen(false);
    setDismissedKey(null);
    setCursorPos(query.length);
    requestAnimationFrame(() => {
      const textarea = textareaRef.current;
      if (!textarea) return;
      textarea.focus();
      textarea.setSelectionRange(query.length, query.length);
    });
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      setForceOpen(false);
      setDismissedKey(currentKey);
      onSubmit();
      return;
    }

    if (e.key === " " && e.ctrlKey) {
      e.preventDefault();
      setDismissedKey(null);
      setForceOpen(true);
      syncCursor(e.currentTarget);
      return;
    }

    if (!isOpen) return;

    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % suggestions.length);
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + suggestions.length) % suggestions.length);
      return;
    }
    if (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey)) {
      const activeItem = suggestions[activeIndex];
      if (activeItem) {
        e.preventDefault();
        applySuggestion(activeItem);
      }
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      setForceOpen(false);
      setDismissedKey(currentKey);
    }
  };

  // Precompute section headers while preserving flat index for keyboard nav.
  let lastGroup: string | null = null;
  itemRefs.current = [];

  return (
    <div className="relative min-w-0 flex-1">
      <Textarea
        ref={textareaRef}
        placeholder={
          placeholder ??
          `FROM index | WHERE case_name == "${caseName || "…"}" | SORT @timestamp DESC | LIMIT ${pageSize}`
        }
        value={value}
        onChange={(e) => {
          const next = e.target.value;
          const nextPos = e.target.selectionStart ?? next.length;
          onChange(next);
          setCursorPos(nextPos);
          setForceOpen(false);
          setDismissedKey(null);
        }}
        onClick={(e) => {
          syncCursor(e.currentTarget);
          setForceOpen(false);
        }}
        onKeyUp={(e) => {
          if (
            e.key === "ArrowLeft" ||
            e.key === "ArrowRight" ||
            e.key === "Home" ||
            e.key === "End"
          ) {
            syncCursor(e.currentTarget);
          }
        }}
        onFocus={(e) => {
          setIsFocused(true);
          syncCursor(e.currentTarget);
        }}
        onBlur={() => {
          setIsFocused(false);
          setForceOpen(false);
        }}
        onKeyDown={handleKeyDown}
        rows={2}
        spellCheck={false}
        autoComplete="off"
        autoCapitalize="off"
        aria-autocomplete="list"
        aria-expanded={isOpen}
        aria-controls="esql-suggestions-listbox"
        className="min-h-[3.25rem] resize-y rounded-none border-0 bg-transparent py-3 pl-3 pr-2 font-mono text-sm leading-snug focus-visible:ring-2 focus-visible:ring-primary/30 placeholder:text-muted-foreground"
      />

      {isOpen && context ? (
        <div
          id="esql-suggestions-listbox"
          role="listbox"
          aria-label={CONTEXT_LABELS[context.kind]}
          className="absolute left-0 right-0 top-full z-50 mt-1 overflow-hidden rounded-lg border border-border bg-popover text-popover-foreground shadow-lg"
        >
          <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/40 px-3 py-1.5 text-[11px] text-muted-foreground">
            <span className="font-medium text-foreground/90">
              {CONTEXT_LABELS[context.kind]}
            </span>
            <span className="hidden sm:inline">
              ↑↓ navigate · Tab/Enter insert · Esc close
            </span>
          </div>
          <div className="max-h-72 overflow-y-auto py-1">
            {suggestions.map((item, idx) => {
              const showHeader = item.group !== lastGroup;
              lastGroup = item.group;
              const isActive = idx === activeIndex;
              const artifactInfo = item.artifactIndex
                ? getArtifactInfo(item.artifactIndex)
                : null;
              const ArtifactIcon = artifactInfo?.icon ?? null;

              return (
                <React.Fragment key={item.id}>
                  {showHeader ? (
                    <div className="px-3 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground first:pt-1">
                      {item.group}
                    </div>
                  ) : null}
                  <button
                    ref={(el) => {
                      itemRefs.current[idx] = el;
                    }}
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      applySuggestion(item);
                    }}
                    className={cn(
                      "flex w-full items-center justify-between gap-3 px-3 py-1.5 text-left text-xs transition-colors",
                      isActive
                        ? "bg-accent text-accent-foreground"
                        : "hover:bg-accent/50"
                    )}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      {ArtifactIcon ? (
                        <ArtifactIcon
                          className={cn("h-3.5 w-3.5 shrink-0", artifactInfo?.color)}
                        />
                      ) : item.kind === "command" ? (
                        <Terminal className="h-3.5 w-3.5 shrink-0 text-violet-400" />
                      ) : item.kind === "host_value" ? (
                        <Server className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                      ) : item.kind === "starter" ? (
                        <Sparkles className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                      ) : (
                        <SearchCode className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                      )}

                      {item.kind === "index" ? (
                        <div className="flex min-w-0 items-baseline gap-2">
                          <span className="font-mono font-medium text-foreground">
                            {item.insertText}
                          </span>
                          <span className="truncate text-[11px] text-muted-foreground">
                            {item.label}
                          </span>
                        </div>
                      ) : (
                        <div className="flex min-w-0 items-baseline gap-2">
                          <span className="truncate font-mono font-medium text-foreground">
                            {item.kind === "starter" ? item.insertText : item.label}
                          </span>
                          {item.description ? (
                            <span className="hidden truncate text-[11px] text-muted-foreground md:inline">
                              {item.description}
                            </span>
                          ) : null}
                        </div>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      {item.badge ? (
                        <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-muted-foreground">
                          {item.badge}
                        </span>
                      ) : null}
                      {isActive ? (
                        <CornerDownLeft className="h-3 w-3 text-muted-foreground" />
                      ) : null}
                    </div>
                  </button>
                </React.Fragment>
              );
            })}
          </div>
        </div>
      ) : null}

      {value.trim() === "" && starterChips.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5 border-t border-primary/15 px-3 py-1.5">
          {starterChips.map((chip) => (
            <button
              key={chip.id}
              type="button"
              onMouseDown={(e) => {
                e.preventDefault();
                applyStarter(chip.insertText);
              }}
              className="inline-flex max-w-full items-center gap-1.5 truncate rounded-md border border-border bg-card/80 px-2 py-0.5 font-mono text-[11px] text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
              title={chip.insertText}
            >
              <Sparkles className="h-3 w-3 shrink-0 text-amber-400" />
              <span className="truncate">{chip.insertText}</span>
            </button>
          ))}
          <span className="text-[11px] text-muted-foreground">
            Tip: type <span className="font-mono text-foreground/80">FROM</span> for artifact index suggestions
          </span>
        </div>
      ) : null}
    </div>
  );
}
