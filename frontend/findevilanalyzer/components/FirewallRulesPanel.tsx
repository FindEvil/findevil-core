"use client";

import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Loader2, RefreshCw, Shield } from "lucide-react";
import { apiFetch } from "@/lib/api-client";

export interface FirewallProfileStatus {
  name: string;
  enabled?: boolean | null;
  default_inbound?: string | null;
  default_outbound?: string | null;
}

export interface FirewallRule {
  rule_id: string;
  version?: string | null;
  action?: string | null;
  active?: boolean | null;
  direction?: string | null;
  protocol?: number | null;
  protocol_name?: string | null;
  profile?: string | null;
  app?: string | null;
  service?: string | null;
  name?: string | null;
  desc?: string | null;
  lport?: string | null;
  rport?: string | null;
  control_set?: string | null;
}

export interface FirewallRecentChange {
  time?: string | null;
  event_id: number;
  activity: string;
  rule_id?: string | null;
  rule_name?: string | null;
  profile?: string | null;
  actor?: string | null;
  summary?: string | null;
}

export interface SystemFirewallRulesResponse {
  profiles: FirewallProfileStatus[];
  rules: FirewallRule[];
  recent_changes: FirewallRecentChange[];
  meta: {
    total: number;
    active_count: number;
    allow_in_count: number;
    changes_count: number;
    truncated: boolean;
    sources: string[];
  };
}

export interface FirewallRulesPanelProps {
  systemId: number;
  compact?: boolean;
}

function leafPath(path: string | null | undefined): string {
  if (!path) return "—";
  const parts = path.replace(/\//g, "\\").split("\\");
  return parts[parts.length - 1] || path;
}

function displayRuleName(rule: FirewallRule): string {
  const name = (rule.name || "").trim();
  if (name && !name.startsWith("@")) return name;
  if (rule.app) return leafPath(rule.app);
  if (rule.service) return `svc:${rule.service}`;
  if (name) return name;
  return rule.rule_id || "—";
}

function formatChangeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function ruleMatchesQuery(rule: FirewallRule, q: string): boolean {
  if (!q) return true;
  const hay = [
    rule.name,
    rule.app,
    rule.service,
    rule.rule_id,
    rule.action,
    rule.direction,
    rule.protocol_name,
    rule.profile,
    rule.lport,
    rule.desc,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

export function FirewallRulesPanel({ systemId, compact = true }: FirewallRulesPanelProps) {
  const [data, setData] = useState<SystemFirewallRulesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showInactive, setShowInactive] = useState(false);
  const [hideStock, setHideStock] = useState(true);
  const [query, setQuery] = useState("");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await apiFetch(`/api/systems/${systemId}/firewall-rules/`);
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body.error || body.detail || `HTTP ${resp.status}`);
      }
      setData((await resp.json()) as SystemFirewallRulesResponse);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load firewall rules");
      setData(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reload when system changes
  }, [systemId]);

  const visibleRules = useMemo(() => {
    const rules = data?.rules ?? [];
    const q = query.trim().toLowerCase();
    return rules.filter((r) => {
      if (!showInactive && r.active === false) return false;
      if (hideStock && !q) {
        const name = (r.name || "").trim();
        const app = (r.app || "").toLowerCase().replace(/\//g, "\\");
        const stockName = name.startsWith("@");
        const stockApp =
          app.includes("%systemroot%\\") ||
          app.includes("\\windows\\system32\\") ||
          app.includes("\\windows\\syswow64\\");
        if (stockName || stockApp) return false;
      }
      return ruleMatchesQuery(r, q);
    });
  }, [data?.rules, showInactive, hideStock, query]);

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-sm text-muted-foreground py-2">
        <Loader2 className="h-4 w-4 animate-spin" />
        Loading firewall rules…
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-2">
        <p className="text-sm text-destructive">{error}</p>
        <Button type="button" variant="outline" size="sm" onClick={() => void load()}>
          <RefreshCw className="h-3.5 w-3.5 mr-1" />
          Retry
        </Button>
      </div>
    );
  }

  const profiles = data?.profiles ?? [];
  const changes = data?.recent_changes ?? [];
  const meta = data?.meta;

  return (
    <div className={compact ? "space-y-3" : "space-y-4"}>
      <div className="flex flex-wrap gap-1.5">
        {profiles.map((p) => {
          const stateLabel =
            p.enabled == null ? " (unset)" : p.enabled ? " on" : " off";
          const toneClass =
            p.enabled === true
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
              : p.enabled === false
                ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400"
                : "border-border bg-muted/60 text-muted-foreground";
          return (
            <Badge
              key={p.name}
              variant="outline"
              className={`text-xs font-medium ${toneClass}`}
              title={`Inbound: ${p.default_inbound ?? "?"} · Outbound: ${p.default_outbound ?? "?"}`}
            >
              {p.name}
              {stateLabel}
            </Badge>
          );
        })}
        {meta?.truncated && (
          <Badge variant="outline" className="text-xs">
            Truncated
          </Badge>
        )}
      </div>

      <Input
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="Filter rules (e.g. AnyDesk, port, path)…"
        className="h-8 text-xs"
      />

      <div className="flex items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground">
          {meta
            ? `${visibleRules.length} shown · ${meta.active_count} active · ${meta.total} total`
            : "No rules"}
        </p>
        <div className="flex items-center gap-1 flex-wrap justify-end">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 text-xs"
            onClick={() => setHideStock((v) => !v)}
          >
            {hideStock ? "Show OS defaults" : "Hide OS defaults"}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 text-xs"
            onClick={() => setShowInactive((v) => !v)}
          >
            {showInactive ? "Active only" : "Show inactive"}
          </Button>
          <Button type="button" variant="ghost" size="sm" className="h-7 px-2" onClick={() => void load()}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {visibleRules.length === 0 ? (
        <p className="text-sm text-muted-foreground italic flex items-center gap-2">
          <Shield className="h-4 w-4" />
          {query.trim()
            ? "No rules match this filter"
            : hideStock
              ? "No non-default firewall rules (try Show OS defaults)"
              : "No firewall rules found in registry for this system"}
        </p>
      ) : (
        <ul className="space-y-2 max-h-80 overflow-y-auto pr-1">
          {visibleRules.map((rule) => (
            <li
              key={`${rule.control_set || ""}-${rule.rule_id}`}
              className="rounded border border-border/60 px-2 py-1.5 text-xs"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-medium truncate max-w-[16rem]" title={rule.name || rule.rule_id}>
                  {displayRuleName(rule)}
                </span>
                {rule.action && (
                  <Badge
                    variant="outline"
                    className={
                      rule.action === "Allow"
                        ? "text-[10px] px-1.5 py-0 border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                        : "text-[10px] px-1.5 py-0 border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-400"
                    }
                  >
                    {rule.action}
                  </Badge>
                )}
                {rule.direction && (
                  <Badge variant="outline" className="text-[10px] px-1.5 py-0">
                    {rule.direction}
                  </Badge>
                )}
                {rule.protocol_name && (
                  <Badge variant="outline" className="text-[10px] px-1.5 py-0">
                    {rule.protocol_name}
                    {rule.lport ? `:${rule.lport}` : ""}
                  </Badge>
                )}
                {rule.profile && (
                  <Badge variant="outline" className="text-[10px] px-1.5 py-0">
                    {rule.profile}
                  </Badge>
                )}
                {rule.active === false && (
                  <Badge variant="outline" className="text-[10px] px-1.5 py-0 text-muted-foreground">
                    Inactive
                  </Badge>
                )}
              </div>
              {(rule.app || rule.service) && (
                <p className="text-muted-foreground mt-0.5 truncate" title={rule.app || rule.service || undefined}>
                  {rule.app ? leafPath(rule.app) : `svc:${rule.service}`}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}

      <div>
        <p className="text-xs font-medium mb-1.5">Recent changes</p>
        {changes.length === 0 ? (
          <p className="text-sm text-muted-foreground italic">
            No firewall policy change events found in Security logs
          </p>
        ) : (
          <ul className="space-y-1.5 max-h-40 overflow-y-auto">
            {changes.map((c, idx) => (
              <li key={`${c.event_id}-${c.time}-${idx}`} className="text-xs text-muted-foreground">
                <span className="text-foreground">{formatChangeTime(c.time)}</span>
                {" · "}
                <span>EID {c.event_id}</span>
                {" · "}
                <span>{c.rule_name || c.summary || c.activity}</span>
                {c.actor ? ` · ${c.actor}` : ""}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
