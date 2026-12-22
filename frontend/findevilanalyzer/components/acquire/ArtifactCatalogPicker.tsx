"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { apiFetch } from "@/lib/api-client";
import {
  artifactPlanStatusFromSteps,
  filterCatalogArtifacts,
  groupArtifactsByCategory,
  selectionSummaryCount,
  validateCustomCollectionPath,
} from "./artifact-catalog";
import { providerDisplayName } from "./types";
import type {
  ArtifactCatalogEntry,
  ArtifactCatalogResponse,
  CollectionPlanPreview,
  CustomCollectionPath,
} from "./types";

export interface ArtifactCatalogPickerProps {
  osFilter: string;
  selectedArtifactIds: string[];
  customPaths: CustomCollectionPath[];
  onSelectionChange: (artifactIds: string[], customPaths: CustomCollectionPath[]) => void;
  systemId: number | null;
  provider: string | null;
  startableProviders: { provider: string }[];
  selectedProvider: string | null;
  onProviderChange: (provider: string) => void;
  className?: string;
}

export function ArtifactCatalogPicker({
  osFilter,
  selectedArtifactIds,
  customPaths,
  onSelectionChange,
  systemId,
  provider,
  startableProviders,
  selectedProvider,
  onProviderChange,
  className,
}: ArtifactCatalogPickerProps) {
  const [catalogLoading, setCatalogLoading] = useState(true);
  const [catalogError, setCatalogError] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [artifacts, setArtifacts] = useState<ArtifactCatalogEntry[]>([]);
  const [search, setSearch] = useState("");
  const [planPreview, setPlanPreview] = useState<CollectionPlanPreview | null>(null);
  const [planLoading, setPlanLoading] = useState(false);

  const [draftLabel, setDraftLabel] = useState("");
  const [draftPath, setDraftPath] = useState("");
  const [draftPathError, setDraftPathError] = useState<string | null>(null);

  const selectedSet = useMemo(() => new Set(selectedArtifactIds), [selectedArtifactIds]);

  useEffect(() => {
    let cancelled = false;
    setCatalogLoading(true);
    setCatalogError("");
    void (async () => {
      try {
        const res = await apiFetch(
          `/api/artifact-catalog/?os=${encodeURIComponent(osFilter)}`
        );
        if (!res.ok) throw new Error("Failed to load artifact catalog");
        const data = (await res.json()) as ArtifactCatalogResponse;
        if (cancelled) return;
        setCategories(Array.isArray(data.categories) ? data.categories : []);
        setArtifacts(Array.isArray(data.artifacts) ? data.artifacts : []);
      } catch (err) {
        if (!cancelled) {
          setCatalogError(err instanceof Error ? err.message : "Failed to load catalog");
        }
      } finally {
        if (!cancelled) setCatalogLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [osFilter]);

  const filteredArtifacts = useMemo(
    () => filterCatalogArtifacts(artifacts, search),
    [artifacts, search]
  );

  const grouped = useMemo(
    () => groupArtifactsByCategory(filteredArtifacts, categories),
    [filteredArtifacts, categories]
  );

  const fetchPlan = useCallback(async () => {
    if (!systemId || !provider) {
      setPlanPreview(null);
      return;
    }
    if (!selectedArtifactIds.length && !customPaths.length) {
      setPlanPreview(null);
      return;
    }
    setPlanLoading(true);
    try {
      const res = await apiFetch(`/api/systems/${systemId}/collection-plan/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider,
          artifact_ids: selectedArtifactIds,
          custom_paths: customPaths,
        }),
      });
      if (!res.ok) {
        setPlanPreview(null);
        return;
      }
      setPlanPreview((await res.json()) as CollectionPlanPreview);
    } catch {
      setPlanPreview(null);
    } finally {
      setPlanLoading(false);
    }
  }, [systemId, provider, selectedArtifactIds, customPaths]);

  useEffect(() => {
    void fetchPlan();
  }, [fetchPlan]);

  const toggleArtifact = (artifactId: string, checked: boolean) => {
    const next = new Set(selectedArtifactIds);
    if (checked) next.add(artifactId);
    else next.delete(artifactId);
    onSelectionChange([...next], customPaths);
  };

  const toggleCategory = (items: ArtifactCatalogEntry[], selectAll: boolean) => {
    const next = new Set(selectedArtifactIds);
    for (const item of items) {
      if (selectAll) next.add(item.id);
      else next.delete(item.id);
    }
    onSelectionChange([...next], customPaths);
  };

  const addCustomPath = () => {
    const err = validateCustomCollectionPath(draftLabel, draftPath);
    if (err) {
      setDraftPathError(err);
      return;
    }
    setDraftPathError(null);
    onSelectionChange(selectedArtifactIds, [
      ...customPaths,
      { label: draftLabel.trim(), remote_path: draftPath.trim() },
    ]);
    setDraftLabel("");
    setDraftPath("");
  };

  const removeCustomPath = (index: number) => {
    onSelectionChange(
      selectedArtifactIds,
      customPaths.filter((_, i) => i !== index)
    );
  };

  const selectedCount = selectionSummaryCount(selectedArtifactIds, customPaths);
  const planSteps = planPreview?.steps ?? [];

  if (catalogLoading) {
    return (
      <div className={cn("flex items-center justify-center gap-2 py-8 text-muted-foreground", className)}>
        <Loader2 className="h-5 w-5 animate-spin" />
        Loading artifact catalog…
      </div>
    );
  }

  if (catalogError) {
    return <p className={cn("text-sm text-destructive", className)}>{catalogError}</p>;
  }

  return (
    <div className={cn("space-y-4", className)}>
      <div className="flex flex-wrap items-center gap-2 justify-between">
        <Input
          placeholder="Search artifacts…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="max-w-sm"
        />
        <Badge variant="secondary">{selectedCount} selected</Badge>
      </div>

      {startableProviders.length > 1 ? (
        <div className="space-y-2">
          <Label>Preview compatibility for EDR</Label>
          <div className="flex flex-wrap gap-2">
            {startableProviders.map((row) => (
              <Button
                key={row.provider}
                type="button"
                size="sm"
                variant={selectedProvider === row.provider ? "default" : "outline"}
                onClick={() => onProviderChange(row.provider)}
              >
                {providerDisplayName(row.provider)}
              </Button>
            ))}
          </div>
        </div>
      ) : null}

      {planLoading ? (
        <p className="text-xs text-muted-foreground flex items-center gap-2">
          <Loader2 className="h-3 w-3 animate-spin" />
          Updating compatibility…
        </p>
      ) : null}

      <div className="max-h-[min(50vh,28rem)] overflow-y-auto space-y-4 pr-1">
        {grouped.map((group) => {
          const allSelected = group.items.every((item) => selectedSet.has(item.id));
          const someSelected = group.items.some((item) => selectedSet.has(item.id));
          return (
            <section key={group.category} className="rounded-lg border p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h4 className="font-medium text-sm">{group.label}</h4>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-8 text-xs"
                  onClick={() => toggleCategory(group.items, !allSelected)}
                >
                  {allSelected ? "Clear category" : "Select all"}
                  {someSelected && !allSelected ? " (partial)" : ""}
                </Button>
              </div>
              <ul className="space-y-2">
                {group.items.map((artifact) => {
                  const checked = selectedSet.has(artifact.id);
                  const compat =
                    checked && planSteps.length
                      ? artifactPlanStatusFromSteps(artifact, planSteps)
                      : null;
                  return (
                    <li
                      key={artifact.id}
                      className={cn(
                        "flex gap-3 rounded-md p-2 hover:bg-muted/40",
                        checked && "bg-muted/30"
                      )}
                    >
                      <Checkbox
                        id={`artifact-${artifact.id}`}
                        checked={checked}
                        onCheckedChange={(value) =>
                          toggleArtifact(artifact.id, value === true)
                        }
                        className="mt-1"
                      />
                      <label
                        htmlFor={`artifact-${artifact.id}`}
                        className="flex-1 cursor-pointer space-y-1"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-sm">{artifact.name}</span>
                          <Badge variant="outline" className="text-xs">
                            {artifact.file_count} file{artifact.file_count === 1 ? "" : "s"}
                          </Badge>
                          {compat?.status === "collectible" ? (
                            <Badge className="text-xs bg-green-600/90">Collectible</Badge>
                          ) : null}
                          {compat?.status === "partial" ? (
                            <Badge variant="secondary" className="text-xs">
                              Partial
                            </Badge>
                          ) : null}
                          {compat?.status === "skipped" ? (
                            <Badge variant="destructive" className="text-xs">
                              Skipped
                            </Badge>
                          ) : null}
                        </div>
                        <p className="text-xs text-muted-foreground">{artifact.description}</p>
                        {artifact.supporting_paths.length > 0 ? (
                          <p className="text-xs text-muted-foreground">
                            Includes:{" "}
                            {artifact.supporting_paths.map((p) => p.label).join(", ")}
                          </p>
                        ) : null}
                        {compat?.reason ? (
                          <p className="text-xs text-muted-foreground">{compat.reason}</p>
                        ) : null}
                      </label>
                    </li>
                  );
                })}
              </ul>
            </section>
          );
        })}
      </div>

      <div className="rounded-lg border p-3 space-y-2">
        <Label>Add custom path</Label>
        <div className="grid gap-2 sm:grid-cols-2">
          <Input
            placeholder="Label"
            value={draftLabel}
            onChange={(e) => setDraftLabel(e.target.value)}
          />
          <Input
            placeholder="C:\\path\\to\\file"
            value={draftPath}
            onChange={(e) => setDraftPath(e.target.value)}
            className="font-mono text-sm"
          />
        </div>
        {draftPathError ? (
          <p className="text-xs text-destructive">{draftPathError}</p>
        ) : null}
        <Button type="button" size="sm" variant="secondary" onClick={addCustomPath}>
          Add path
        </Button>
        {customPaths.length > 0 ? (
          <ul className="text-sm space-y-1 mt-2">
            {customPaths.map((entry, index) => (
              <li key={`${entry.label}-${index}`} className="flex justify-between gap-2">
                <span>
                  {entry.label}{" "}
                  <span className="text-xs font-mono text-muted-foreground">
                    {entry.remote_path}
                  </span>
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 text-xs"
                  onClick={() => removeCustomPath(index)}
                >
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </div>
  );
}