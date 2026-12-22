"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Loader2, Pencil, Copy, Archive } from "lucide-react";
import { apiFetch } from "@/lib/api-client";
import { ArtifactCatalogPicker } from "./ArtifactCatalogPicker";
import { osProfileFilter } from "./types";
import type {
  AcquisitionProfile,
  CustomCollectionPath,
  OrganizationCollectionProfile,
} from "./types";

export interface CollectionProfileManagerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  organizationId: number;
  /** Built-in profiles for clone source (windows/macos). */
  builtinProfiles?: AcquisitionProfile[];
  defaultOs?: string;
  onProfilesChanged?: () => void;
}

type EditorMode = "list" | "create" | "edit";

export function CollectionProfileManager({
  open,
  onOpenChange,
  organizationId,
  builtinProfiles = [],
  defaultOs = "windows",
  onProfilesChanged,
}: CollectionProfileManagerProps) {
  const [profiles, setProfiles] = useState<OrganizationCollectionProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [osFilter, setOsFilter] = useState(defaultOs);
  const [mode, setMode] = useState<EditorMode>("list");
  const [editing, setEditing] = useState<OrganizationCollectionProfile | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [artifactIds, setArtifactIds] = useState<string[]>([]);
  const [customPaths, setCustomPaths] = useState<CustomCollectionPath[]>([]);
  const [saving, setSaving] = useState(false);
  const [cloneBuiltinId, setCloneBuiltinId] = useState<string>("");
  const [fetchedBuiltin, setFetchedBuiltin] = useState<AcquisitionProfile[]>([]);

  const osForCatalog = useMemo(() => osProfileFilter(osFilter), [osFilter]);
  const effectiveBuiltin =
    builtinProfiles.length > 0 ? builtinProfiles : fetchedBuiltin;

  const resetEditor = () => {
    setMode("list");
    setEditing(null);
    setName("");
    setDescription("");
    setArtifactIds([]);
    setCustomPaths([]);
    setCloneBuiltinId("");
    setError("");
  };

  const loadProfiles = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/collection-profiles/?os=${encodeURIComponent(osForCatalog)}&include_archived=0`
      );
      if (!res.ok) throw new Error("Failed to load collection profiles");
      const data = await res.json();
      setProfiles(Array.isArray(data.profiles) ? data.profiles : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load profiles");
    } finally {
      setLoading(false);
    }
  }, [organizationId, osForCatalog]);

  useEffect(() => {
    if (!open) {
      resetEditor();
      return;
    }
    void loadProfiles();
    if (builtinProfiles.length === 0) {
      void (async () => {
        try {
          const res = await apiFetch(
            `/api/acquisition-profiles/?os=${encodeURIComponent(osForCatalog)}`
          );
          if (!res.ok) return;
          const data = await res.json();
          const rows = Array.isArray(data.profiles) ? data.profiles : [];
          setFetchedBuiltin(rows.filter((p: AcquisitionProfile) => p.source !== "custom"));
        } catch {
          setFetchedBuiltin([]);
        }
      })();
    }
  }, [open, loadProfiles, builtinProfiles.length, osForCatalog]);

  const startCreate = () => {
    setMode("create");
    setEditing(null);
    setName("");
    setDescription("");
    setArtifactIds([]);
    setCustomPaths([]);
  };

  const startEdit = (profile: OrganizationCollectionProfile) => {
    setMode("edit");
    setEditing(profile);
    setName(profile.name);
    setDescription(profile.description || "");
    setArtifactIds([...profile.artifact_ids]);
    setCustomPaths([...profile.custom_paths]);
  };

  const handleSave = async () => {
    if (!name.trim()) {
      setError("Name is required.");
      return;
    }
    if (!artifactIds.length && !customPaths.length) {
      setError("Select at least one catalog artifact or custom path.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      const body = {
        name: name.trim(),
        description: description.trim(),
        artifact_ids: artifactIds,
        custom_paths: customPaths,
      };
      const url =
        mode === "edit" && editing
          ? `/api/organizations/${organizationId}/collection-profiles/${editing.id}/`
          : `/api/organizations/${organizationId}/collection-profiles/`;
      const res = await apiFetch(url, {
        method: mode === "edit" ? "PATCH" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          mode === "edit" ? body : { ...body, os: osForCatalog }
        ),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          (typeof data.detail === "string" && data.detail) ||
            (typeof data.error === "string" && data.error) ||
            "Save failed"
        );
      }
      onProfilesChanged?.();
      resetEditor();
      await loadProfiles();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  };

  const handleCloneBuiltin = async () => {
    if (!cloneBuiltinId || !name.trim()) {
      setError("Choose a built-in profile and enter a name.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/collection-profiles/clone/`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            source: "builtin",
            profile_id: cloneBuiltinId,
            name: name.trim(),
            description: description.trim(),
          }),
        }
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          (typeof data.detail === "string" && data.detail) ||
            "Clone failed"
        );
      }
      onProfilesChanged?.();
      resetEditor();
      await loadProfiles();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Clone failed");
    } finally {
      setSaving(false);
    }
  };

  const handleCloneCustom = async (profile: OrganizationCollectionProfile) => {
    const cloneName = `${profile.name} copy`;
    setSaving(true);
    setError("");
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/collection-profiles/clone/`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            source: "custom",
            id: profile.id,
            name: cloneName,
          }),
        }
      );
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(
          (typeof data.detail === "string" && data.detail) || "Clone failed"
        );
      }
      onProfilesChanged?.();
      await loadProfiles();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Clone failed");
    } finally {
      setSaving(false);
    }
  };

  const handleArchive = async (profile: OrganizationCollectionProfile) => {
    setSaving(true);
    setError("");
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/collection-profiles/${profile.id}/archive/`,
        { method: "POST" }
      );
      if (!res.ok) throw new Error("Archive failed");
      onProfilesChanged?.();
      await loadProfiles();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Archive failed");
    } finally {
      setSaving(false);
    }
  };

  const builtinForOs = effectiveBuiltin.filter((p) =>
    p.os_targets.includes(osForCatalog)
  );

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) resetEditor();
        onOpenChange(next);
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto max-w-[min(96vw,56rem)]">
        <DialogHeader>
          <DialogTitle>Collection profiles</DialogTitle>
          <DialogDescription>
            Create and manage organization custom acquisition profiles.
          </DialogDescription>
        </DialogHeader>

        {mode === "list" ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Label className="sr-only">Host OS</Label>
              <Select value={osForCatalog} onValueChange={setOsFilter}>
                <SelectTrigger className="w-[140px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="windows">Windows</SelectItem>
                  <SelectItem value="macos">macOS</SelectItem>
                </SelectContent>
              </Select>
              <Button type="button" size="sm" onClick={startCreate}>
                New profile
              </Button>
            </div>
            {error ? <p className="text-sm text-destructive">{error}</p> : null}
            {loading ? (
              <Label className="flex items-center gap-2 text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" />
                Loading…
              </Label>
            ) : profiles.length === 0 ? (
              <p className="text-sm text-muted-foreground">No custom profiles yet.</p>
            ) : (
              <ul className="space-y-2">
                {profiles.map((profile) => (
                  <li
                    key={profile.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3"
                  >
                    <div>
                      <div className="font-medium">{profile.name}</div>
                      <p className="text-xs text-muted-foreground">{profile.description}</p>
                      <Badge variant="outline" className="mt-1 text-xs">
                        {(profile.artifact_ids?.length ?? 0) +
                          (profile.custom_paths?.length ?? 0)}{" "}
                        selections
                      </Badge>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => startEdit(profile)}
                      >
                        <Pencil className="h-3 w-3 mr-1" />
                        Edit
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={saving}
                        onClick={() => void handleCloneCustom(profile)}
                      >
                        <Copy className="h-3 w-3 mr-1" />
                        Clone
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={saving}
                        onClick={() => void handleArchive(profile)}
                      >
                        <Archive className="h-3 w-3 mr-1" />
                        Archive
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="ghost" size="sm" onClick={resetEditor}>
                Back to list
              </Button>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label>Name</Label>
                <Input value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <div className="space-y-1 sm:col-span-2">
                <Label>Description</Label>
                <Textarea
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={2}
                />
              </div>
            </div>

            {mode === "create" && builtinForOs.length > 0 ? (
              <div className="rounded-lg border p-3 space-y-2">
                <Label>Or clone from built-in</Label>
                <div className="flex flex-wrap gap-2">
                  <Select value={cloneBuiltinId} onValueChange={setCloneBuiltinId}>
                    <SelectTrigger className="max-w-xs">
                      <SelectValue placeholder="Built-in profile" />
                    </SelectTrigger>
                    <SelectContent>
                      {builtinForOs.map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {p.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={saving}
                    onClick={() => void handleCloneBuiltin()}
                  >
                    Clone built-in
                  </Button>
                </div>
              </div>
            ) : null}

            <ArtifactCatalogPicker
              osFilter={osForCatalog}
              selectedArtifactIds={artifactIds}
              customPaths={customPaths}
              onSelectionChange={(ids, paths) => {
                setArtifactIds(ids);
                setCustomPaths(paths);
              }}
              systemId={null}
              provider={null}
              startableProviders={[]}
              selectedProvider={null}
              onProviderChange={() => {}}
            />

            {error ? <p className="text-sm text-destructive">{error}</p> : null}
            <div className="flex gap-2">
              <Button type="button" onClick={() => void handleSave()} disabled={saving}>
                {saving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                {mode === "edit" ? "Save changes" : "Create profile"}
              </Button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}