"use client";

import { useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api-client";
import type { CustomCollectionPath } from "./types";

export interface SaveCollectionProfileDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  organizationId: number;
  os: string;
  artifactIds: string[];
  customPaths: CustomCollectionPath[];
  onSaved?: (publicId: string) => void;
}

export function SaveCollectionProfileDialog({
  open,
  onOpenChange,
  organizationId,
  os,
  artifactIds,
  customPaths,
  onSaved,
}: SaveCollectionProfileDialogProps) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const reset = () => {
    setName("");
    setDescription("");
    setError("");
    setSaving(false);
  };

  const handleOpenChange = (next: boolean) => {
    if (!next) reset();
    onOpenChange(next);
  };

  const handleSave = async () => {
    const trimmed = name.trim();
    if (!trimmed) {
      setError("Profile name is required.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      const res = await apiFetch(
        `/api/organizations/${organizationId}/collection-profiles/`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: trimmed,
            description: description.trim(),
            os,
            artifact_ids: artifactIds,
            custom_paths: customPaths,
          }),
        }
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          (typeof data.detail === "string" && data.detail) ||
            (typeof data.error === "string" && data.error) ||
            "Failed to save profile"
        );
      }
      const publicId =
        typeof data.public_id === "string" ? data.public_id : `custom:${data.id}`;
      onSaved?.(publicId);
      handleOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save profile");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>Save as organization profile</DialogTitle>
          <DialogDescription>
            Save this artifact selection as a reusable profile for your organization.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="save-profile-name">Name</Label>
            <Input
              id="save-profile-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Contoso Windows quick"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="save-profile-description">Description</Label>
            <Textarea
              id="save-profile-description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              rows={3}
              placeholder="Optional notes for analysts"
            />
          </div>
          {error ? <p className="text-sm text-destructive">{error}</p> : null}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => handleOpenChange(false)}>
            Cancel
          </Button>
          <Button type="button" onClick={() => void handleSave()} disabled={saving}>
            {saving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
            Save profile
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}