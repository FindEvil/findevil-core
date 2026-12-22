"use client";

import * as React from "react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { apiFetch } from "@/lib/api-client";
import {
  fetchCurrentUserShared,
  invalidateCurrentUserCache,
} from "@/lib/shared-api-cache";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";

type MeResponse = {
  id: number;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  avatar_url: string | null;
};

function displayName(u: MeResponse): string {
  const full = `${u.first_name} ${u.last_name}`.trim();
  return full || u.username;
}

function initials(u: MeResponse): string {
  const name = displayName(u);
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  if (parts.length === 1 && parts[0].length >= 2) {
    return parts[0].slice(0, 2).toUpperCase();
  }
  return (u.username.slice(0, 2) || "?").toUpperCase();
}

export default function GeneralSettingsPage() {
  const [me, setMe] = React.useState<MeResponse | null>(null);
  const [firstName, setFirstName] = React.useState("");
  const [lastName, setLastName] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [message, setMessage] = React.useState<string | null>(null);

  const mountedRef = React.useRef(true);
  React.useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const load = React.useCallback(async (signal?: AbortSignal) => {
    const data = await fetchCurrentUserShared<MeResponse>();
    if (!data || signal?.aborted) return;
    if (!mountedRef.current) return;
    setMe(data);
    setFirstName(data.first_name || "");
    setLastName(data.last_name || "");
    setEmail(data.email || "");
  }, []);

  React.useEffect(() => {
    const ac = new AbortController();
    (async () => {
      setLoading(true);
      try {
        await load(ac.signal);
      } finally {
        if (!ac.signal.aborted) setLoading(false);
      }
    })();
    return () => ac.abort();
  }, [load]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setMessage(null);
    setSaving(true);
    try {
      const fd = new FormData();
      fd.set("first_name", firstName);
      fd.set("last_name", lastName);
      fd.set("email", email);
      if (file) fd.set("avatar", file);
      const res = await apiFetch("/api/me", {
        method: "PATCH",
        body: fd,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setMessage(
          typeof err === "object" && err && "detail" in err
            ? String((err as { detail?: unknown }).detail)
            : "Could not save profile."
        );
        return;
      }
      const data = (await res.json()) as MeResponse;
      setMe(data);
      setFile(null);
      setMessage("Profile saved.");
      invalidateCurrentUserCache();
      window.dispatchEvent(new Event("profile-updated"));
    } catch {
      setMessage("Could not save profile.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Profile</CardTitle>
          <CardDescription>
            Your photo and name appear in the sidebar.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <p className="text-sm text-muted-foreground">Loading…</p>
          ) : me ? (
            <form onSubmit={handleSubmit} className="space-y-6 max-w-md">
              <div className="flex items-center gap-4">
                <Avatar className="h-16 w-16 rounded-lg">
                  {me.avatar_url && !file ? (
                    <AvatarImage
                      src={me.avatar_url}
                      alt=""
                      className="object-cover"
                    />
                  ) : file ? (
                    <AvatarImage
                      src={URL.createObjectURL(file)}
                      alt=""
                      className="object-cover"
                    />
                  ) : null}
                  <AvatarFallback className="rounded-lg text-lg">
                    {initials(me)}
                  </AvatarFallback>
                </Avatar>
                <div className="space-y-2">
                  <Label htmlFor="avatar">Profile picture</Label>
                  <Input
                    id="avatar"
                    type="file"
                    accept="image/jpeg,image/png,image/gif,image/webp"
                    onChange={(e) =>
                      setFile(e.target.files?.[0] ?? null)
                    }
                  />
                  <p className="text-xs text-muted-foreground">
                    JPEG, PNG, GIF, or WebP. Shown after save.
                  </p>
                </div>
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="first_name">First name</Label>
                  <Input
                    id="first_name"
                    value={firstName}
                    onChange={(e) => setFirstName(e.target.value)}
                    autoComplete="given-name"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="last_name">Last name</Label>
                  <Input
                    id="last_name"
                    value={lastName}
                    onChange={(e) => setLastName(e.target.value)}
                    autoComplete="family-name"
                  />
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="email">Email</Label>
                <Input
                  id="email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                />
              </div>
              <p className="text-xs text-muted-foreground">
                Signed in as <span className="font-mono">{me.username}</span>.
              </p>
              {message ? (
                <p
                  className={
                    message.startsWith("Could not")
                      ? "text-sm text-destructive"
                      : "text-sm text-muted-foreground"
                  }
                >
                  {message}
                </p>
              ) : null}
              <Button type="submit" disabled={saving}>
                {saving ? "Saving…" : "Save profile"}
              </Button>
            </form>
          ) : (
            <p className="text-sm text-muted-foreground">
              Could not load profile. Are you signed in?
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
