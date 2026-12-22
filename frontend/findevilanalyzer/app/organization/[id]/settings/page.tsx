"use client";

import { Suspense, useState } from "react";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import {
  Building2,
  HardDrive,
  Loader2,
  Plug,
  Settings,
  Sparkles,
  Trash2,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/components/ui/use-toast";
import { IntegrationsSettingsContent } from "@/components/IntegrationsSettingsContent";
import { CollectionProfilesSettingsCard } from "@/components/org-setup/CollectionProfilesSettingsCard";
import { OrganizationCloudBucketsSettings } from "@/components/org-setup/OrganizationCloudBucketsSettings";
import { InvestigationAiSettings } from "@/forensics-ai/components/InvestigationAiSettings";
import { AutoTriageSettings } from "@/forensics-ai/components/AutoTriageSettings";
import { OrganizationStorageUsageCard } from "@/components/OrganizationStorageUsageCard";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";
import { apiFetch } from "@/lib/api-client";
import {
  invalidateOrganizationDetailCache,
  invalidateOrganizationsCache,
} from "@/lib/shared-api-cache";
import { cn } from "@/lib/utils";

type SettingsSectionId = "integrations" | "storage" | "ai" | "general";

const SETTINGS_SECTIONS: {
  id: SettingsSectionId;
  label: string;
  description: string;
  icon: typeof Plug;
}[] = [
  {
    id: "integrations",
    label: "Integrations",
    description: "Connect EDR, DFIR, and OSINT tools for this organization.",
    icon: Plug,
  },
  {
    id: "storage",
    label: "Storage",
    description:
      "Monitor plan usage and configure Bring-Your-Own-Bucket (BYOB) cloud storage.",
    icon: HardDrive,
  },
  {
    id: "ai",
    label: "AI & Automation",
    description:
      "Control the Investigation Assistant, sandboxed malware decoding, and automated triage.",
    icon: Sparkles,
  },
  {
    id: "general",
    label: "General",
    description: "Workspace summary and destructive actions for this organization.",
    icon: Building2,
  },
];

function isValidSection(value: string | null): value is SettingsSectionId {
  return (
    value === "integrations" ||
    value === "storage" ||
    value === "ai" ||
    value === "general"
  );
}

function OrganizationSettingsContent() {
  const params = useParams();
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { toast } = useToast();

  const { organization: orgData, loading, refetch: fetchOrganization } =
    useOrganizationDetailContext();
  const [isDeleteDialogOpen, setIsDeleteDialogOpen] = useState(false);
  const [deleteConfirmationText, setDeleteConfirmationText] = useState("");
  const [isDeleting, setIsDeleting] = useState(false);

  const sectionParam = searchParams?.get("section") ?? null;
  const activeSection: SettingsSectionId = isValidSection(sectionParam)
    ? sectionParam
    : "integrations";

  const handleSelectSection = (section: SettingsSectionId) => {
    const nextParams = new URLSearchParams(searchParams?.toString() ?? "");
    if (section === "integrations") {
      nextParams.delete("section");
    } else {
      nextParams.set("section", section);
    }
    const qs = nextParams.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  };

  const handleDeleteOrganization = async () => {
    if (deleteConfirmationText !== "DELETE") {
      toast({
        title: "Confirmation required",
        description: 'Please type "DELETE" to confirm.',
        variant: "destructive",
      });
      return;
    }

    setIsDeleting(true);
    try {
      const response = await apiFetch(`/api/organizations/${params?.id}/`, {
        method: "DELETE",
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => null);
        throw new Error(errorData?.error || "Failed to delete organization");
      }

      localStorage.removeItem("findevil-active-organization");
      invalidateOrganizationsCache();
      invalidateOrganizationDetailCache(
        typeof params?.id === "string" ? params.id : undefined
      );

      toast({
        title: "Organization deleted",
        description: "Elasticsearch cleanup is running in the background.",
      });

      router.push("/");
      router.refresh();
    } catch (error) {
      console.error("Error deleting organization:", error);
      toast({
        title: "Failed to delete organization",
        description: error instanceof Error ? error.message : "An error occurred",
        variant: "destructive",
      });
    } finally {
      setIsDeleting(false);
      setIsDeleteDialogOpen(false);
      setDeleteConfirmationText("");
    }
  };

  if (loading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center">
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" />
          Loading organization settings…
        </div>
      </div>
    );
  }

  if (!orgData) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center">
        <div className="space-y-3 text-center">
          <h1 className="text-2xl font-semibold">Organization Not Found</h1>
          <p className="text-sm text-muted-foreground">
            The requested organization could not be found.
          </p>
          <Button onClick={() => router.push("/")} className="mt-2">
            Return to Dashboard
          </Button>
        </div>
      </div>
    );
  }

  const activeMeta =
    SETTINGS_SECTIONS.find((s) => s.id === activeSection) ?? SETTINGS_SECTIONS[0];

  return (
    <div className="w-full space-y-6">
      {/* Page Header */}
      <div className="flex flex-col gap-1.5 border-b border-border/60 pb-4">
        <div className="flex items-center gap-3">
          <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border/60 bg-background/60 text-primary shadow-sm">
            <Settings className="size-4" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight">
              Organization Settings
            </h1>
            <p className="text-sm text-muted-foreground">
              Manage integrations, storage, AI automation, and workspace settings for{" "}
              <span className="font-medium text-foreground">{orgData.name}</span>.
            </p>
          </div>
        </div>
      </div>

      {/* Left-Rail Navigation + Content */}
      <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:gap-10">
        <aside className="lg:sticky lg:top-6 lg:w-52 lg:shrink-0">
          <nav
            aria-label="Organization settings sections"
            role="tablist"
            className="flex gap-1.5 overflow-x-auto pb-1 lg:flex-col lg:overflow-visible lg:pb-0"
          >
            {SETTINGS_SECTIONS.map((section) => {
              const Icon = section.icon;
              const isActive = section.id === activeSection;
              return (
                <button
                  key={section.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => handleSelectSection(section.id)}
                  className={cn(
                    "flex shrink-0 items-center gap-2.5 rounded-lg border px-3 py-2 text-left text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    isActive
                      ? "border-border/70 bg-primary/10 font-medium text-foreground shadow-sm"
                      : "border-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground"
                  )}
                >
                  <Icon
                    className={cn(
                      "size-4 shrink-0",
                      isActive ? "text-primary" : "text-muted-foreground"
                    )}
                  />
                  <span>{section.label}</span>
                </button>
              );
            })}
          </nav>
        </aside>

        <main className="min-w-0 max-w-5xl flex-1 space-y-6" role="tabpanel">
          {/* Active Section Header */}
          <div className="space-y-1 border-b border-border/50 pb-3.5">
            <h2
              id={activeSection === "integrations" ? "integrations-heading" : undefined}
              className="text-lg font-semibold tracking-tight"
            >
              {activeMeta.label}
            </h2>
            <p className="text-sm text-muted-foreground">{activeMeta.description}</p>
          </div>

          {activeSection === "integrations" && (
            <div className="space-y-8">
              <IntegrationsSettingsContent
                caseId={String(orgData.id)}
                onConnect={() => {
                  toast({
                    title: "Coming soon",
                    description: "This integration will be available in a future release.",
                  });
                }}
                onFalconSyncComplete={fetchOrganization}
              />
              <CollectionProfilesSettingsCard organizationId={orgData.id} />
            </div>
          )}

          {activeSection === "storage" && (
            <div className="space-y-8">
              <OrganizationStorageUsageCard
                usedBytes={orgData.storage_used_bytes}
                limitBytes={orgData.storage_limit_bytes}
                usedPercent={orgData.storage_used_percent}
                storageBackendMode={orgData.storage_backend_mode}
                variant="full"
              />

              <OrganizationCloudBucketsSettings organizationId={orgData.id} />
            </div>
          )}

          {activeSection === "ai" && (
            <div className="max-w-3xl space-y-6">
              <InvestigationAiSettings organizationId={orgData.id} />
              <AutoTriageSettings organizationId={orgData.id} />
            </div>
          )}

          {activeSection === "general" && (
            <div className="max-w-3xl space-y-6">
              <Card className="border-border/70">
                <CardHeader className="border-b border-border/60 pb-4">
                  <div className="flex items-start gap-3">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border/60 bg-background/60 text-primary">
                      <Building2 className="size-4" />
                    </div>
                    <div className="space-y-1">
                      <CardTitle className="text-base font-semibold">
                        Workspace details
                      </CardTitle>
                      <CardDescription>
                        Summary of this organization&apos;s workspace identifier and storage mode.
                      </CardDescription>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="pt-5">
                  <dl className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                    <div className="space-y-1">
                      <dt className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                        Organization name
                      </dt>
                      <dd className="text-sm font-medium text-foreground">{orgData.name}</dd>
                    </div>
                    <div className="space-y-1">
                      <dt className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                        Workspace ID
                      </dt>
                      <dd className="font-mono text-sm text-foreground">#{orgData.id}</dd>
                    </div>
                    <div className="space-y-1">
                      <dt className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                        Storage mode
                      </dt>
                      <dd>
                        <Badge variant="secondary" className="text-xs font-normal">
                          {orgData.storage_backend_mode === "customer"
                            ? "Custom cloud bucket"
                            : "Managed platform storage"}
                        </Badge>
                      </dd>
                    </div>
                  </dl>
                </CardContent>
              </Card>

              <Card className="border-destructive/40 bg-destructive/[0.03]">
                <CardHeader className="border-b border-destructive/20 pb-4">
                  <CardTitle className="flex items-center gap-2 text-base font-semibold text-destructive">
                    <Trash2 className="size-4" />
                    Danger Zone
                  </CardTitle>
                  <CardDescription>
                    Permanently delete this organization and all associated forensic data. This
                    action cannot be undone.
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-4 pt-5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="space-y-0.5">
                    <p className="text-sm font-medium text-foreground">
                      Delete this organization
                    </p>
                    <p className="text-xs text-muted-foreground">
                      Removes all systems, uploaded files, and indexed Elasticsearch documents.
                    </p>
                  </div>
                  <Button
                    variant="destructive"
                    onClick={() => setIsDeleteDialogOpen(true)}
                    className="shrink-0"
                  >
                    <Trash2 className="mr-2 size-4" />
                    Delete Organization
                  </Button>
                </CardContent>
              </Card>
            </div>
          )}
        </main>
      </div>

      {/* Delete Organization Confirmation Dialog */}
      <Dialog open={isDeleteDialogOpen} onOpenChange={setIsDeleteDialogOpen}>
        <DialogContent className="sm:max-w-[425px]">
          <DialogHeader>
            <DialogTitle className="text-destructive">Delete Organization</DialogTitle>
            <DialogDescription>
              This action cannot be undone. This will permanently delete{" "}
              <strong className="text-foreground">{orgData.name}</strong>, all associated systems,
              uploaded files, and all parsed data from Elasticsearch.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 py-4">
            <div className="grid gap-2">
              <Label htmlFor="confirmation" className="text-sm font-medium">
                Type <span className="font-bold text-destructive">DELETE</span> to confirm:
              </Label>
              <Input
                id="confirmation"
                value={deleteConfirmationText}
                onChange={(e) => setDeleteConfirmationText(e.target.value)}
                placeholder="Type DELETE to confirm"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <Button
              variant="outline"
              onClick={() => {
                setIsDeleteDialogOpen(false);
                setDeleteConfirmationText("");
              }}
              disabled={isDeleting}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={handleDeleteOrganization}
              disabled={deleteConfirmationText !== "DELETE" || isDeleting}
            >
              {isDeleting ? "Deleting…" : "Delete Organization"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function OrganizationSettingsPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-[50vh] items-center justify-center">
          <Loader2 className="size-6 animate-spin text-muted-foreground" />
        </div>
      }
    >
      <OrganizationSettingsContent />
    </Suspense>
  );
}
