import type { ArtifactCatalogEntry, CustomCollectionPath } from "./types";

export function formatCatalogCategoryLabel(categoryId: string): string {
  return categoryId
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function groupArtifactsByCategory(
  artifacts: ArtifactCatalogEntry[],
  categoryOrder: string[]
): { category: string; label: string; items: ArtifactCatalogEntry[] }[] {
  const byCategory = new Map<string, ArtifactCatalogEntry[]>();
  for (const artifact of artifacts) {
    const list = byCategory.get(artifact.category) ?? [];
    list.push(artifact);
    byCategory.set(artifact.category, list);
  }
  const orderedCategories = [
    ...categoryOrder.filter((cat) => byCategory.has(cat)),
    ...[...byCategory.keys()].filter((cat) => !categoryOrder.includes(cat)).sort(),
  ];
  return orderedCategories.map((category) => ({
    category,
    label: formatCatalogCategoryLabel(category),
    items: [...(byCategory.get(category) ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
  }));
}

export function filterCatalogArtifacts(
  artifacts: ArtifactCatalogEntry[],
  query: string
): ArtifactCatalogEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return artifacts;
  return artifacts.filter((artifact) => {
    const haystack = [
      artifact.id,
      artifact.name,
      artifact.description,
      artifact.category,
      ...artifact.paths.map((p) => p.label),
      ...artifact.supporting_paths.map((p) => p.label),
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  });
}

export function validateCustomCollectionPath(
  label: string,
  remotePath: string
): string | null {
  const trimmedLabel = label.trim();
  const path = remotePath.trim();
  if (!trimmedLabel) return "Label is required.";
  if (!path) return "Path is required.";
  if (path.includes("..")) return "Path must not contain '..'.";
  if (path.length > 4096) return "Path is too long.";
  return null;
}

export function selectionSummaryCount(
  artifactIds: string[],
  customPaths: CustomCollectionPath[]
): number {
  return artifactIds.length + customPaths.length;
}

export type ArtifactPlanStatus = "collectible" | "skipped" | "partial" | "unknown";

export function artifactPlanStatusFromSteps(
  artifact: ArtifactCatalogEntry,
  steps: { label: string; status: string; reason?: string }[]
): { status: ArtifactPlanStatus; reason?: string } {
  const labels = new Set([
    ...artifact.paths.map((p) => p.label),
    ...artifact.supporting_paths.map((p) => p.label),
  ]);
  const matching = steps.filter((step) => labels.has(step.label));
  if (!matching.length) {
    return { status: "unknown" };
  }
  const ok = matching.filter((s) => s.status === "ok");
  const unsupported = matching.filter((s) => s.status === "unsupported");
  if (ok.length === matching.length) {
    return { status: "collectible" };
  }
  if (unsupported.length === matching.length) {
    return { status: "skipped", reason: unsupported[0]?.reason };
  }
  return {
    status: "partial",
    reason: unsupported[0]?.reason || `${unsupported.length} path(s) skipped on this EDR`,
  };
}