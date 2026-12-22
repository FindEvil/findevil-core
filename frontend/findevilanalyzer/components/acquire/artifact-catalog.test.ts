import { describe, expect, it } from "vitest";

import {
  filterCatalogArtifacts,
  groupArtifactsByCategory,
  validateCustomCollectionPath,
  artifactPlanStatusFromSteps,
} from "./artifact-catalog";
import type { ArtifactCatalogEntry } from "./types";

const SAMPLE: ArtifactCatalogEntry[] = [
  {
    id: "win_mft",
    name: "MFT",
    description: "Master File Table",
    os: "windows",
    category: "file_system",
    paths: [{ label: "MFT", remote_path: "\\\\?\\C:\\$MFT" }],
    supporting_paths: [],
    file_count: 1,
  },
  {
    id: "win_event_log_security",
    name: "Security.evtx",
    description: "Security log",
    os: "windows",
    category: "event_logs",
    paths: [{ label: "Security.evtx", remote_path: "C:\\Windows\\Security.evtx" }],
    supporting_paths: [{ label: "Security.evtx-WAL", remote_path: "C:\\wal" }],
    file_count: 2,
  },
];

describe("groupArtifactsByCategory", () => {
  it("orders categories using catalog order then alpha", () => {
    const groups = groupArtifactsByCategory(SAMPLE, ["event_logs", "file_system"]);
    expect(groups.map((g) => g.category)).toEqual(["event_logs", "file_system"]);
    expect(groups[0].items).toHaveLength(1);
  });
});

describe("filterCatalogArtifacts", () => {
  it("matches name and id", () => {
    expect(filterCatalogArtifacts(SAMPLE, "mft")).toHaveLength(1);
    expect(filterCatalogArtifacts(SAMPLE, "security")).toHaveLength(1);
    expect(filterCatalogArtifacts(SAMPLE, "")).toHaveLength(2);
  });
});

describe("validateCustomCollectionPath", () => {
  it("rejects parent traversal", () => {
    expect(validateCustomCollectionPath("Hosts", "C:\\..\\secret")).toContain("..");
  });
});

describe("artifactPlanStatusFromSteps", () => {
  it("marks collectible when all paths ok", () => {
    const status = artifactPlanStatusFromSteps(SAMPLE[0], [
      { label: "MFT", status: "ok" },
    ]);
    expect(status.status).toBe("collectible");
  });

  it("marks skipped when all paths unsupported", () => {
    const status = artifactPlanStatusFromSteps(SAMPLE[0], [
      { label: "MFT", status: "unsupported", reason: "Too large" },
    ]);
    expect(status.status).toBe("skipped");
    expect(status.reason).toBe("Too large");
  });
});