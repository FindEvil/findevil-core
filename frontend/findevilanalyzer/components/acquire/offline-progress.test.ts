import { describe, expect, it } from "vitest";

import {
  applyIngestSnapshot,
  extractIngestErrorMessage,
  formatOfflineElapsed,
  offlineOverallProgress,
  offlineProgressLabel,
  retryKind,
} from "./offline-progress";
import type { OfflinePackage } from "./types";

function pkg(overrides: Partial<OfflinePackage> = {}): OfflinePackage {
  return {
    id: "pkg-1",
    file: new File(["x"], "contoso-ws01.zip"),
    uploadProgress: 0,
    extractionProgress: 0,
    bytesDone: 0,
    bytesTotal: 0,
    phase: "pending",
    details: {
      name: "contoso-ws01",
      hostname: "contoso-ws01",
      os: "Windows",
      ip_address: "",
      os_display_name: "",
    },
    ...overrides,
  };
}

describe("offlineProgressLabel", () => {
  it("never labels uploading as 100%", () => {
    expect(offlineProgressLabel(pkg({ phase: "uploading", uploadProgress: 100 }))).toBe(
      "Uploading 99%"
    );
  });

  it("names stored, queued, preparing, unzipping, and reading host details", () => {
    expect(offlineProgressLabel(pkg({ phase: "stored" }))).toBe("Stored");
    expect(
      offlineProgressLabel(pkg({ phase: "queued", phaseStartedAt: 0 }), { nowMs: 12_000 })
    ).toBe("Queued · 12s");
    expect(
      offlineProgressLabel(
        pkg({ phase: "preparing_archive", bytesDone: 40, bytesTotal: 100 })
      )
    ).toBe("Preparing archive 40%");
    expect(
      offlineProgressLabel(pkg({ phase: "unzipping", bytesDone: 250, bytesTotal: 1000 }))
    ).toBe("Unzipping 25%");
    expect(offlineProgressLabel(pkg({ phase: "unzipping", bytesDone: 0, bytesTotal: 1000 }))).toBe(
      "Unzipping…"
    );
    expect(
      offlineProgressLabel(pkg({ phase: "reading_host_details", phaseStartedAt: 0 }), {
        nowMs: 125_000,
      })
    ).toBe("Reading host details · 2m 05s");
  });
});

describe("offlineOverallProgress", () => {
  it("maps uploading bytes into the first 40% of the bar", () => {
    expect(offlineOverallProgress(pkg({ phase: "uploading", uploadProgress: 50 }))).toBe(20);
  });

  it("holds the bar at 40% while queued", () => {
    expect(offlineOverallProgress(pkg({ phase: "queued" }))).toBe(40);
    expect(offlineOverallProgress(pkg({ phase: "stored" }))).toBe(40);
  });

  it("advances preparing archive and unzipping from bytes, then holds while reading host details", () => {
    expect(
      offlineOverallProgress(
        pkg({ phase: "preparing_archive", bytesDone: 50, bytesTotal: 100 })
      )
    ).toBe(50);
    expect(
      offlineOverallProgress(pkg({ phase: "unzipping", bytesDone: 0, bytesTotal: 100 }))
    ).toBe(60);
    expect(
      offlineOverallProgress(pkg({ phase: "unzipping", bytesDone: 100, bytesTotal: 100 }))
    ).toBe(95);
    expect(offlineOverallProgress(pkg({ phase: "reading_host_details" }))).toBe(95);
    expect(offlineOverallProgress(pkg({ phase: "ready" }))).toBe(100);
  });
});

describe("formatOfflineElapsed", () => {
  it("formats seconds and minutes from a known span", () => {
    expect(formatOfflineElapsed(0, 1500)).toBe("1s");
    expect(formatOfflineElapsed(0, 12_000)).toBe("12s");
    expect(formatOfflineElapsed(0, 125_000)).toBe("2m 05s");
  });
});

describe("applyIngestSnapshot", () => {
  it("maps ingest_progress from the system JSON onto the package", () => {
    const next = applyIngestSnapshot(pkg({ phase: "stored", systemId: 9 }), {
      status: "Extracting",
      ingest_progress: {
        phase: "unzipping",
        bytes_done: 250,
        bytes_total: 1000,
      },
    });
    expect(next.phase).toBe("unzipping");
    expect(next.bytesDone).toBe(250);
    expect(next.bytesTotal).toBe(1000);
  });

  it("becomes ready when the host is awaiting confirmation and clears prior error", () => {
    const next = applyIngestSnapshot(pkg({ phase: "unzipping", error: "old error" }), {
      status: "Awaiting Confirmation",
      hostname: "WS-01",
      ingest_progress: { phase: "ready", bytes_done: 0, bytes_total: 0 },
    });
    expect(next.phase).toBe("ready");
    expect(next.error).toBeUndefined();
  });

  it("surfaces ingest_progress.error_message on Extraction Failed or failed phase", () => {
    const msg = "ZIP archive expands to 10.85 GiB, exceeding the 10 GiB extraction limit.";
    expect(
      extractIngestErrorMessage({
        status: "Extraction Failed",
        ingest_progress: { phase: "failed", error_code: "archive_uncompressed_too_large", error_message: msg },
      })
    ).toBe(msg);

    const fromStatus = applyIngestSnapshot(pkg({ phase: "unzipping" }), {
      status: "Extraction Failed",
      ingest_progress: { phase: "failed", error_message: msg },
    });
    expect(fromStatus).toEqual({ phase: "error", error: msg });

    const fromPhase = applyIngestSnapshot(pkg({ phase: "unzipping" }), {
      status: "Extracting",
      ingest_progress: { phase: "failed", error_message: msg },
    });
    expect(fromPhase).toEqual({ phase: "error", error: msg });

    const fallback = applyIngestSnapshot(pkg({ phase: "unzipping" }), {
      status: "Extraction Failed",
      ingest_progress: { phase: "failed" },
    });
    expect(fallback).toEqual({ phase: "error", error: "Extraction failed" });
  });
});

describe("retryKind", () => {
  it("re-uploads when store never finished", () => {
    expect(retryKind(pkg({ phase: "error" }))).toBe("store");
  });

  it("re-queues unzip when the object is already stored", () => {
    expect(
      retryKind(pkg({ phase: "error", systemId: 3, compressedFileId: 44 }))
    ).toBe("reingest");
  });
});
