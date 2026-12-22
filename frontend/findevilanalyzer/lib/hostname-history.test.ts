import { describe, expect, it } from "vitest";
import {
  buildDisplayHostnameHistory,
  formatHistoryUtc,
  getPreviousHostnames,
  hostnameProvenanceLabel,
} from "@/lib/hostname-history";

describe("hostname-history helpers", () => {
  it("always emits a current hostname row when history is empty", () => {
    const rows = buildDisplayHostnameHistory([], "WS-01");
    expect(rows).toHaveLength(1);
    expect(rows[0].hostname).toBe("WS-01");
    expect(rows[0].isCurrent).toBe(true);
    expect(rows[0].primaryDateFormatted).toBe("Date unavailable");
    expect(rows[0].provenanceLabel).toBe("Current name");

    const withInstall = buildDisplayHostnameHistory([], "WS-01", {
      osInstallDate: "2024-02-10T10:00:00Z",
      nowMs: Date.parse("2025-02-10T10:00:00Z"),
    });
    expect(withInstall).toHaveLength(1);
    expect(withInstall[0].primaryDateFormatted).toBe("2024-02-10 10:00 UTC");
    expect(withInstall[0].provenanceLabel).toBe("OS installed · Registry");
    expect(withInstall[0].ageLabel).toBe("1y ago");
  });

  it("merges registry set time and evtx observed range for the same hostname", () => {
    const rows = buildDisplayHostnameHistory(
      [
        {
          hostname: "WS-01",
          date: "2025-02-14T18:03:05Z",
          source: "registry_computer_name",
          event_type: "set",
        },
        {
          hostname: "ws-01",
          date: "2025-02-15T00:00:00Z",
          last_seen: "2025-04-01T12:00:00Z",
          source: "evtx_observed",
          event_type: "observed",
        },
      ],
      "WS-01"
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].provenanceLabel).toBe("Set · Registry");
    expect(rows[0].observedRange).toEqual({
      firstFormatted: "2025-02-15 00:00 UTC",
      lastFormatted: "2025-04-01 12:00 UTC",
      durationLabel: "1 mo",
    });
  });

  it("puts current 6011 renamed_to row first and prior name underneath", () => {
    const rows = buildDisplayHostnameHistory(
      [
        {
          hostname: "WIN-OLD",
          date: "2025-02-14T18:03:05Z",
          source: "evtx_6011",
          event_type: "renamed_from",
        },
        {
          hostname: "DC-01",
          date: "2025-02-14T18:03:05Z",
          source: "evtx_6011_new",
          event_type: "renamed_to",
        },
      ],
      "DC-01"
    );
    expect(rows).toHaveLength(2);
    expect(rows[0].hostname).toBe("DC-01");
    expect(rows[0].isCurrent).toBe(true);
    expect(rows[0].provenanceLabel).toBe("Renamed to · Event log (6011)");
    expect(rows[1].hostname).toBe("WIN-OLD");
    expect(rows[1].isCurrent).toBe(false);
    expect(rows[1].provenanceLabel).toBe("Renamed from · Event log (6011)");
  });

  it("detects only distinct prior hostnames for table rename icon", () => {
    expect(
      getPreviousHostnames(
        [
          {
            hostname: "WS-01",
            date: "2025-02-14T18:03:05Z",
            source: "registry_computer_name",
          },
          {
            hostname: "ws-01",
            date: "2025-02-15T00:00:00Z",
            source: "evtx_observed",
          },
        ],
        "WS-01"
      )
    ).toEqual([]);

    const prev = getPreviousHostnames(
      [
        {
          hostname: "WS-01",
          date: "2025-02-14T18:03:05Z",
          source: "evtx_6011_new",
        },
        {
          hostname: "WS-OLD",
          date: "2025-02-14T18:03:05Z",
          source: "evtx_6011",
        },
        {
          hostname: "ws-old",
          date: "2024-01-01T00:00:00Z",
          source: "evtx_observed",
        },
      ],
      "WS-01"
    );
    expect(prev).toHaveLength(1);
    expect(prev[0].hostname).toBe("WS-OLD");
  });

  it("formats UTC strings and provenance labels cleanly", () => {
    expect(formatHistoryUtc("2025-02-14T18:03:05Z")).toBe("2025-02-14 18:03 UTC");
    expect(formatHistoryUtc("Unknown")).toBe("Date unavailable");
    expect(hostnameProvenanceLabel("registry_controlset002")).toBe(
      "Alternate control set · Registry"
    );
  });
});
