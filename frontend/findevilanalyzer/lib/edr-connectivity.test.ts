import { describe, expect, it } from "vitest";
import {
  EDR_SYNC_STALE_MS,
  isEdrSyncStale,
  resolveHostConnectivityLabel,
  vendorEdrOnlineState,
} from "./edr-connectivity";

describe("EDR connectivity (#584)", () => {
  const now = Date.parse("2026-06-20T15:00:00.000Z");
  const freshSync = new Date(now - 2 * 60 * 60 * 1000).toISOString();
  const staleSync = new Date(now - EDR_SYNC_STALE_MS - 60_000).toISOString();

  it("reads vendor state from metadata", () => {
    expect(vendorEdrOnlineState({ edr_online_state: "offline" })).toBe("offline");
    expect(vendorEdrOnlineState({ edr_status: "Online" })).toBe("online");
  });

  it("never shows unqualified Online when sync is stale", () => {
    const label = resolveHostConnectivityLabel(
      {
        system_info_source: "edr_api",
        system_metadata: {
          edr_platform: "CrowdStrike",
          edr_online_state: "online",
          last_edr_sync: staleSync,
        },
      },
      now
    );
    expect(label).toBe("Unknown (stale sync)");
  });

  it("shows Online when vendor online and sync is fresh", () => {
    const label = resolveHostConnectivityLabel(
      {
        system_info_source: "edr_api",
        system_metadata: {
          edr_platform: "CrowdStrike",
          edr_online_state: "online",
          last_edr_sync: freshSync,
        },
      },
      now
    );
    expect(label).toBe("Online");
  });

  it("keeps Offline when vendor offline even if stale", () => {
    const label = resolveHostConnectivityLabel(
      {
        system_info_source: "edr_api",
        system_metadata: {
          edr_platform: "CrowdStrike",
          edr_online_state: "offline",
          last_edr_sync: staleSync,
        },
      },
      now
    );
    expect(label).toBe("Offline");
  });

  it("prefers agent_status_label from API", () => {
    expect(
      resolveHostConnectivityLabel({
        system_info_source: "edr_api",
        agent_status_label: "Unknown (stale sync)",
        system_metadata: { edr_online_state: "online", last_edr_sync: freshSync },
      })
    ).toBe("Unknown (stale sync)");
  });

  it("treats missing last sync as stale", () => {
    expect(isEdrSyncStale(undefined, now)).toBe(true);
  });
});