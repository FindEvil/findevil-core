import { describe, expect, it, vi } from "vitest";
import { loadActiveAcquisitionJobs } from "./active-acquisition-jobs";

describe("loadActiveAcquisitionJobs", () => {
  it("returns jobs from a successful list response", async () => {
    const fetcher = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ jobs: [{ id: 1, system_id: 12 }] }),
    });

    await expect(loadActiveAcquisitionJobs(6, fetcher)).resolves.toEqual([
      { id: 1, system_id: 12 },
    ]);
    expect(fetcher).toHaveBeenCalledWith(
      "/api/organizations/6/acquisition-jobs/?active=1"
    );
  });

  it("swallows TypeError Failed to fetch instead of throwing", async () => {
    const fetcher = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(loadActiveAcquisitionJobs(6, fetcher)).resolves.toBeNull();
  });

  it("returns null when the list endpoint is not ok", async () => {
    const fetcher = vi.fn().mockResolvedValue({ ok: false, status: 502 });
    await expect(loadActiveAcquisitionJobs(6, fetcher)).resolves.toBeNull();
  });
});
