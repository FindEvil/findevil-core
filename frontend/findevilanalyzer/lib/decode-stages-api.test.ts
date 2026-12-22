import { beforeEach, describe, expect, it, vi } from "vitest";
import { fetchDecodeStageArtifact } from "./decode-stages-api";

vi.mock("@/lib/api-client", () => ({
  apiFetch: vi.fn(),
}));

import { apiFetch } from "@/lib/api-client";

const mockFetch = vi.mocked(apiFetch);

describe("fetchDecodeStageArtifact", () => {
  beforeEach(() => {
    mockFetch.mockReset();
  });

  it("returns artifact JSON on 200", async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        document_ref: { index: "evtx", doc_id: "d1", organization_id: 1 },
        default_stage_id: "final",
        stages: [{ id: "final", label: "Config", kind: "malware_config", preview: "{}" }],
      }),
    } as Response);
    const art = await fetchDecodeStageArtifact(1, "evtx", "d1");
    expect(art?.default_stage_id).toBe("final");
    expect(mockFetch).toHaveBeenCalledWith(
      expect.stringContaining("/api/organizations/1/decode-stage-artifacts/?")
    );
  });

  it("returns null on 404 (no tabs)", async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 404 } as Response);
    await expect(fetchDecodeStageArtifact(1, "evtx", "missing")).resolves.toBeNull();
  });
});
