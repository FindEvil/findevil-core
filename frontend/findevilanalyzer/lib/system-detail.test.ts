import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  fetchSystemDetail,
  hostInfoFromKnownRow,
  resolveSystemEsName,
  SystemDetailFetchError,
} from "./system-detail";

vi.mock("@/lib/api-client", () => ({
  apiFetch: vi.fn(),
}));

import { apiFetch } from "@/lib/api-client";

const mockFetch = vi.mocked(apiFetch);

describe("hostInfoFromKnownRow", () => {
  it("uses list-row hostname and IPs so the sidebar can render without a detail GET", () => {
    const info = hostInfoFromKnownRow(
      {
        name: "WS-01",
        hostname: "WS-01",
        os: "Windows",
        os_display_name: "Windows 11",
        ip_addresses: ["10.0.0.8"],
        domain: "contoso",
      },
      "WS-01"
    );
    expect(info.hostname).toBe("WS-01");
    expect(info.ip_addresses).toEqual(["10.0.0.8"]);
    expect(info.os_display_name).toBe("Windows 11");
    expect(info.domain).toBe("contoso");
  });

  it("falls back to the row name when hostname is missing", () => {
    const info = hostInfoFromKnownRow({ name: "WS-01" }, "ignored");
    expect(info.hostname).toBe("WS-01");
    expect(info.name).toBe("WS-01");
  });
  it("preserves folder_path and system_name_for_es from list rows", () => {
    const info = hostInfoFromKnownRow({
      name: "LA-LLCP-BDR",
      hostname: "LA-LLCP-BDR",
      folder_path: "20260909162406-LA-LLCP-BDR",
      system_name_for_es: "20260909162406-LA-LLCP-BDR",
    });
    expect(info.folder_path).toBe("20260909162406-LA-LLCP-BDR");
    expect(info.system_name_for_es).toBe("20260909162406-LA-LLCP-BDR");
  });
});

describe("resolveSystemEsName", () => {
  it("prefers system_name_for_es over folder_path, hostname, and name", () => {
    expect(
      resolveSystemEsName({
        system_name_for_es: "20260909162406-LA-LLCP-BDR",
        folder_path: "folder-x",
        hostname: "LA-LLCP-BDR",
        name: "Display Name",
      })
    ).toBe("20260909162406-LA-LLCP-BDR");
  });

  it("falls back to folder_path, then hostname, then name, then fallback", () => {
    expect(
      resolveSystemEsName({
        folder_path: "20260909162406-LA-LLCP-BDR",
        hostname: "LA-LLCP-BDR",
        name: "Display Name",
      })
    ).toBe("20260909162406-LA-LLCP-BDR");
    expect(
      resolveSystemEsName({ hostname: "LA-LLCP-BDR", name: "Display Name" })
    ).toBe("LA-LLCP-BDR");
    expect(resolveSystemEsName({ name: "Archive" })).toBe("Archive");
    expect(resolveSystemEsName(null, "FALLBACK-01")).toBe("FALLBACK-01");
  });
});

describe("fetchSystemDetail", () => {
  beforeEach(() => {
    mockFetch.mockReset();
  });

  it("returns Host JSON on 200", async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ hostname: "WS-01", os: "Windows" }),
    } as Response);
    await expect(fetchSystemDetail(12)).resolves.toEqual({
      hostname: "WS-01",
      os: "Windows",
    });
    expect(mockFetch).toHaveBeenCalledWith(
      "/api/systems/12/",
      expect.objectContaining({ signal: expect.any(AbortSignal) })
    );
  });

  it("throws when the detail GET is not ok", async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 500 } as Response);
    await expect(fetchSystemDetail(12)).rejects.toBeInstanceOf(SystemDetailFetchError);
  });

  it("aborts a hung detail GET", async () => {
    mockFetch.mockImplementation(
      (_url, init) =>
        new Promise((_, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        })
    );
    await expect(fetchSystemDetail(12, { timeoutMs: 10 })).rejects.toMatchObject({
      aborted: true,
    });
  });
});
