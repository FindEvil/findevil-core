import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AssistantStatus } from "@/forensics-ai/lib/investigation-assistant-api";

const apiFetchMock = vi.fn();
let mockToken = "token-user-a";

vi.mock("./api-client", () => ({
  apiFetch: (...args: unknown[]) => apiFetchMock(...args),
}));

vi.mock("./auth", () => ({
  getAccessToken: () => mockToken,
}));

import {
  clearAllSharedApiCaches,
  fetchCurrentUserShared,
  fetchInvestigationAssistantStatusShared,
  fetchOrganizationDetailShared,
  fetchOrganizationsShared,
  invalidateCurrentUserCache,
  invalidateOrganizationDetailCache,
  invalidateOrganizationsCache,
  subscribeInvestigationAssistantStatus,
} from "./shared-api-cache";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("shared-api-cache", () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
    mockToken = "token-user-a";
    clearAllSharedApiCaches();
  });

  it("deduplicates concurrent /api/organizations/ calls and caches briefly", async () => {
    apiFetchMock.mockResolvedValueOnce(jsonResponse([{ id: 1, name: "Contoso" }]));

    const [a, b, c] = await Promise.all([
      fetchOrganizationsShared(),
      fetchOrganizationsShared(),
      fetchOrganizationsShared(),
    ]);
    const d = await fetchOrganizationsShared();

    expect(apiFetchMock).toHaveBeenCalledTimes(1);
    expect(a).toEqual([{ id: 1, name: "Contoso" }]);
    expect(b).toEqual(a);
    expect(c).toEqual(a);
    expect(d).toEqual(a);
  });

  it("respects force and invalidateOrganizationsCache", async () => {
    apiFetchMock
      .mockResolvedValueOnce(jsonResponse([{ id: 1, name: "First" }]))
      .mockResolvedValueOnce(jsonResponse([{ id: 1, name: "Second" }]))
      .mockResolvedValueOnce(jsonResponse([{ id: 1, name: "Third" }]));

    const first = await fetchOrganizationsShared();
    const second = await fetchOrganizationsShared({ force: true });
    invalidateOrganizationsCache();
    const third = await fetchOrganizationsShared();

    expect(apiFetchMock).toHaveBeenCalledTimes(3);
    expect(first[0].name).toBe("First");
    expect(second[0].name).toBe("Second");
    expect(third[0].name).toBe("Third");
  });

  it("deduplicates concurrent org detail calls and isolates by auth token", async () => {
    apiFetchMock
      .mockResolvedValueOnce(jsonResponse({ id: 7, name: "Org A" }))
      .mockResolvedValueOnce(jsonResponse({ id: 7, name: "Org B" }));

    const [r1, r2] = await Promise.all([
      fetchOrganizationDetailShared(7),
      fetchOrganizationDetailShared("7"),
    ]);
    expect(apiFetchMock).toHaveBeenCalledTimes(1);
    expect(r1.ok).toBe(true);
    expect(r1.data).toEqual({ id: 7, name: "Org A" });
    expect(r2).toEqual(r1);

    mockToken = "token-user-b";
    const r3 = await fetchOrganizationDetailShared(7);
    expect(apiFetchMock).toHaveBeenCalledTimes(2);
    expect(r3.data).toEqual({ id: 7, name: "Org B" });

    invalidateOrganizationDetailCache(7);
  });

  it("deduplicates /api/me calls and clears on invalidateCurrentUserCache", async () => {
    apiFetchMock
      .mockResolvedValueOnce(jsonResponse({ id: 1, username: "alice" }))
      .mockResolvedValueOnce(jsonResponse({ id: 1, username: "alice-updated" }));

    const [u1, u2] = await Promise.all([
      fetchCurrentUserShared<{ username: string }>(),
      fetchCurrentUserShared<{ username: string }>(),
    ]);
    expect(apiFetchMock).toHaveBeenCalledTimes(1);
    expect(u1?.username).toBe("alice");
    expect(u2?.username).toBe("alice");

    invalidateCurrentUserCache();
    const u3 = await fetchCurrentUserShared<{ username: string }>();
    expect(apiFetchMock).toHaveBeenCalledTimes(2);
    expect(u3?.username).toBe("alice-updated");
  });

  it("deduplicates assistant status and notifies subscribers on forced refresh", async () => {
    const statusA = { available: true, investigation_ai_enabled: true } as unknown as AssistantStatus;
    const statusB = { available: true, investigation_ai_enabled: false } as unknown as AssistantStatus;
    const fetcher = vi
      .fn<(id: string | number) => Promise<AssistantStatus>>()
      .mockResolvedValueOnce(statusA)
      .mockResolvedValueOnce(statusB);

    const listener = vi.fn();
    const unsubscribe = subscribeInvestigationAssistantStatus("9", listener);

    const [s1, s2] = await Promise.all([
      fetchInvestigationAssistantStatusShared("9", fetcher),
      fetchInvestigationAssistantStatusShared(9, fetcher),
    ]);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(s1).toEqual(statusA);
    expect(s2).toEqual(statusA);
    expect(listener).toHaveBeenCalledTimes(1);
    expect(listener).toHaveBeenLastCalledWith(statusA);

    await fetchInvestigationAssistantStatusShared("9", fetcher, { force: true });
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(listener).toHaveBeenCalledTimes(2);
    expect(listener).toHaveBeenLastCalledWith(statusB);

    unsubscribe();
  });
});
