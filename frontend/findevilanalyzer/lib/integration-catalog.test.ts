import { describe, expect, it } from "vitest";
import { getIntegrationById, INTEGRATION_CATALOG } from "./integration-catalog";

describe("integration-catalog cloud productivity connectors", () => {
  it("lists Microsoft 365 and Google Workspace without BEC in titles and not yet available", () => {
    const m365 = getIntegrationById("microsoft365-bec");
    const google = getIntegrationById("google-workspace-bec");
    expect(m365?.name).toBe("Microsoft 365");
    expect(google?.name).toBe("Google Workspace");
    expect(m365?.name).not.toMatch(/BEC/i);
    expect(google?.name).not.toMatch(/BEC/i);
    expect(m365?.available).toBe(false);
    expect(google?.available).toBe(false);
  });

  it("keeps API route ids stable for backend connectors", () => {
    const cloudIds = INTEGRATION_CATALOG.filter((e) => e.category === "cloud").map(
      (e) => e.id
    );
    expect(cloudIds).toEqual(["microsoft365-bec", "google-workspace-bec"]);
  });
});