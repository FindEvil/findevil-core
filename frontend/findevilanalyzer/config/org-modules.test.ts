import { describe, expect, it } from "vitest";
import {
  ORG_MODULES,
  VALID_TAB_REDIRECTS,
  getOrgIdFromPathname,
  getModuleById,
  isOrgRoute,
  resolveActiveModuleId,
} from "./org-modules";

const ORG_ID = "5";

describe("getOrgIdFromPathname", () => {
  it("extracts org id from organization routes", () => {
    expect(getOrgIdFromPathname("/organization/5/overview")).toBe("5");
    expect(getOrgIdFromPathname("/organization/42/settings")).toBe("42");
  });

  it("returns null for non-org routes", () => {
    expect(getOrgIdFromPathname("/detections")).toBeNull();
    expect(getOrgIdFromPathname("/")).toBeNull();
  });
});

describe("isOrgRoute", () => {
  it("matches organization paths", () => {
    expect(isOrgRoute("/organization/5/systems")).toBe(true);
  });

  it("does not match other paths", () => {
    expect(isOrgRoute("/organizations")).toBe(false);
  });
});

describe("resolveActiveModuleId", () => {
  it("returns overview for org root", () => {
    expect(resolveActiveModuleId(`/organization/${ORG_ID}`, ORG_ID)).toBe(
      "overview"
    );
  });

  it.each(ORG_MODULES.map((m) => m.id))(
    "returns %s for exact module route",
    (moduleId) => {
      expect(
        resolveActiveModuleId(`/organization/${ORG_ID}/${moduleId}`, ORG_ID)
      ).toBe(moduleId);
    }
  );

  it("returns identity for identities list route", () => {
    expect(
      resolveActiveModuleId(`/organization/${ORG_ID}/identities`, ORG_ID)
    ).toBe("identity");
  });

  it("returns identity for identity drill-down", () => {
    expect(
      resolveActiveModuleId(`/organization/${ORG_ID}/identity/42`, ORG_ID)
    ).toBe("identity");
  });

  it("returns systems for system drill-down", () => {
    expect(
      resolveActiveModuleId(
        `/organization/${ORG_ID}/system/3/filevault`,
        ORG_ID
      )
    ).toBe("systems");
  });

  it("returns incident-timeline for nested timeline routes", () => {
    expect(
      resolveActiveModuleId(
        `/organization/${ORG_ID}/incident-timeline/deep/link`,
        ORG_ID
      )
    ).toBe("incident-timeline");
  });

  it("returns null for settings", () => {
    expect(
      resolveActiveModuleId(`/organization/${ORG_ID}/settings`, ORG_ID)
    ).toBeNull();
  });

  it("returns null for paths outside org", () => {
    expect(resolveActiveModuleId("/detections", ORG_ID)).toBeNull();
  });
});

describe("identity module", () => {
  it("registers Identity with identities href", () => {
    const mod = getModuleById("identity");
    expect(mod).toBeDefined();
    expect(mod?.label).toBe("Identity");
    expect(mod?.href(ORG_ID)).toBe(`/organization/${ORG_ID}/identities`);
    expect(ORG_MODULES.find((m) => m.id === "users")).toBeUndefined();
  });
});

describe("VALID_TAB_REDIRECTS", () => {
  it("maps all legacy tab values to module routes", () => {
    expect(VALID_TAB_REDIRECTS.overview).toBe("overview");
    expect(VALID_TAB_REDIRECTS.search).toBe("search");
    expect(VALID_TAB_REDIRECTS["search-triage"]).toBe("search");
    expect(VALID_TAB_REDIRECTS["incident-timeline"]).toBe("incident-timeline");
    expect(VALID_TAB_REDIRECTS.systems).toBe("systems");
    expect(VALID_TAB_REDIRECTS.network).toBe("network");
    expect(VALID_TAB_REDIRECTS.users).toBe("identities");
    expect(VALID_TAB_REDIRECTS.identities).toBe("identities");
    expect(VALID_TAB_REDIRECTS.detections).toBe("detections");
    expect(VALID_TAB_REDIRECTS["investigation-cases"]).toBe("investigation-cases");
  });
});
