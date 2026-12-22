import { describe, expect, it } from "vitest";
import {
  FALCON_API_CLIENTS_PATH,
  FALCON_CONSOLE_HOSTS,
  falconApiClientsConsoleUrl,
  namedRegionFromApiBaseUrl,
} from "./falcon-console-url";

describe("falconApiClientsConsoleUrl", () => {
  it("maps each named region to its console API clients page", () => {
    const expected: Record<string, string> = {
      "us-1": `https://falcon.crowdstrike.com${FALCON_API_CLIENTS_PATH}`,
      "us-2": `https://falcon.us-2.crowdstrike.com${FALCON_API_CLIENTS_PATH}`,
      "eu-1": `https://falcon.eu-1.crowdstrike.com${FALCON_API_CLIENTS_PATH}`,
      "us-gov-1": `https://falcon.laggar.gcw.crowdstrike.com${FALCON_API_CLIENTS_PATH}`,
      "us-gov-2": `https://falcon.us-gov-2.crowdstrike.mil${FALCON_API_CLIENTS_PATH}`,
    };

    for (const [region, url] of Object.entries(expected)) {
      expect(falconApiClientsConsoleUrl(region)).toBe(url);
      expect(url.endsWith("/api-clients-and-keys/clients")).toBe(true);
    }
  });

  it("uses console hosts table for every named region", () => {
    for (const [region, host] of Object.entries(FALCON_CONSOLE_HOSTS)) {
      expect(falconApiClientsConsoleUrl(region)).toBe(
        `${host}${FALCON_API_CLIENTS_PATH}`
      );
    }
  });

  it("hides the link for Custom when the API URL does not map to a known cloud", () => {
    expect(
      falconApiClientsConsoleUrl("custom", "https://api.us-3.crowdstrike.com")
    ).toBeNull();
    expect(falconApiClientsConsoleUrl("custom", "")).toBeNull();
    expect(falconApiClientsConsoleUrl("custom")).toBeNull();
  });

  it("derives the console URL for Custom when the API URL matches a known cloud", () => {
    expect(
      falconApiClientsConsoleUrl("custom", "https://api.us-2.crowdstrike.com/")
    ).toBe(`https://falcon.us-2.crowdstrike.com${FALCON_API_CLIENTS_PATH}`);
    expect(
      falconApiClientsConsoleUrl("custom", "https://api.crowdstrike.com")
    ).toBe(`https://falcon.crowdstrike.com${FALCON_API_CLIENTS_PATH}`);
  });

  it("prefers the selected named region over a mismatched custom URL", () => {
    expect(
      falconApiClientsConsoleUrl("eu-1", "https://api.us-2.crowdstrike.com")
    ).toBe(`https://falcon.eu-1.crowdstrike.com${FALCON_API_CLIENTS_PATH}`);
  });
});

describe("namedRegionFromApiBaseUrl", () => {
  it("maps known API base URLs and rejects unknown ones", () => {
    expect(namedRegionFromApiBaseUrl("https://api.eu-1.crowdstrike.com")).toBe(
      "eu-1"
    );
    expect(
      namedRegionFromApiBaseUrl("https://api.us-gov-2.crowdstrike.mil/")
    ).toBe("us-gov-2");
    expect(namedRegionFromApiBaseUrl("https://api.us-3.crowdstrike.com")).toBeNull();
  });
});
