import { describe, expect, it } from "vitest";
import { friendlyHostSource, hostMetadataString } from "./host-source-label";

describe("friendly Host Source (#581)", () => {
  it("maps registry and edr_api to analyst names", () => {
    expect(friendlyHostSource("registry")).toBe("Registry Analysis");
    expect(friendlyHostSource("edr_api", "SentinelOne")).toBe("SentinelOne");
    expect(friendlyHostSource("edr_api", "CrowdStrike")).toBe("CrowdStrike Falcon");
    expect(friendlyHostSource("edr_api", "Velociraptor")).toBe("Velociraptor");
    expect(friendlyHostSource("edr_api")).toBe("EDR API");
  });

  it("maps manual/offline/upload sources to Offline upload", () => {
    expect(friendlyHostSource("manual")).toBe("Offline upload");
    expect(friendlyHostSource("offline")).toBe("Offline upload");
    expect(friendlyHostSource("upload")).toBe("Offline upload");
  });

  it("reads trimmed metadata strings", () => {
    expect(hostMetadataString({ edr_agent_uuid: "  abc  " }, "edr_agent_uuid")).toBe("abc");
    expect(hostMetadataString({ edr_os_arch: "" }, "edr_os_arch")).toBeNull();
  });
});
