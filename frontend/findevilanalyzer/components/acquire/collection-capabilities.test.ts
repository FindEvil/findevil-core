import { describe, expect, it } from "vitest";

import {
  profileDisabledReason,
  CUSTOM_ARTIFACTS_PROFILE_ID,
  type CollectionProviderCapability,
} from "./types";

const SAMPLE: CollectionProviderCapability[] = [
  {
    provider: "falcon",
    state: "supported",
    reason: "",
    profiles: [{ profile_id: "windows_quick", supported: 57, unsupported: 0 }],
  },
  {
    provider: "sentinelone",
    state: "not_supported",
    reason: "Starting a saved collection profile is not supported on SentinelOne in Find Evil Core yet.",
    profiles: [{ profile_id: "windows_quick", supported: 0, unsupported: 57 }],
  },
];

describe("profileDisabledReason", () => {
  it("returns null when a startable provider supports the profile", () => {
    expect(profileDisabledReason(SAMPLE, "windows_quick")).toBeNull();
  });

  it("returns the provider reason when nothing can start the profile", () => {
    const onlyS1: CollectionProviderCapability[] = [SAMPLE[1]];
    expect(profileDisabledReason(onlyS1, "windows_quick")).toContain("SentinelOne");
  });

  it("allows org custom and ad-hoc selections when a provider is startable", () => {
    expect(profileDisabledReason(SAMPLE, "custom:42")).toBeNull();
    expect(profileDisabledReason(SAMPLE, CUSTOM_ARTIFACTS_PROFILE_ID)).toBeNull();
  });
});