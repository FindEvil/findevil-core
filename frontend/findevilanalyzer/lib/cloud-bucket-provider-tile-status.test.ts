import { describe, expect, it } from "vitest";
import { cloudBucketProviderTileStatus } from "@/lib/cloud-bucket-provider-tile-status";

describe("cloudBucketProviderTileStatus", () => {
  it("returns loading while buckets are loading", () => {
    expect(
      cloudBucketProviderTileStatus("aws_s3", {
        loading: true,
        available: true,
        configuredProviderIds: new Set(),
      })
    ).toBe("loading");
  });

  it("returns configured when org has a bucket for the provider", () => {
    expect(
      cloudBucketProviderTileStatus("aws_s3", {
        loading: false,
        available: true,
        configuredProviderIds: new Set(["aws_s3"]),
      })
    ).toBe("configured");
  });

  it("returns not_connected when provider is available but has no buckets", () => {
    expect(
      cloudBucketProviderTileStatus("gcp_gcs", {
        loading: false,
        available: true,
        configuredProviderIds: new Set(["aws_s3"]),
      })
    ).toBe("not_connected");
  });
});