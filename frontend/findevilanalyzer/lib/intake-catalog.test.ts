import { describe, expect, it } from "vitest";
import {
  INTAKE_CATALOG,
  INTAKE_READ_ONLY_NOTE,
  formatIntakeBytes,
  getIntakeProviderById,
  intakeBucketObjectsEndpoint,
  intakeBucketsEndpoint,
  intakeObjectKindLabel,
  intakePullDetailEndpoint,
  intakePullsEndpoint,
} from "./intake-catalog";

describe("intake-catalog", () => {
  it("exposes OCI, AWS, GCP, and Azure providers as available", () => {
    const ids = INTAKE_CATALOG.map((e) => e.id).sort();
    expect(ids).toEqual(["aws_s3", "azure_blob", "gcp_gcs", "oracle_oss"]);
    expect(INTAKE_CATALOG.every((e) => e.available)).toBe(true);
  });

  it("states read-only requirement", () => {
    expect(INTAKE_READ_ONLY_NOTE.toLowerCase()).toContain("read access only");
  });

  it("builds org-scoped endpoints including browse and pull detail", () => {
    expect(intakeBucketsEndpoint(6)).toBe("/api/organizations/6/intake-buckets/");
    expect(intakeBucketObjectsEndpoint(6, 12)).toBe(
      "/api/organizations/6/intake-buckets/12/objects/"
    );
    expect(intakePullsEndpoint(6)).toBe("/api/organizations/6/intake-pulls/");
    expect(intakePullDetailEndpoint(6, 42)).toBe("/api/organizations/6/intake-pulls/42/");
    expect(getIntakeProviderById("aws_s3")?.name).toMatch(/AWS S3/);
  });

  it("formats bytes and object kinds cleanly", () => {
    expect(formatIntakeBytes(0)).toBe("0 B");
    expect(formatIntakeBytes(1024 * 1024)).toBe("1.00 MB");
    expect(intakeObjectKindLabel("archive")).toBe("Triage archive");
    expect(intakeObjectKindLabel("disk_image")).toBe("Disk image");
  });
});
