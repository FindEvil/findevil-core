import { describe, expect, it } from "vitest";
import {
  ACQUIRE_STEPS_CLOUD_BUCKET,
  acquireSourceLabel,
  packageFilename,
} from "./types";
import { offlineProgressLabel } from "./offline-progress";

describe("cloud bucket acquire helpers", () => {
  it("defines the 3-step cloud bucket wizard flow", () => {
    expect(ACQUIRE_STEPS_CLOUD_BUCKET.map((s) => s.id)).toEqual([
      "source",
      "cloud_bucket",
      "offline_confirm",
    ]);
  });

  it("labels cloud_bucket and cloud_intake sources", () => {
    expect(acquireSourceLabel("cloud_bucket")).toBe("Cloud bucket");
    expect(acquireSourceLabel("cloud_intake")).toBe("Cloud bucket");
  });

  it("resolves packageFilename for cloud and local packages", () => {
    expect(packageFilename({ file: null, filename: "WS-01.zip" })).toBe("WS-01.zip");
    expect(packageFilename({ file: new File(["x"], "local.zip") })).toBe("local.zip");
    expect(packageFilename({ file: null })).toBe("collection.zip");
  });

  it("formats cloud bucket progress labels", () => {
    expect(
      offlineProgressLabel({
        phase: "pending",
        uploadProgress: 100,
        bytesDone: 0,
        bytesTotal: 100,
        cloudSource: { bucketId: 1, objectKey: "intake/WS-01.zip", kind: "archive" },
      })
    ).toBe("Selected for pull");

    expect(
      offlineProgressLabel({
        phase: "preparing_archive",
        uploadProgress: 100,
        bytesDone: 50,
        bytesTotal: 100,
        cloudSource: { bucketId: 1, objectKey: "intake/WS-01.zip", kind: "archive" },
      })
    ).toBe("Pulling from bucket 50%");

    expect(
      offlineProgressLabel({
        phase: "extracting_image",
        uploadProgress: 100,
        bytesDone: 25,
        bytesTotal: 100,
        cloudSource: { bucketId: 1, objectKey: "intake/disk.E01", kind: "disk_image" },
      })
    ).toBe("Extracting disk image 25%");
  });
});
