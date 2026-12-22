import { describe, expect, it } from "vitest";

import { runOfflineStorePipeline } from "./offline-pipeline";

describe("runOfflineStorePipeline", () => {
  it("starts storing the next package as soon as the previous store ACKs", async () => {
    const order: string[] = [];
    let releaseFirstIngest: () => void = () => {};
    const firstIngest = new Promise<void>((resolve) => {
      releaseFirstIngest = resolve;
    });

    const done = runOfflineStorePipeline([{ id: "a" }, { id: "b" }], {
      storeOne: async (pkg) => {
        order.push(`store:${pkg.id}`);
      },
      watchIngest: async (pkg) => {
        order.push(`watch:${pkg.id}`);
        if (pkg.id === "a") await firstIngest;
      },
    });

    await viWait();
    expect(order).toEqual(["store:a", "watch:a", "store:b", "watch:b"]);
    releaseFirstIngest();
    await done;
  });

  it("continues storing later packages when one store fails", async () => {
    const stored: string[] = [];
    const errors: string[] = [];

    await runOfflineStorePipeline([{ id: "a" }, { id: "b" }, { id: "c" }], {
      storeOne: async (pkg) => {
        if (pkg.id === "b") throw new Error("store failed");
        stored.push(pkg.id);
      },
      watchIngest: async (pkg) => {
        stored.push(`watch:${pkg.id}`);
      },
      onStoreError: (pkg, err) => {
        errors.push(`${pkg.id}:${err.message}`);
      },
    });

    expect(stored).toEqual(["a", "watch:a", "c", "watch:c"]);
    expect(errors).toEqual(["b:store failed"]);
  });
});

async function viWait() {
  for (let i = 0; i < 10; i += 1) {
    await Promise.resolve();
  }
}
