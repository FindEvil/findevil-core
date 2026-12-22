import { describe, expect, it } from "vitest";
import {
  HOST_SIDEBAR_DEFAULT_PX,
  HOST_SIDEBAR_MIN_PX,
  HOST_SIDEBAR_WIDTH_KEY,
  HOST_SIDEBAR_WIDTH_KEY_LEGACY,
  clampHostSidebarWidth,
  hostSidebarMaxPx,
  readStoredHostSidebarWidth,
  writeStoredHostSidebarWidth,
} from "./host-sidebar-width";

function memoryStorage() {
  const store = new Map<string, string>();
  return {
    store,
    storage: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => {
        store.set(key, value);
      },
      removeItem: (key: string) => {
        store.delete(key);
      },
    },
  };
}

describe("host sidebar width (#580)", () => {
  it("clamps between 380px and 80% of the viewport", () => {
    expect(clampHostSidebarWidth(100, 1000)).toBe(HOST_SIDEBAR_MIN_PX);
    expect(clampHostSidebarWidth(2000, 1000)).toBe(800);
    expect(clampHostSidebarWidth(500, 1000)).toBe(500);
    expect(hostSidebarMaxPx(390)).toBe(HOST_SIDEBAR_MIN_PX);
  });

  it("reads and writes a remembered width", () => {
    const { store, storage } = memoryStorage();
    expect(readStoredHostSidebarWidth(storage, 1440)).toBe(
      clampHostSidebarWidth(HOST_SIDEBAR_DEFAULT_PX, 1440)
    );
    writeStoredHostSidebarWidth(storage, 640, 1440);
    expect(store.get(HOST_SIDEBAR_WIDTH_KEY)).toBe("640");
    expect(readStoredHostSidebarWidth(storage, 1440)).toBe(640);
  });

  it("migrates the legacy localStorage key on read/write", () => {
    const { store, storage } = memoryStorage();
    store.set(HOST_SIDEBAR_WIDTH_KEY_LEGACY, "700");
    expect(readStoredHostSidebarWidth(storage, 1440)).toBe(700);
    writeStoredHostSidebarWidth(storage, 720, 1440);
    expect(store.get(HOST_SIDEBAR_WIDTH_KEY)).toBe("720");
    expect(store.has(HOST_SIDEBAR_WIDTH_KEY_LEGACY)).toBe(false);
  });

  it("falls back when stored value is junk", () => {
    const storage = {
      getItem: () => "nope",
      setItem: () => undefined,
      removeItem: () => undefined,
    };
    expect(readStoredHostSidebarWidth(storage, 1200)).toBe(
      clampHostSidebarWidth(HOST_SIDEBAR_DEFAULT_PX, 1200)
    );
  });
});
