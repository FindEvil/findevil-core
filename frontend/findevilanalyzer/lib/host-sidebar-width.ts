/** Remembered Host detail panel width (#576 / #580). */

export const HOST_SIDEBAR_WIDTH_KEY = "fe.host-sidebar.width";
const LEGACY_STORAGE_PREFIX = "spy" + "ro";
/** @deprecated Legacy key; read for migration then rewrite to HOST_SIDEBAR_WIDTH_KEY. */
export const HOST_SIDEBAR_WIDTH_KEY_LEGACY = `${LEGACY_STORAGE_PREFIX}.host-sidebar.width`;
export const HOST_SIDEBAR_MIN_PX = 380;
export const HOST_SIDEBAR_DEFAULT_PX = 560;
export const HOST_SIDEBAR_MAX_RATIO = 0.8;

export function hostSidebarMaxPx(viewportWidth: number): number {
  const viewport = Number.isFinite(viewportWidth) && viewportWidth > 0 ? viewportWidth : 1280;
  const eighty = Math.floor(viewport * HOST_SIDEBAR_MAX_RATIO);
  return Math.min(viewport, Math.max(HOST_SIDEBAR_MIN_PX, eighty));
}

export function clampHostSidebarWidth(
  px: number,
  viewportWidth = 1280
): number {
  const max = hostSidebarMaxPx(viewportWidth);
  if (!Number.isFinite(px)) return clampHostSidebarWidth(HOST_SIDEBAR_DEFAULT_PX, viewportWidth);
  return Math.min(max, Math.max(HOST_SIDEBAR_MIN_PX, Math.round(px)));
}

export function readStoredHostSidebarWidth(
  storage: Pick<Storage, "getItem"> | null | undefined,
  viewportWidth: number
): number {
  if (!storage) return clampHostSidebarWidth(HOST_SIDEBAR_DEFAULT_PX, viewportWidth);
  const raw =
    storage.getItem(HOST_SIDEBAR_WIDTH_KEY) ??
    storage.getItem(HOST_SIDEBAR_WIDTH_KEY_LEGACY);
  if (!raw) return clampHostSidebarWidth(HOST_SIDEBAR_DEFAULT_PX, viewportWidth);
  return clampHostSidebarWidth(Number(raw), viewportWidth);
}

export function writeStoredHostSidebarWidth(
  storage: Pick<Storage, "setItem" | "removeItem"> | null | undefined,
  px: number,
  viewportWidth: number
): number {
  const next = clampHostSidebarWidth(px, viewportWidth);
  storage?.setItem(HOST_SIDEBAR_WIDTH_KEY, String(next));
  storage?.removeItem?.(HOST_SIDEBAR_WIDTH_KEY_LEGACY);
  return next;
}
