export const SIDEBAR_MENU_PORTAL_SELECTOR =
  "[data-radix-popper-content-wrapper], [role='menu'], [role='listbox']";

/** Collapse the overlay only for real page clicks, not sidebar chrome or its menus. */
export function shouldCollapseOverlaySidebar({
  isExpanded,
  clickIsInsideSidebar,
  clickIsInSidebarMenu,
}: {
  isExpanded: boolean;
  clickIsInsideSidebar: boolean;
  clickIsInSidebarMenu: boolean;
}): boolean {
  if (!isExpanded) return false;
  if (clickIsInsideSidebar || clickIsInSidebarMenu) return false;
  return true;
}

export function isSidebarMenuPortalClick(
  target: EventTarget | null,
  sidebarEl: Element | null
): boolean {
  if (!(target instanceof Element) || !sidebarEl) return false;
  if (!target.closest(SIDEBAR_MENU_PORTAL_SELECTOR)) return false;
  return sidebarEl.querySelector("[data-state='open']") != null;
}
