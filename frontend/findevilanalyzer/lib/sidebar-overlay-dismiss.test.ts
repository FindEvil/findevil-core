import { describe, expect, it } from 'vitest';

import { shouldCollapseOverlaySidebar } from '@/lib/sidebar-overlay-dismiss';

describe('shouldCollapseOverlaySidebar', () => {
  it('does not collapse when the overlay is already closed', () => {
    expect(
      shouldCollapseOverlaySidebar({
        isExpanded: false,
        clickIsInsideSidebar: false,
        clickIsInSidebarMenu: false,
      })
    ).toBe(false);
  });

  it('collapses when the expanded overlay is clicked on the main page', () => {
    expect(
      shouldCollapseOverlaySidebar({
        isExpanded: true,
        clickIsInsideSidebar: false,
        clickIsInSidebarMenu: false,
      })
    ).toBe(true);
  });

  it('stays open when the click is inside the sidebar', () => {
    expect(
      shouldCollapseOverlaySidebar({
        isExpanded: true,
        clickIsInsideSidebar: true,
        clickIsInSidebarMenu: false,
      })
    ).toBe(false);
  });

  it('stays open when the click is in an open sidebar menu', () => {
    expect(
      shouldCollapseOverlaySidebar({
        isExpanded: true,
        clickIsInsideSidebar: false,
        clickIsInSidebarMenu: true,
      })
    ).toBe(false);
  });
});
