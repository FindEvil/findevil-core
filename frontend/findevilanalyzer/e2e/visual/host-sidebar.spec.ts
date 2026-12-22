/**
 * Visual acceptance for Host detail sidebar Option B (#585 / #576).
 * Captures desktop + narrow Contoso / WS-01 screenshots (synthetic only).
 * Diff vs main is informational via scripts/e2e-visual-compare.sh.
 */
import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

const OUT = process.env.E2E_VISUAL_OUT || path.join("test-results", "visual");

async function openWs01HostPanel(page: import("@playwright/test").Page) {
  await signIn(page);
  await dismissDevOverlays(page);
  const org = await requireOrgByName(page, "Contoso");
  await page.goto(`/organization/${org.id}/systems`, {
    waitUntil: "domcontentloaded",
  });
  await dismissDevOverlays(page);
  await page.getByText("WS-01", { exact: true }).first().click();
  const panel = page.locator('[role="dialog"]').filter({
    has: page.getByRole("tab", { name: "Overview" }),
  });
  await expect(panel.getByRole("tab", { name: "Overview" })).toBeVisible();
  await expect(panel.getByRole("tab", { name: "Evidence" })).toBeVisible();
  await expect(panel.getByRole("tab", { name: "Network" })).toBeVisible();
  await expect(panel.getByRole("tab", { name: "Agent" })).toBeVisible();
  await expect(panel.getByRole("link", { name: "Open workbench" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Add evidence" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "View timeline" })).toBeVisible();
  await expect(panel.getByRole("slider", { name: "Resize host panel" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Close host panel" })).toBeVisible();
  return panel;
}

async function clipAround(
  locator: import("@playwright/test").Locator,
  pad = 28
): Promise<{ x: number; y: number; width: number; height: number } | undefined> {
  const box = await locator.boundingBox();
  if (!box) return undefined;
  return {
    x: Math.max(0, box.x - pad),
    y: Math.max(0, box.y - pad),
    width: box.width + pad * 2,
    height: box.height + pad * 2,
  };
}

test.describe("visual host sidebar Option B", () => {
  test("desktop Contoso WS-01 overview + network", async ({ page }) => {
    fs.mkdirSync(OUT, { recursive: true });
    await page.setViewportSize({ width: 1440, height: 900 });
    const panel = await openWs01HostPanel(page);
    await page.waitForTimeout(600);

    const overviewPath = path.join(OUT, "host-sidebar-desktop-overview.png");
    await page.screenshot({ path: overviewPath, fullPage: false });
    expect(fs.existsSync(overviewPath)).toBe(true);

    await panel.getByRole("tab", { name: "Network" }).click();
    await expect(panel.getByText("Network adapters")).toBeVisible();
    // Desktop table + stacked mobile markup both exist; assert the table cell.
    await expect(panel.getByRole("cell", { name: "Ethernet" })).toBeVisible();
    await page.waitForTimeout(400);

    const networkPath = path.join(OUT, "host-sidebar-desktop-network.png");
    await page.screenshot({ path: networkPath, fullPage: false });
    expect(fs.existsSync(networkPath)).toBe(true);
  });

  test("narrow Contoso WS-01 overview + network", async ({ page }) => {
    fs.mkdirSync(OUT, { recursive: true });
    await page.setViewportSize({ width: 390, height: 844 });
    const panel = await openWs01HostPanel(page);
    await page.waitForTimeout(600);

    const overviewPath = path.join(OUT, "host-sidebar-narrow-overview.png");
    await page.screenshot({ path: overviewPath, fullPage: false });
    expect(fs.existsSync(overviewPath)).toBe(true);

    await panel.getByRole("tab", { name: "Network" }).click();
    await expect(panel.getByText("Network adapters")).toBeVisible();
    // Below md, stacked rows replace the table (table stays in DOM but hidden).
    await expect(panel.locator("ul li").filter({ hasText: "Ethernet" })).toBeVisible();
    await page.waitForTimeout(400);

    const networkPath = path.join(OUT, "host-sidebar-narrow-network.png");
    await page.screenshot({ path: networkPath, fullPage: false });
    expect(fs.existsSync(networkPath)).toBe(true);
  });

  test("close caret stays opaque when pressed (expanded) and after collapse", async ({
    page,
  }) => {
    fs.mkdirSync(OUT, { recursive: true });
    await page.setViewportSize({ width: 1440, height: 900 });
    const panel = await openWs01HostPanel(page);
    const closeBtn = panel.getByRole("button", { name: "Close host panel" });
    await expect(closeBtn).toBeVisible();

    const assertOpaqueFill = async () => {
      const styles = await closeBtn.evaluate((el) => {
        const s = getComputedStyle(el);
        return { opacity: s.opacity, bg: s.backgroundColor };
      });
      expect(styles.opacity).toBe("1");
      // Reject translucent fills like rgba(..., 0.15) from hover:bg-violet-500/15.
      expect(styles.bg.startsWith("rgba(")).toBe(false);
      expect(styles.bg).not.toBe("transparent");
      expect(styles.bg).not.toBe("rgba(0, 0, 0, 0)");
    };

    await closeBtn.hover();
    await page.mouse.down();
    await page.waitForTimeout(200);
    await assertOpaqueFill();
    const activePath = path.join(OUT, "host-sidebar-close-active-expanded.png");
    await page.screenshot({ path: activePath, clip: await clipAround(closeBtn) });
    expect(fs.existsSync(activePath)).toBe(true);
    await page.mouse.up();
    await page.waitForTimeout(300);

    // Re-open if the mouseup completed a close.
    if ((await panel.getByRole("tab", { name: "Overview" }).count()) === 0) {
      await page.getByText("WS-01", { exact: true }).first().click();
      await expect(panel.getByRole("tab", { name: "Overview" })).toBeVisible();
    }

    const closeBtn2 = panel.getByRole("button", { name: "Close host panel" });
    await closeBtn2.focus();
    await page.waitForTimeout(150);
    const focusStyles = await closeBtn2.evaluate((el) => {
      const s = getComputedStyle(el);
      return { opacity: s.opacity, bg: s.backgroundColor };
    });
    expect(focusStyles.opacity).toBe("1");
    expect(focusStyles.bg.startsWith("rgba(")).toBe(false);

    const focusPath = path.join(OUT, "host-sidebar-close-focus-expanded.png");
    await page.screenshot({
      path: focusPath,
      clip: await clipAround(closeBtn2),
    });
    expect(fs.existsSync(focusPath)).toBe(true);

    const boxBeforeClose = await closeBtn2.boundingBox();
    await closeBtn2.click();
    await expect(panel.getByRole("tab", { name: "Overview" })).toHaveCount(0);
    await page.waitForTimeout(250);
    const collapsedPath = path.join(
      OUT,
      "host-sidebar-close-after-click-collapsed.png"
    );
    const clip = boxBeforeClose
      ? {
          x: Math.max(0, boxBeforeClose.x - 28),
          y: Math.max(0, boxBeforeClose.y - 28),
          width: boxBeforeClose.width + 56,
          height: boxBeforeClose.height + 56,
        }
      : undefined;
    await page.screenshot({ path: collapsedPath, clip });
    expect(fs.existsSync(collapsedPath)).toBe(true);
  });
});
