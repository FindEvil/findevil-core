/**
 * Informational visual snapshots of key signed-in pages.
 * Diff vs main is produced in CI by scripts/e2e-visual-compare.sh
 * (not a blocking gate yet).
 */
import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

const OUT = process.env.E2E_VISUAL_OUT || path.join("test-results", "visual");

test.describe("visual key pages", () => {
  test("screenshots dashboard, overview, search, detections", async ({ page }) => {
    fs.mkdirSync(OUT, { recursive: true });
    await signIn(page);
    await dismissDevOverlays(page);
    const org = await requireOrgByName(page, "Contoso");

    const shots: { name: string; url: string }[] = [
      { name: "dashboard", url: "/" },
      { name: "overview", url: `/organization/${org.id}/overview` },
      { name: "search", url: `/organization/${org.id}/search` },
      { name: "detections", url: `/organization/${org.id}/detections` },
      { name: "systems", url: `/organization/${org.id}/systems` },
    ];

    for (const shot of shots) {
      await page.goto(shot.url, { waitUntil: "domcontentloaded" });
      await dismissDevOverlays(page);
      await page.waitForTimeout(800);
      const file = path.join(OUT, `${shot.name}.png`);
      await page.screenshot({ path: file, fullPage: true });
      expect(fs.existsSync(file)).toBe(true);
    }
  });
});
