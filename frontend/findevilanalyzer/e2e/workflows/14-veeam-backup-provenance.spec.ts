import { expect, test } from "@playwright/test";
import fs from "fs";
import path from "path";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

/**
 * Veeam backup provenance on system detail (#526).
 * Smoke seed attaches synthetic Veeam provenance to Contoso WS-01 only.
 * Screenshots for Spec v2 AC 17 land in docs/veeam-backups/ui/ (synthetic Contoso data).
 */
const screenshotDir = path.join(process.cwd(), "../../docs/veeam-backups/ui");
fs.mkdirSync(screenshotDir, { recursive: true });

type SystemRow = { id: number; name?: string; hostname?: string };

async function contosoSystems(page: import("@playwright/test").Page, orgId: number) {
  return page.evaluate(async (id) => {
    const token = localStorage.getItem("auth_access_token");
    const res = await fetch(`/api/organizations/${id}/systems/`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data) ? data : data.results || [];
  }, orgId);
}

function findSystem(systems: SystemRow[], name: string): SystemRow | undefined {
  return systems.find((s) => s.name === name || s.hostname === name);
}

test.describe("Veeam backup provenance UI", () => {
  test("before/after provenance and .vbk upload affordances (AC 17 screenshots)", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const systems = (await contosoSystems(page, org.id)) as SystemRow[];

    const ws02 = findSystem(systems, "WS-02");
    const ws01 = findSystem(systems, "WS-01");
    expect(ws02?.id).toBeTruthy();
    expect(ws01?.id).toBeTruthy();

    // Before: WS-02 has no Veeam provenance card on File listing.
    await page.goto(`/organization/${org.id}/system/${ws02!.id}`);
    await dismissDevOverlays(page);
    const fileListingTab = page.getByRole("tab", { name: /File listing/i });
    await expect(fileListingTab).toBeVisible({ timeout: 15_000 });
    await fileListingTab.click();
    const ws02Listing = page.getByTestId("disk-image-file-listing");
    await expect(ws02Listing).toBeVisible();
    await expect(ws02Listing.getByText("notepad.exe").first()).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("veeam-backup-provenance")).toHaveCount(0);
    await page.screenshot({
      path: path.join(screenshotDir, "before-provenance-file-listing.png"),
      fullPage: true,
    });

    // After: WS-01 shows synthetic smoke provenance.
    await page.goto(`/organization/${org.id}/system/${ws01!.id}`);
    await dismissDevOverlays(page);
    await page.getByRole("tab", { name: /File listing/i }).click();
    const prov = page.getByTestId("veeam-backup-provenance");
    await expect(prov).toBeVisible();
    await expect(prov.getByText("smoke-backup.vbk")).toBeVisible();
    await expect(prov.getByText("WS-01")).toBeVisible();
    await expect(prov.getByText("Format version")).toBeVisible();
    await expect(
      page.getByTestId("disk-image-file-listing").getByText("cmd.exe").first()
    ).toBeVisible({ timeout: 15_000 });
    await page.screenshot({
      path: path.join(screenshotDir, "after-provenance-file-listing.png"),
      fullPage: true,
    });

    // Offline upload source card: before (main copy) vs after (.vbk called out).
    await page.goto(`/organization/${org.id}/systems`);
    await dismissDevOverlays(page);
    await page.getByRole("button", { name: "Acquire", exact: true }).first().click();
    const acquireDialog = page.getByRole("dialog", { name: /Acquire evidence/i });
    await expect(acquireDialog).toBeVisible();
    const offlineCard = page.getByRole("button", { name: /Upload offline evidence/i });
    await expect(offlineCard).toBeVisible();
    const offlineBlurb = offlineCard.locator("p").first();
    await offlineBlurb.evaluate((el) => {
      el.textContent = "Upload a local collection package (.zip, .7z, .tar, .rar).";
    });
    await acquireDialog.screenshot({
      path: path.join(screenshotDir, "before-offline-upload-vbk.png"),
    });

    await page.reload();
    await dismissDevOverlays(page);
    await page.getByRole("button", { name: "Acquire", exact: true }).first().click();
    const acquireDialogAfter = page.getByRole("dialog", { name: /Acquire evidence/i });
    await expect(acquireDialogAfter).toBeVisible();
    await expect(page.getByText(/Veeam full backup \(\.vbk\)/i)).toBeVisible();
    await acquireDialogAfter.screenshot({
      path: path.join(screenshotDir, "after-offline-upload-vbk.png"),
    });

    await page.getByRole("button", { name: /Upload offline evidence/i }).click();
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.locator('input[type="file"]').last()).toHaveAttribute("accept", /\.vbk/i);
  });

  test("offline upload dropzone accepts .vbk extension", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    await page.goto(`/organization/${org.id}/systems`);
    await dismissDevOverlays(page);
    await page.getByRole("button", { name: "Acquire", exact: true }).first().click();
    await page.getByRole("button", { name: /Upload offline/i }).click();
    await page.getByRole("button", { name: "Continue" }).click();
    const input = page.locator('input[type="file"]').last();
    await expect(input).toHaveAttribute("accept", /\.vbk/i);
  });
});