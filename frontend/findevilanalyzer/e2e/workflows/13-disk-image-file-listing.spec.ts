import { expect, test } from "@playwright/test";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

/**
 * File listing tab for disk-image systems (#513).
 * Relies on seed_smoke_data synthetic Contoso / WS-01 listing rows (placeholders only).
 */
test.describe("disk image file listing", () => {
  test("shows File listing tab with filters on Contoso WS-01", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    const systems = await page.evaluate(async (orgId) => {
      const token = localStorage.getItem("auth_access_token");
      const res = await fetch(`/api/organizations/${orgId}/systems/`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) return [];
      const data = await res.json();
      return Array.isArray(data) ? data : data.results || [];
    }, org.id);

    const ws01 = (systems as Array<{ id: number; name?: string; hostname?: string }>).find(
      (s) => s.name === "WS-01" || s.hostname === "WS-01"
    );
    expect(ws01?.id).toBeTruthy();

    await page.goto(`/organization/${org.id}/system/${ws01!.id}`);
    await dismissDevOverlays(page);

    await expect(page.getByRole("heading", { name: /WS-01/i }).first()).toBeVisible({
      timeout: 20_000,
    });

    const fileListingTab = page.getByRole("tab", { name: /File listing/i });
    await expect(fileListingTab).toBeVisible({ timeout: 15_000 });
    await fileListingTab.click();

    const panel = page.getByTestId("disk-image-file-listing");
    await expect(panel).toBeVisible();
    await expect(panel.getByText("/Windows/System32/cmd.exe").first()).toBeVisible({
      timeout: 15_000,
    });
    await expect(panel.getByText("Deleted").first()).toBeVisible();

    await panel.getByLabel("Name").fill("cmd");
    await panel.getByRole("button", { name: /Apply filters/i }).click();
    await expect(panel.getByText("/Windows/System32/cmd.exe").first()).toBeVisible();
    await expect(panel.getByText("deleted.tmp")).toHaveCount(0);

    // Clear name filter, then show deleted-only rows.
    await panel.getByLabel("Name").fill("");
    await panel.getByRole("button", { name: /Apply filters/i }).click();
    await panel.getByLabel("Deleted only").click();
    await expect(panel.getByText("deleted.tmp").first()).toBeVisible({ timeout: 10_000 });
    await expect(panel.getByText("cmd.exe")).toHaveCount(0);
  });
});
