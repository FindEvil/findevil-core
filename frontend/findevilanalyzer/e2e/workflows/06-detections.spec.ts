import { expect, test } from "@playwright/test";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

test.describe("detections workflow", () => {
  test("opens Contoso detection findings and a finding detail", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    await page.goto(`/organization/${org.id}/detections`);
    await dismissDevOverlays(page);
    await expect(page.getByText(/Demo: suspicious PowerShell/i).first()).toBeVisible({
      timeout: 30_000,
    });
    await page.getByText(/Demo: suspicious PowerShell/i).first().click({ force: true });
    await expect(
      page.getByText(/powershell|alice|WS-01|4688|high/i).first()
    ).toBeVisible({ timeout: 15_000 });
  });
});
