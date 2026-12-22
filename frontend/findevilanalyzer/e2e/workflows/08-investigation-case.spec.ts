import { expect, test } from "@playwright/test";
import { signIn } from "../helpers/auth";
import { firstCaseId, requireOrgByName } from "../helpers/org";

test.describe("investigation case workflow", () => {
  test("opens the seeded Contoso investigation case", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    await page.goto(`/organization/${org.id}/investigation-cases`);
    await expect(
      page.getByText(/unusual logon|case|investigation/i).first()
    ).toBeVisible({ timeout: 20_000 });

    const caseId = await firstCaseId(page, org.id);
    expect(caseId).toBeTruthy();

    const caseLink = page
      .getByRole("link", { name: /unusual logon/i })
      .or(page.getByText(/unusual logon on WS-01/i))
      .first();
    await caseLink.click();

    await expect(page.getByText(/unusual logon on WS-01/i)).toBeVisible({
      timeout: 15_000,
    });
    await expect(
      page.getByText(/evidence|ioc|summary|medium|open/i).first()
    ).toBeVisible();
  });
});
