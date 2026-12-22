import { expect, test } from "@playwright/test";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";
import { mockTriageApis } from "../helpers/triage-mock";

test.describe("report workflow", () => {
  test("views the AI triage report for Contoso", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    await mockTriageApis(page, org.id);

    await page.goto(`/organization/${org.id}/overview`);
    await dismissDevOverlays(page);
    await page.getByRole("button", { name: /run ai triage/i }).click({ force: true });

    await expect(
      page.getByText(/triage report|synthetic e2e triage report|demo: suspicious powershell/i).first()
    ).toBeVisible({ timeout: 20_000 });
  });
});
