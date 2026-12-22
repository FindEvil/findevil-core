import { expect, test } from "@playwright/test";
import { signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";
import { mockTriageApis } from "../helpers/triage-mock";

test.describe("AI triage workflow", () => {
  test("runs AI triage with a mocked model provider and shows a report", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    await mockTriageApis(page, org.id);

    await page.goto(`/organization/${org.id}/overview`);
    await expect(page.getByRole("button", { name: /run ai triage/i })).toBeEnabled({
      timeout: 15_000,
    });
    await page.getByRole("button", { name: /run ai triage/i }).click();

    await expect(
      page.getByText(/triage report|synthetic e2e triage report|suspicious powershell/i).first()
    ).toBeVisible({ timeout: 20_000 });
  });
});
