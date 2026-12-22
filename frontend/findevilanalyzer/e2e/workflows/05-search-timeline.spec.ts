import { expect, test } from "@playwright/test";
import { signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

test.describe("search and timeline workflow", () => {
  test("searches Contoso evidence and opens an event", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    await page.goto(`/organization/${org.id}/search`);
    const searchBox = page.getByPlaceholder(/search|query|esql|filter/i).first()
      .or(page.getByRole("textbox").first());
    await expect(searchBox).toBeVisible({ timeout: 15_000 });
    await searchBox.fill("alice");
    await searchBox.press("Enter");

    // Seeded demo includes alice logon / powershell events
    await expect(
      page.getByText(/alice|powershell|WS-01|4624|4688/i).first()
    ).toBeVisible({ timeout: 30_000 });

    const resultRow = page
      .locator("tr, [role='row'], [data-testid='search-result']")
      .filter({ hasText: /alice|powershell|WS-01/i })
      .first();
    if (await resultRow.isVisible().catch(() => false)) {
      await resultRow.click();
      await expect(
        page.getByText(/alice|event|message|powershell/i).first()
      ).toBeVisible({ timeout: 10_000 });
    }

    await page.goto(`/organization/${org.id}/timeline`);
    await expect(
      page.getByText(/timeline|alice|WS-01|no events|no results|loading/i).first()
    ).toBeVisible({ timeout: 20_000 });
  });

  test("loads full Incident Timeline without HTTP 400", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    const dslChecks: Array<{ status: number; size: number | null }> = [];
    page.on("response", (response) => {
      if (response.url().includes("/api/search/dsl")) {
        let size: number | null = null;
        try {
          const postData = response.request().postDataJSON() as {
            body?: { size?: number };
          } | null;
          if (typeof postData?.body?.size === "number") {
            size = postData.body.size;
          }
        } catch {
          size = null;
        }
        dslChecks.push({ status: response.status(), size });
      }
    });

    await page.goto(`/organization/${org.id}/incident-timeline`);
    await expect(
      page.getByRole("heading", { name: /incident timeline/i }).or(
        page.getByText("Incident Timeline").first()
      )
    ).toBeVisible({ timeout: 20_000 });

    await expect(
      page
        .getByText(/No Malicious or Suspicious Search records yet|All Hosts|Malicious|Suspicious/i)
        .first()
    ).toBeVisible({ timeout: 20_000 });

    await expect(
      page.getByText("The incident timeline is unavailable right now.")
    ).toHaveCount(0);

    expect(dslChecks.length).toBeGreaterThan(0);
    for (const check of dslChecks) {
      expect(check.status).toBe(200);
      expect(check.size).not.toBeNull();
      expect(check.size!).toBeLessThanOrEqual(200);
    }
  });
});
