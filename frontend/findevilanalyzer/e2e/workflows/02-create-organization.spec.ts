import { expect, test } from "@playwright/test";
import { signIn } from "../helpers/auth";

test.describe("create organization workflow", () => {
  test("creates an organization through the setup wizard", async ({ page }) => {
    await signIn(page);
    const name = `Acme E2E ${Date.now()}`;

    await page.goto("/organizations/new");
    await expect(page.getByRole("heading", { name: /new organization/i })).toBeVisible();
    await page.getByLabel(/organization name/i).fill(name);

    const [createRes] = await Promise.all([
      page.waitForResponse(
        (res) =>
          res.request().method() === "POST" &&
          /\/api\/organizations\/?$/.test(new URL(res.url()).pathname),
        { timeout: 20_000 }
      ),
      page.getByRole("button", { name: /^continue$/i }).click(),
    ]);

    if (createRes.status() === 403) {
      const body = (await createRes.json().catch(() => ({}))) as {
        code?: string;
      };
      expect(body.code).toBe("core_organization_limit");
      return;
    }

    expect(createRes.status()).toBe(201);

    await expect(page.getByText(/security tools|integrations/i).first()).toBeVisible({
      timeout: 15_000,
    });
    await page.getByRole("button", { name: /skip for now/i }).click();

    await expect(page.getByText(/storage/i).first()).toBeVisible({ timeout: 10_000 });
    await page.getByRole("button", { name: /skip for now/i }).click();

    await expect(page.getByRole("heading", { name: /you.re all set/i })).toBeVisible();
    await expect(page.getByText(name)).toBeVisible();
    await page.getByRole("button", { name: /finish setup/i }).click();

    await page.waitForURL(/\/organization\/\d+/, { timeout: 20_000 });
    await expect(page.getByRole("heading", { name })).toBeVisible({ timeout: 15_000 });
  });
});
