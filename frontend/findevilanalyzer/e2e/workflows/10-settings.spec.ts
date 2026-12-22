import { expect, test } from "@playwright/test";
import { signIn } from "../helpers/auth";

test.describe("settings and user management workflow", () => {
  test("updates profile settings and sees the saved name", async ({ page }) => {
    await signIn(page);
    await page.goto("/settings");

    await expect(page.getByText(/profile|settings|account/i).first()).toBeVisible({
      timeout: 15_000,
    });

    const firstName = page.getByLabel(/first name/i);
    await expect(firstName).toBeVisible({ timeout: 10_000 });
    const value = `E2E${Date.now().toString().slice(-4)}`;
    await firstName.fill(value);

    await page.getByRole("button", { name: /save|update/i }).click();
    await expect(page.getByText(/saved|updated|success/i).first()).toBeVisible({
      timeout: 15_000,
    });

    await page.reload();
    await expect(firstName).toHaveValue(value, { timeout: 15_000 });
  });
});
