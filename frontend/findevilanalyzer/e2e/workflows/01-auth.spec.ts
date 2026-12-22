import { expect, test } from "@playwright/test";
import { signIn, signOut } from "../helpers/auth";

test.describe("auth workflow", () => {
  test("signs in through the login form and signs out", async ({ page }) => {
    await signIn(page);
    await expect(page.getByText(/dashboard|organizations|welcome/i).first()).toBeVisible({
      timeout: 15_000,
    });
    await signOut(page);
    await expect(
      page.getByRole("button", { name: /sign in with username|^sign in$/i }),
    ).toBeVisible();
  });
});
