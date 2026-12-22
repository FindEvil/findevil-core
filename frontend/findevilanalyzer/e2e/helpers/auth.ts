import { expect, type Page } from "@playwright/test";

/** Prefer E2E_* then SMOKE_* so crawl and workflow specs share one account. */
export function e2eCredentials(): { username: string; password: string } {
  const username =
    process.env.E2E_USERNAME || process.env.SMOKE_USERNAME || "smoke";
  const password = process.env.E2E_PASSWORD || process.env.SMOKE_PASSWORD;
  if (!password) {
    throw new Error(
      "Set E2E_PASSWORD or SMOKE_PASSWORD (never commit real passwords)."
    );
  }
  return { username, password };
}

/** Next.js dev error/issue portal can steal clicks in local runs. */
export async function dismissDevOverlays(page: Page): Promise<void> {
  await page.keyboard.press("Escape").catch(() => {});
  await page
    .evaluate(() => {
      document.querySelectorAll("nextjs-portal").forEach((el) => el.remove());
    })
    .catch(() => {});
}

export async function signIn(page: Page): Promise<void> {
  const { username, password } = e2eCredentials();
  await page.goto("/login", { waitUntil: "domcontentloaded" });
  await dismissDevOverlays(page);
  await page
    .locator('form[data-hydrated="true"]')
    .waitFor({ state: "visible", timeout: 30_000 });
  await page.getByLabel(/username/i).fill(username);
  await page.getByLabel(/password/i).fill(password);
  // Prefer the password submit control; avoid matching "Sign in with Google".
  await page.getByRole("button", { name: /sign in with username|^sign in$/i }).click();
  await page.waitForURL((url) => !url.pathname.includes("/login"), {
    timeout: 30_000,
  });
  await expect(page).not.toHaveURL(/\/login/);
  await dismissDevOverlays(page);
}

export async function signOut(page: Page): Promise<void> {
  await dismissDevOverlays(page);
  const profileMenu = page.getByRole("button", { name: /profile menu/i });
  await profileMenu.click({ force: true });
  await page.getByRole("menuitem", { name: /^log out$/i }).click({ force: true });
  await page.waitForURL(/\/login/, { timeout: 15_000 });
  await expect(page.getByRole("heading", { name: /find evil/i })).toBeVisible();
}

export async function apiJson<T>(
  page: Page,
  apiPath: string,
  init?: RequestInit
): Promise<{ ok: boolean; status: number; data: T | null }> {
  return page.evaluate(
    async ({ p, init: requestInit }) => {
      const token = localStorage.getItem("auth_access_token");
      const headers = new Headers(requestInit?.headers || {});
      if (token) headers.set("Authorization", `Bearer ${token}`);
      if (
        requestInit?.body &&
        typeof requestInit.body === "string" &&
        !headers.has("Content-Type")
      ) {
        headers.set("Content-Type", "application/json");
      }
      const res = await fetch(p, { ...requestInit, headers });
      const data = (await res.json().catch(() => null)) as T | null;
      return { ok: res.ok, status: res.status, data };
    },
    { p: apiPath, init }
  );
}
