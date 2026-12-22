import { expect, test } from "@playwright/test";

import { apiJson, dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

test.describe("acquire wizard collection capabilities", () => {
  test("shows Control-tier plan preview with skips on SentinelOne", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    const systemsRes = await apiJson<{ systems?: { id: number; name: string }[] }>(
      page,
      `/api/organizations/${org.id}/systems/`
    );
    const systemId =
      systemsRes.ok && systemsRes.data?.systems?.length
        ? systemsRes.data.systems[0].id
        : null;

    await page.goto(`/organization/${org.id}/overview`);
    await dismissDevOverlays(page);

    if (!systemId) {
      test.skip(true, "No systems in Contoso org for capability wizard test");
    }

    const tierNotice =
      "This host's SentinelOne license (Control) doesn't include remote forensic collections";

    await page.route(`**/api/systems/${systemId}/collection-capabilities/**`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          system_id: systemId,
          providers: [
            {
              provider: "sentinelone",
              state: "supported",
              reason: "SentinelOne Control uses File Fetch for saved profiles.",
              profiles: [{ profile_id: "windows_quick", supported: 4, unsupported: 53 }],
            },
          ],
        }),
      });
    });

    await page.route(`**/api/systems/${systemId}/collection-plan/**`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          system_id: systemId,
          provider: "sentinelone",
          notice: `${tierNotice}, so Find Evil Core collects only small files with SentinelOne File Fetch.`,
          steps: [
            {
              label: "MFT",
              remote_path: "\\\\?\\C:\\$MFT",
              status: "unsupported",
              reason: "MFT is not collected on SentinelOne Control",
            },
            {
              label: "NTUSER.DAT (per-user)",
              remote_path: "C:\\Users\\alice\\NTUSER.DAT",
              status: "ok",
            },
          ],
        }),
      });
    });

    await page.route("**/api/acquisition-profiles/**", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          profiles: [
            {
              id: "windows_quick",
              name: "Windows Quick Triage",
              description: "Synthetic profile for WS-01 @ contoso",
              os_targets: ["windows"],
              artifact_count: 2,
              artifacts: [
                { label: "MFT", remote_path: "\\\\?\\C:\\$MFT" },
                { label: "Security.evtx", remote_path: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx" },
              ],
            },
          ],
        }),
      });
    });

    await page.route(`**/api/organizations/${org.id}/acquisition-hosts/**`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          hosts: [
            {
              id: systemId,
              name: "WS-01",
              hostname: "WS-01",
              os: "Windows",
              edr_platform: "SentinelOne",
              edr_online_state: "online",
              last_edr_sync: new Date().toISOString(),
            },
          ],
        }),
      });
    });

    await page.getByRole("button", { name: /^acquire$/i }).click({ force: true });
    await page.getByRole("button", { name: /collect from edr/i }).click();
    await page.getByRole("button", { name: /^continue$/i }).click();
    await page.getByRole("row", { name: /WS-01/i }).click();
    await page.getByRole("button", { name: /^continue$/i }).click();

    const profileCard = page.getByRole("button", { name: /Windows Quick Triage/i });
    await expect(profileCard).toBeVisible();
    await expect(profileCard).toBeEnabled();
    await profileCard.click();
    await page.getByRole("button", { name: /^continue$/i }).click();
    await expect(page.getByText(tierNotice, { exact: false })).toBeVisible();
    await expect(page.getByText(/Skipped:/i)).toBeVisible();
    await expect(page.getByText(/NTUSER\.DAT/i)).toBeVisible();
    await page.screenshot({
      path: "e2e-results/sentinelone-control-plan-preview.png",
      fullPage: true,
    });
  });
});