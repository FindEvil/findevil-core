import { expect, test } from "@playwright/test";
import path from "node:path";

import { apiJson, dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

const ARTIFACT_DIR =
  process.env.ACQUIRE_SCREENSHOT_DIR || "/opt/cursor/artifacts";

test.describe("acquire custom selection and profiles", () => {
  test("built-in, org custom, custom artifacts, save profile, and clone UI", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    const systemsRes = await apiJson<{ systems?: { id: number }[] }>(
      page,
      `/api/organizations/${org.id}/systems/`
    );
    const systemId =
      systemsRes.ok && systemsRes.data?.systems?.length
        ? systemsRes.data.systems[0].id
        : 1;

    const catalogBody = {
      categories: ["file_system", "event_logs"],
      artifacts: [
        {
          id: "win_mft",
          name: "MFT",
          description: "Master File Table",
          os: "windows",
          category: "file_system",
          paths: [{ label: "MFT", remote_path: "\\\\?\\C:\\$MFT" }],
          supporting_paths: [],
          file_count: 1,
        },
        {
          id: "win_event_log_security",
          name: "Security.evtx",
          description: "Security log",
          os: "windows",
          category: "event_logs",
          paths: [
            {
              label: "Security.evtx",
              remote_path: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            },
          ],
          supporting_paths: [],
          file_count: 1,
        },
      ],
    };

    await page.route("**/api/artifact-catalog/**", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(catalogBody),
      });
    });

    await page.route(`**/api/systems/${systemId}/collection-capabilities/**`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          system_id: systemId,
          providers: [
            {
              provider: "falcon",
              state: "supported",
              reason: "",
              profiles: [
                { profile_id: "windows_quick", supported: 2, unsupported: 0 },
                { profile_id: "custom:7", supported: 2, unsupported: 0 },
              ],
            },
          ],
        }),
      });
    });

    let planCallCount = 0;
    await page.route(`**/api/systems/${systemId}/collection-plan/**`, async (route) => {
      planCallCount += 1;
      const post = route.request().method() === "POST";
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          system_id: systemId,
          provider: "falcon",
          steps: [
            {
              label: "MFT",
              remote_path: "\\\\?\\C:\\$MFT",
              status: "ok",
            },
            {
              label: "Security.evtx",
              remote_path: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
              status: "unsupported",
              reason: "Synthetic skip for WS-01",
            },
          ],
          notice: post ? undefined : undefined,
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
              source: "builtin",
              name: "Windows Quick Triage",
              description: "Built-in for contoso lab",
              os_targets: ["windows"],
              artifact_count: 2,
              artifacts: [{ label: "MFT", remote_path: "\\\\?\\C:\\$MFT" }],
            },
            {
              id: "custom:7",
              source: "custom",
              name: "Contoso custom triage",
              description: "Org profile",
              os_targets: ["windows"],
              artifact_count: 1,
              artifacts: [{ label: "MFT", remote_path: "\\\\?\\C:\\$MFT" }],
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
              edr_online_state: "online",
            },
          ],
        }),
      });
    });

    await page.route(`**/api/organizations/${org.id}/collection-profiles/**`, async (route) => {
      if (route.request().method() === "POST") {
        await route.fulfill({
          status: 201,
          contentType: "application/json",
          body: JSON.stringify({
            id: 99,
            public_id: "custom:99",
            name: "Saved from wizard",
            description: "",
            os: "windows",
            artifact_ids: ["win_mft"],
            custom_paths: [],
            archived: false,
          }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          profiles: [
            {
              id: 7,
              public_id: "custom:7",
              name: "Contoso custom triage",
              description: "Org profile",
              os: "windows",
              artifact_ids: ["win_mft"],
              custom_paths: [],
              archived: false,
            },
          ],
        }),
      });
    });

    await page.goto(`/organization/${org.id}/overview`);
    await dismissDevOverlays(page);

    await page.getByRole("button", { name: /^acquire$/i }).click({ force: true });
    await page.getByRole("button", { name: /collect from edr/i }).click();
    await page.getByRole("button", { name: /^continue$/i }).click();
    await page.getByRole("row", { name: /WS-01/i }).click();
    await page.getByRole("button", { name: /^continue$/i }).click();

    await expect(page.getByRole("heading", { name: /Built-in profiles/i })).toBeVisible();
    await expect(page.getByRole("heading", { name: /My organization's profiles/i })).toBeVisible();
    await expect(page.getByRole("heading", { name: /Custom artifacts/i })).toBeVisible();
    await page.screenshot({
      path: path.join(ARTIFACT_DIR, "acquire-profile-step.png"),
      fullPage: true,
    });

    await page.getByRole("button", { name: /Choose individual artifacts/i }).click();
    await expect(page.getByPlaceholder("Search artifacts…")).toBeVisible();
    await page.getByLabel("MFT").click();
    await expect(page.getByText("Collectible").first()).toBeVisible();
    expect(planCallCount).toBeGreaterThan(0);
    await page.screenshot({
      path: path.join(ARTIFACT_DIR, "acquire-custom-artifacts-picker.png"),
      fullPage: true,
    });

    await page.getByRole("button", { name: /^continue$/i }).click();
    await expect(page.getByText(/Skipped:/i)).toBeVisible();
    await page.screenshot({
      path: path.join(ARTIFACT_DIR, "acquire-review-step.png"),
      fullPage: true,
    });

    const saveDialog = page.getByRole("dialog", { name: /Save as organization profile/i });
    await page.getByRole("button", { name: /Save as organization profile/i }).click();
    await saveDialog.getByLabel("Name").fill("Saved from wizard");
    await saveDialog.getByRole("button", { name: /^save profile$/i }).click();
    await expect(saveDialog).not.toBeVisible();

    await page.goto(`/organization/${org.id}/settings?section=integrations`);
    await dismissDevOverlays(page);
    await page.getByRole("button", { name: /Manage collection profiles/i }).click();
    await expect(page.getByRole("dialog", { name: /Collection profiles/i })).toBeVisible();
    await page.screenshot({
      path: path.join(ARTIFACT_DIR, "acquire-profile-manager.png"),
      fullPage: true,
    });
  });
});