import { expect, test } from "@playwright/test";

import { apiJson, dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

/**
 * Synthetic upload mirrors backend fake_server default_seed_rows uploads
 * (contoso.bin under C:\Windows\Temp) — not a live Velociraptor call.
 */
const SYNTHETIC_ARTIFACT = {
  id: 1,
  label: "contoso.bin",
  remote_path: "C:\\Windows\\Temp\\contoso.bin",
  status: "success",
};

const runningJobList = {
  id: 64601,
  acquisition_display_id: "ACQ-64601",
  source: "edr",
  provider: "velociraptor",
  provider_label: "Velociraptor",
  profile_id: "windows_quick",
  status: "running",
  can_cancel: true,
  summary: {
    flow_state: "running",
    total: 0,
    succeeded: 0,
  },
  created_at: new Date().toISOString(),
  initiated_by_display: "alice",
};

test.describe("Velociraptor acquisitions workbench", () => {
  test("lists provider and server progress, detail + synthetic archive artifact", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const hostName = "WS-01";

    const systemsRes = await apiJson<{ systems?: { id: number; name: string }[] }>(
      page,
      `/api/organizations/${org.id}/systems/`
    );
    let systemId =
      systemsRes.ok && systemsRes.data?.systems?.length
        ? systemsRes.data.systems.find((s) => s.name === hostName)?.id ??
          systemsRes.data.systems[0].id
        : null;

    if (!systemId) {
      const created = await apiJson<{ id?: number }>(
        page,
        `/api/organizations/${org.id}/systems/`,
        {
          method: "POST",
          body: JSON.stringify({
            name: hostName,
            os: "Windows",
            hostname: hostName,
            status: "Pending",
          }),
        }
      );
      expect(created.ok).toBeTruthy();
      systemId = created.data?.id ?? null;
    }

    if (!systemId) {
      test.skip(true, "Could not resolve WS-01 system for Velociraptor acquisitions test");
    }

    const listJob = { ...runningJobList, system_id: systemId };
    const detailJob = {
      ...listJob,
      artifacts: [SYNTHETIC_ARTIFACT],
      summary: {
        ...listJob.summary,
        total: 1,
        succeeded: 1,
      },
    };

    await page.route(`**/api/systems/${systemId}/**`, async (route) => {
      const url = route.request().url();
      if (url.match(/\/acquisition-jobs\/\d+\//) && route.request().method() === "GET") {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(detailJob),
        });
        return;
      }
      if (url.includes("/cancel/") && route.request().method() === "POST") {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({ ...listJob, status: "cancelled", can_cancel: false }),
        });
        return;
      }
      if (url.includes("/acquisition-jobs")) {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({ jobs: [listJob] }),
        });
        return;
      }
      if (url.includes("/workbench/") && route.request().method() === "GET") {
        await route.continue();
        return;
      }
      if (route.request().method() === "GET") {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            id: systemId,
            name: hostName,
            hostname: hostName,
            os: "Windows",
            ip_address: "",
            assigned_analyst: "",
            status: "Pending",
          }),
        });
        return;
      }
      await route.continue();
    });

    await page.goto(`/organization/${org.id}/system/${systemId}`);
    await dismissDevOverlays(page);

    await page.getByRole("tab", { name: "Acquisitions" }).click();

    await expect(page.getByText("Velociraptor").first()).toBeVisible();
    await expect(page.getByText("Collection running on Velociraptor…")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Cancel collection", exact: true })
    ).toBeVisible();

    await page.getByText("windows_quick").click();

    await expect(page.getByText("Collecting on Velociraptor")).toBeVisible();

    await expect(page.getByText("contoso.bin", { exact: true })).toBeVisible();
    await expect(page.getByText("C:\\Windows\\Temp\\contoso.bin", { exact: true })).toBeVisible();
  });
});