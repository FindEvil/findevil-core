import { expect, test } from "@playwright/test";
import { apiJson, dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

test.describe("host sidebar Option B shell", () => {
  test("opens a Contoso host with tabs, resize handle, and caret close", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const hostName = `WS-E2E-${Date.now().toString().slice(-6)}`;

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

    await page.goto(`/organization/${org.id}/systems`);
    await dismissDevOverlays(page);
    await page.getByText(hostName).first().click();

    const hostPanel = page.locator('[role="dialog"]').filter({
      has: page.getByRole("tab", { name: "Overview" }),
    });
    await expect(hostPanel.getByRole("tab", { name: "Overview" })).toBeVisible();
    await expect(hostPanel.getByRole("tab", { name: "Evidence" })).toBeVisible();
    await expect(hostPanel.getByRole("tab", { name: "Network" })).toBeVisible();
    await expect(hostPanel.getByRole("tab", { name: "Agent" })).toBeVisible();
    await expect(hostPanel.getByRole("link", { name: "Open workbench" })).toBeVisible();
    await expect(hostPanel.getByRole("button", { name: "Add evidence" })).toBeVisible();
    await expect(hostPanel.getByRole("button", { name: "View timeline" })).toBeVisible();
    await expect(hostPanel.getByRole("slider", { name: "Resize host panel" })).toBeVisible();

    await expect(hostPanel.getByText("Source", { exact: true })).toBeVisible();
    await expect(hostPanel.getByRole("button", { name: /Host name history/i })).toBeVisible();

    await hostPanel.getByRole("tab", { name: "Evidence" }).click();
    await expect(hostPanel.getByRole("button", { name: /Acquisitions/i })).toBeVisible();
    await expect(
      hostPanel.getByRole("button", { name: /Advanced: Manual file scanning/i })
    ).toHaveCount(0);

    await hostPanel.getByRole("tab", { name: "Network" }).click();
    await expect(hostPanel.getByRole("tab", { name: "Network" })).toHaveAttribute(
      "data-state",
      "active"
    );
    await expect(hostPanel.getByText("No network details on this host yet.")).toBeVisible();
    await expect(hostPanel.getByRole("button", { name: /Firewall Rules/i })).toBeVisible();

    await hostPanel.getByRole("tab", { name: "Agent" }).click();
    await expect(
      hostPanel.getByText("No EDR agent linked to this host")
    ).toBeVisible();

    await expect(hostPanel.getByRole("button", { name: "Close", exact: true })).toHaveCount(0);
    await hostPanel.getByRole("button", { name: "Close host panel" }).click();
    await expect(hostPanel.getByRole("tab", { name: "Overview" })).toHaveCount(0);
  });
});
