import { expect, test } from "@playwright/test";
import { apiJson, dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

test.describe("hosts workbench workflow", () => {
  test("KPI filter cards, search empty state, bulk bar, overflow menu, and drawer", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const hostName = `WS-WB-${Date.now().toString().slice(-6)}`;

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

    // Tier 1 Fleet KPI cards render and filter on click.
    await expect(page.getByRole("button", { name: /Total Hosts/i })).toBeVisible();
    await expect(page.getByRole("button", { name: /Evidence Ready/i })).toBeVisible();
    await expect(page.getByRole("button", { name: /Attention Needed/i })).toBeVisible();
    await expect(page.getByRole("button", { name: /Live Agents/i })).toBeVisible();

    // Non-matching search shows clean empty state with Clear filters CTA.
    const searchInput = page.getByRole("searchbox", { name: /Search hosts/i });
    await searchInput.fill("no-such-host-zzz-999");
    await expect(page.getByText("No hosts match your current filters")).toBeVisible();
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(page.getByText(hostName).first()).toBeVisible();

    // Zero checkboxes inside the Hosts table; multi-select uses modifiers/keyboard.
    await expect(
      page.locator("table input[type='checkbox'], table [role='checkbox']")
    ).toHaveCount(0);

    // No Evidence column in the Hosts table (parsed/failed counts live under drawer Evidence → Acquisitions).
    await expect(
      page.getByRole("columnheader", { name: /evidence/i })
    ).toHaveCount(0);

    // Filter down to our host, Cmd/Ctrl+click row for multi-select bulk bar (no dead bulk-process CTA).
    await searchInput.fill(hostName);
    await expect(page.getByText(hostName).first()).toBeVisible();
    await page.getByText(hostName).first().click({ modifiers: ["ControlOrMeta"] });
    await expect(page.getByText("1 selected")).toBeVisible();
    await expect(page.getByRole("button", { name: /Search selected/i })).toBeVisible();
    await expect(page.getByText(/Process Selected Systems/i)).toHaveCount(0);
    await page.getByRole("button", { name: "Clear" }).click();

    // Plain row click opens reorganized Quick-Inspect Drawer with Domain header slot and no Overview Evidence summary card.
    await page.getByText(hostName).first().click();
    const hostPanel = page.locator('[role="dialog"]').filter({
      has: page.getByRole("tab", { name: "Overview" }),
    });
    await expect(hostPanel.getByRole("tab", { name: "Overview" })).toBeVisible();
    await expect(hostPanel.getByRole("tab", { name: "Evidence" })).toBeVisible();
    await expect(hostPanel.getByRole("tab", { name: "Network" })).toBeVisible();
    await expect(hostPanel.getByRole("tab", { name: "Agent" })).toBeVisible();
    await expect(hostPanel.getByText("Domain", { exact: true }).first()).toBeVisible();
    await expect(hostPanel.getByText("Evidence summary")).toHaveCount(0);
    await expect(
      hostPanel.getByRole("button", { name: /Host name history/i })
    ).toHaveAttribute("aria-expanded", "true");
    await expect(hostPanel.getByText("Current", { exact: true }).first()).toBeVisible();
    await expect(hostPanel.getByRole("link", { name: "Open workbench" })).toBeVisible();
    await hostPanel.getByRole("button", { name: "Close host panel" }).click();

    // Overflow menu exposes Open host workbench and navigates to the host page.
    await page.getByRole("button", { name: `Actions for ${hostName}` }).click();
    await page.getByRole("menuitem", { name: "Open host workbench" }).click();
    await expect(page).toHaveURL(new RegExp(`/organization/${org.id}/system/\\d+`));
  });
});
