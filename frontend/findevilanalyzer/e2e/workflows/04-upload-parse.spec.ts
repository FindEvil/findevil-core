import { expect, test } from "@playwright/test";
import { apiJson, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

/**
 * Parse-to-completion is covered by the Contoso demo seed (WS-01 status Completed
 * + EVTX/findings in Elasticsearch). Acquire upload is exercised in 03-add-system.
 */
test.describe("upload / parse workflow", () => {
  test("shows Contoso WS-01 as completed after seeded ingest", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    await expect
      .poll(
        async () => {
          const res = await apiJson<{
            systems?: { name: string; status?: string; processing_progress?: number }[];
          }>(page, `/api/organizations/${org.id}/`);
          const ws = (res.data?.systems || []).find((s) => s.name === "WS-01");
          return ws
            ? `${ws.status}:${ws.processing_progress ?? ""}`
            : "missing";
        },
        { timeout: 15_000 }
      )
      .toMatch(/Completed:100/);

    await page.goto(`/organization/${org.id}/systems`);
    await expect(page.getByText("WS-01").first()).toBeVisible({ timeout: 15_000 });
  });
});
