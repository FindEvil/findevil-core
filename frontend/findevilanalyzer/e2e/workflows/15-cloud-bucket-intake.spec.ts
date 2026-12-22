import { expect, test } from "@playwright/test";
import { dismissDevOverlays, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

test.describe("cloud-bucket intake settings", () => {
  test("shows intake connection setup under Storage without a Pull button on Contoso settings", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    await page.goto(`/organization/${org.id}/settings?section=storage`);
    await dismissDevOverlays(page);

    const section = page.getByTestId("cloud-buckets-settings");
    await expect(section).toBeVisible({ timeout: 20_000 });
    await expect(section.getByText(/read-only/i)).toBeVisible();
    await expect(section.getByText(/Import from cloud bucket/i)).toBeVisible();
    await expect(page.getByTestId("cloud-bucket-provider-aws_s3")).toBeVisible();
    await expect(page.getByTestId("cloud-bucket-provider-oracle_oss")).toBeVisible();
    await expect(page.getByTestId("cloud-bucket-provider-gcp_gcs")).toBeVisible();
    await expect(page.getByTestId("cloud-bucket-provider-azure_blob")).toBeVisible();
    await expect(
      page
        .getByTestId("cloud-bucket-provider-aws_s3")
        .getByRole("button", { name: "Set up", exact: true })
    ).toBeVisible();
    await expect(page.getByRole("button", { name: /add aws s3/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /pull into system/i })).toHaveCount(0);
  });
});
