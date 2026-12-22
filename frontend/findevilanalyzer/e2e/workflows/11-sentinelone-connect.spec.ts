import { expect, test, type Page, type Route } from "@playwright/test";
import { signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

const CONSOLE_HOST = "usea1-contoso.sentinelone.net";
const CONSOLE_URL = `https://${CONSOLE_HOST}`;
const FAKE_TOKEN = "FAKE-S1-TOKEN-0000";
const SITE_ID = "9001002003";
const SITE_NAME = "Contoso Site";
const FORENSICS_REASON =
  "License lacks Remote Ops Forensics for this Control bundle.";

type SentinelOneMockState = {
  configured: boolean;
  expiryStatus: "ok" | "warning_30" | "warning_7" | "expired" | "expiry_unknown";
};

function daysFromNow(days: number): string {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function statusPayload(state: SentinelOneMockState) {
  if (!state.configured) {
    return { configured: false };
  }
  const expiresAt =
    state.expiryStatus === "warning_30"
      ? daysFromNow(20)
      : state.expiryStatus === "warning_7"
        ? daysFromNow(3)
        : state.expiryStatus === "expired"
          ? daysFromNow(-1)
          : state.expiryStatus === "expiry_unknown"
            ? null
            : daysFromNow(180);
  return {
    configured: true,
    selection: "console_url",
    console_url: CONSOLE_URL,
    site_id: SITE_ID,
    site_name: SITE_NAME,
    token_created_at: daysFromNow(-40),
    token_expires_at: expiresAt,
    connected_at: daysFromNow(-2),
    last_sync_at: daysFromNow(-1),
    last_error: state.expiryStatus === "expired" ? "token expired" : "",
    updated_at: daysFromNow(0),
    region_prefix: "usea1",
    selection_label: "Console URL",
    token_expiry_status: state.expiryStatus,
    token_saved: true,
  };
}

function capabilitiesPayload(state: SentinelOneMockState) {
  return {
    configured: true,
    connected: state.expiryStatus !== "expired",
    connected_at: daysFromNow(-2),
    last_sync_at: daysFromNow(-1),
    last_error: state.expiryStatus === "expired" ? "token expired" : "",
    selection: "console_url",
    console_url: CONSOLE_URL,
    site_id: SITE_ID,
    site_name: SITE_NAME,
    token_created_at: daysFromNow(-40),
    token_expires_at:
      state.expiryStatus === "expiry_unknown" ? null : daysFromNow(20),
    token_expiry_status: state.expiryStatus,
    hosts_synced_count: 0,
    tier: "Control",
    features: [
      {
        id: "endpoints_view",
        label: "Endpoints view",
        available: true,
        reason: null,
        status: "available",
      },
      {
        id: "file_fetch",
        label: "File Fetch",
        available: true,
        reason: null,
        status: "available",
      },
      {
        id: "remote_ops_forensics",
        label: "Remote Ops Forensics",
        available: false,
        reason: FORENSICS_REASON,
        status: "license_lacks_feature",
      },
    ],
    probed_at: daysFromNow(0),
    cached: true,
  };
}

async function mockSentinelOneApis(
  page: Page,
  orgId: number,
  state: SentinelOneMockState
): Promise<void> {
  const pattern = new RegExp(
    `/api/organizations/${orgId}/integrations/sentinelone`
  );

  await page.route(pattern, async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace(/\/+$/, "");
    const method = request.method();

    if (path.endsWith("/capabilities") && method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(capabilitiesPayload(state)),
      });
      return;
    }

    if (path.endsWith("/test") && method === "POST") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          status: "connected",
          detail: "connected",
          via: "agents",
          selection: "console_url",
          console_url: CONSOLE_URL,
          region_prefix: "usea1",
          sites: [{ id: SITE_ID, name: SITE_NAME }],
          needs_site_choice: false,
          site_id: SITE_ID,
          token_expires_at: daysFromNow(20),
          token_expiry_status: "warning_30",
        }),
      });
      return;
    }

    if (path.endsWith("/verify") && method === "POST") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ok: true, status: "connected", detail: "connected" }),
      });
      return;
    }

    if (path.endsWith("/sync") && method === "POST") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          host_sync_queued: true,
          token_expiry_status: state.expiryStatus,
          last_sync_at: daysFromNow(0),
        }),
      });
      return;
    }

    if (method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(statusPayload(state)),
      });
      return;
    }

    if (method === "PUT" || method === "PATCH") {
      state.configured = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ...statusPayload(state),
          host_sync_queued: true,
          capability_refresh_queued: true,
        }),
      });
      return;
    }

    if (method === "DELETE") {
      state.configured = false;
      await route.fulfill({ status: 204, body: "" });
      return;
    }

    await route.fulfill({
      status: 404,
      contentType: "application/json",
      body: JSON.stringify({ error: "not mocked" }),
    });
  });
}

test.describe("SentinelOne connect workflow", () => {
  test("shows the connect form on Contoso org settings", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    await mockSentinelOneApis(page, org.id, {
      configured: false,
      expiryStatus: "ok",
    });

    await page.goto(`/organization/${org.id}/settings`);
    await expect(page.getByRole("heading", { name: /integrations/i })).toBeVisible({
      timeout: 15_000,
    });

    const card = page.getByRole("button", { name: /sentinelone/i });
    await expect(card).toBeVisible({ timeout: 15_000 });
    await card.getByRole("button", { name: /^connect$/i }).click();

    await expect(
      page.getByRole("heading", { name: /connect sentinelone/i })
    ).toBeVisible();
    await expect(page.getByLabel(/console url/i)).toBeVisible();
    await expect(page.getByLabel(/api token/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /test connection/i })).toBeVisible();

    await page.getByLabel(/console url/i).fill(CONSOLE_HOST);
    await page.getByLabel(/api token/i).fill(FAKE_TOKEN);
    await page.getByRole("button", { name: /test connection/i }).click();
    await expect(page.getByRole("button", { name: /save integration/i })).toBeEnabled({
      timeout: 10_000,
    });
  });

  test("shows expiry warning and unavailable feature reasons", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    await mockSentinelOneApis(page, org.id, {
      configured: true,
      expiryStatus: "warning_30",
    });

    await page.goto(`/organization/${org.id}/settings`);
    await expect(page.getByRole("heading", { name: /integrations/i })).toBeVisible({
      timeout: 15_000,
    });

    await expect(page.getByText(/expires within 30 days/i).first()).toBeVisible({
      timeout: 15_000,
    });

    const card = page.getByRole("button", { name: /sentinelone/i });
    await card.getByRole("button", { name: /manage/i }).click();

    await expect(page.getByRole("heading", { name: /^sentinelone$/i })).toBeVisible();
    await expect(page.getByText(/expires within 30 days/i).first()).toBeVisible();
    const forensics = page.getByRole("button", {
      name: /remote ops forensics/i,
    });
    await expect(forensics).toBeVisible();
    await expect(forensics).toBeDisabled();
    await expect(page.getByText(FORENSICS_REASON)).toBeVisible();
  });
});
