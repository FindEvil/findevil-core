import { expect, test, type Page, type Route } from "@playwright/test";
import path from "node:path";
import { signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

/** Keep in sync with lib/velociraptor-api-client-file.ts / backend MAX_YAML_BYTES. */
const MAX_API_CLIENT_YAML_BYTES = 64 * 1024;
const API_CLIENT_YAML_TOO_LARGE =
  "File is too large: the API client file must be under 64 KiB";
const API_CLIENT_YAML_MULTI = "Drop a single api_client.yaml file.";
const API_CLIENT_YAML_WRONG_TYPE =
  "Choose a UTF-8 text api_client.yaml file.";
const API_CLIENT_YAML_INVALID_YAML =
  "The API client file is not valid YAML.";

/** Keep in sync with VelociraptorCaseIntegration.tsx link constants. */
const VELOCIRAPTOR_API_CLIENT_DOCS_URL =
  "https://docs.velociraptor.app/docs/server_automation/server_api/#creating-an-api-client-configuration";
/** Keep in sync with `lib/docs-repo.ts` (FINDEVIL_DOCS_REPO_BLOB_BASE). */
const VELOCIRAPTOR_ADMIN_DOC_URL =
  "https://github.com/FindEvil/findevil-core/blob/main/docs/velociraptor-integration.md";
const VELOCIRAPTOR_API_CLIENT_CLI =
  "velociraptor config api_client --name findevil --role reader,api";

/** Placeholder dial target only — never a real customer host or IP. */
const DIALED_HOST = "vr.contoso.example";
const DIALED_PORT = 8001;
const API_CLIENT_NAME = "findevil";

/** Synthetic YAML shape for paste/upload. No private keys or real certs. */
const FAKE_YAML = [
  "name: findevil",
  "api_connection_string: vr.contoso.example:8001",
  "ca_certificate: |",
  "  -----BEGIN CERTIFICATE-----",
  "  PLACEHOLDER_CA",
  "  -----END CERTIFICATE-----",
  "client_cert: |",
  "  -----BEGIN CERTIFICATE-----",
  "  PLACEHOLDER_CLIENT_CERT",
  "  -----END CERTIFICATE-----",
  "client_private_key: |",
  "  -----BEGIN RSA PRIVATE KEY-----",
  "  PLACEHOLDER_KEY",
  "  -----END RSA PRIVATE KEY-----",
].join("\n");

const PLAIN_ERRORS = {
  malformed: "The API client configuration is invalid.",
  unreachable: "Cannot reach the Velociraptor server or port.",
  missing_api_role: "Permission denied. The API client is missing a required role.",
  cert_rejected: "The server certificate was rejected.",
  cert_expired: "The API client certificate has expired.",
} as const;

type VelociraptorMockState = {
  configured: boolean;
  isStaff: boolean;
  maxFileGib: number;
  maxCollectionGib: number;
  /** Whether the Agents table has a synthetic synced host. */
  agentsSynced: boolean;
  /** Whether alerts import returned synthetic rows. */
  alertsSynced: boolean;
  /** Whether collections have been listed for the selected system. */
  collectionsListed: boolean;
  /** Listed collection over the org cap (Import disabled). */
  collectionOverCap: boolean;
  /** Next POST /test/ outcome. */
  nextTest:
    | "ok"
    | "malformed"
    | "unreachable"
    | "missing_api_role"
    | "cert_rejected"
    | "cert_expired";
};

function daysFromNow(days: number): string {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function limitsPayload(state: VelociraptorMockState) {
  return {
    configured: state.configured,
    max_file_gib: state.maxFileGib,
    max_collection_gib: state.maxCollectionGib,
    max_file_bytes: state.maxFileGib * 1024 ** 3,
    max_collection_bytes: state.maxCollectionGib * 1024 ** 3,
  };
}

function statusPayload(state: VelociraptorMockState) {
  if (!state.configured) {
    return {
      configured: false,
      delete_keeps_evidence: true,
      delete_confirmation_message:
        "Deleting this connection removes only the Velociraptor credentials and settings. Evidence is kept.",
      limits: limitsPayload(state),
    };
  }
  return {
    configured: true,
    server_address: DIALED_HOST,
    api_port: DIALED_PORT,
    velociraptor_org_id: "",
    api_client_name: API_CLIENT_NAME,
    client_cert_not_after: daysFromNow(200),
    connected_at: daysFromNow(-2),
    last_sync_at: null,
    last_error: "",
    retries_paused: false,
    updated_at: daysFromNow(0),
    yaml_saved: true,
    delete_keeps_evidence: true,
    delete_confirmation_message:
      "Deleting this connection removes only the Velociraptor credentials and settings. Evidence is kept.",
    limits: limitsPayload(state),
  };
}

function capabilitiesPayload(state?: VelociraptorMockState) {
  return {
    ok: true,
    connected_at: daysFromNow(-2),
    last_sync_at: state?.agentsSynced ? daysFromNow(-1) : null,
    last_error: "",
    retries_paused: false,
    server_address: DIALED_HOST,
    api_port: DIALED_PORT,
    api_client_name: API_CLIENT_NAME,
    server_version: "0.7.0-placeholder",
    server_name: "VelociraptorServer",
    hosts_synced_count: state?.agentsSynced ? 1 : 0,
    alerts_imported_count: state?.alertsSynced ? 2 : 0,
    last_alerts_sync_at: state?.alertsSynced ? daysFromNow(-1) : null,
    features: [
      { id: "info", label: "Server info", readable: true, message: "" },
      { id: "agents", label: "Agents", readable: true, message: "" },
      { id: "alerts", label: "Alerts", readable: true, message: "" },
      {
        id: "existing_collections",
        label: "Existing collections",
        readable: true,
        message: "",
      },
    ],
    capabilities: [],
    limitations: [],
    probed_at: daysFromNow(0),
    cached: true,
    client_cert_expires_soon: false,
    client_cert_not_after: daysFromNow(200),
  };
}

function alertsPayload(state: VelociraptorMockState) {
  if (!state.alertsSynced) {
    return {
      alerts: [],
      count: 0,
      total: 0,
      last_alerts_sync_at: null,
      empty: true,
      empty_message:
        "No alerts yet. Velociraptor only records alerts when an artifact calls alert().",
      filter_systems: [],
    };
  }
  const alertTs1 = "2026-01-15T12:00:00.000Z";
  const alertTs2 = "2026-01-15T12:05:00.000Z";
  return {
    alerts: [
      {
        id: 1,
        timestamp_utc: "2026-01-15 12:00:00 UTC",
        timestamp: alertTs1,
        name: "contoso-synthetic-alert",
        client_id: "C.contoso00000001",
        system_id: 1,
        system_name: "WS-01",
        artifact: "Server.Internal.Alerts",
        event_data: { note: "synthetic" },
        event_data_truncated: false,
        actioned: false,
        flow_id: "F.CONTOSO0001",
      },
      {
        id: 2,
        timestamp_utc: "2026-01-15 12:05:00 UTC",
        timestamp: alertTs2,
        name: "contoso-server-alert",
        client_id: "",
        system_id: null,
        system_name: null,
        artifact: "Server.Internal.Alerts",
        event_data: { scope: "server" },
        event_data_truncated: false,
        actioned: true,
        flow_id: "F.CONTOSO-SRV1",
      },
    ],
    count: 2,
    total: 2,
    last_alerts_sync_at: daysFromNow(-1),
    empty: false,
    empty_message: "",
    filter_systems: [{ id: 1, name: "WS-01" }],
  };
}

function collectionsPayload(state: VelociraptorMockState) {
  if (!state.collectionsListed) {
    return {
      system_id: 1,
      system_name: "WS-01",
      client_id: "C.contoso00000001",
      collections: [],
      count: 0,
      empty: true,
      empty_message:
        "No finished collections with uploads were found for this system.",
      storage: {
        kind: "local",
        notice:
          "Imported files are stored on this server only. They were not uploaded to a cloud evidence bucket.",
        local_only: true,
      },
    };
  }
  const overCap = state.collectionOverCap;
  const uploadBytes = overCap ? 21 * 1024 ** 3 : 24;
  return {
    system_id: 1,
    system_name: "WS-01",
    client_id: "C.contoso00000001",
    collections: [
      {
        flow_id: "F.CONTOSO0001",
        client_id: "C.contoso00000001",
        system_id: 1,
        artifacts: ["Windows.KapeFiles.Targets"],
        creator: "contoso.analyst",
        state: "FINISHED",
        created_at: "2026-01-15T12:00:00.000Z",
        finished_at: "2026-01-15T12:01:00.000Z",
        upload_count: 1,
        upload_bytes: uploadBytes,
        import_disabled: overCap,
        import_disabled_reason: overCap
          ? "This collection is larger than the organization's per-collection Velociraptor limit. An admin can raise the limit."
          : "",
      },
    ],
    count: 1,
    empty: false,
    empty_message: "",
    storage: {
      kind: "local",
      notice:
        "Imported files are stored on this server only. They were not uploaded to a cloud evidence bucket.",
      local_only: true,
    },
  };
}

function agentsPayload(state: VelociraptorMockState) {
  if (!state.agentsSynced) {
    return {
      agents: [],
      count: 0,
      last_sync_at: null,
      empty: true,
      empty_message: "No agents were found on this Velociraptor server.",
      recently_seen_seconds: 600,
    };
  }
  return {
    agents: [
      {
        client_id: "C.contoso00000001",
        hostname: "WS-01",
        os: "Windows",
        os_token: "windows",
        last_seen_at: daysFromNow(0),
        recently_seen: true,
        labels: ["contoso-lab"],
        system_id: 1,
        system_name: "WS-01",
        last_sync_at: daysFromNow(-1),
      },
    ],
    count: 1,
    last_sync_at: daysFromNow(-1),
    empty: false,
    empty_message: "",
    recently_seen_seconds: 600,
  };
}

function testOkBody() {
  return {
    ok: true,
    detail: "connected",
    server_version: "0.7.0-placeholder",
    server_name: "VelociraptorServer",
    features: [{ id: "info", label: "Server info", readable: true }],
    capabilities: [],
    limitations: [],
    error_kind: "",
    client_cert_expires_soon: false,
    client_cert_not_after: daysFromNow(200),
    prefill_host: DIALED_HOST,
    prefill_port: DIALED_PORT,
    dialed_host: DIALED_HOST,
    dialed_port: DIALED_PORT,
    persisted: false,
  };
}

function testFailBody(kind: Exclude<VelociraptorMockState["nextTest"], "ok">) {
  const messages: Record<typeof kind, string> = {
    malformed: PLAIN_ERRORS.malformed,
    unreachable: PLAIN_ERRORS.unreachable,
    missing_api_role: PLAIN_ERRORS.missing_api_role,
    cert_rejected: PLAIN_ERRORS.cert_rejected,
    cert_expired: PLAIN_ERRORS.cert_expired,
  };
  const errorKinds: Record<typeof kind, string> = {
    malformed: "invalid_config",
    unreachable: "cannot_reach",
    missing_api_role: "permission_denied",
    cert_rejected: "certificate_rejected",
    cert_expired: "certificate_expired",
  };
  return {
    ok: false,
    detail: messages[kind],
    error: messages[kind],
    error_kind: errorKinds[kind],
    dialed_host: DIALED_HOST,
    dialed_port: DIALED_PORT,
    persisted: false,
  };
}

async function mockVelociraptorApis(
  page: Page,
  orgId: number,
  state: VelociraptorMockState
): Promise<void> {
  await page.route("**/api/me", async (route: Route) => {
    if (route.request().method() !== "GET") {
      await route.continue();
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        id: 1,
        username: "smoke",
        is_staff: state.isStaff,
        is_superuser: false,
      }),
    });
  });

  const pattern = new RegExp(
    `/api/organizations/${orgId}/integrations/velociraptor`
  );

  await page.route(pattern, async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const pathName = url.pathname.replace(/\/+$/, "");
    const method = request.method();

    if (pathName.endsWith("/capabilities") && method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(capabilitiesPayload(state)),
      });
      return;
    }

    if (pathName.includes("/collections/") && pathName.endsWith("/import") && method === "POST") {
      await route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          import_queued: true,
          acquisition_job_id: 7,
          status: "queued",
          storage_kind: "local",
          storage_notice:
            "Imported files are stored on this server only. They were not uploaded to a cloud evidence bucket.",
          flow_id: "F.CONTOSO0001",
          client_id: "C.contoso00000001",
        }),
      });
      return;
    }

    if (pathName.endsWith("/collections") && method === "GET") {
      state.collectionsListed = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(collectionsPayload(state)),
      });
      return;
    }

    if (pathName.endsWith("/alerts/import") && method === "POST") {
      state.alertsSynced = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          alert_import_queued: true,
          last_alerts_sync_at: daysFromNow(-1),
        }),
      });
      return;
    }

    if (pathName.endsWith("/alerts") && method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(alertsPayload(state)),
      });
      return;
    }

    if (pathName.endsWith("/agents/sync") && method === "POST") {
      state.agentsSynced = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          agent_sync_queued: true,
          last_sync_at: daysFromNow(-1),
        }),
      });
      return;
    }

    if (pathName.endsWith("/agents") && method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(agentsPayload(state)),
      });
      return;
    }

    if (pathName.endsWith("/limits") && method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(limitsPayload(state)),
      });
      return;
    }

    if (pathName.endsWith("/limits") && method === "PATCH") {
      if (!state.isStaff) {
        await route.fulfill({
          status: 403,
          contentType: "application/json",
          body: JSON.stringify({ error: "Staff access required." }),
        });
        return;
      }
      const body = request.postDataJSON() as {
        max_file_gib?: number;
        max_collection_gib?: number;
      };
      state.maxFileGib = Number(body.max_file_gib ?? state.maxFileGib);
      state.maxCollectionGib = Number(
        body.max_collection_gib ?? state.maxCollectionGib
      );
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(limitsPayload(state)),
      });
      return;
    }

    if (pathName.endsWith("/test") && method === "POST") {
      if (state.nextTest === "ok") {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(testOkBody()),
        });
      } else {
        await route.fulfill({
          status: 400,
          contentType: "application/json",
          body: JSON.stringify(testFailBody(state.nextTest)),
        });
      }
      return;
    }

    if (pathName.endsWith("/save") && method === "POST") {
      if (state.nextTest !== "ok") {
        await route.fulfill({
          status: 400,
          contentType: "application/json",
          body: JSON.stringify({ error: testFailBody(state.nextTest).error }),
        });
        return;
      }
      state.configured = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ...statusPayload(state),
          verification: { ok: true, detail: "connected" },
          agent_sync_queued: true,
          alert_import_queued: true,
        }),
      });
      return;
    }

    if (pathName.endsWith("/replace") && (method === "PUT" || method === "PATCH")) {
      if (!state.isStaff) {
        await route.fulfill({
          status: 403,
          contentType: "application/json",
          body: JSON.stringify({ error: "Staff access required." }),
        });
        return;
      }
      state.configured = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ...statusPayload(state),
          verification: { ok: true, detail: "connected" },
        }),
      });
      return;
    }

    if (pathName.endsWith("/verify") && method === "POST") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          detail: "connected",
          server_version: "0.7.0-placeholder",
          features: capabilitiesPayload(state).features,
          retries_paused: false,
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

    if (method === "DELETE") {
      if (!state.isStaff) {
        await route.fulfill({
          status: 403,
          contentType: "application/json",
          body: JSON.stringify({ error: "Staff access required." }),
        });
        return;
      }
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

async function openVelociraptorConnect(page: Page) {
  await expect(page.getByRole("heading", { name: /integrations/i })).toBeVisible({
    timeout: 15_000,
  });
  const card = page.getByRole("button", { name: /velociraptor/i });
  await expect(card).toBeVisible({ timeout: 15_000 });
  await card.getByRole("button", { name: /^connect$/i }).click();
  await expect(page.getByRole("heading", { name: /connect velociraptor/i })).toBeVisible();
}

async function openVelociraptorManage(page: Page) {
  await expect(page.getByRole("heading", { name: /integrations/i })).toBeVisible({
    timeout: 15_000,
  });
  const card = page.getByRole("button", { name: /velociraptor/i });
  await expect(card).toBeVisible({ timeout: 15_000 });
  await card.getByRole("button", { name: /manage/i }).click();
  await expect(page.getByRole("heading", { name: /^velociraptor$/i })).toBeVisible();
}

/** Synthetic DataTransfer drop onto the API client zone (Playwright). */
async function dropFilesOnApiClientZone(
  page: Page,
  files: { name: string; mimeType: string; buffer: Buffer }[]
) {
  const zone = page.getByTestId("vr-api-client-dropzone");
  await zone.evaluate(
    (el, fileSpecs) => {
      const dt = new DataTransfer();
      for (const spec of fileSpecs) {
        const bytes = Uint8Array.from(atob(spec.base64), (c) => c.charCodeAt(0));
        const file = new File([bytes], spec.name, { type: spec.mimeType });
        dt.items.add(file);
      }
      const fire = (type: string) => {
        el.dispatchEvent(
          new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: dt })
        );
      };
      fire("dragenter");
      fire("dragover");
      fire("drop");
    },
    files.map((f) => ({
      name: f.name,
      mimeType: f.mimeType,
      base64: f.buffer.toString("base64"),
    }))
  );
}

async function dragOverApiClientZone(page: Page) {
  const zone = page.getByTestId("vr-api-client-dropzone");
  await zone.evaluate((el) => {
    const dt = new DataTransfer();
    const file = new File([new Uint8Array([1])], "api_client.yaml", {
      type: "text/yaml",
    });
    dt.items.add(file);
    el.dispatchEvent(
      new DragEvent("dragenter", { bubbles: true, cancelable: true, dataTransfer: dt })
    );
    el.dispatchEvent(
      new DragEvent("dragover", { bubbles: true, cancelable: true, dataTransfer: dt })
    );
  });
}

async function dragLeaveApiClientZone(page: Page) {
  const zone = page.getByTestId("vr-api-client-dropzone");
  await zone.evaluate((el) => {
    const dt = new DataTransfer();
    el.dispatchEvent(
      new DragEvent("dragleave", { bubbles: true, cancelable: true, dataTransfer: dt })
    );
  });
}

const screenshotDir = path.join(
  process.env.E2E_SCREENSHOT_DIR || "/opt/cursor/artifacts",
  "velociraptor-connect"
);

test.describe("Velociraptor connect workflow", () => {
  test("shows simple onboarding: upload, paste, help links, one Connect", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: false,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);

    await page.goto(`/organization/${org.id}/settings`);
    await expect(page.getByRole("heading", { name: /integrations/i })).toBeVisible({
      timeout: 15_000,
    });

    // Before: card available with Connect (not "Coming soon").
    const card = page.getByRole("button", { name: /velociraptor/i });
    await expect(card).toBeVisible({ timeout: 15_000 });
    await expect(card.getByRole("button", { name: /^connect$/i })).toBeVisible();
    await expect(card.getByText(/coming soon/i)).toHaveCount(0);
    await page.screenshot({
      path: path.join(screenshotDir, "before-velociraptor-card.png"),
      fullPage: true,
    });

    await openVelociraptorConnect(page);

    await expect(page.getByLabel(/api client file/i)).toBeVisible();
    await expect(page.getByLabel(/or paste yaml/i)).toBeVisible();
    await expect(page.getByLabel(/velociraptor org id/i)).toBeVisible();
    await expect(page.getByText(VELOCIRAPTOR_API_CLIENT_CLI)).toBeVisible();

    const docsLink = page.getByRole("link", {
      name: /creating an api client configuration/i,
    });
    await expect(docsLink).toHaveAttribute("href", VELOCIRAPTOR_API_CLIENT_DOCS_URL);
    await expect(docsLink).toHaveAttribute("target", "_blank");
    await expect(docsLink).toHaveAttribute("rel", "noopener noreferrer");

    const adminLink = page.getByRole("link", { name: /Find Evil Core admin setup/i });
    await expect(adminLink).toHaveAttribute("href", VELOCIRAPTOR_ADMIN_DOC_URL);
    await expect(adminLink).toHaveAttribute("target", "_blank");
    await expect(adminLink).toHaveAttribute("rel", "noopener noreferrer");

    // No separate required host/port fields on first connect.
    await expect(page.getByLabel(/^server address/i)).toHaveCount(0);
    await expect(page.getByLabel(/^api port/i)).toHaveCount(0);

    await expect(page.getByTestId("vr-connect-button")).toBeVisible();
    await expect(page.getByRole("button", { name: /test connection/i })).toHaveCount(0);

    await page.screenshot({
      path: path.join(screenshotDir, "after-connect-dialog.png"),
      fullPage: false,
    });
  });

  test("paste path Connect succeeds and shows dialed placeholder host", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: false,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);

    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorConnect(page);

    await page.getByLabel(/or paste yaml/i).fill(FAKE_YAML);
    await page.getByTestId("vr-connect-button").click();

    // Pasted YAML, the success toast, and the status line can all contain the
    // dialed host while Connect finishes, so a page-wide text match is not
    // unique. Wait for the connected dialog, then read the server target.
    await expect(page.getByRole("heading", { name: /^velociraptor$/i })).toBeVisible({
      timeout: 10_000,
    });
    await expect(
      page.getByRole("dialog").locator("span.font-mono", {
        hasText: `${DIALED_HOST}:${DIALED_PORT}`,
      })
    ).toHaveText(`${DIALED_HOST}:${DIALED_PORT}`);
    await expect(page.getByTestId("velociraptor-size-limits")).toBeVisible();
    await expect(page.getByLabel(/per-file \(gib\)/i)).toHaveValue("4");
    await expect(page.getByLabel(/per-collection \(gib\)/i)).toHaveValue("20");
  });

  test("upload path Connect succeeds", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: false,
      isStaff: false,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);

    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorConnect(page);

    await page.getByLabel(/api client file/i).setInputFiles({
      name: "api_client.yaml",
      mimeType: "text/yaml",
      buffer: Buffer.from(FAKE_YAML, "utf-8"),
    });
    await page.getByTestId("vr-connect-button").click();

    await expect(page.getByRole("heading", { name: /^velociraptor$/i })).toBeVisible({
      timeout: 10_000,
    });
  });

  for (const [key, message] of Object.entries(PLAIN_ERRORS)) {
    test(`plain-language failure: ${key}`, async ({ page }) => {
      await signIn(page);
      const org = await requireOrgByName(page, "Contoso");
      const state: VelociraptorMockState = {
        configured: false,
        isStaff: true,
        maxFileGib: 4,
        maxCollectionGib: 20,
        agentsSynced: false,
        alertsSynced: false,
        collectionsListed: false,
        collectionOverCap: false,
        nextTest: key as VelociraptorMockState["nextTest"],
      };
      await mockVelociraptorApis(page, org.id, state);

      await page.goto(`/organization/${org.id}/settings`);
      await openVelociraptorConnect(page);
      await page.getByLabel(/or paste yaml/i).fill(FAKE_YAML);
      await page.getByTestId("vr-connect-button").click();

      await expect(page.getByTestId("vr-connect-error")).toBeVisible({
        timeout: 10_000,
      });
      await expect(page.getByTestId("vr-connect-error")).toContainText(message);
      // Failed connect stays on the setup form. The draft paste field may
      // still hold the user's input; the error banner must not echo it.
      await expect(page.getByTestId("vr-connect-error")).not.toContainText(
        "PLACEHOLDER_KEY"
      );
    });
  }

  test("staff can edit size limits; non-staff sees read-only", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    const staffState: VelociraptorMockState = {
      configured: true,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, staffState);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorManage(page);

    await expect(page.getByTestId("velociraptor-size-limits")).toBeVisible();
    await expect(page.getByRole("button", { name: /save limits/i })).toBeVisible();
    await page.getByLabel(/per-file \(gib\)/i).fill("8");
    await page.getByLabel(/per-collection \(gib\)/i).fill("40");
    await page.getByRole("button", { name: /save limits/i }).click();
    await expect(page.getByLabel(/per-file \(gib\)/i)).toHaveValue("8");

    await page.screenshot({
      path: path.join(screenshotDir, "after-manage-limits.png"),
      fullPage: false,
    });
  });

  test("non-staff size limits are read-only; replace/disconnect hidden", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: true,
      isStaff: false,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorManage(page);

    await expect(page.getByLabel(/per-file \(gib\)/i)).toBeDisabled();
    await expect(page.getByRole("button", { name: /save limits/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^replace$/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /disconnect/i })).toHaveCount(0);
    await expect(
      page.getByText(/ask find evil staff to replace or remove/i)
    ).toBeVisible();
    await expect(page.getByRole("button", { name: /^verify$/i })).toBeVisible();
  });

  test("agents table empty message, sync, and linked system", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: true,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorManage(page);

    await expect(
      page.getByText(/no agents were found on this velociraptor server/i)
    ).toBeVisible();
    await page.screenshot({
      path: path.join(screenshotDir, "before-agents-sync.png"),
      fullPage: false,
    });

    await page.getByRole("button", { name: /^sync$/i }).click();
    await expect(page.getByRole("cell", { name: "WS-01" }).first()).toBeVisible({
      timeout: 10_000,
    });
    await expect(page.getByText(/recently seen/i)).toBeVisible();
    await expect(page.getByRole("cell", { name: /contoso-lab/i })).toBeVisible();
    await page.screenshot({
      path: path.join(screenshotDir, "after-agents-sync.png"),
      fullPage: false,
    });
  });

  test("alerts table empty message, import, and UTC columns", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: true,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: true,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorManage(page);

    await expect(page.getByRole("heading", { name: /^alerts$/i })).toBeVisible();
    await expect(
      page.getByText(/only records alerts when an artifact calls alert/i)
    ).toBeVisible();
    await page.screenshot({
      path: path.join(screenshotDir, "before-alerts-import.png"),
      fullPage: false,
    });

    await page.getByRole("button", { name: /^import$/i }).click();
    await expect(
      page.getByRole("cell", { name: "contoso-synthetic-alert" })
    ).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole("cell", { name: /12:00:00 UTC/ })).toBeVisible();
    await expect(page.getByRole("cell", { name: "contoso-server-alert" })).toBeVisible();
    await expect(page.getByText(/alert text is untrusted/i)).toBeVisible();
    await page.screenshot({
      path: path.join(screenshotDir, "after-alerts-import.png"),
      fullPage: false,
    });
  });

  test("collections list for one system, import, and over-cap disable", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: true,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: true,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorManage(page);

    await expect(
      page.getByRole("heading", { name: /existing collections/i })
    ).toBeVisible();
    await expect(
      page.getByText(/import raw files for one system at a time/i)
    ).toBeVisible();
    await page.screenshot({
      path: path.join(screenshotDir, "before-collections-list.png"),
      fullPage: false,
    });

    await expect(
      page.getByRole("button", { name: /list collections/i })
    ).toBeEnabled({ timeout: 10_000 });
    await page.getByRole("button", { name: /list collections/i }).click();
    await expect(
      page.getByRole("cell", { name: "Windows.KapeFiles.Targets" })
    ).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole("cell", { name: "contoso.analyst" })).toBeVisible();
    await expect(
      page.getByRole("button", { name: /import collection/i })
    ).toBeEnabled();
    await page.screenshot({
      path: path.join(screenshotDir, "after-collections-list.png"),
      fullPage: false,
    });

    await page.getByRole("button", { name: /import collection/i }).click();
    await expect(
      page.getByText("Collection import queued", { exact: true })
    ).toBeVisible({
      timeout: 10_000,
    });
  });

  test("collection over the org cap cannot be imported", async ({ page }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: true,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: true,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: true,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorManage(page);
    await expect(
      page.getByRole("button", { name: /list collections/i })
    ).toBeEnabled({ timeout: 10_000 });
    await page.getByRole("button", { name: /list collections/i }).click();
    await expect(
      page.getByRole("button", { name: /import collection/i })
    ).toBeDisabled({ timeout: 10_000 });
    await expect(
      page.getByText(/larger than the organization's per-collection/i)
    ).toBeVisible();
  });

  test("drop zone: valid drop, drag-over feedback, keyboard focus", async ({
    page,
  }) => {
    const consoleMessages: string[] = [];
    page.on("console", (msg) => {
      consoleMessages.push(msg.text());
    });

    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: false,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorConnect(page);

    await page.screenshot({
      path: path.join(screenshotDir, "after-dialog-normal.png"),
      fullPage: false,
    });

    const fileInput = page.locator("#vr-api-client-file");
    await fileInput.focus();
    await expect(fileInput).toBeFocused();

    await dragOverApiClientZone(page);
    await expect(page.getByTestId("vr-api-client-dropzone")).toHaveAttribute(
      "data-drag-over",
      "true"
    );
    await expect(page.getByTestId("vr-api-client-drag-hint")).toBeVisible();
    await page.screenshot({
      path: path.join(screenshotDir, "after-dialog-drag-over.png"),
      fullPage: false,
    });
    await dragLeaveApiClientZone(page);
    await expect(page.getByTestId("vr-api-client-dropzone")).toHaveAttribute(
      "data-drag-over",
      "false"
    );

    await dropFilesOnApiClientZone(page, [
      {
        name: "api_client.yaml",
        mimeType: "text/yaml",
        buffer: Buffer.from(FAKE_YAML, "utf-8"),
      },
    ]);
    await expect(page.getByTestId("vr-api-client-loaded")).toContainText(
      "api_client.yaml"
    );
    await page.getByTestId("vr-connect-button").click();
    await expect(page.getByRole("heading", { name: /^velociraptor$/i })).toBeVisible({
      timeout: 10_000,
    });

    const joined = consoleMessages.join("\n");
    expect(joined).not.toContain("PLACEHOLDER_KEY");
    expect(joined).not.toContain("BEGIN RSA PRIVATE KEY");
  });

  test("over-limit file by click and drop blocks test/ with shared message", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: false,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorConnect(page);

    let testHits = 0;
    await page.route(
      new RegExp(`/api/organizations/${org.id}/integrations/velociraptor/test`),
      async (route) => {
        testHits += 1;
        await route.fulfill({
          status: 500,
          contentType: "application/json",
          body: JSON.stringify({ error: "should not be called" }),
        });
      }
    );

    const oversize = "x".repeat(MAX_API_CLIENT_YAML_BYTES + 1);
    await page.getByLabel(/api client file/i).setInputFiles({
      name: "api_client.yaml",
      mimeType: "text/yaml",
      buffer: Buffer.from(oversize, "utf-8"),
    });
    await expect(page.getByTestId("vr-api-client-file-error")).toContainText(
      API_CLIENT_YAML_TOO_LARGE
    );
    await page.screenshot({
      path: path.join(screenshotDir, "after-dialog-error-oversize.png"),
      fullPage: false,
    });
    await expect(page.getByTestId("vr-connect-button")).toBeDisabled();
    expect(testHits).toBe(0);

    await dropFilesOnApiClientZone(page, [
      {
        name: "api_client.yaml",
        mimeType: "text/yaml",
        buffer: Buffer.from(oversize, "utf-8"),
      },
    ]);
    await expect(page.getByTestId("vr-api-client-file-error")).toContainText(
      API_CLIENT_YAML_TOO_LARGE
    );
    expect(testHits).toBe(0);
  });

  test("wrong type, invalid YAML, multi-file drop, oversized paste", async ({
    page,
  }) => {
    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");
    const state: VelociraptorMockState = {
      configured: false,
      isStaff: true,
      maxFileGib: 4,
      maxCollectionGib: 20,
      agentsSynced: false,
      alertsSynced: false,
      collectionsListed: false,
      collectionOverCap: false,
      nextTest: "ok",
    };
    await mockVelociraptorApis(page, org.id, state);
    await page.goto(`/organization/${org.id}/settings`);
    await openVelociraptorConnect(page);

    await page.getByLabel(/api client file/i).setInputFiles({
      name: "notes.txt",
      mimeType: "text/plain",
      buffer: Buffer.from(FAKE_YAML, "utf-8"),
    });
    await expect(page.getByTestId("vr-api-client-file-error")).toContainText(
      API_CLIENT_YAML_WRONG_TYPE
    );

    await page.getByLabel(/api client file/i).setInputFiles({
      name: "api_client.yaml",
      mimeType: "text/yaml",
      buffer: Buffer.from(":\n  - broken\n", "utf-8"),
    });
    await expect(page.getByTestId("vr-api-client-file-error")).toContainText(
      API_CLIENT_YAML_INVALID_YAML
    );

    await dropFilesOnApiClientZone(page, [
      {
        name: "a.yaml",
        mimeType: "text/yaml",
        buffer: Buffer.from(FAKE_YAML, "utf-8"),
      },
      {
        name: "b.yaml",
        mimeType: "text/yaml",
        buffer: Buffer.from(FAKE_YAML, "utf-8"),
      },
    ]);
    await expect(page.getByTestId("vr-api-client-file-error")).toContainText(
      API_CLIENT_YAML_MULTI
    );

    const oversizePaste = "y".repeat(MAX_API_CLIENT_YAML_BYTES + 1);
    await page.getByLabel(/or paste yaml/i).fill(oversizePaste);
    await expect(page.getByTestId("vr-api-client-file-error")).toContainText(
      API_CLIENT_YAML_TOO_LARGE
    );
    await expect(page.getByLabel(/or paste yaml/i)).toHaveValue(oversizePaste);
    await expect(page.getByTestId("vr-connect-button")).toBeDisabled();
  });
});
