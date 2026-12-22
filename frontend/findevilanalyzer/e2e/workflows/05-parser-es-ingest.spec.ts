import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { apiJson, signIn } from "../helpers/auth";
import { requireOrgByName } from "../helpers/org";

/**
 * Full path: upload public EVTX+$MFT zip → scan/parse → Elasticsearch docs.
 * Fixture contains only public sample artifacts (no client data).
 */
const FIXTURE = path.join(__dirname, "../fixtures/public-evtx-mft.zip");
const ES_URL = process.env.ELASTICSEARCH_HOSTS || "http://127.0.0.1:9200";
const BACKEND_URL = process.env.BACKEND_URL || "http://127.0.0.1:8000";
const HOST = `WS-E2E-PARSERS-${Date.now().toString().slice(-6)}`;

async function esCount(index: string, systemName: string): Promise<number> {
  const res = await fetch(`${ES_URL}/${index}/_count`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query: { term: { system_name: systemName } } }),
  });
  if (!res.ok) {
    throw new Error(`ES count ${index} failed: ${res.status} ${await res.text()}`);
  }
  const body = (await res.json()) as { count?: number };
  return body.count ?? 0;
}

async function waitForEs(
  index: string,
  systemName: string,
  minCount: number,
  timeoutMs = 180_000
): Promise<number> {
  const start = Date.now();
  let last = 0;
  while (Date.now() - start < timeoutMs) {
    last = await esCount(index, systemName);
    if (last >= minCount) return last;
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(`Timed out waiting for ${minCount} docs in ${index} for ${systemName} (last=${last})`);
}

test.describe("parser → Elasticsearch ingest", () => {
  test("uploads public EVTX+$MFT and indexes docs for the new host", async ({ page }) => {
    test.setTimeout(240_000);
    test.skip(
      !fs.existsSync(FIXTURE),
      `fixture excluded from Core export: ${FIXTURE}`
    );

    await signIn(page);
    const org = await requireOrgByName(page, "Contoso");

    const created = await apiJson<{ id?: number; error?: string }>(
      page,
      `/api/organizations/${org.id}/systems/`,
      {
        method: "POST",
        body: JSON.stringify({
          name: HOST,
          os: "Windows",
          hostname: HOST,
          status: "Pending",
        }),
      }
    );
    expect(created.ok, JSON.stringify(created.data)).toBeTruthy();
    const systemId = created.data?.id;
    expect(systemId).toBeTruthy();

    // Classic upload endpoint used by the app for local evidence archives.
    const upload = await page.evaluate(
      async ({ sid, fixturePath }) => {
        const token = localStorage.getItem("auth_access_token");
        // Fetch fixture from Next static/serve path is awkward; use FormData built in Node via route.
        return { token, sid, fixturePath };
      },
      { sid: systemId, fixturePath: FIXTURE }
    );
    expect(upload.token).toBeTruthy();

    const bytes = fs.readFileSync(FIXTURE);
    const form = new FormData();
    form.append(
      "file",
      new Blob([Uint8Array.from(bytes)], { type: "application/zip" }),
      "public-evtx-mft.zip"
    );
    const uploadRes = await fetch(`${BACKEND_URL}/system/${systemId}/upload/`, {
      method: "POST",
      headers: { Authorization: `Bearer ${upload.token}` },
      body: form,
    });
    const uploadJson = (await uploadRes.json()) as { success?: boolean; error?: string };
    expect(uploadRes.ok, JSON.stringify(uploadJson)).toBeTruthy();
    expect(uploadJson.success).toBeTruthy();

    const scan = await apiJson<{
      results?: { file: string; scanner: string; error?: string }[];
    }>(page, `/api/systems/${systemId}/scan/`, {
      method: "POST",
      body: JSON.stringify({ scanners: ["evtx", "mft"] }),
    });
    expect(scan.ok, JSON.stringify(scan.data)).toBeTruthy();
    const files = (scan.data?.results || [])
      .filter((r) => !r.error)
      .map((r) => ({ file: r.file, scanners: [r.scanner] }));
    expect(files.length).toBeGreaterThanOrEqual(2);

    const parse = await apiJson<{ message?: string; results?: unknown[] }>(
      page,
      `/api/systems/${systemId}/parse/`,
      {
        method: "POST",
        body: JSON.stringify({ files }),
      }
    );
    expect(parse.ok, JSON.stringify(parse.data)).toBeTruthy();

    // attack-a.evtx → 12 events; sample.mft → hundreds of OCSF rows after expansion.
    const evtxCount = await waitForEs("evtx-v2", HOST, 1);
    const mftCount = await waitForEs("mft", HOST, 10);
    expect(evtxCount).toBeGreaterThanOrEqual(1);
    expect(mftCount).toBeGreaterThanOrEqual(10);

    // Key fields present on at least one EVTX doc.
    const evtxHit = await fetch(`${ES_URL}/evtx-v2/_search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        size: 1,
        query: { term: { system_name: HOST } },
        _source: [
          "@timestamp",
          "time",
          "metadata.event_code",
          "metadata.log_name",
          "unmapped.channel",
          "device.hostname",
        ],
      }),
    }).then((r) => r.json());
    const src = evtxHit?.hits?.hits?.[0]?._source;
    expect(src?.["@timestamp"]).toBeTruthy();
    expect(src?.time).toBeTruthy();
    expect(src?.metadata?.event_code || src?.unmapped?.channel).toBeTruthy();

    // UI: org search shows the host's events (screenshot for walkthrough; no credentials).
    await page.goto(`/organization/${org.id}/search?index=evtx&q=${encodeURIComponent(HOST)}`);
    await expect(page.getByText(HOST).first()).toBeVisible({ timeout: 30_000 });
    await page.screenshot({
      path: path.join(
        "/opt/cursor/artifacts",
        "parser-es-search-evtx.png"
      ),
      fullPage: true,
    });
  });
});
