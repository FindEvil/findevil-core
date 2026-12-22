/**
 * Signed-in smoke: visit every app route, light-click controls, fail on
 * uncaught page errors or HTTP 5xx. Credentials come from env only.
 */
import { expect, test, type Page } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

import { signIn } from "./helpers/auth";

const ROUTES_FILE = process.env.SMOKE_ROUTES_FILE;

type Problem = {
  type: string;
  url: string;
  message?: string;
  status?: number;
  request?: string;
};

const IGNORE_REQUEST =
  /\/api\/first-run\/?$|\/favicon|_next\/static|hot-update/;

async function login(page: Page) {
  await signIn(page);
}

async function apiJson<T>(page: Page, apiPath: string): Promise<T | null> {
  return page.evaluate(async (p) => {
    const token = localStorage.getItem("auth_access_token");
    const res = await fetch(p, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  }, apiPath);
}

async function buildRoutes(page: Page): Promise<string[]> {
  if (ROUTES_FILE && fs.existsSync(ROUTES_FILE)) {
    return JSON.parse(fs.readFileSync(ROUTES_FILE, "utf8")) as string[];
  }

  type Org = { id: number; systems?: { id: number }[] };
  const orgs = (await apiJson<Org[]>(page, "/api/organizations/")) || [];
  const routes = [
    "/",
    "/organizations",
    "/organizations/new",
    "/detections",
    "/detections/new",
    "/file-scanners",
    "/settings",
    "/settings/organization",
    "/settings/integrations",
  ];

  for (const org of orgs) {
    const id = String(org.id);
    routes.push(
      `/organization/${id}/overview`,
      `/organization/${id}/systems`,
      `/organization/${id}/identities`,
      `/organization/${id}/network`,
      `/organization/${id}/search`,
      `/organization/${id}/search-triage`,
      `/organization/${id}/timeline`,
      `/organization/${id}/incident-timeline`,
      `/organization/${id}/detections`,
      `/organization/${id}/filevault`,
      `/organization/${id}/settings`,
      `/organization/${id}/investigation-cases`
    );
    for (const system of (org.systems || []).slice(0, 3)) {
      routes.push(
        `/organization/${id}/system/${system.id}`,
        `/system/${system.id}`
      );
    }
    const casesPayload = await apiJson<unknown>(
      page,
      `/api/organizations/${id}/investigation-cases/`
    );
    const caseList: { id: string | number }[] = Array.isArray(casesPayload)
      ? (casesPayload as { id: string | number }[])
      : Array.isArray((casesPayload as { results?: unknown } | null)?.results)
        ? ((casesPayload as { results: { id: string | number }[] }).results)
        : [];
    for (const c of caseList.slice(0, 3)) {
      const cid = String(c.id);
      routes.push(
        `/organization/${id}/investigation-cases/${cid}`,
        `/organization/${id}/investigation-cases/${cid}/evidence`
      );
    }
  }
  return [...new Set(routes)];
}

async function lightClicks(page: Page) {
  const tabs = page.locator('[role="tab"]:visible');
  const tabCount = Math.min(await tabs.count().catch(() => 0), 4);
  for (let i = 0; i < tabCount; i++) {
    await tabs.nth(i).click({ timeout: 400 }).catch(() => {});
  }

  const buttons = page.locator("button:visible:not([disabled])");
  const n = Math.min(await buttons.count().catch(() => 0), 5);
  for (let i = 0; i < n; i++) {
    const btn = buttons.nth(i);
    const text = ((await btn.innerText().catch(() => "")) || "").trim();
    const aria = (await btn.getAttribute("aria-label").catch(() => "")) || "";
    if (/sign out|log out|delete|remove|destroy|wipe/i.test(text)) continue;
    if (
      /profile menu|collapse sidebar|expand sidebar|toggle light or dark|account and theme|find evil home/i.test(
        aria
      )
    ) {
      continue;
    }
    await btn.click({ timeout: 300 }).catch(() => {});
    await page.keyboard.press("Escape").catch(() => {});
  }
}

test.describe("signed-in route crawl", () => {
  test("visits routes and fails on pageerror or HTTP 5xx", async ({ page }) => {
    const problems: Problem[] = [];

    page.on("pageerror", (err) => {
      problems.push({
        type: "pageerror",
        url: page.url(),
        message: String(err.message || err),
      });
    });

    page.on("response", (res) => {
      const status = res.status();
      if (status < 500) return;
      const requestUrl = res.url();
      if (IGNORE_REQUEST.test(requestUrl)) return;
      problems.push({
        type: "http5xx",
        url: page.url(),
        request: requestUrl.slice(0, 300),
        status,
      });
    });

    await login(page);
    const routes = await buildRoutes(page);
    expect(routes.length).toBeGreaterThan(10);

    const artifactDir = path.join(
      process.cwd(),
      "test-results",
      "signed-in-crawl"
    );
    fs.mkdirSync(artifactDir, { recursive: true });
    fs.writeFileSync(
      path.join(artifactDir, "routes.json"),
      JSON.stringify({ routes, count: routes.length }, null, 2)
    );

    let clicks = 0;
    for (const route of routes) {
      const before = problems.length;
      const response = await page.goto(route, {
        waitUntil: "domcontentloaded",
        timeout: 30_000,
      });
      if (response && response.status() >= 500) {
        problems.push({
          type: "http5xx-nav",
          url: route,
          status: response.status(),
        });
      }
      await page.waitForTimeout(200);
      await lightClicks(page);
      clicks += 1;
      if (problems.length > before) {
        await page
          .screenshot({
            path: path.join(
              artifactDir,
              `problem-${route.replace(/\W+/g, "_").slice(0, 80)}.png`
            ),
            fullPage: true,
          })
          .catch(() => {});
      }
    }

    fs.writeFileSync(
      path.join(artifactDir, "report.json"),
      JSON.stringify(
        { routes: routes.length, pagesVisited: clicks, problems },
        null,
        2
      )
    );

    const fatal = problems.filter(
      (p) => p.type === "pageerror" || p.type.startsWith("http5xx")
    );
    expect(
      fatal,
      `Unhandled page errors or 5xx during crawl:\n${JSON.stringify(fatal, null, 2)}`
    ).toEqual([]);
  });
});
