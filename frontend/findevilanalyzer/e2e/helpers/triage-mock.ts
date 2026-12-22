import type { Page, Route } from "@playwright/test";

const JOB_ID = "e2e-triage-job-contoso";

const completedJob = {
  id: JOB_ID,
  organization_id: 1,
  status: "completed",
  trigger: "manual",
  created_by: 1,
  created_at: "2024-06-01T12:00:00Z",
  started_at: "2024-06-01T12:00:01Z",
  completed_at: "2024-06-01T12:00:05Z",
  updated_at: "2024-06-01T12:00:05Z",
  budgets: {
    max_steps: 20,
    max_wall_clock_seconds: 120,
    max_model_tokens_in: 100000,
    max_model_tokens_out: 20000,
    max_tool_result_bytes: 1000000,
    max_docs_fetched: 50,
    max_propose_lead_per_job: 5,
  },
  usage: {
    steps_used: 2,
    wall_clock_seconds: 4,
    tokens_in: 100,
    tokens_out: 50,
    docs_fetched: 2,
    leads_proposed: 0,
  },
  progress: { phase: "done", message: "Complete", steps_used: 2, percent: 100 },
  stop_reason: "completed",
  proposed_lead_ids: [],
  report_available: true,
  error: null,
};

const report = {
  summary:
    "Synthetic e2e triage report for Contoso. alice started powershell.exe on WS-01.",
  stop_reason: "completed",
  top_findings: [
    {
      title: "Demo: suspicious PowerShell",
      explanation: "Synthetic finding reviewed by mocked triage.",
      severity_hint: "high",
      citations: [],
    },
  ],
  coverage_gaps: [],
  proposed_lead_ids: [],
};

/**
 * Mock investigation-assistant status + triage job APIs so Run AI triage is
 * deterministic without a live model provider.
 */
export async function mockTriageApis(page: Page, orgId: number): Promise<void> {
  const statusPath = new RegExp(
    `/api/organizations/${orgId}/investigation-assistant/status/?$`
  );
  const jobsPath = new RegExp(
    `/api/organizations/${orgId}/investigation-assistant/triage-jobs/?$`
  );
  const jobPath = new RegExp(
    `/api/organizations/${orgId}/investigation-assistant/triage-jobs/${JOB_ID}/?$`
  );
  const reportPath = new RegExp(
    `/api/organizations/${orgId}/investigation-assistant/triage-jobs/${JOB_ID}/report/?$`
  );

  await page.route(statusPath, async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        enabled: true,
        global_enabled: true,
        organization_enabled: true,
        leads_enabled: true,
        triage_jobs_enabled: true,
        investigation_cases_enabled: true,
        read_only: false,
        triage_jobs_remaining_today: 5,
        active_triage_job_id: null,
        inference_available: true,
        inference_model: "e2e-mock",
        provider_configured: true,
      }),
    });
  });

  await page.route(jobsPath, async (route: Route) => {
    if (route.request().method() === "POST") {
      await route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({ ...completedJob, status: "queued" }),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        page: 1,
        page_size: 25,
        total: 1,
        results: [completedJob],
      }),
    });
  });

  await page.route(jobPath, async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(completedJob),
    });
  });

  await page.route(reportPath, async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(report),
    });
  });
}

export { JOB_ID as MOCK_TRIAGE_JOB_ID };
