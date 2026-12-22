import { describe, expect, it } from "vitest";
import {
  buildCaseSummaryEntities,
  findCaseSummaryEntitySpans,
  matchTermVariants,
} from "@/lib/case-summary-entities";
import type { InvestigationCase } from "@/lib/investigation-cases-api";
import type { OrganizationSystem } from "@/types/OrganizationDetail";

function baseCase(overrides: Partial<InvestigationCase> = {}): InvestigationCase {
  return {
    id: "11111111-1111-1111-1111-111111111111",
    organization_id: 6,
    title: "Invoke-WMIExec on WS-01",
    summary: "",
    status: "open",
    severity: "high",
    source: "ai_created",
    evidence_citations: [],
    identity_refs: [],
    iocs: [],
    malware_families: [],
    linked_lead_ids: [],
    linked_triage_job_ids: [],
    history_entry_count: 0,
    created_by: 1,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

describe("case-summary-entities", () => {
  it("builds defanged match variants", () => {
    expect(matchTermVariants("192.168.1.10")).toEqual(
      expect.arrayContaining([
        "192.168.1.10",
        "192.168.1[.]10",
        "192[.]168[.]1[.]10",
      ])
    );
  });

  it("resolves case hosts to org systems and badges markers", () => {
    const systems: OrganizationSystem[] = [
      {
        id: 42,
        name: "sys-ws-01",
        hostname: "WS-01",
        os: "Windows",
        ip_address: "10.0.0.5",
        assigned_analyst: "",
        status: "ready",
        processing_progress: 100,
        system_info_extracted: true,
      },
    ];
    const caseRow = baseCase({
      evidence_citations: [
        {
          type: "document",
          id: "doc-1",
          organization_id: 6,
          hostname: "WS-01",
        },
      ],
      identity_refs: [
        {
          identity_id: 9,
          label: "CONTOSO\\Administrator",
          sid: "S-1-5-21-111-222-333-500",
          citations: [],
        },
      ],
    });
    const entities = buildCaseSummaryEntities(caseRow, systems);
    expect(entities.some((e) => e.kind === "system" && e.systemId === 42)).toBe(
      true
    );
    expect(entities.some((e) => e.kind === "identity" && e.identityId === 9)).toBe(
      true
    );

    const text =
      "On [host:WS-01], triage identified live use as [identity:9:CONTOSO\\Administrator].";
    const spans = findCaseSummaryEntitySpans(text, entities);
    expect(spans).toHaveLength(2);
    expect(spans[0].hit.kind).toBe("marker");
    if (spans[0].hit.kind === "marker") {
      expect(spans[0].hit.entity.systemId).toBe(42);
    }
    expect(spans[1].hit.kind).toBe("marker");
    if (spans[1].hit.kind === "marker") {
      expect(spans[1].hit.entity.identityId).toBe(9);
    }
  });

  it("keeps defanged IPs intact inside [host:…] markers", () => {
    const caseRow = baseCase({
      summary:
        "The remote command destination [host:10.10.10[.]11] is an internal host.",
      evidence_citations: [
        {
          type: "document",
          id: "d1",
          organization_id: 6,
          hostname: "10.10.10.11",
        },
      ],
    });
    const entities = buildCaseSummaryEntities(caseRow, []);
    const spans = findCaseSummaryEntitySpans(caseRow.summary || "", entities);
    expect(spans).toHaveLength(1);
    expect(spans[0].start).toBe(
      (caseRow.summary || "").indexOf("[host:10.10.10[.]11]")
    );
    expect(spans[0].end - spans[0].start).toBe("[host:10.10.10[.]11]".length);
    expect(spans[0].hit.kind).toBe("marker");
    if (spans[0].hit.kind === "marker") {
      expect(spans[0].hit.entity.label).toBe("10.10.10[.]11");
    }
    // Trailing prose after the marker must not be swallowed/split.
    expect((caseRow.summary || "").slice(spans[0].end)).toBe(
      " is an internal host."
    );
  });

  it("matches plain hostnames from case-related entities without markers", () => {
    const systems: OrganizationSystem[] = [
      {
        id: 7,
        name: "HOST-A",
        hostname: "HOST-A",
        os: "Windows",
        ip_address: "",
        assigned_analyst: "",
        status: "ready",
        processing_progress: 100,
        system_info_extracted: true,
      },
    ];
    const caseRow = baseCase({
      title: "Activity on HOST-A",
      evidence_citations: [
        {
          type: "document",
          id: "d1",
          organization_id: 6,
          system_name: "HOST-A",
        },
      ],
    });
    const entities = buildCaseSummaryEntities(caseRow, systems);
    const spans = findCaseSummaryEntitySpans(
      "On HOST-A, triage identified implant activity.",
      entities
    );
    expect(spans.some((s) => s.hit.kind === "match")).toBe(true);
  });
});
