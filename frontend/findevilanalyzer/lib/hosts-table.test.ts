import { describe, expect, it } from "vitest";
import {
  buildHostsCsv,
  computeFleetKpis,
  filterHosts,
  resolveHostDisplayName,
  resolveHostEvidenceState,
  resolveHostOsInfo,
  resolveHostRole,
  resolveHostValidIps,
  selectHostRange,
  sortHosts,
  toggleHostSelection,
} from "./hosts-table";
import type { HostSummaryMetrics, OrganizationSystem } from "@/types/OrganizationDetail";

function makeHost(overrides: Partial<OrganizationSystem> = {}): OrganizationSystem {
  return {
    id: 1,
    name: "WS-01",
    os: "Windows",
    ip_address: "10.0.0.10",
    assigned_analyst: "",
    status: "Pending",
    processing_progress: 0,
    ...overrides,
  };
}

function makeSummary(overrides: Partial<HostSummaryMetrics> = {}): HostSummaryMetrics {
  return {
    findings_count: 0,
    high_plus_findings_count: 0,
    highest_severity_id: null,
    malicious_tags: 0,
    suspicious_tags: 0,
    parse: {
      files_total: 0,
      files_completed: 0,
      files_failed: 0,
      files_parsing: 0,
      files_pending: 0,
      records_indexed: 0,
      records_failed: 0,
    },
    latest_acquisition: null,
    ...overrides,
  };
}

describe("hosts-table helpers", () => {
  it("preserves Linux OS instead of collapsing to dash and shortens verbose Windows names", () => {
    const linux = makeHost({ os: "Linux", system_info_extracted: true });
    expect(resolveHostOsInfo(linux)).toMatchObject({ family: "linux", label: "Linux" });

    const winServer = makeHost({
      os: "Windows",
      os_display_name: "Windows Server 2022 Datacenter",
      os_version: "6.3.20348",
      system_metadata: { edr_os_arch: "x64" } as OrganizationSystem["system_metadata"],
      system_info_extracted: true,
    });
    expect(resolveHostOsInfo(winServer)).toEqual({
      family: "windows",
      label: "Windows Server 2022",
      fullLabel: "Windows Server 2022 Datacenter",
      versionDetail: "6.3.20348 · x64",
    });

    const regArchHost = makeHost({
      os: "Windows",
      os_display_name: "Windows Server 2022 Datacenter",
      os_version: "6.3.20348.6016",
      system_metadata: { os_arch: "x64" } as OrganizationSystem["system_metadata"],
      system_info_extracted: true,
    });
    expect(resolveHostOsInfo(regArchHost).versionDetail).toBe("6.3.20348.6016 · x64");
  });

  it("filters invalid IPs and deduplicates", () => {
    const host = makeHost({
      ip_addresses: ["0.0.0.0", "127.0.0.1", "10.0.0.10", "10.0.0.10", "10.0.0.11"],
    });
    expect(resolveHostValidIps(host)).toEqual(["10.0.0.10", "10.0.0.11"]);
  });

  it("resolves display name and role accurately", () => {
    expect(resolveHostDisplayName(makeHost({ name: "raw", hostname: "WS-01", system_info_extracted: true }))).toBe("WS-01");
    expect(resolveHostRole(makeHost({ is_domain_controller: true }))).toBe("dc");
    expect(resolveHostRole(makeHost({ os_display_name: "Windows Server 2022" }))).toBe("server");
    expect(resolveHostRole(makeHost({ system_type: "Workstation" }))).toBe("workstation");
  });

  it("computes evidence states, KPIs, filtering, and smart triage sorting", () => {
    const dc = makeHost({
      id: 1,
      name: "DC-01",
      is_domain_controller: true,
      pipeline_status: "ready",
      agent_status_label: "Online",
      system_info_source: "edr_api",
    });
    const ws = makeHost({
      id: 2,
      name: "WS-01",
      os_display_name: "Windows 11 Pro",
      system_info_extracted: true,
      pipeline_status: "idle",
      domain: "contoso.local",
      hostname_history: [{ hostname: "OLD-WS-01", date: "2026-01-01", source: "registry" }],
    });
    const srv = makeHost({
      id: 3,
      name: "APP-01",
      os_display_name: "Ubuntu 22.04",
      os: "Linux",
      pipeline_status: "error",
    });
    const acquiring = makeHost({ id: 4, name: "FIN-01" });

    const systems = [ws, dc, srv, acquiring];
    const acqSet = new Set([4]);
    const summaryById: Record<string, HostSummaryMetrics> = {
      "1": makeSummary({
        findings_count: 3,
        high_plus_findings_count: 1,
        highest_severity_id: 5,
        malicious_tags: 1,
        parse: {
          files_total: 10,
          files_completed: 10,
          files_failed: 0,
          files_parsing: 0,
          files_pending: 0,
          records_indexed: 500,
          records_failed: 0,
        },
      }),
    };

    expect(resolveHostEvidenceState(acquiring, acqSet).kind).toBe("acquiring");
    expect(resolveHostEvidenceState(srv, acqSet).kind).toBe("error");
    expect(resolveHostEvidenceState(dc, acqSet, summaryById["1"]).label).toBe("Ready");

    const kpis = computeFleetKpis(systems, acqSet, summaryById);
    expect(kpis).toMatchObject({
      total: 4,
      domainControllers: 1,
      workstations: 1,
      evidenceReady: 1,
      totalParsedFiles: 10,
      attentionNeeded: 3, // acquiring + error + DC with high finding
      onlineAgents: 1,
      edrManaged: 1,
      unmanaged: 3,
      hostsWithFindings: 1,
      totalFindings: 3,
    });

    const filtered = filterHosts(
      systems,
      { segment: "all", query: "old-ws-01", osFamily: "all", role: "all", agent: "all" },
      acqSet,
      summaryById
    );
    expect(filtered.map((s) => s.name)).toEqual(["WS-01"]);

    const sorted = sortHosts(systems, "triage", "desc", acqSet, summaryById);
    expect(sorted.map((s) => s.name)).toEqual(["FIN-01", "APP-01", "DC-01", "WS-01"]);
  });

  it("exports formula-safe CSV", () => {
    const hostile = makeHost({
      id: 9,
      name: "=SUM(1,2)",
      domain: "+contoso.local",
      os: "Windows",
      os_display_name: "Windows 11",
    });
    const csv = buildHostsCsv([hostile], new Set(), {});
    expect(csv).toContain("'=SUM(1,2)");
    expect(csv).toContain("'+contoso.local");
  });

  it("handles toggle and forward/backward/additive range selection", () => {
    expect(toggleHostSelection([1, 2], 3)).toEqual([1, 2, 3]);
    expect(toggleHostSelection([1, 2, 3], 2)).toEqual([1, 3]);

    const order = [10, 20, 30, 40, 50];
    expect(selectHostRange(order, 20, 40)).toEqual([20, 30, 40]);
    expect(selectHostRange(order, 40, 20)).toEqual([20, 30, 40]);
    expect(selectHostRange(order, 30, 50, [10], true)).toEqual([10, 30, 40, 50]);
    expect(selectHostRange(order, null, 30)).toEqual([30]);
    expect(selectHostRange(order, 999, 30, [10], true)).toEqual([10, 30]);
    expect(selectHostRange(order, 10, 999, [10])).toEqual([10]);
  });
});
