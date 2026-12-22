import { describe, expect, it } from "vitest";
import type { SearchResult } from "@/components/SearchResults";
import {
  filterIncidentEventsByHosts,
  hostNameAliases,
  matchSystemForIncidentHost,
  taggedHostNames,
} from "@/lib/incident-timeline-hosts";

function hit(id: string, host: string): SearchResult {
  return {
    _id: id,
    _index: "evtx",
    _source: {
      "@timestamp": "2026-08-27T11:23:09Z",
      case_name: "contoso",
      system_name: host,
      tags: ["m"],
    },
  };
}

describe("taggedHostNames", () => {
  it("returns unique Host names that appear on tagged timeline records, sorted", () => {
    const events = [
      hit("1", "WS-01"),
      hit("2", "DC-01"),
      hit("3", "WS-01"),
      hit("4", ""),
    ];
    expect(taggedHostNames(events)).toEqual(["DC-01", "WS-01"]);
  });
});

describe("matchSystemForIncidentHost", () => {
  it("matches a collection-prefixed picker name to the catalog hostname", () => {
    const hit = matchSystemForIncidentHost("20260101120000-WS-01", [
      { id: 11, name: "WS-01", hostname: "WS-01" },
    ]);
    expect(hit?.id).toBe(11);
  });

  it("matches Elasticsearch system_name stored as folder_path", () => {
    const hit = matchSystemForIncidentHost("20260101120000-WS-01", [
      {
        id: 11,
        name: "workstation",
        hostname: "ws-01.contoso.com",
        folder_path: "20260101120000-WS-01",
      },
    ]);
    expect(hit?.id).toBe(11);
  });

  it("does not attach when two catalog Hosts share the same alias", () => {
    const hit = matchSystemForIncidentHost("20260101120000-WS-01", [
      { id: 11, name: "WS-01" },
      { id: 12, name: "ws-01.contoso.com" },
    ]);
    expect(hit).toBeUndefined();
  });
});

describe("hostNameAliases", () => {
  it("strips a 14-digit collection prefix and a DNS suffix", () => {
    expect(hostNameAliases("20260101120000-WS-01.contoso.com")).toEqual([
      "20260101120000-WS-01.contoso.com",
      "WS-01.contoso.com",
      "WS-01",
    ]);
  });
});

describe("filterIncidentEventsByHosts", () => {
  it("returns every record when nothing is selected (All Hosts)", () => {
    const events = [hit("1", "WS-01"), hit("2", "DC-01")];
    expect(filterIncidentEventsByHosts(events, [])).toEqual(events);
  });

  it("keeps only records whose Host is in the selected set", () => {
    const events = [hit("1", "WS-01"), hit("2", "DC-01"), hit("3", "WS-02")];
    expect(filterIncidentEventsByHosts(events, ["WS-01", "WS-02"]).map((e) => e._id)).toEqual(
      ["1", "3"]
    );
  });
});
