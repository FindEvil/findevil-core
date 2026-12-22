import { describe, expect, it } from "vitest";
import {
  adapterAddresses,
  displayHostIp,
  hostIpList,
  hostNetworkFacts,
  ipScope,
  scopeLabel,
} from "./host-ip";

describe("host IP labels (#582)", () => {
  it("treats only RFC 1918 ranges as private", () => {
    expect(ipScope("172.16.0.8")).toBe("private");
    expect(ipScope("172.31.255.1")).toBe("private");
    expect(ipScope("172.15.0.1")).toBe("public");
    expect(ipScope("172.32.0.1")).toBe("public");
    expect(ipScope("172.114.1.2")).toBe("public");
    expect(ipScope("10.0.0.8")).toBe("private");
    expect(ipScope("192.168.1.4")).toBe("private");
    expect(ipScope("192.0.2.47")).toBe("public");
    expect(ipScope("127.0.0.1")).toBe("loopback");
    expect(ipScope("127.1.2.3")).toBe("loopback");
    expect(ipScope("169.254.10.4")).toBe("link-local");
    expect(scopeLabel(ipScope("172.114.1.2"))).toBe("Public");
    expect(scopeLabel(ipScope("127.0.0.1"))).toBe("Loopback");
    expect(scopeLabel(ipScope("169.254.10.4"))).toBe("Link-local");
  });

  it("classifies IPv6 link-local, loopback, ULA, and IPv4-mapped addresses", () => {
    expect(ipScope("::1")).toBe("loopback");
    expect(ipScope("fe80::1")).toBe("link-local");
    expect(ipScope("fe90::1")).toBe("link-local");
    expect(ipScope("febf::abcd")).toBe("link-local");
    expect(ipScope("fec0::1")).toBe("public");
    expect(ipScope("fd12:3456:789a::1")).toBe("private");
    expect(ipScope("2001:db8::1")).toBe("public");
    expect(ipScope("::ffff:10.0.0.8")).toBe("private");
    expect(ipScope("::ffff:192.0.2.47")).toBe("public");
    expect(ipScope("::ffff:169.254.1.1")).toBe("link-local");
    expect(scopeLabel(ipScope("fe90::1"))).toBe("Link-local");
  });

  it("unwraps a Python list repr and does not call a bracketed value Public", () => {
    expect(displayHostIp("['10.0.0.8']")).toBe("10.0.0.8");
    expect(hostIpList(["['10.0.0.8']", "10.0.0.8", "['192.0.2.47', '10.0.0.9']"])).toEqual([
      "10.0.0.8",
      "192.0.2.47",
      "10.0.0.9",
    ]);
    expect(ipScope("['10.0.0.8']")).toBeNull();
    expect(scopeLabel(ipScope("not-an-ip"))).toBe("—");
  });

  it("includes DHCP addresses and drops a raw list that is not an address", () => {
    expect(
      adapterAddresses({
        ip_addresses: [],
        dhcp_ip_addresses: ["10.0.0.8"],
      })
    ).toEqual(["10.0.0.8"]);
    expect(
      adapterAddresses({
        ip_addresses: ["10.0.0.8"],
        dhcp_ip_addresses: ["10.0.0.8", "['192.0.2.47', '10.0.0.9']"],
      })
    ).toEqual(["10.0.0.8", "192.0.2.47", "10.0.0.9"]);
    expect(adapterAddresses({ ip_addresses: ["not-an-ip"] })).toEqual([]);
  });

  it("lists addresses without inventing a local-IP role", () => {
    const unlabeled = hostNetworkFacts({
      ipAddresses: ["10.0.0.8", "192.168.1.4", "192.0.2.47", "169.254.10.4"],
      metadata: {},
    });
    expect(unlabeled.gatewayVisibleIp).toBeNull();
    expect(unlabeled.lastReportedIp).toBeNull();
    expect(unlabeled.ips).toEqual([
      { ip: "10.0.0.8", scope: "private" },
      { ip: "192.168.1.4", scope: "private" },
      { ip: "192.0.2.47", scope: "public" },
      { ip: "169.254.10.4", scope: "link-local" },
    ]);

    const labeled = hostNetworkFacts({
      ipAddresses: ["10.0.0.8", "192.0.2.47"],
      metadata: {
        edr_external_ip: "192.0.2.47",
        edr_last_ip_to_mgmt: "10.0.0.8",
      },
    });
    expect(labeled.gatewayVisibleIp).toBe("192.0.2.47");
    expect(labeled.lastReportedIp).toBe("10.0.0.8");
    expect(labeled.ips).toEqual([]);
  });
});
