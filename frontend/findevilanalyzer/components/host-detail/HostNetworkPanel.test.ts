import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { HostNetworkPanel } from "./HostNetworkPanel";

function render(props: Parameters<typeof HostNetworkPanel>[0]): string {
  return renderToStaticMarkup(createElement(HostNetworkPanel, props));
}

describe("HostNetworkPanel", () => {
  it("shows the empty state when the host has no addresses or adapters", () => {
    expect(render({})).toContain("No network details on this host yet.");
  });

  it("shows the adapter empty state when only host addresses are stored", () => {
    const html = render({ ipAddresses: ["10.0.0.8", "192.168.1.4"] });
    expect(html).toContain("No adapter details on this host yet.");
    expect(html).toContain("10.0.0.8");
    expect(html).toContain("192.168.1.4");
    expect(html).toContain("Private");
    expect(html).not.toContain("Local IP");
  });

  it("renders adapter name, address, subnet, and MAC", () => {
    const html = render({
      ipAddresses: ["192.0.2.47"],
      interfaces: [
        {
          description: "Ethernet",
          ip_addresses: ["10.0.0.8"],
          subnet_masks: ["255.255.255.0"],
          mac_address: "00:11:22:33:44:55",
        },
      ],
    });
    expect(html).toContain("Network adapters");
    expect(html).toContain("Ethernet");
    expect(html).toContain("10.0.0.8");
    expect(html).toContain("255.255.255.0");
    expect(html).toContain("00:11:22:33:44:55");
    expect(html).toContain("Public");
  });

  it("shows a DHCP-only adapter address and unwraps a stored list repr", () => {
    const html = render({
      interfaces: [
        {
          description: "Wi-Fi",
          ip_addresses: [],
          dhcp_ip_addresses: ["['10.0.0.8', '192.0.2.47']"],
          mac_address: "00:11:22:33:44:66",
        },
      ],
    });
    expect(html).toContain("Wi-Fi");
    expect(html).toContain("10.0.0.8");
    expect(html).toContain("192.0.2.47");
    expect(html).toContain("00:11:22:33:44:66");
    expect(html).not.toContain("['10.0.0.8'");
    expect(html).not.toContain("No adapter details on this host yet.");
  });
});
