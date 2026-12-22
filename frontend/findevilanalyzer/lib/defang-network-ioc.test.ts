import { describe, expect, it } from "vitest";
import {
  defangIndicatorValue,
  defangIpv4,
  defangNetworkIoc,
  defangUrl,
} from "@/lib/defang-network-ioc";

describe("defang-network-ioc", () => {
  it("defangs IPv4 with one trailing [.] ", () => {
    expect(defangIpv4("203.0.113.50")).toBe("203.0.113[.]50");
    expect(defangIpv4("203.0.113[.]50")).toBe("203.0.113[.]50");
  });

  it("defangs URLs (scheme + host dot)", () => {
    expect(defangUrl("https://203.0.113.50/wpaas/load.php")).toBe(
      "hxxps://203.0.113[.]50/wpaas/load.php"
    );
    expect(defangUrl("http://evil.example.com/a")).toBe(
      "hxxp://evil.example[.]com/a"
    );
  });

  it("defangs bare hostnames and leaves usernames alone", () => {
    expect(defangNetworkIoc("evil.example.com")).toBe("evil.example[.]com");
    expect(defangNetworkIoc("contoso\\alice")).toBe("contoso\\alice");
  });

  it("defangs by indicator type", () => {
    expect(defangIndicatorValue("ip", "10.0.0.5")).toBe("10.0.0[.]5");
    expect(defangIndicatorValue("domain", "mail.fabrikam.com")).toBe(
      "mail.fabrikam[.]com"
    );
    expect(defangIndicatorValue("url", "https://bad.example.com/x")).toBe(
      "hxxps://bad.example[.]com/x"
    );
    expect(defangIndicatorValue("username", "contoso\\alice")).toBe(
      "contoso\\alice"
    );
  });
});
