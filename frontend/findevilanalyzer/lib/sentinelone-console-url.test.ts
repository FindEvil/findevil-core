import { describe, expect, it } from "vitest";
import {
  SENTINELONE_SERVICE_USERS_INSTRUCTION,
  SENTINELONE_SERVICE_USERS_PATH,
  isRecognizedSentinelOneHost,
  normalizeSentinelOneConsoleUrl,
  regionPrefixFromHost,
  selectionFromBaseUrl,
  sentinelOneServiceUsersHelp,
  sentinelOneServiceUsersUrl,
  validateCustomSentinelOneConsoleUrl,
  validateSentinelOneConsoleUrl,
} from "./sentinelone-console-url";

describe("normalizeSentinelOneConsoleUrl / validateSentinelOneConsoleUrl", () => {
  it("strips path/query, lowercases host, and keeps the origin", () => {
    expect(
      validateSentinelOneConsoleUrl(
        "https://USEA1-Contoso.sentinelone.net/some/path?x=1"
      )
    ).toBe("https://usea1-contoso.sentinelone.net");
  });

  it("accepts bare hostnames and .sentinelone.com", () => {
    expect(validateSentinelOneConsoleUrl("usea1-contoso.sentinelone.net")).toBe(
      "https://usea1-contoso.sentinelone.net"
    );
    expect(
      validateSentinelOneConsoleUrl("https://usea1-contoso.sentinelone.com/")
    ).toBe("https://usea1-contoso.sentinelone.com");
  });

  it("rejects http, foreign domains, credentials, and non-default ports", () => {
    expect(() =>
      validateSentinelOneConsoleUrl("http://usea1-contoso.sentinelone.net")
    ).toThrow(/https/i);
    expect(() => validateSentinelOneConsoleUrl("https://evil.example.com")).toThrow(
      /sentinelone/i
    );
    expect(() =>
      validateSentinelOneConsoleUrl(
        "https://user:pass@usea1-contoso.sentinelone.net"
      )
    ).toThrow(/credential/i);
    expect(() =>
      validateSentinelOneConsoleUrl("https://usea1-contoso.sentinelone.net:8443")
    ).toThrow(/port/i);
  });

  it("rejects protocol-relative URLs the same way as the backend", () => {
    expect(() =>
      validateSentinelOneConsoleUrl("//usea1-contoso.sentinelone.net")
    ).toThrow(/https/i);
    expect(() =>
      normalizeSentinelOneConsoleUrl("//usea1-contoso.sentinelone.net")
    ).toThrow(/https/i);
  });

  it("exposes the region prefix for read-only display", () => {
    expect(regionPrefixFromHost("usea1-contoso.sentinelone.net")).toBe("usea1");
    expect(
      regionPrefixFromHost("https://euce1-fabrikam.sentinelone.net/settings")
    ).toBe("euce1");
    expect(regionPrefixFromHost("contoso.sentinelone.net")).toBeNull();
  });

  it("does not treat protocol-relative input as a hostname for region prefix", () => {
    expect(regionPrefixFromHost("//usea1-contoso.sentinelone.net")).toBeNull();
    expect(isRecognizedSentinelOneHost("//usea1-contoso.sentinelone.net")).toBe(
      false
    );
  });
});

describe("Custom (advanced) host validation", () => {
  it("requires admin and https without credentials", () => {
    expect(() =>
      validateCustomSentinelOneConsoleUrl("https://s1.proxy.contoso.example", {
        isAdmin: false,
      })
    ).toThrow(/admin/i);
    expect(
      validateCustomSentinelOneConsoleUrl("https://s1.proxy.contoso.example/", {
        isAdmin: true,
      })
    ).toBe("https://s1.proxy.contoso.example");
    expect(() =>
      validateCustomSentinelOneConsoleUrl("http://s1.proxy.contoso.example", {
        isAdmin: true,
      })
    ).toThrow(/https/i);
    expect(() =>
      validateCustomSentinelOneConsoleUrl(
        "https://user:token@s1.proxy.contoso.example",
        { isAdmin: true }
      )
    ).toThrow(/credential/i);
  });

  it("rejects a non-default port on the Custom path", () => {
    expect(() =>
      validateCustomSentinelOneConsoleUrl("https://s1.proxy.contoso.example:8443", {
        isAdmin: true,
      })
    ).toThrow(/port/i);
  });
});

describe("selectionFromBaseUrl", () => {
  it("maps a recognized host to console_url and anything else to custom", () => {
    expect(selectionFromBaseUrl("https://usea1-contoso.sentinelone.net")).toBe(
      "console_url"
    );
    expect(selectionFromBaseUrl("https://s1.proxy.contoso.example")).toBe("custom");
    expect(selectionFromBaseUrl("")).toBe("custom");
  });
});

describe("sentinelOneServiceUsersUrl", () => {
  const origin = "https://usea1-contoso.sentinelone.net";
  const siteId = "1234567890123456789";

  it("builds the scoped Service Users URL with an encoded site id", () => {
    const href = sentinelOneServiceUsersUrl(origin, siteId);
    expect(href).toBe(
      `${origin}${SENTINELONE_SERVICE_USERS_PATH}?_scopeId=${siteId}&_scopeLevel=site&_categoryId=settingsUserManagement`
    );
    expect(href?.startsWith(`${origin}${SENTINELONE_SERVICE_USERS_PATH}?`)).toBe(
      true
    );
    expect(SENTINELONE_SERVICE_USERS_PATH).toBe("/settings/users/service-users");
  });

  it("URL-encodes the site id", () => {
    // Numeric ids do not need encoding, but the builder must use URLSearchParams.
    const href = sentinelOneServiceUsersUrl(origin, "42");
    expect(href).toContain("_scopeId=42");
  });

  it("returns null for Custom, invalid host, or missing / non-numeric site id", () => {
    expect(sentinelOneServiceUsersUrl(origin, siteId, "custom")).toBeNull();
    expect(sentinelOneServiceUsersUrl("https://evil.example.com", siteId)).toBeNull();
    expect(sentinelOneServiceUsersUrl(origin, undefined)).toBeNull();
    expect(sentinelOneServiceUsersUrl(origin, "")).toBeNull();
    expect(sentinelOneServiceUsersUrl(origin, "abc")).toBeNull();
    expect(sentinelOneServiceUsersUrl(origin, "12.5")).toBeNull();
  });
});

describe("sentinelOneServiceUsersHelp", () => {
  it("shows the plain instruction before a site is chosen instead of a link", () => {
    const help = sentinelOneServiceUsersHelp(
      "https://usea1-contoso.sentinelone.net",
      undefined
    );
    expect(help).toEqual({
      kind: "instruction",
      text: SENTINELONE_SERVICE_USERS_INSTRUCTION,
    });
    expect(help.kind).toBe("instruction");
  });

  it("returns link props including noopener noreferrer once origin and site id are known", () => {
    const help = sentinelOneServiceUsersHelp(
      "https://usea1-contoso.sentinelone.net",
      "1234567890123456789"
    );
    expect(help.kind).toBe("link");
    if (help.kind === "link") {
      expect(help.href).toContain("/settings/users/service-users?");
      expect(help.href).toContain("_scopeId=1234567890123456789");
      expect(help.target).toBe("_blank");
      expect(help.rel).toBe("noopener noreferrer");
    }
  });
});

describe("normalizeSentinelOneConsoleUrl edge", () => {
  it("rejects empty input", () => {
    expect(() => normalizeSentinelOneConsoleUrl("")).toThrow(/required/i);
  });
});
