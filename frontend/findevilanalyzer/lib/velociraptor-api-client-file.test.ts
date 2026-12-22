import { describe, expect, it } from "vitest";
import {
  API_CLIENT_YAML_INVALID_YAML,
  API_CLIENT_YAML_MISSING_FIELDS,
  API_CLIENT_YAML_MULTI,
  API_CLIENT_YAML_NOT_MAPPING,
  API_CLIENT_YAML_TOO_LARGE,
  API_CLIENT_YAML_WRONG_TYPE,
  MAX_API_CLIENT_YAML_BYTES,
  hasDisallowedApiClientExtension,
  utf8ByteLength,
  validateApiClientFile,
  validateApiClientYamlText,
} from "./velociraptor-api-client-file";

/** Synthetic placeholder PEM text only — never a real key. */
const SYNTHETIC_YAML = [
  "name: findevil",
  "api_connection_string: vr.contoso.example:8001",
  "ca_certificate: |",
  "  -----BEGIN CERTIFICATE-----",
  "  PLACEHOLDER_CA_CONTOSO",
  "  -----END CERTIFICATE-----",
  "client_cert: |",
  "  -----BEGIN CERTIFICATE-----",
  "  PLACEHOLDER_CLIENT_CERT_CONTOSO",
  "  -----END CERTIFICATE-----",
  "client_private_key: |",
  "  -----BEGIN RSA PRIVATE KEY-----",
  "  PLACEHOLDER_KEY_CONTOSO",
  "  -----END RSA PRIVATE KEY-----",
].join("\n");

function fileFrom(
  name: string,
  contents: string | Uint8Array,
  type = "text/yaml"
): File {
  if (typeof contents === "string") {
    return new File([contents], name, { type });
  }
  const copy = new Uint8Array(contents.byteLength);
  copy.set(contents);
  return new File([copy], name, { type });
}

describe("utf8ByteLength", () => {
  it("counts ASCII as one byte per character", () => {
    expect(utf8ByteLength("abc")).toBe(3);
  });

  it("counts multibyte characters by UTF-8 bytes", () => {
    // U+00E9 → 2 bytes in UTF-8
    expect(utf8ByteLength("é")).toBe(2);
  });
});

describe("hasDisallowedApiClientExtension", () => {
  it("allows .yaml / .yml case-insensitively", () => {
    expect(hasDisallowedApiClientExtension("api_client.yaml")).toBe(false);
    expect(hasDisallowedApiClientExtension("api_client.yml")).toBe(false);
    expect(hasDisallowedApiClientExtension("API_CLIENT.YAML")).toBe(false);
  });

  it("allows files with no extension", () => {
    expect(hasDisallowedApiClientExtension("api_client")).toBe(false);
  });

  it("rejects other extensions", () => {
    expect(hasDisallowedApiClientExtension("notes.txt")).toBe(true);
    expect(hasDisallowedApiClientExtension("shot.png")).toBe(true);
  });
});

describe("validateApiClientYamlText", () => {
  it("accepts a valid synthetic mapping", () => {
    const result = validateApiClientYamlText(SYNTHETIC_YAML);
    expect(result).toEqual({ ok: true, text: SYNTHETIC_YAML });
  });

  it("accepts exactly 65,536 UTF-8 bytes", () => {
    const prefix = "name: x\n";
    const pad = "a".repeat(MAX_API_CLIENT_YAML_BYTES - utf8ByteLength(prefix));
    const text = prefix + pad;
    expect(utf8ByteLength(text)).toBe(MAX_API_CLIENT_YAML_BYTES);
    // Missing required fields — size alone must not reject at the boundary.
    const sized = validateApiClientYamlText(text);
    expect(sized.ok).toBe(false);
    if (!sized.ok) {
      expect(sized.error).not.toBe(API_CLIENT_YAML_TOO_LARGE);
    }

    // Valid shape padded to exactly 64 KiB.
    const base = SYNTHETIC_YAML + "\n# ";
    const filler = "b".repeat(MAX_API_CLIENT_YAML_BYTES - utf8ByteLength(base));
    const exact = base + filler;
    expect(utf8ByteLength(exact)).toBe(MAX_API_CLIENT_YAML_BYTES);
    expect(validateApiClientYamlText(exact)).toEqual({ ok: true, text: exact });
  });

  it("rejects 65,537 bytes with the exact shared message", () => {
    const text = "a".repeat(MAX_API_CLIENT_YAML_BYTES + 1);
    expect(validateApiClientYamlText(text)).toEqual({
      ok: false,
      error: API_CLIENT_YAML_TOO_LARGE,
    });
  });

  it("rejects invalid YAML with the server message", () => {
    expect(validateApiClientYamlText(":\n  - broken")).toEqual({
      ok: false,
      error: API_CLIENT_YAML_INVALID_YAML,
    });
  });

  it("rejects list and scalar YAML with the mapping message", () => {
    expect(validateApiClientYamlText("- a\n- b\n")).toEqual({
      ok: false,
      error: API_CLIENT_YAML_NOT_MAPPING,
    });
    expect(validateApiClientYamlText("just-a-string\n")).toEqual({
      ok: false,
      error: API_CLIENT_YAML_NOT_MAPPING,
    });
  });

  it("rejects missing required keys with the server message", () => {
    expect(validateApiClientYamlText("name: only\n")).toEqual({
      ok: false,
      error: API_CLIENT_YAML_MISSING_FIELDS,
    });
  });
});

describe("validateApiClientFile", () => {
  it("accepts .yaml / .yml / .YAML synthetic files", async () => {
    for (const name of ["api_client.yaml", "api_client.yml", "API.YAML"]) {
      const result = await validateApiClientFile(fileFrom(name, SYNTHETIC_YAML));
      expect(result).toEqual({ ok: true, text: SYNTHETIC_YAML });
    }
  });

  it("rejects .txt / .png by extension", async () => {
    for (const name of ["notes.txt", "shot.png"]) {
      const result = await validateApiClientFile(fileFrom(name, SYNTHETIC_YAML));
      expect(result).toEqual({ ok: false, error: API_CLIENT_YAML_WRONG_TYPE });
    }
  });

  it("rejects oversize before reading contents into the result", async () => {
    const big = "x".repeat(MAX_API_CLIENT_YAML_BYTES + 1);
    const result = await validateApiClientFile(fileFrom("api_client.yaml", big));
    expect(result).toEqual({ ok: false, error: API_CLIENT_YAML_TOO_LARGE });
  });

  it("rejects non-UTF-8 bytes", async () => {
    const result = await validateApiClientFile(
      fileFrom("api_client.yaml", new Uint8Array([0xff, 0xfe, 0xfd]))
    );
    expect(result).toEqual({ ok: false, error: API_CLIENT_YAML_WRONG_TYPE });
  });

  it("allows no-extension files through to content checks", async () => {
    const result = await validateApiClientFile(
      fileFrom("api_client", SYNTHETIC_YAML)
    );
    expect(result).toEqual({ ok: true, text: SYNTHETIC_YAML });
  });
});

describe("multi-file drop message constant", () => {
  it("exposes the exact multi-file drop message", () => {
    expect(API_CLIENT_YAML_MULTI).toBe("Drop a single api_client.yaml file.");
  });
});
