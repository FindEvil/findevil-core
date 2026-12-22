/**
 * Shared browser validation for Velociraptor api_client.yaml (click, drop, paste).
 * Never log or return file contents — only plain problem names.
 */

import yaml from "js-yaml";

/** Matches backend MAX_YAML_BYTES / serializer byte gate. */
export const MAX_API_CLIENT_YAML_BYTES = 64 * 1024;

/** Exact shared message (browser + server). */
export const API_CLIENT_YAML_TOO_LARGE =
  "File is too large: the API client file must be under 64 KiB";

export const API_CLIENT_YAML_WRONG_TYPE =
  "Choose a UTF-8 text api_client.yaml file.";

export const API_CLIENT_YAML_MULTI = "Drop a single api_client.yaml file.";

export const API_CLIENT_YAML_INVALID_YAML =
  "The API client file is not valid YAML.";

export const API_CLIENT_YAML_NOT_MAPPING =
  "The API client file must be a YAML mapping.";

export const API_CLIENT_YAML_MISSING_FIELDS =
  "The API client file is missing required fields.";

export const API_CLIENT_YAML_REQUIRED_KEYS = [
  "ca_certificate",
  "client_cert",
  "client_private_key",
  "api_connection_string",
  "name",
] as const;

export type ApiClientFileValidationResult =
  | { ok: true; text: string }
  | { ok: false; error: string };

/** UTF-8 byte length of a string (paste path). */
export function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * Reject only when the basename has an extension that is not .yaml/.yml.
 * No extension is allowed through to content checks.
 */
export function hasDisallowedApiClientExtension(fileName: string): boolean {
  const base = fileName.split(/[/\\]/).pop() ?? fileName;
  const dot = base.lastIndexOf(".");
  if (dot <= 0) {
    return false;
  }
  const ext = base.slice(dot + 1).toLowerCase();
  return ext !== "yaml" && ext !== "yml";
}

/**
 * Light YAML check: safe load, mapping, non-empty required keys.
 * Never surfaces parser exception text (can quote file lines).
 */
export function validateApiClientYamlText(
  text: string
): ApiClientFileValidationResult {
  if (utf8ByteLength(text) > MAX_API_CLIENT_YAML_BYTES) {
    return { ok: false, error: API_CLIENT_YAML_TOO_LARGE };
  }

  let loaded: unknown;
  try {
    loaded = yaml.load(text);
  } catch {
    return { ok: false, error: API_CLIENT_YAML_INVALID_YAML };
  }

  if (loaded === null || loaded === undefined) {
    return { ok: false, error: API_CLIENT_YAML_NOT_MAPPING };
  }
  if (typeof loaded !== "object" || Array.isArray(loaded)) {
    return { ok: false, error: API_CLIENT_YAML_NOT_MAPPING };
  }

  const mapping = loaded as Record<string, unknown>;
  const missing = API_CLIENT_YAML_REQUIRED_KEYS.some(
    (key) => !String(mapping[key] ?? "").trim()
  );
  if (missing) {
    return { ok: false, error: API_CLIENT_YAML_MISSING_FIELDS };
  }

  return { ok: true, text };
}

/**
 * Shared click/drop handler path: size before read, type, UTF-8, then YAML.
 */
export async function validateApiClientFile(
  file: File
): Promise<ApiClientFileValidationResult> {
  if (file.size > MAX_API_CLIENT_YAML_BYTES) {
    return { ok: false, error: API_CLIENT_YAML_TOO_LARGE };
  }
  if (hasDisallowedApiClientExtension(file.name)) {
    return { ok: false, error: API_CLIENT_YAML_WRONG_TYPE };
  }

  let text: string;
  try {
    const buf = await file.arrayBuffer();
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    return { ok: false, error: API_CLIENT_YAML_WRONG_TYPE };
  }

  return validateApiClientYamlText(text);
}
