import { apiFetch } from "./api-client";
import { getAccessToken } from "./auth";
import type { Organization } from "@/types/Organization";
import type { AssistantStatus } from "@/forensics-ai/lib/investigation-assistant-api";

export const DEFAULT_SHARED_CACHE_TTL_MS = 5_000;

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
  scope: string;
}

interface InFlightEntry<T> {
  promise: Promise<T>;
  scope: string;
}

const organizationsCache = {
  entry: null as CacheEntry<Organization[]> | null,
  inFlight: null as InFlightEntry<Organization[]> | null,
};

const orgDetailEntries = new Map<
  string,
  CacheEntry<{ status: number; ok: boolean; data: unknown }>
>();
const orgDetailInFlight = new Map<
  string,
  InFlightEntry<{ status: number; ok: boolean; data: unknown }>
>();

const currentUserCache = {
  entry: null as CacheEntry<unknown> | null,
  inFlight: null as InFlightEntry<unknown> | null,
};

const assistantStatusEntries = new Map<string, CacheEntry<AssistantStatus>>();
const assistantStatusInFlight = new Map<string, InFlightEntry<AssistantStatus>>();
const assistantStatusListeners = new Map<
  string,
  Set<(status: AssistantStatus) => void>
>();

function currentScope(): string {
  return getAccessToken() ?? "";
}

function isFresh<T>(entry: CacheEntry<T> | null | undefined, scope: string): entry is CacheEntry<T> {
  return Boolean(entry && entry.scope === scope && Date.now() < entry.expiresAt);
}

export function invalidateOrganizationsCache(): void {
  organizationsCache.entry = null;
  organizationsCache.inFlight = null;
}

export function invalidateOrganizationDetailCache(orgId?: string | number): void {
  if (orgId === undefined || orgId === null) {
    orgDetailEntries.clear();
    orgDetailInFlight.clear();
    return;
  }
  const key = String(orgId);
  orgDetailEntries.delete(key);
  orgDetailInFlight.delete(key);
}

export function invalidateCurrentUserCache(): void {
  currentUserCache.entry = null;
  currentUserCache.inFlight = null;
}

export function invalidateInvestigationAssistantStatusCache(
  orgId?: string | number
): void {
  if (orgId === undefined || orgId === null) {
    assistantStatusEntries.clear();
    assistantStatusInFlight.clear();
    return;
  }
  const key = String(orgId);
  assistantStatusEntries.delete(key);
  assistantStatusInFlight.delete(key);
}

export function clearAllSharedApiCaches(): void {
  invalidateOrganizationsCache();
  invalidateOrganizationDetailCache();
  invalidateCurrentUserCache();
  invalidateInvestigationAssistantStatusCache();
}

if (typeof window !== "undefined") {
  window.addEventListener("findevil-auth-cleared", clearAllSharedApiCaches);
}

export async function fetchOrganizationsShared(options?: {
  force?: boolean;
  ttlMs?: number;
}): Promise<Organization[]> {
  const scope = currentScope();
  const force = Boolean(options?.force);
  const ttlMs = options?.ttlMs ?? DEFAULT_SHARED_CACHE_TTL_MS;

  if (!force && isFresh(organizationsCache.entry, scope)) {
    return organizationsCache.entry.value;
  }
  if (
    !force &&
    organizationsCache.inFlight &&
    organizationsCache.inFlight.scope === scope
  ) {
    return organizationsCache.inFlight.promise;
  }

  const promise = (async () => {
    const response = await apiFetch("/api/organizations/");
    if (!response.ok) {
      throw new Error("Failed to fetch organizations");
    }
    const data = (await response.json()) as Organization[];
    if (currentScope() === scope) {
      organizationsCache.entry = {
        value: data,
        expiresAt: Date.now() + ttlMs,
        scope,
      };
    }
    return data;
  })().finally(() => {
    if (organizationsCache.inFlight?.promise === promise) {
      organizationsCache.inFlight = null;
    }
  });

  organizationsCache.inFlight = { promise, scope };
  return promise;
}

export async function fetchOrganizationDetailShared(
  orgId: string | number,
  options?: { force?: boolean; ttlMs?: number }
): Promise<{ status: number; ok: boolean; data: unknown }> {
  const key = String(orgId);
  const scope = currentScope();
  const force = Boolean(options?.force);
  const ttlMs = options?.ttlMs ?? DEFAULT_SHARED_CACHE_TTL_MS;

  const existing = orgDetailEntries.get(key);
  if (!force && isFresh(existing, scope)) {
    return existing.value;
  }
  const inFlight = orgDetailInFlight.get(key);
  if (!force && inFlight && inFlight.scope === scope) {
    return inFlight.promise;
  }

  const promise = (async () => {
    const response = await apiFetch(`/api/organizations/${key}/`);
    const data = response.ok ? await response.json().catch(() => null) : null;
    const result = { status: response.status, ok: response.ok, data };
    if (response.ok && currentScope() === scope) {
      orgDetailEntries.set(key, {
        value: result,
        expiresAt: Date.now() + ttlMs,
        scope,
      });
    }
    return result;
  })().finally(() => {
    if (orgDetailInFlight.get(key)?.promise === promise) {
      orgDetailInFlight.delete(key);
    }
  });

  orgDetailInFlight.set(key, { promise, scope });
  return promise;
}

export async function fetchCurrentUserShared<T = Record<string, unknown>>(options?: {
  force?: boolean;
  ttlMs?: number;
}): Promise<T | null> {
  const scope = currentScope();
  const force = Boolean(options?.force);
  const ttlMs = options?.ttlMs ?? DEFAULT_SHARED_CACHE_TTL_MS;

  if (!force && isFresh(currentUserCache.entry, scope)) {
    return currentUserCache.entry.value as T;
  }
  if (
    !force &&
    currentUserCache.inFlight &&
    currentUserCache.inFlight.scope === scope
  ) {
    return (await currentUserCache.inFlight.promise) as T | null;
  }

  const promise = (async () => {
    const res = await apiFetch("/api/me");
    if (!res.ok) return null;
    const data = (await res.json()) as T;
    if (currentScope() === scope) {
      currentUserCache.entry = {
        value: data,
        expiresAt: Date.now() + ttlMs,
        scope,
      };
    }
    return data;
  })().finally(() => {
    if (currentUserCache.inFlight?.promise === promise) {
      currentUserCache.inFlight = null;
    }
  });

  currentUserCache.inFlight = { promise, scope };
  return (await promise) as T | null;
}

export function subscribeInvestigationAssistantStatus(
  orgId: string | number,
  listener: (status: AssistantStatus) => void
): () => void {
  const key = String(orgId);
  let listeners = assistantStatusListeners.get(key);
  if (!listeners) {
    listeners = new Set();
    assistantStatusListeners.set(key, listeners);
  }
  listeners.add(listener);
  return () => {
    const current = assistantStatusListeners.get(key);
    if (!current) return;
    current.delete(listener);
    if (current.size === 0) {
      assistantStatusListeners.delete(key);
    }
  };
}

function notifyAssistantStatusListeners(key: string, status: AssistantStatus): void {
  const listeners = assistantStatusListeners.get(key);
  if (!listeners) return;
  listeners.forEach((listener) => {
    try {
      listener(status);
    } catch {
      // Keep notifying remaining listeners.
    }
  });
}

export async function fetchInvestigationAssistantStatusShared(
  orgId: string | number,
  fetcher: (orgId: string | number) => Promise<AssistantStatus>,
  options?: { force?: boolean; ttlMs?: number }
): Promise<AssistantStatus> {
  const key = String(orgId);
  const scope = currentScope();
  const force = Boolean(options?.force);
  const ttlMs = options?.ttlMs ?? DEFAULT_SHARED_CACHE_TTL_MS;

  const existing = assistantStatusEntries.get(key);
  if (!force && isFresh(existing, scope)) {
    return existing.value;
  }
  const inFlight = assistantStatusInFlight.get(key);
  if (!force && inFlight && inFlight.scope === scope) {
    return inFlight.promise;
  }

  const promise = (async () => {
    const status = await fetcher(orgId);
    if (currentScope() === scope) {
      assistantStatusEntries.set(key, {
        value: status,
        expiresAt: Date.now() + ttlMs,
        scope,
      });
      notifyAssistantStatusListeners(key, status);
    }
    return status;
  })().finally(() => {
    if (assistantStatusInFlight.get(key)?.promise === promise) {
      assistantStatusInFlight.delete(key);
    }
  });

  assistantStatusInFlight.set(key, { promise, scope });
  return promise;
}
