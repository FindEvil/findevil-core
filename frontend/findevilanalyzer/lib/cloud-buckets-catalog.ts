import type { StorageProviderId, StorageProviderEntry } from "@/lib/storage-catalog";
import { STORAGE_CATALOG } from "@/lib/storage-catalog";

export type CloudBucketProviderId = StorageProviderId;

export type CloudBucketProviderEntry = StorageProviderEntry;

export const CLOUD_BUCKET_CATALOG: CloudBucketProviderEntry[] = STORAGE_CATALOG.filter(
  (entry) => entry.available
);

export function getCloudBucketProviderById(
  id: CloudBucketProviderId
): CloudBucketProviderEntry | undefined {
  return CLOUD_BUCKET_CATALOG.find((entry) => entry.id === id);
}

export interface CloudBucketRow {
  id: number;
  name: string;
  provider: CloudBucketProviderId;
  provider_display?: string;
  config?: Record<string, string>;
  allow_storage: boolean;
  allow_intake: boolean;
  is_active_storage: boolean;
  read_only_note?: string;
}

export const CLOUD_BUCKET_READ_ONLY_NOTE =
  "Acquire import uses list, head, and get only. Storage requires write access for new collections.";

export function cloudBucketsEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/cloud-buckets/`;
}

export function cloudBucketDetailEndpoint(orgId: number | string, bucketId: number | string): string {
  return `/api/organizations/${orgId}/cloud-buckets/${bucketId}/`;
}

export function cloudBucketTestEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/cloud-buckets/test/`;
}

export function cloudBucketSetActiveStorageEndpoint(
  orgId: number | string,
  bucketId: number | string
): string {
  return `/api/organizations/${orgId}/cloud-buckets/${bucketId}/set-active-storage/`;
}