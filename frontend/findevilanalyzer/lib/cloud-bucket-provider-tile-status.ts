import type { IntegrationTileStatus } from "@/components/IntegrationProviderCard";
import type { CloudBucketProviderId } from "@/lib/cloud-buckets-catalog";

/** Status badge for a cloud-bucket provider tile on org Storage settings. */
export function cloudBucketProviderTileStatus(
  providerId: CloudBucketProviderId,
  opts: {
    loading: boolean;
    available: boolean;
    configuredProviderIds: ReadonlySet<CloudBucketProviderId>;
  }
): IntegrationTileStatus {
  if (opts.loading) return "loading";
  if (!opts.available) return "unavailable";
  if (opts.configuredProviderIds.has(providerId)) return "configured";
  return "not_connected";
}