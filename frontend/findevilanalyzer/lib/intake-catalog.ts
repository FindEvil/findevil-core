import type { ComponentType } from "react";
import { Cloud, HardDrive, Server } from "lucide-react";
import { AzureBlobLogo } from "@/components/CloudProviderLogos";
import { AWS_S3_REGIONS } from "@/lib/aws-s3-regions";
import { ORACLE_OSS_REGIONS } from "@/lib/oracle-oss-regions";
import type { StorageField } from "@/lib/storage-catalog";

export type IntakeProviderId = "aws_s3" | "azure_blob" | "oracle_oss" | "gcp_gcs";

export interface IntakeProviderEntry {
  id: IntakeProviderId;
  name: string;
  description: string;
  icon: ComponentType<{ className?: string }>;
  available: boolean;
  configFields: StorageField[];
  credentialFields: StorageField[];
}

export const INTAKE_READ_ONLY_NOTE =
  "Find Evil needs read access only (list, head, and get). Do not grant write.";

export const INTAKE_CATALOG: IntakeProviderEntry[] = [
  {
    id: "aws_s3",
    name: "AWS S3",
    description: "Pull client collections from an Amazon S3 intake bucket",
    icon: Cloud,
    available: true,
    configFields: [
      {
        key: "region",
        label: "Region",
        type: "select",
        required: true,
        configKey: true,
        options: AWS_S3_REGIONS,
      },
      { key: "bucket", label: "Bucket name", type: "text", required: true, configKey: true },
      {
        key: "prefix",
        label: "Object prefix (optional)",
        type: "text",
        required: false,
        configKey: true,
        placeholder: "intake/",
      },
    ],
    credentialFields: [
      { key: "access_key_id", label: "Access key ID", type: "text", required: true },
      { key: "secret_access_key", label: "Secret access key", type: "password", required: true },
    ],
  },
  {
    id: "azure_blob",
    name: "Azure Blob Storage",
    description: "Pull client collections from Azure Blob (read-only list, head, get)",
    icon: AzureBlobLogo,
    available: true,
    configFields: [
      {
        key: "account_name",
        label: "Storage account",
        type: "text",
        required: true,
        configKey: true,
      },
      { key: "container", label: "Container", type: "text", required: true, configKey: true },
      {
        key: "prefix",
        label: "Object prefix (optional)",
        type: "text",
        required: false,
        configKey: true,
        placeholder: "intake/",
      },
    ],
    credentialFields: [
      { key: "account_key", label: "Account access key", type: "password", required: true },
    ],
  },
  {
    id: "oracle_oss",
    name: "OCI Object Storage",
    description: "Pull client collections from Oracle Object Storage",
    icon: Server,
    available: true,
    configFields: [
      { key: "namespace", label: "Namespace", type: "text", required: true, configKey: true },
      {
        key: "region",
        label: "Region",
        type: "select",
        required: true,
        configKey: true,
        options: ORACLE_OSS_REGIONS,
      },
      { key: "bucket", label: "Bucket", type: "text", required: true, configKey: true },
      {
        key: "prefix",
        label: "Object prefix (optional)",
        type: "text",
        required: false,
        configKey: true,
        placeholder: "intake/",
      },
    ],
    credentialFields: [
      { key: "access_key", label: "Access key", type: "text", required: true },
      { key: "secret_key", label: "Secret key", type: "password", required: true },
    ],
  },
  {
    id: "gcp_gcs",
    name: "Google Cloud Storage",
    description: "Pull via GCS S3 interoperability (HMAC key)",
    icon: HardDrive,
    available: true,
    configFields: [
      {
        key: "region",
        label: "Region",
        type: "text",
        required: true,
        configKey: true,
        placeholder: "auto",
      },
      { key: "bucket", label: "Bucket name", type: "text", required: true, configKey: true },
      {
        key: "prefix",
        label: "Object prefix (optional)",
        type: "text",
        required: false,
        configKey: true,
        placeholder: "intake/",
      },
    ],
    credentialFields: [
      { key: "access_key_id", label: "HMAC access key ID", type: "text", required: true },
      {
        key: "secret_access_key",
        label: "HMAC secret",
        type: "password",
        required: true,
      },
    ],
  },
];

export type IntakeObjectKind = "archive" | "disk_image" | "manifest" | "other";

export interface IntakeBucketRow {
  id: number;
  name: string;
  provider: IntakeProviderId;
  provider_display?: string;
  config?: Record<string, string>;
  read_only_note?: string;
}

export interface IntakeBrowseFolder {
  prefix: string;
  name: string;
}

export interface IntakeBrowseObject {
  key: string;
  name: string;
  size_bytes: number;
  last_modified: string | null;
  etag: string;
  kind: IntakeObjectKind;
  importable: boolean;
  exceeds_cap: boolean;
  already_imported: boolean;
  imported_system_ids: number[];
}

export interface IntakeBrowseResponse {
  bucket_id: number;
  prefix: string;
  folders: IntakeBrowseFolder[];
  objects: IntakeBrowseObject[];
  is_truncated: boolean;
  next_continuation_token: string | null;
  archive_max_bytes: number;
}

export function formatIntakeBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const precision = idx === 0 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(precision)} ${units[idx]}`;
}

export function intakeObjectKindLabel(kind: IntakeObjectKind | string): string {
  switch (kind) {
    case "archive":
      return "Triage archive";
    case "disk_image":
      return "Disk image";
    case "manifest":
      return "Manifest";
    default:
      return "Other";
  }
}

export function getIntakeProviderById(id: IntakeProviderId): IntakeProviderEntry | undefined {
  return INTAKE_CATALOG.find((entry) => entry.id === id);
}

export function intakeBucketsEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/intake-buckets/`;
}

export function intakeBucketDetailEndpoint(orgId: number | string, bucketId: number | string): string {
  return `/api/organizations/${orgId}/intake-buckets/${bucketId}/`;
}

export function intakeBucketObjectsEndpoint(
  orgId: number | string,
  bucketId: number | string
): string {
  return `/api/organizations/${orgId}/intake-buckets/${bucketId}/objects/`;
}

export function intakeTestEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/intake-buckets/test/`;
}

export function intakePullsEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/intake-pulls/`;
}

export function intakePullDetailEndpoint(orgId: number | string, pullId: number | string): string {
  return `/api/organizations/${orgId}/intake-pulls/${pullId}/`;
}
