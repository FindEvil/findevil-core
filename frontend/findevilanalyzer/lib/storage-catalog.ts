import type { ComponentType } from "react";
import {
  AwsS3Logo,
  AzureBlobLogo,
  GcpStorageLogo,
  OracleCloudLogo,
} from "@/components/CloudProviderLogos";
import { AWS_S3_REGIONS } from "@/lib/aws-s3-regions";
import { ORACLE_OSS_REGIONS } from "@/lib/oracle-oss-regions";

export type StorageProviderId = "aws_s3" | "azure_blob" | "gcp_gcs" | "oracle_oss";

export interface StorageFieldOption {
  value: string;
  label: string;
}

export interface StorageField {
  key: string;
  label: string;
  type: "text" | "password" | "textarea" | "select";
  placeholder?: string;
  required?: boolean;
  configKey?: boolean;
  options?: StorageFieldOption[];
}

export interface StorageProviderEntry {
  id: StorageProviderId;
  name: string;
  description: string;
  icon: ComponentType<{ className?: string }>;
  available: boolean;
  configFields: StorageField[];
  credentialFields: StorageField[];
}

export const STORAGE_CATALOG: StorageProviderEntry[] = [
  {
    id: "aws_s3",
    name: "AWS S3",
    description: "Store forensic collections in an Amazon S3 bucket",
    icon: AwsS3Logo,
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
    ],
    credentialFields: [
      { key: "access_key_id", label: "Access key ID", type: "text", required: true },
      { key: "secret_access_key", label: "Secret access key", type: "password", required: true },
    ],
  },
  {
    id: "oracle_oss",
    name: "Oracle Object Storage",
    description: "Store forensic collections in Oracle Cloud Infrastructure",
    icon: OracleCloudLogo,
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
    ],
    credentialFields: [
      { key: "access_key", label: "Access key", type: "text", required: true },
      { key: "secret_key", label: "Secret key", type: "password", required: true },
    ],
  },
  {
    id: "azure_blob",
    name: "Azure Blob Storage",
    description: "Store forensic collections in Azure Blob containers (storage account key)",
    icon: AzureBlobLogo,
    available: true,
    configFields: [
      { key: "account_name", label: "Storage account", type: "text", required: true, configKey: true },
      { key: "container", label: "Container", type: "text", required: true, configKey: true },
    ],
    credentialFields: [
      { key: "account_key", label: "Account access key", type: "password", required: true },
    ],
  },
  {
    id: "gcp_gcs",
    name: "Google Cloud Storage",
    description: "Store forensic collections via GCS S3 interoperability (HMAC key)",
    icon: GcpStorageLogo,
    available: true,
    configFields: [
      {
        key: "region",
        label: "Region",
        type: "text",
        required: false,
        configKey: true,
        placeholder: "auto",
      },
      { key: "bucket", label: "Bucket name", type: "text", required: true, configKey: true },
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

export function getStorageProviderById(id: StorageProviderId): StorageProviderEntry | undefined {
  return STORAGE_CATALOG.find((entry) => entry.id === id);
}

export function storageTestEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/storage/test/`;
}

export function storageSaveEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/storage/`;
}

export function storageStatusEndpoint(orgId: number | string): string {
  return `/api/organizations/${orgId}/storage/`;
}
