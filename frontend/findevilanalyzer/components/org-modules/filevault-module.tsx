"use client";

import { useSearchParams } from "next/navigation";
import { FileVaultTable } from "@/components/FileVault";
import { useOrganizationDetailContext } from "@/contexts/OrganizationDetailContext";

export function FileVaultModule() {
  const { orgId } = useOrganizationDetailContext();
  const searchParams = useSearchParams();
  const systemIdParam = searchParams?.get("system_id");
  const systemIdFilter =
    systemIdParam && !Number.isNaN(Number(systemIdParam))
      ? Number(systemIdParam)
      : null;
  const fileIdParam = searchParams?.get("file_id");
  const initialFileId =
    fileIdParam && !Number.isNaN(Number(fileIdParam))
      ? Number(fileIdParam)
      : null;

  return (
    <FileVaultTable
      orgId={orgId}
      systemIdFilter={systemIdFilter}
      initialFileId={initialFileId}
      showSettings
    />
  );
}
