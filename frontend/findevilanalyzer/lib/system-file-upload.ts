import { apiFetch, uploadWithProgress, type UploadProgressEvent } from '@/lib/api-client';

/** Align with nginx client_max_body_size and Django DIRECT_UPLOAD_MAX_BYTES. */
export const DIRECT_UPLOAD_MAX_BYTES = 2 * 1024 ** 3;

export interface SystemUploadOptions {
  deferParsing?: boolean;
  onProgress?: (event: UploadProgressEvent) => void;
}

interface PresignResponse {
  upload_method: string;
  object_key: string;
  url: string;
  headers?: Record<string, string>;
  expires_at?: string;
}

async function parseUploadError(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string; code?: string };
    if (body.code === 'storage_quota_exceeded') {
      return body.error || 'Storage quota exceeded for this organization.';
    }
    if (body.code === 'presigned_upload_required') {
      return body.error || 'File is too large for direct upload.';
    }
    return body.error || `Upload failed (${res.status})`;
  } catch {
    return `Upload failed (${res.status})`;
  }
}

async function uploadViaPresigned(
  systemId: number,
  file: File,
  options: SystemUploadOptions
): Promise<Response> {
  const presignRes = await apiFetch(`/api/systems/${systemId}/uploads/presign`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      filename: file.name,
      content_type: file.type || 'application/zip',
      size_bytes: file.size,
    }),
  });
  if (!presignRes.ok) {
    throw new Error(await parseUploadError(presignRes));
  }

  const presign = (await presignRes.json()) as PresignResponse;
  const putHeaders: Record<string, string> = {
    ...(presign.headers || {}),
    'Content-Type': file.type || 'application/zip',
  };

  const putRes = await fetch(presign.url, {
    method: 'PUT',
    body: file,
    headers: putHeaders,
  });
  if (!putRes.ok) {
    throw new Error(`Presigned upload to storage failed (${putRes.status})`);
  }

  options.onProgress?.({ loaded: file.size, total: file.size, percent: 100 });

  const completeRes = await apiFetch(`/api/systems/${systemId}/uploads/complete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      object_key: presign.object_key,
      size_bytes: file.size,
      defer_parsing: options.deferParsing ?? false,
    }),
  });
  if (!completeRes.ok) {
    throw new Error(await parseUploadError(completeRes));
  }
  return completeRes;
}

async function uploadViaDirect(
  systemId: number,
  file: File,
  options: SystemUploadOptions
): Promise<Response> {
  const formData = new FormData();
  formData.append('file', file);
  if (options.deferParsing) {
    formData.append('defer_parsing', 'true');
  }

  const res = await uploadWithProgress(
    `/api/systems/${systemId}/upload`,
    formData,
    options.onProgress
  );
  if (!res.ok) {
    throw new Error(await parseUploadError(res));
  }
  return res;
}

/**
 * Upload a forensic collection ZIP to the resolved org object store.
 * Files larger than 2 GiB use presigned PUT (browser → S3); smaller files post via Django.
 */
export async function uploadSystemCollectionFile(
  systemId: number,
  file: File,
  options: SystemUploadOptions = {}
): Promise<Response> {
  if (file.size > DIRECT_UPLOAD_MAX_BYTES) {
    return uploadViaPresigned(systemId, file, options);
  }
  return uploadViaDirect(systemId, file, options);
}
