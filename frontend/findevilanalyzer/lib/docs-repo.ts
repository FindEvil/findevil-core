/**
 * Base URL for docs that live in the public Core repository.
 */
export const FINDEVIL_DOCS_REPO_BLOB_BASE =
  "https://github.com/FindEvil/findevil-core/blob/main";

export function docsRepoBlobUrl(pathFromRepoRoot: string): string {
  const trimmed = pathFromRepoRoot.replace(/^\/+/, "");
  return `${FINDEVIL_DOCS_REPO_BLOB_BASE}/${trimmed}`;
}
