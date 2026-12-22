export async function runOfflineStorePipeline<T extends { id: string }>(
  packages: T[],
  deps: {
    storeOne: (pkg: T) => Promise<void>;
    watchIngest: (pkg: T) => Promise<void>;
    onStoreError?: (pkg: T, err: Error) => void;
  }
): Promise<void> {
  const watches: Promise<void>[] = [];
  for (const pkg of packages) {
    try {
      await deps.storeOne(pkg);
      watches.push(deps.watchIngest(pkg));
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      deps.onStoreError?.(pkg, error);
    }
  }
  await Promise.allSettled(watches);
}
