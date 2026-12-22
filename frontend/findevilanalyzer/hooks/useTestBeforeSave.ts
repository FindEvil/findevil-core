"use client";

import { useCallback, useState } from "react";

interface UseTestBeforeSaveOptions {
  computeFingerprint: () => string;
}

export function useTestBeforeSave({ computeFingerprint }: UseTestBeforeSaveOptions) {
  const [testedFingerprint, setTestedFingerprint] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);

  const markTested = useCallback(() => {
    setTestedFingerprint(computeFingerprint());
  }, [computeFingerprint]);

  const resetTest = useCallback(() => {
    setTestedFingerprint(null);
  }, []);

  const canSave = testedFingerprint !== null && testedFingerprint === computeFingerprint();

  const runTest = useCallback(
    async (testFn: () => Promise<void>) => {
      setTesting(true);
      try {
        await testFn();
        markTested();
      } finally {
        setTesting(false);
      }
    },
    [markTested]
  );

  return {
    testing,
    canSave,
    testedFingerprint,
    markTested,
    resetTest,
    runTest,
  };
}
