export interface OfflineConfirmOutcome {
  succeededCount: number;
  failureMessages: string[];
}

export interface OfflineConfirmResolution {
  shouldCloseWizard: boolean;
  errorMessage?: string;
  toastMessage: string;
}

function failureMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

export function summarizeOfflineConfirmResults(
  results: PromiseSettledResult<string>[]
): OfflineConfirmOutcome {
  return results.reduce<OfflineConfirmOutcome>(
    (summary, result) => {
      if (result.status === "fulfilled") {
        summary.succeededCount += 1;
      } else {
        summary.failureMessages.push(failureMessage(result.reason));
      }
      return summary;
    },
    { succeededCount: 0, failureMessages: [] }
  );
}

export function resolveOfflineConfirmOutcome(
  outcome: OfflineConfirmOutcome
): OfflineConfirmResolution {
  if (outcome.failureMessages.length > 0) {
    return {
      shouldCloseWizard: false,
      errorMessage: `Some systems could not be confirmed: ${outcome.failureMessages.join("; ")}`,
      toastMessage:
        outcome.succeededCount > 0
          ? `${outcome.succeededCount} system${
              outcome.succeededCount === 1 ? "" : "s"
            } confirmed. Review the remaining systems and retry.`
          : "Offline evidence confirmation failed.",
    };
  }

  return {
    shouldCloseWizard: true,
    toastMessage:
      outcome.succeededCount === 1
        ? "Offline evidence confirmed. Parsing will continue in the background."
        : `${outcome.succeededCount} systems confirmed. Parsing will continue in the background.`,
  };
}
