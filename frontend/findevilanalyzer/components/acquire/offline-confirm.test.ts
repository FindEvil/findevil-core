import { describe, expect, it } from "vitest";
import {
  resolveOfflineConfirmOutcome,
  summarizeOfflineConfirmResults,
} from "./offline-confirm";

describe("offline confirmation outcomes", () => {
  it("keeps the wizard open when a batch partially fails", () => {
    const outcome = summarizeOfflineConfirmResults([
      { status: "fulfilled", value: "alpha.zip" },
      { status: "rejected", reason: new Error("beta.zip failed validation") },
    ]);

    expect(outcome).toEqual({
      succeededCount: 1,
      failureMessages: ["beta.zip failed validation"],
    });
    expect(resolveOfflineConfirmOutcome(outcome)).toEqual({
      shouldCloseWizard: false,
      errorMessage: "Some systems could not be confirmed: beta.zip failed validation",
      toastMessage: "1 system confirmed. Review the remaining systems and retry.",
    });
  });

  it("closes the wizard only when every ready package confirms", () => {
    const outcome = summarizeOfflineConfirmResults([
      { status: "fulfilled", value: "alpha.zip" },
      { status: "fulfilled", value: "beta.zip" },
    ]);

    expect(resolveOfflineConfirmOutcome(outcome)).toEqual({
      shouldCloseWizard: true,
      toastMessage: "2 systems confirmed. Parsing will continue in the background.",
    });
  });
});
