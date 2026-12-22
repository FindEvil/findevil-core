import { describe, expect, it } from "vitest";
import { decideWizardDismiss } from "./offline-wizard-dismiss";

const pendingConfirm = {
  nextOpen: false,
  abandonAlreadyOpen: false,
  ignoreOverlayDismiss: false,
  confirming: false,
  hasActiveOfflineWork: false,
  hasUnconfirmedSystems: true,
};

describe("decideWizardDismiss", () => {
  it("prompts once when closing with unconfirmed staging hosts", () => {
    expect(decideWizardDismiss(pendingConfirm)).toBe("prompt-abandon");
  });

  it("does not re-prompt while the leave dialog is already open (Stay pointer-down)", () => {
    expect(
      decideWizardDismiss({
        ...pendingConfirm,
        abandonAlreadyOpen: true,
      })
    ).toBe("ignore");
  });

  it("does not re-prompt on overlay click-through immediately after Stay", () => {
    expect(
      decideWizardDismiss({
        ...pendingConfirm,
        abandonAlreadyOpen: false,
        ignoreOverlayDismiss: true,
      })
    ).toBe("ignore");
  });

  it("blocks close while confirmation is in flight", () => {
    expect(
      decideWizardDismiss({
        ...pendingConfirm,
        hasUnconfirmedSystems: false,
        confirming: true,
      })
    ).toBe("block-confirming");
  });

  it("closes when there is no in-flight upload or unconfirmed host", () => {
    expect(
      decideWizardDismiss({
        ...pendingConfirm,
        hasUnconfirmedSystems: false,
      })
    ).toBe("close");
  });
});
