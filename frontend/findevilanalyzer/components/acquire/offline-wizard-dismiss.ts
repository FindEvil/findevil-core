export type WizardDismissAction =
  | "open"
  | "close"
  | "prompt-abandon"
  | "ignore"
  | "block-confirming";

export interface WizardDismissInput {
  nextOpen: boolean;
  abandonAlreadyOpen: boolean;
  /** True for a short window after Stay so overlay click-through cannot re-prompt. */
  ignoreOverlayDismiss: boolean;
  confirming: boolean;
  hasActiveOfflineWork: boolean;
  hasUnconfirmedSystems: boolean;
}

/**
 * Decide how the acquire wizard should react to Dialog onOpenChange.
 *
 * Stay must not re-open the leave prompt: nested AlertDialog buttons live in a
 * portal, so Radix treats the click as pointer-down-outside on the parent Dialog.
 */
export function decideWizardDismiss(input: WizardDismissInput): WizardDismissAction {
  if (input.nextOpen) {
    return "open";
  }
  if (input.abandonAlreadyOpen || input.ignoreOverlayDismiss) {
    return "ignore";
  }
  if (input.confirming) {
    return "block-confirming";
  }
  if (input.hasActiveOfflineWork || input.hasUnconfirmedSystems) {
    return "prompt-abandon";
  }
  return "close";
}
