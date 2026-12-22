export interface AutoTriageSettings {
  ai_auto_triage_enabled: boolean;
}

export async function getAutoTriageSettings(organizationId: number): Promise<AutoTriageSettings> {
  void organizationId;
  return { ai_auto_triage_enabled: false };
}

export async function patchAutoTriageSettings(
  organizationId: number,
  patch: Partial<AutoTriageSettings>,
): Promise<AutoTriageSettings> {
  void organizationId;
  void patch;
  return { ai_auto_triage_enabled: false };
}