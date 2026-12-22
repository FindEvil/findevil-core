import type {
  AssistantModule,
  ConversationContext,
  EventRef,
} from "@/forensics-ai/lib/investigation-assistant-api";
import {
  forensicEvidenceTitle,
  shortCitationId,
} from "@/forensics-ai/lib/investigation-assistant-citations";
import type { Citation } from "@/forensics-ai/lib/investigation-assistant-api";
import {
  matchSystemForIncidentHost,
  type IncidentTimelineCatalogHost,
} from "@/lib/incident-timeline-hosts";

export type ContextAttachmentKind =
  | "case"
  | "finding"
  | "document"
  | "identity"
  | "system"
  | "incident-timeline";

/** Client-only display metadata for assistant context attachment cards. */
export interface ContextAttachment {
  kind: ContextAttachmentKind;
  id: string;
  label: string;
  subtitle?: string;
  /** Required for document attachments (search/evidence). */
  index?: string;
}

export interface SelectionContext {
  findingIds?: string[];
  eventRefs?: EventRef[];
  identityIds?: number[];
  systemIds?: number[];
  /** Picker / ES Host labels when a Host chip is attached (may exist without system_ids). */
  hostNames?: string[];
  investigationCaseIds?: string[];
  incidentTimeline?: boolean;
  module?: AssistantModule;
  /** Visible attachment cards; kept in sync with id arrays when possible. */
  attachments?: ContextAttachment[];
}

export const INCIDENT_TIMELINE_ATTACHMENT: ContextAttachment = {
  kind: "incident-timeline",
  id: "org",
  label: "Incident Timeline",
  subtitle: "Malicious and Suspicious records",
};

function shortId(id: string): string {
  return shortCitationId(id);
}

export function attachmentKey(a: ContextAttachment): string {
  if (a.kind === "document") {
    return `document:${a.index || ""}:${a.id}`;
  }
  return `${a.kind}:${a.id}`;
}

/** Build API conversation context from UI selection (ids only). */
export function selectionToApiContext(
  selection: SelectionContext
): ConversationContext {
  // Prefer explicit id arrays; also recover ids from attachment chips so a
  // case card in the UI always reaches the API even if arrays drifted.
  const caseIds = [
    ...(selection.investigationCaseIds || []),
    ...((selection.attachments || [])
      .filter((a) => a.kind === "case" && a.id)
      .map((a) => String(a.id)) || []),
  ];
  const findingIds = [
    ...(selection.findingIds || []),
    ...((selection.attachments || [])
      .filter((a) => a.kind === "finding" && a.id)
      .map((a) => String(a.id)) || []),
  ];
  const identityIds = [
    ...(selection.identityIds || []),
    ...((selection.attachments || [])
      .filter((a) => a.kind === "identity" && a.id)
      .map((a) => Number.parseInt(String(a.id), 10))
      .filter((n) => Number.isFinite(n)) || []),
  ];
  const systemIds = [
    ...(selection.systemIds || []),
    ...((selection.attachments || [])
      .filter((a) => a.kind === "system" && a.id)
      .map((a) => Number.parseInt(String(a.id), 10))
      .filter((n) => Number.isFinite(n)) || []),
  ];
  const uniq = <T,>(arr: T[]) => Array.from(new Set(arr));

  const ctx: ConversationContext = {};
  if (selection.module) ctx.module = selection.module;
  const findings = uniq(findingIds);
  if (findings.length) ctx.finding_ids = findings;
  if (selection.eventRefs?.length) {
    ctx.selected_event_refs = selection.eventRefs;
  }
  const identities = uniq(identityIds);
  if (identities.length) ctx.identity_ids = identities;
  const systems = uniq(systemIds);
  if (systems.length) ctx.system_ids = systems;
  const hostNames = uniq(
    (selection.hostNames || [])
      .map((name) => name.trim())
      .filter(Boolean)
  );
  if (hostNames.length) ctx.host_names = hostNames;
  const cases = uniq(caseIds.filter(Boolean));
  if (cases.length) ctx.investigation_case_ids = cases;
  const timelineAttached =
    Boolean(selection.incidentTimeline) ||
    (selection.attachments || []).some((a) => a.kind === "incident-timeline");
  if (timelineAttached || selection.module === "incident-timeline") {
    ctx.incident_timeline = timelineAttached;
  }
  return ctx;
}

/** Ensure every id array has a matching attachment card (fallback labels). */
export function ensureSelectionAttachments(
  selection: SelectionContext
): SelectionContext {
  const byKey = new Map<string, ContextAttachment>();
  for (const a of selection.attachments || []) {
    byKey.set(attachmentKey(a), a);
  }

  const push = (a: ContextAttachment) => {
    const key = attachmentKey(a);
    if (!byKey.has(key)) byKey.set(key, a);
  };

  for (const id of selection.investigationCaseIds || []) {
    push({
      kind: "case",
      id: String(id),
      label: `Investigation case ${shortId(String(id))}`,
      subtitle: "Case",
    });
  }
  for (const id of selection.findingIds || []) {
    push({
      kind: "finding",
      id: String(id),
      label: `Finding ${shortId(String(id))}`,
      subtitle: "Detection finding",
    });
  }
  for (const ref of selection.eventRefs || []) {
    push({
      kind: "document",
      id: ref.doc_id,
      index: ref.index,
      label: `Evidence ${shortId(ref.doc_id)}`,
      subtitle: ref.index || "Document",
    });
  }
  for (const id of selection.identityIds || []) {
    push({
      kind: "identity",
      id: String(id),
      label: `Identity #${id}`,
      subtitle: "Identity",
    });
  }
  for (const id of selection.systemIds || []) {
    push({
      kind: "system",
      id: String(id),
      label: `System #${id}`,
      subtitle: "System",
    });
  }
  if (selection.incidentTimeline) {
    push({ ...INCIDENT_TIMELINE_ATTACHMENT });
  }

  return { ...selection, attachments: Array.from(byKey.values()) };
}

/** Remove one attachment and sync id arrays. */
export function removeAttachmentFromSelection(
  selection: SelectionContext,
  target: ContextAttachment
): SelectionContext {
  const key = attachmentKey(target);
  const attachments = (selection.attachments || []).filter(
    (a) => attachmentKey(a) !== key
  );
  const next: SelectionContext = {
    ...selection,
    attachments,
    findingIds: selection.findingIds?.filter((id) => {
      if (target.kind !== "finding") return true;
      return String(id) !== String(target.id);
    }),
    identityIds: selection.identityIds?.filter((id) => {
      if (target.kind !== "identity") return true;
      return String(id) !== String(target.id);
    }),
    systemIds: selection.systemIds?.filter((id) => {
      if (target.kind !== "system") return true;
      return String(id) !== String(target.id);
    }),
    hostNames:
      target.kind === "system" ? undefined : selection.hostNames,
    investigationCaseIds: selection.investigationCaseIds?.filter((id) => {
      if (target.kind !== "case") return true;
      return String(id) !== String(target.id);
    }),
    eventRefs: selection.eventRefs?.filter((ref) => {
      if (target.kind !== "document") return true;
      return !(
        ref.doc_id === target.id &&
        (ref.index || "") === (target.index || "")
      );
    }),
    incidentTimeline:
      target.kind === "incident-timeline" ? undefined : selection.incidentTimeline,
  };
  if (!next.findingIds?.length) delete next.findingIds;
  if (!next.identityIds?.length) delete next.identityIds;
  if (!next.systemIds?.length) delete next.systemIds;
  if (!next.hostNames?.length) delete next.hostNames;
  if (!next.investigationCaseIds?.length) delete next.investigationCaseIds;
  if (!next.eventRefs?.length) delete next.eventRefs;
  if (!next.incidentTimeline) delete next.incidentTimeline;
  if (!next.attachments?.length) delete next.attachments;
  return next;
}

/**
 * Derive selection from org routes so the chrome Ask assistant button
 * seeds case / identity / system context automatically.
 */
export function deriveSelectionFromPathname(
  pathname: string,
  orgId: string,
  module: AssistantModule
): SelectionContext {
  const base = `/organization/${orgId}/`;
  if (!pathname.startsWith(base)) {
    return ensureSelectionAttachments({ module });
  }
  const rest = pathname.slice(base.length);
  if (rest === "incident-timeline" || rest.startsWith("incident-timeline/") || rest.startsWith("incident-timeline?")) {
    return ensureSelectionAttachments({
      module: "incident-timeline",
      incidentTimeline: true,
      attachments: [{ ...INCIDENT_TIMELINE_ATTACHMENT }],
    });
  }
  const caseMatch = rest.match(/^investigation-cases\/([^/?#]+)/);
  if (caseMatch?.[1]) {
    const caseId = decodeURIComponent(caseMatch[1]);
    return ensureSelectionAttachments({
      module: "investigation-cases",
      investigationCaseIds: [caseId],
      attachments: [
        {
          kind: "case",
          id: caseId,
          label: `Investigation case ${shortId(caseId)}`,
          subtitle: "Current page",
        },
      ],
    });
  }
  const identityMatch = rest.match(/^identity\/([^/?#]+)/);
  if (identityMatch?.[1]) {
    const n = Number.parseInt(identityMatch[1], 10);
    if (Number.isFinite(n)) {
      return ensureSelectionAttachments({
        module: "identities",
        identityIds: [n],
        attachments: [
          {
            kind: "identity",
            id: String(n),
            label: `Identity #${n}`,
            subtitle: "Current page",
          },
        ],
      });
    }
  }
  const systemMatch = rest.match(/^system\/([^/?#]+)/);
  if (systemMatch?.[1]) {
    const n = Number.parseInt(systemMatch[1], 10);
    if (Number.isFinite(n)) {
      return ensureSelectionAttachments({
        module: "systems",
        systemIds: [n],
        attachments: [
          {
            kind: "system",
            id: String(n),
            label: `System #${n}`,
            subtitle: "Current page",
          },
        ],
      });
    }
  }
  return ensureSelectionAttachments({ module });
}

export function selectionForIncidentTimeline(opts: {
  selectedHostNames: string[];
  systems: IncidentTimelineCatalogHost[];
}): SelectionContext {
  const attachments: ContextAttachment[] = [{ ...INCIDENT_TIMELINE_ATTACHMENT }];
  let systemIds: number[] | undefined;
  let hostNames: string[] | undefined;
  if (opts.selectedHostNames.length === 1) {
    const host = opts.selectedHostNames[0].trim();
    const sys = matchSystemForIncidentHost(host, opts.systems);
    hostNames = host ? [host] : undefined;
    if (sys) {
      systemIds = [sys.id];
    }
    if (host) {
      attachments.push({
        kind: "system",
        id: sys ? String(sys.id) : `host:${host}`,
        label: sys?.name || host,
        subtitle: "Host",
      });
    }
  }
  return ensureSelectionAttachments({
    module: "incident-timeline",
    incidentTimeline: true,
    systemIds,
    hostNames,
    attachments,
  });
}

/** Apply the Incident Timeline Host picker to a selection that already has the timeline chip. */
export function withIncidentTimelineHostFilter(
  selection: SelectionContext,
  opts: {
    selectedHostNames: string[];
    systems: IncidentTimelineCatalogHost[];
  }
): SelectionContext {
  const wantsTimeline =
    Boolean(selection.incidentTimeline) ||
    selection.module === "incident-timeline" ||
    (selection.attachments || []).some((a) => a.kind === "incident-timeline");
  if (!wantsTimeline) return selection;
  return selectionForIncidentTimeline(opts);
}

/** Selection for asking about a case evidence / citation card. */
export function selectionForCaseEvidence(opts: {
  caseId: string;
  caseTitle?: string;
  citation: Citation;
}): SelectionContext {
  const { caseId, caseTitle, citation } = opts;
  const attachments: ContextAttachment[] = [
    {
      kind: "case",
      id: caseId,
      label: caseTitle || `Investigation case ${shortId(caseId)}`,
      subtitle: "Investigation case",
    },
  ];
  const eventRefs: EventRef[] = [];
  const findingIds: string[] = [];
  const identityIds: number[] = [];
  const systemIds: number[] = [];

  if (citation.type === "document" && citation.id) {
    const index = citation.index || "unknown";
    eventRefs.push({ index, doc_id: citation.id });
    attachments.push({
      kind: "document",
      id: citation.id,
      index,
      label: forensicEvidenceTitle(citation),
      subtitle: "Evidence",
    });
  } else if (citation.type === "finding" && citation.id) {
    findingIds.push(citation.id);
    attachments.push({
      kind: "finding",
      id: citation.id,
      label: citation.label || `Finding ${shortId(citation.id)}`,
      subtitle: "Finding",
    });
  } else if (citation.type === "identity" && citation.id) {
    const n = Number.parseInt(citation.id, 10);
    if (Number.isFinite(n)) {
      identityIds.push(n);
      attachments.push({
        kind: "identity",
        id: String(n),
        label: citation.label || `Identity #${n}`,
        subtitle: "Identity",
      });
    }
  } else if (citation.type === "system" && citation.id) {
    const n = Number.parseInt(citation.id, 10);
    if (Number.isFinite(n)) {
      systemIds.push(n);
      attachments.push({
        kind: "system",
        id: String(n),
        label: citation.label || citation.hostname || `System #${n}`,
        subtitle: "System",
      });
    }
  }

  return ensureSelectionAttachments({
    module: "investigation-cases",
    investigationCaseIds: [caseId],
    findingIds: findingIds.length ? findingIds : undefined,
    eventRefs: eventRefs.length ? eventRefs : undefined,
    identityIds: identityIds.length ? identityIds : undefined,
    systemIds: systemIds.length ? systemIds : undefined,
    attachments,
  });
}
