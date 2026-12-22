import { processedFileAreaKey } from "./parse-kpi-format";
import { isParsePipelinePending } from "./types";
import type {
  AcquisitionArtifactResult,
  AcquisitionJobResult,
  ParseByTypeItem,
} from "./types";

export function inferredArtifactAreaKey(
  artifact: AcquisitionArtifactResult
): string | null {
  const label = (artifact.label || "").trim().toLowerCase();
  const remote = (artifact.remote_path || "").replace(/\\/g, "/").toLowerCase();
  if (!label && !remote) return null;
  if (label.includes("shellbags")) return "shellbags";
  if (label.startsWith("registry") || label.includes("amcache")) return "registry";
  if (remote.endsWith(".evtx") || label.includes(".evtx") || label.includes("eventlog")) {
    return "evtx";
  }
  if (label.includes("prefetch")) return "prefetch";
  if (label.includes("powershell") || label.includes("console history")) {
    return "powershell";
  }
  if (label.includes("$mft") || label.startsWith("mft ") || label === "mft") {
    return "mft";
  }
  if (label.includes("user access logging") || remote.includes("system32/logfiles")) {
    return "ual";
  }
  if (label.includes("usn")) return "usn";
  if (label.includes("mplog") || label.includes("defender")) return "mplog";
  if (
    remote.endsWith(".raw") ||
    remote.endsWith(".mem") ||
    remote.endsWith(".vmem") ||
    remote.endsWith(".dmp") ||
    label.includes("memory")
  ) {
    return "memory";
  }
  return null;
}

function artifactBelongsToType(
  artifact: AcquisitionArtifactResult,
  fileType: string
): boolean {
  const files = artifact.processed_files || [];
  if (
    files.some((pf) => processedFileAreaKey(pf.file_type, pf.parser_name) === fileType)
  ) {
    return true;
  }
  return inferredArtifactAreaKey(artifact) === fileType;
}

export function groupArtifactsByParseType(
  artifacts: AcquisitionArtifactResult[],
  parseByType: ParseByTypeItem[]
): {
  groups: { type: ParseByTypeItem; artifacts: AcquisitionArtifactResult[] }[];
  leftovers: AcquisitionArtifactResult[];
} {
  const assigned = new Set<number>();
  const groups = parseByType.map((type) => {
    const matched = artifacts.filter((artifact) => {
      if (assigned.has(artifact.id)) return false;
      if (!artifactBelongsToType(artifact, type.file_type)) return false;
      assigned.add(artifact.id);
      return true;
    });
    return { type, artifacts: matched };
  });
  const leftovers = artifacts.filter((artifact) => !assigned.has(artifact.id));
  return { groups, leftovers };
}

export function shouldShowParsePending(
  artifact: AcquisitionArtifactResult,
  job: AcquisitionJobResult
): boolean {
  if ((artifact.processed_files || []).length > 0) return false;
  return isParsePipelinePending(job);
}
