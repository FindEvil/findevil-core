import { 
  File,  // Changed from DollarSign to File for MFT
  AlertCircle, 
  Key, 
  Hash, 
  Database,
  Clock,
  HardDrive,
  Laptop,
  Shield,  // Add Shield import
  Terminal,  // Add Terminal import for PowerShell
  type LucideIcon,
  Users,
  FolderOpen,  // Add FolderOpen import for ShellBags
  Link2,
  Globe,
  LayoutList,
  Activity,  // SRUM (System Resource Usage Monitor)
  MemoryStick,  // Memory image family
  Server,
  Bookmark,
} from "lucide-react"

export type ArtifactType = {
  name: string
  icon: LucideIcon
  color: string
}

export const artifacts: Record<string, ArtifactType> = {
  'mft': {
    name: 'MFT',
    icon: File,  // Changed to File
    color: 'text-blue-500'  // Changed back to blue
  },
  'evtx': {
    name: 'EVTX',
    icon: AlertCircle,
    color: 'text-purple-500'
  },
  'registry': {
    name: 'Registry',
    icon: Key,
    color: 'text-green-500'
  },
  'usnjrnl': {
    name: 'USNJRNL',
    icon: Hash,
    color: 'text-orange-500'
  },
  'logfile': {
    name: 'LOGFILE',
    icon: File,
    color: 'text-cyan-500'
  },
  'prefetch': {
    name: 'Prefetch',
    icon: Clock,
    color: 'text-yellow-500'
  },
  'eventlog': {
    name: 'EventLog',
    icon: AlertCircle,
    color: 'text-red-500'
  },
  'amcache': {
    name: 'AmCache',
    icon: HardDrive,
    color: 'text-indigo-500'
  },
  'shimcache': {
    name: 'ShimCache',
    icon: Laptop,
    color: 'text-pink-500'
  },
  'defender': {  // Add defender artifact
    name: 'Defender',
    icon: Shield,
    color: 'text-blue-500'
  },
  'powershell': {  // PowerShell artifact
    name: 'PowerShell',
    icon: Terminal,
    color: 'text-teal-500'
  },
  'useraccesslogging': {
    name: 'UAL',
    icon: Users,
    color: 'text-gray-500'
  },
  'shellbags': {
    name: 'ShellBags',
    icon: FolderOpen,
    color: 'text-emerald-500'
  },
  'lnk': {
    name: 'LNK',
    icon: Link2,
    color: 'text-sky-500'
  },
  'browser_activity': {
    name: 'Browser activity',
    icon: Globe,
    color: 'text-sky-500'
  },
  'activities_cache': {
    name: 'Activities cache',
    icon: LayoutList,
    color: 'text-violet-500'
  },
  'srum': {
    name: 'SRUM',
    icon: Activity,
    color: 'text-amber-500'
  },
  'mpenginedb': {
    name: 'MpEngineDb',
    icon: Shield,
    color: 'text-rose-500'
  },
  'memory': {
    name: 'Memory',
    icon: MemoryStick,
    color: 'text-cyan-600'
  },
  'iis': {
    name: 'IIS',
    icon: Server,
    color: 'text-indigo-500'
  },
  'jumplist': {
    name: 'Jump List',
    icon: Bookmark,
    color: 'text-amber-400'
  }
}

/**
 * Normalize Elasticsearch `_index` for artifact routing (details column, formatters).
 * Handles data streams / suffixes (`evtx-000001` → `evtx`) and aliases (`ual` → `useraccesslogging`).
 */
export function resolveArtifactIndexForDetails(indexName: string): string {
  const lower = indexName.toLowerCase();
  if (lower in artifacts) return lower;
  const first = lower.split(/[-_/]/)[0];
  if (first && first in artifacts) return first;
  if (first === 'ual' || lower === 'ual') return 'useraccesslogging';
  return lower;
}

/** Map physical ES index names (e.g. evtx-v2) to canonical artifact keys for filters. */
export function canonicalArtifactIndex(indexName: string): string | null {
  const key = resolveArtifactIndexForDetails(indexName);
  return key in artifacts ? key : null;
}

export function getArtifactInfo(indexName: string): ArtifactType {
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  return (
    artifacts[artifactKey] ?? {
      name: indexName.toUpperCase(),
      icon: Database,
      color: 'text-gray-500',
    }
  );
}
