"use client"

import * as React from "react"
import Link from "next/link"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  CardFooter,
} from "@/components/ui/card"
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/tabs"
import { Plus, Search, Upload, GitFork, FileUp, X, AppleIcon, MonitorIcon, Loader2, Eye, Copy, Pencil } from "lucide-react"
import { Input } from "@/components/ui/input"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useToast } from "@/hooks/use-toast"
import { Badge } from "@/components/ui/badge"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Label } from "@/components/ui/label"
import { useVirtualizer } from "@tanstack/react-virtual"
import { parse } from "yaml"
import { apiFetch } from "@/lib/api-client"
import { fetchCurrentUserShared } from "@/lib/shared-api-cache"
import {
  filterDetectionLibrary,
  isPlatformPackDetection,
  type DetectionLibraryDetail,
  type DetectionLibrarySummary,
} from "@/lib/detection-library"
import { detectionEditorHref } from "@/lib/detection-editor"
import { splitDetectionContent, type SplitRule } from "@/lib/split-detection-rules"

type Detection = DetectionLibrarySummary & {
  content?: string
  rule_id?: string
}

interface DetectionGroup {
  id: string
  name: string
  description: string
  detections: Detection[]
  created_at: string
  detection_count: number
}

interface DetectionInfo {
  title: string
  description: string
  tags: string[]
  references: string[]
  logsource: string
  product: string
  status?: string
  level?: string
  author?: string
  falsepositives?: unknown
}

interface Repository {
  name: string
  url: string
  description: string
  type: "yara" | "sigma" | "suricata"
  libraryTypes: {
    name: string
    value: string
    description: string
  }[]
}

const DETECTION_REPOS: Repository[] = [
  {
    name: "SigmaHQ",
    url: "https://github.com/SigmaHQ/sigma",
    description: "Generic Signature Format for SIEM Systems",
    type: "sigma",
    libraryTypes: [
      {
        name: "Core",
        value: "core",
        description: "Essential detection rules for common threats"
      },
      {
        name: "Core Plus",
        value: "core_plus",
        description: "Extended set of detection rules"
      },
      {
        name: "Core ++",
        value: "core_plus_plus",
        description: "Comprehensive detection ruleset"
      },
      {
        name: "Emerging Threats",
        value: "emerging_threats",
        description: "Latest detection rules for emerging threats"
      }
    ]
  },
  {
    name: "YARA Forge",
    url: "https://github.com/YARAHQ/yara-forge",
    description: "High-quality YARA rules from multiple trusted sources",
    type: "yara",
    libraryTypes: [
      {
        name: "Core",
        value: "core",
        description: "Essential YARA rules (7,325 rules, high quality and importance)"
      },
      {
        name: "Extended",
        value: "extended",
        description: "Extended ruleset with more coverage (12,095 rules)"
      },
      {
        name: "Full",
        value: "full",
        description: "Complete ruleset with all available rules (13,071 rules)"
      }
    ]
  }
]

const getDetectionInfo = (detection: Detection): DetectionInfo => {
  if (detection.type === "sigma" && detection.content) {
    try {
      const yamlContent = parse(detection.content) as Record<string, unknown>

      const product =
        ((yamlContent?.logsource as Record<string, unknown> | undefined)?.product as string) || ""

      let logsource = ""
      const logsourceObj = yamlContent?.logsource as Record<string, unknown> | undefined
      if (logsourceObj) {
        const parts = []
        if (logsourceObj.service) parts.push(String(logsourceObj.service))
        if (logsourceObj.category) parts.push(String(logsourceObj.category))
        logsource = parts.join(" / ")
      }

      const tags = yamlContent?.tags
      const references = yamlContent?.references

      return {
        title: (yamlContent?.title as string | undefined) || detection.name,
        status: yamlContent?.status as string | undefined,
        level: yamlContent?.level as string | undefined,
        tags: Array.isArray(tags) ? tags.map(String) : [],
        author: yamlContent?.author as string | undefined,
        description: String(yamlContent?.description ?? detection.description),
        falsepositives: yamlContent?.falsepositives,
        references: Array.isArray(references) ? references.map(String) : [],
        logsource,
        product,
      }
    } catch {
      return {
        title: detection.name,
        description: detection.description,
        tags: [],
        references: [],
        logsource: "",
        product: "",
      }
    }
  }
  return {
    title: detection.name,
    description: detection.description,
    tags: [],
    references: [],
    logsource: "",
    product: detection.category || "",
  }
}

const getOSBadgeStyle = (product: string) => {
  const os = product.toLowerCase();
  switch (os) {
    case 'windows':
      return 'bg-[#00A4EF]/10 text-[#00A4EF] border-[#00A4EF]/30 hover:bg-[#00A4EF]/20';
    case 'macos':
    case 'mac':
    case 'osx':
      return 'bg-[#A3AAAE]/10 text-[#A3AAAE] border-[#A3AAAE]/30 hover:bg-[#A3AAAE]/20';
    case 'linux':
      return 'bg-[#FCC624]/10 text-[#FCC624] border-[#FCC624]/30 hover:bg-[#FCC624]/20';
    default:
      return 'bg-muted text-muted-foreground hover:bg-muted/80 border-border';
  }
};

const getOSIcon = (product: string) => {
  const os = product.toLowerCase();
  switch (os) {
    case 'windows':
      return <MonitorIcon className="h-3 w-3 mr-1" />;
    case 'macos':
    case 'mac':
    case 'osx':
      return <AppleIcon className="h-3 w-3 mr-1" />;
    case 'linux':
      return <div className="h-3 w-3 mr-1">🐧</div>;
    default:
      return null;
  }
};

const DetectionRuleBrowser = ({
  detection,
  loading,
  open,
  onOpenChange,
}: {
  detection: Detection | null
  loading: boolean
  open: boolean
  onOpenChange: (open: boolean) => void
}) => {
  const { toast } = useToast()
  const rules = React.useMemo(() => {
    if (!detection?.content) return [] as SplitRule[]
    return splitDetectionContent(detection.type, detection.content, detection.name)
  }, [detection])

  const [ruleSearch, setRuleSearch] = React.useState("")
  const [selectedIndex, setSelectedIndex] = React.useState(0)
  const sidebarRef = React.useRef<HTMLDivElement>(null)

  React.useEffect(() => {
    if (open) {
      setRuleSearch("")
      setSelectedIndex(0)
    }
  }, [open, detection?.id])

  const filtered = React.useMemo(() => {
    const q = ruleSearch.trim().toLowerCase()
    if (!q) return rules
    return rules.filter((r) => r.name.toLowerCase().includes(q))
  }, [rules, ruleSearch])

  const sidebarVirtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => sidebarRef.current,
    estimateSize: () => 40,
    overscan: 12,
  })

  React.useEffect(() => {
    if (filtered.length === 0) return
    if (!filtered.some((r) => r.index === selectedIndex)) {
      setSelectedIndex(filtered[0].index)
    }
  }, [filtered, selectedIndex])

  const selected = rules.find((r) => r.index === selectedIndex) || filtered[0]
  const isPackage = rules.length > 1
  const info = detection ? getDetectionInfo(detection) : null

  const copyContent = async () => {
    if (!selected?.content) return
    try {
      await navigator.clipboard.writeText(selected.content)
      toast({ title: "Copied", description: "Rule content copied to clipboard" })
    } catch {
      toast({ title: "Copy failed", variant: "destructive" })
    }
  }

  if (!open) return null

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="bg-card border-border text-foreground max-w-5xl w-[95vw] h-[85vh] flex flex-col gap-0 p-0">
        <DialogHeader className="px-6 pt-6 pb-3 border-b border-border shrink-0">
          <DialogTitle>
            {info?.title || detection?.name || "Detection"}
          </DialogTitle>
          <div className="flex flex-wrap items-center gap-2">
            {detection && <Badge>{detection.type.toUpperCase()}</Badge>}
            {detection && (
              <Badge variant={detection.is_enabled ? "default" : "secondary"}>
                {detection.is_enabled ? "Enabled" : "Disabled"}
              </Badge>
            )}
            {info?.product && (
              <Badge
                variant="outline"
                className={`text-xs ${getOSBadgeStyle(info.product)} flex items-center`}
              >
                {getOSIcon(info.product)}
                {info.product.toUpperCase()}
              </Badge>
            )}
            {info?.level && (
              <Badge variant={info.level.toLowerCase() === "high" ? "destructive" : "default"}>
                {info.level.toUpperCase()}
              </Badge>
            )}
            {isPackage && (
              <Badge variant="outline">{rules.length.toLocaleString()} rules in package</Badge>
            )}
          </div>
          <DialogDescription>
            {info?.description || detection?.description || "Detection rule detail"}
          </DialogDescription>
          {(detection?.rule_id || detection?.source_path || detection?.category) && (
            <p className="font-mono text-xs text-muted-foreground">
              {[
                detection?.rule_id ? `id=${detection.rule_id}` : null,
                detection?.source_path ? `path=${detection.source_path}` : null,
                detection?.category ? `category=${detection.category}` : null,
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
          )}
          {info?.tags && info.tags.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {info.tags.slice(0, 12).map((tag) => (
                <Badge key={tag} variant="outline" className="text-xs">
                  {tag}
                </Badge>
              ))}
            </div>
          )}
        </DialogHeader>

        {loading || !detection ? (
          <div className="flex-1 flex items-center justify-center">
            <Loader2 className="h-8 w-8 animate-spin text-primary" />
          </div>
        ) : (
        <div className={`flex-1 min-h-0 grid ${isPackage ? "grid-cols-[280px_1fr]" : "grid-cols-1"}`}>
          {isPackage && (
            <div className="border-r border-border flex flex-col min-h-0">
              <div className="p-3 border-b border-border">
                <div className="relative">
                  <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search rules..."
                    value={ruleSearch}
                    onChange={(e) => setRuleSearch(e.target.value)}
                    className="pl-8"
                  />
                </div>
                <p className="text-xs text-muted-foreground mt-2">
                  {filtered.length.toLocaleString()} of {rules.length.toLocaleString()}
                </p>
              </div>
              <div ref={sidebarRef} className="flex-1 overflow-auto">
                {filtered.length === 0 ? (
                  <p className="text-sm text-muted-foreground p-4">No matching rules</p>
                ) : (
                  <div
                    className="relative w-full"
                    style={{ height: sidebarVirtualizer.getTotalSize() }}
                  >
                    {sidebarVirtualizer.getVirtualItems().map((virtualRow) => {
                      const rule = filtered[virtualRow.index]
                      return (
                        <button
                          key={rule.index}
                          type="button"
                          onClick={() => setSelectedIndex(rule.index)}
                          className={`absolute left-0 w-full text-left px-3 py-2 text-sm truncate transition-colors ${
                            selectedIndex === rule.index
                              ? "bg-primary text-primary-foreground"
                              : "hover:bg-muted"
                          }`}
                          style={{
                            height: virtualRow.size,
                            transform: `translateY(${virtualRow.start}px)`,
                          }}
                        >
                          {rule.name}
                        </button>
                      )
                    })}
                  </div>
                )}
              </div>
            </div>
          )}

          <div className="flex flex-col min-h-0 min-w-0">
            <div className="px-4 py-3 border-b border-border flex items-center justify-between gap-2 shrink-0">
              <div className="min-w-0">
                <p className="font-medium truncate">{selected?.name || detection.name}</p>
                {!isPackage && (
                  <p className="text-xs text-muted-foreground">Single rule</p>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {detection.type === "sigma" && (
                  <Button type="button" size="sm" asChild>
                    <Link href={detectionEditorHref(detection.id)}>
                      <Pencil className="h-4 w-4 mr-2" />
                      Edit
                    </Link>
                  </Button>
                )}
                <Button type="button" variant="outline" size="sm" onClick={copyContent}>
                  <Copy className="h-4 w-4 mr-2" />
                  Copy
                </Button>
              </div>
            </div>
            <ScrollArea className="flex-1 px-4 py-3">
              <pre className="text-xs font-mono whitespace-pre-wrap break-all text-foreground/90">
                {selected?.content || "No content"}
              </pre>
            </ScrollArea>
          </div>
        </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

const DetectionItem = React.memo(({
  detection,
  isSelected,
  onSelect,
  onView,
}: {
  detection: Detection;
  isSelected: boolean;
  onSelect: (id: string) => void;
  onView: (detection: Detection) => void;
}) => {
  const product = detection.category || "";

  return (
    <div
      className={`p-4 rounded-lg transition-colors ${
        isSelected
          ? 'bg-primary text-primary-foreground'
          : 'bg-muted hover:bg-muted/80'
      }`}
    >
      <div className="flex justify-between items-start gap-3">
        <button
          type="button"
          className="flex-1 text-left min-w-0"
          onClick={() => onView(detection)}
        >
          <div className="flex flex-wrap items-center gap-2">
            <h3 className={`font-medium ${isSelected ? 'text-primary-foreground' : 'text-primary'}`}>{detection.name}</h3>
            {product && (
              <Badge
                variant="outline"
                className={`text-xs ${getOSBadgeStyle(product)} flex items-center`}
              >
                {getOSIcon(product)}
                {product.toUpperCase()}
              </Badge>
            )}
            {!detection.is_enabled && (
              <Badge variant="secondary" className="text-xs">Disabled</Badge>
            )}
            {isPlatformPackDetection(detection) && (
              <Badge variant="outline" className="text-xs">Platform pack</Badge>
            )}
          </div>
          {detection.description && (
            <p className="text-sm mt-2 line-clamp-2">{detection.description}</p>
          )}
          {detection.source_path && (
            <p className="text-xs font-mono text-muted-foreground mt-1 truncate">
              {detection.source_path}
            </p>
          )}
        </button>
        <div className="flex flex-col items-end gap-2 shrink-0">
          <Badge>{detection.type.toUpperCase()}</Badge>
          <div className="flex gap-2">
            <Button
              type="button"
              size="sm"
              variant={isSelected ? "secondary" : "outline"}
              onClick={(e) => {
                e.stopPropagation()
                onView(detection)
              }}
            >
              <Eye className="h-4 w-4 mr-1" />
              View
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={(e) => {
                e.stopPropagation()
                onSelect(String(detection.id))
              }}
              title="Select for group"
            >
              {isSelected ? "Selected" : "Select"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
});

DetectionItem.displayName = 'DetectionItem';

export default function DetectionsPage() {
  const [searchQuery, setSearchQuery] = React.useState("")
  const [groups, setGroups] = React.useState<DetectionGroup[]>([])
  const [detections, setDetections] = React.useState<Detection[]>([])
  const [newGroupName, setNewGroupName] = React.useState("")
  const [newGroupDesc, setNewGroupDesc] = React.useState("")
  const [selectedRepo, setSelectedRepo] = React.useState<string>("")
  const [singleRule, setSingleRule] = React.useState("")
  const [ruleType, setRuleType] = React.useState<"yara" | "sigma" | "suricata">("sigma")
  const [selectedType, setSelectedType] = React.useState<string | null>(null)
  const [selectedDetections, setSelectedDetections] = React.useState<string[]>([])
  const [viewingDetection, setViewingDetection] = React.useState<Detection | null>(null)
  const [ruleBrowserOpen, setRuleBrowserOpen] = React.useState(false)
  const [ruleBrowserLoading, setRuleBrowserLoading] = React.useState(false)
  const fileInputRef = React.useRef<HTMLInputElement>(null)
  const listRef = React.useRef<HTMLDivElement>(null)
  const { toast } = useToast()
  const [isLoading, setIsLoading] = React.useState(true)
  const [selectedLibraryType, setSelectedLibraryType] = React.useState<string>("core")
  const [isCloning, setIsCloning] = React.useState(false)
  const [isStaff, setIsStaff] = React.useState(false)

  React.useEffect(() => {
    const fetchData = async () => {
      try {
        const [detectionsRes, groupsRes] = await Promise.all([
          apiFetch('/api/detections/'),
          apiFetch('/api/detection-groups/')
        ])

        if (!detectionsRes.ok || !groupsRes.ok) {
          throw new Error('Failed to fetch data')
        }

        const detectionsData = await detectionsRes.json()
        const groupsData = await groupsRes.json()

        setDetections(detectionsData.detections)
        setGroups(groupsData.groups)
      } catch (error) {
        console.error('Error fetching data:', error)
        toast({
          title: "Error",
          description: "Failed to load detections and groups",
          variant: "destructive"
        })
      } finally {
        setIsLoading(false)
      }
    }

    fetchData()
  }, [toast])

  React.useEffect(() => {
    void (async () => {
      try {
        const me = await fetchCurrentUserShared<{ is_staff?: boolean }>()
        if (!me) return
        setIsStaff(Boolean(me.is_staff))
      } catch {
        setIsStaff(false)
      }
    })()
  }, [])

  React.useEffect(() => {
    const checkUpdates = async () => {
      try {
        const response = await apiFetch('/api/detections/check-updates/')
        if (!response.ok) throw new Error('Failed to check updates')
        
        const data = await response.json()
        if (data.updates_available?.length > 0) {
          toast({
            title: "Updates Available",
            description: `New versions available for ${data.updates_available.length} repositories`,
            variant: "default"
          })
        }
      } catch (error) {
        console.error('Error checking updates:', error)
      }
    }

    checkUpdates()
    // Check for updates every hour
    const interval = setInterval(checkUpdates, 3600000)
    return () => clearInterval(interval)
  }, [toast])

  const handleCreateGroup = async () => {
    try {
      const response = await apiFetch('/api/detection-groups/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: newGroupName,
          description: newGroupDesc
        })
      })

      if (!response.ok) throw new Error('Failed to create group')

      const data = await response.json()
      setGroups([...groups, data.group])
      setNewGroupName("")
      setNewGroupDesc("")
      
      toast({
        title: "Success",
        description: "Group created successfully"
      })
    } catch (error) {
      console.error('Error creating group:', error)
      toast({
        title: "Error",
        description: "Failed to create group",
        variant: "destructive"
      })
    }
  }

  const handleSelectDetection = React.useCallback((id: string) => {
    setSelectedDetections(prev =>
      prev.includes(id) ? prev.filter(d => d !== id) : [...prev, id]
    );
  }, []);

  const handleViewDetection = React.useCallback(async (detection: Detection) => {
    setViewingDetection(detection)
    setRuleBrowserOpen(true)
    setRuleBrowserLoading(true)
    try {
      const response = await apiFetch(`/api/detections/${detection.id}/`)
      if (!response.ok) throw new Error("Failed to load detection")
      const data = (await response.json()) as { detection: DetectionLibraryDetail }
      setViewingDetection(data.detection)
    } catch (error) {
      console.error("Error loading detection:", error)
      toast({
        title: "Error",
        description: "Failed to load rule body",
        variant: "destructive",
      })
      setRuleBrowserOpen(false)
      setViewingDetection(null)
    } finally {
      setRuleBrowserLoading(false)
    }
  }, [toast])

  const filteredDetections = React.useMemo(
    () => filterDetectionLibrary(detections, { query: searchQuery, type: selectedType }),
    [detections, searchQuery, selectedType]
  )

  const listVirtualizer = useVirtualizer({
    count: filteredDetections.length,
    getScrollElement: () => listRef.current,
    estimateSize: () => 112,
    overscan: 8,
    getItemKey: (index) => String(filteredDetections[index]?.id ?? index),
  })

  const handleZipUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (!file) return

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await apiFetch('/api/detections/upload-zip/', {
        method: 'POST',
        body: formData
      })
      
      if (!response.ok) throw new Error('Failed to upload zip')
      
      // Refresh detections list
      // TODO: Implement fetch detections
    } catch (error) {
      console.error('Error uploading zip:', error)
    }
  }

  const handleSingleRuleUpload = async () => {
    try {
      const response = await apiFetch('/api/detections/upload-rule/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          content: singleRule,
          type: ruleType
        })
      })
      
      if (!response.ok) throw new Error('Failed to upload rule')
      
      // Refresh detections list
      // TODO: Implement fetch detections
      setSingleRule("")
    } catch (error) {
      console.error('Error uploading rule:', error)
    }
  }

  const handleCloneRepository = async () => {
    try {
      setIsCloning(true)
      const selectedRepoName = DETECTION_REPOS.find(r => r.url === selectedRepo)?.name
      const selectedLibName = DETECTION_REPOS.find(r => r.url === selectedRepo)?.libraryTypes.find(l => l.value === selectedLibraryType)?.name

      toast({
        title: "Cloning Repository",
        description: `Downloading ${selectedRepoName} ${selectedLibName} rules. This may take a few minutes...`,
        duration: 10000, // Show for 10 seconds
      })

      const response = await apiFetch('/api/detections/clone-repo/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          repository: selectedRepo,
          library_type: selectedLibraryType
        })
      })
      
      if (!response.ok) {
        const errorData = await response.json()
        throw new Error(errorData.error || 'Failed to clone repository')
      }
      
      const data = await response.json()
      toast({
        title: "Success",
        description: `Imported ${data.rules.length} rules from ${data.repository.name} (${data.repository.current_version})`,
      })

      // Refresh detections list
      const detectionsRes = await apiFetch('/api/detections/')
      if (detectionsRes.ok) {
        const detectionsData = await detectionsRes.json()
        setDetections(detectionsData.detections)
      }
    } catch (error) {
      console.error('Error cloning repository:', error)
      toast({
        title: "Error",
        description: error instanceof Error ? error.message : "Failed to clone repository",
        variant: "destructive"
      })
    } finally {
      setIsCloning(false)
    }
  }

  return (
    <div className="min-h-screen bg-background text-foreground p-8">
      <h1 className="text-3xl font-bold text-foreground mb-8">Detection Library</h1>

      <Tabs defaultValue="library" className="w-full">
        <TabsList className="grid w-full grid-cols-2 mb-8">
          <TabsTrigger value="library">Detection Library</TabsTrigger>
          <TabsTrigger value="groups">Detection Groups</TabsTrigger>
        </TabsList>

        <TabsContent value="library">
          <Card className="bg-card border-border">
            <CardHeader>
              <CardTitle className="text-foreground flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span>Available Detections</span>
                  <Badge variant="outline" className="text-xs">
                    {filteredDetections.length} {filteredDetections.length === 1 ? 'Rule' : 'Rules'}
                  </Badge>
                </div>
                <div className="flex gap-2">
                  {isStaff && (
                    <Button asChild>
                      <Link href={detectionEditorHref("new")}>
                        <Plus className="mr-2 size-4" />
                        Create Detection
                      </Link>
                    </Button>
                  )}
                  <Dialog>
                    <DialogTrigger asChild>
                      <Button variant="default">
                        <Plus className="mr-2 h-4 w-4" />
                        Create Group
                      </Button>
                    </DialogTrigger>
                    <DialogContent className="bg-card border-border text-foreground">
                      <DialogHeader>
                        <DialogTitle>Create New Detection Group</DialogTitle>
                      </DialogHeader>
                      <div className="grid gap-4 py-4">
                        <div className="grid grid-cols-4 items-center gap-4">
                          <Label htmlFor="group-name" className="text-right">
                            Group Name
                          </Label>
                          <Input
                            id="group-name"
                            value={newGroupName}
                            onChange={(e) => setNewGroupName(e.target.value)}
                            className="col-span-3"
                          />
                        </div>
                        <div className="grid grid-cols-4 items-center gap-4">
                          <Label htmlFor="description" className="text-right">
                            Description
                          </Label>
                          <Input
                            id="description"
                            value={newGroupDesc}
                            onChange={(e) => setNewGroupDesc(e.target.value)}
                            className="col-span-3"
                          />
                        </div>
                      </div>
                      <Button onClick={handleCreateGroup} variant="default">
                        Create Group
                      </Button>
                    </DialogContent>
                  </Dialog>

                  <Dialog>
                    <DialogTrigger asChild>
                      <Button variant="outline" className="text-primary border-border">
                        <Upload className="mr-2 h-4 w-4" />
                        Import Rules
                      </Button>
                    </DialogTrigger>
                    <DialogContent className="bg-card border-border text-foreground sm:max-w-[625px]">
                      <DialogHeader>
                        <DialogTitle>Import Detection Rules</DialogTitle>
                        <DialogDescription>
                          Choose how you want to import detection rules
                        </DialogDescription>
                      </DialogHeader>
                      
                      <Tabs defaultValue="repo" className="w-full">
                        <TabsList className="grid w-full grid-cols-3">
                          <TabsTrigger value="repo">Clone Repository</TabsTrigger>
                          <TabsTrigger value="zip">Upload ZIP</TabsTrigger>
                          <TabsTrigger value="single">Single Rule</TabsTrigger>
                        </TabsList>
                        
                        <TabsContent value="repo">
                          <Card>
                            <CardHeader>
                              <CardTitle>Clone Detection Repository</CardTitle>
                              <CardDescription>
                                Import rules from known detection repositories
                              </CardDescription>
                            </CardHeader>
                            <CardContent className="space-y-4">
                              <Select
                                value={selectedRepo}
                                onValueChange={setSelectedRepo}
                              >
                                <SelectTrigger>
                                  <SelectValue placeholder="Select a repository" />
                                </SelectTrigger>
                                <SelectContent>
                                  {DETECTION_REPOS.map((repo) => (
                                    <SelectItem key={repo.url} value={repo.url}>
                                      {repo.name} - {repo.type.toUpperCase()}
                                    </SelectItem>
                                  ))}
                                </SelectContent>
                              </Select>
                              
                              {selectedRepo && (
                                <>
                                  <p className="text-sm text-muted-foreground">
                                    {DETECTION_REPOS.find(r => r.url === selectedRepo)?.description}
                                  </p>
                                  
                                  {DETECTION_REPOS.find(r => r.url === selectedRepo)?.libraryTypes && (
                                    <Select
                                      value={selectedLibraryType}
                                      onValueChange={setSelectedLibraryType}
                                    >
                                      <SelectTrigger>
                                        <SelectValue placeholder="Select library type" />
                                      </SelectTrigger>
                                      <SelectContent>
                                        {DETECTION_REPOS.find(r => r.url === selectedRepo)?.libraryTypes?.map((lib) => (
                                          <SelectItem key={lib.value} value={lib.value}>
                                            {lib.name}
                                            <span className="ml-2 text-xs text-muted-foreground">
                                              {lib.description}
                                            </span>
                                          </SelectItem>
                                        ))}
                                      </SelectContent>
                                    </Select>
                                  )}
                                </>
                              )}
                            </CardContent>
                            <CardFooter>
                              <Button 
                                onClick={handleCloneRepository}
                                disabled={!selectedRepo || isCloning}
                                variant="default"
                              >
                                {isCloning ? (
                                  <>
                                    <Loader2 className="h-4 w-4 animate-spin mr-2" />
                                    Cloning...
                                  </>
                                ) : (
                                  <>
                                    <GitFork className="mr-2 h-4 w-4" />
                                    Clone Repository
                                  </>
                                )}
                              </Button>
                            </CardFooter>
                          </Card>
                        </TabsContent>
                        
                        <TabsContent value="zip">
                          <Card>
                            <CardHeader>
                              <CardTitle>Upload ZIP Archive</CardTitle>
                              <CardDescription>
                                Import multiple rules from a ZIP file
                              </CardDescription>
                            </CardHeader>
                            <CardContent>
                              <Input
                                ref={fileInputRef}
                                type="file"
                                accept=".zip"
                                onChange={handleZipUpload}
                                className="cursor-pointer"
                              />
                            </CardContent>
                          </Card>
                        </TabsContent>
                        
                        <TabsContent value="single">
                          <Card>
                            <CardHeader>
                              <CardTitle>Add Single Rule</CardTitle>
                              <CardDescription>
                                Paste a single detection rule
                              </CardDescription>
                            </CardHeader>
                            <CardContent className="space-y-4">
                              <Select
                                value={ruleType}
                                onValueChange={(value: "yara" | "sigma" | "suricata") => setRuleType(value)}
                              >
                                <SelectTrigger>
                                  <SelectValue placeholder="Select rule type" />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="yara">YARA</SelectItem>
                                  <SelectItem value="sigma">Sigma</SelectItem>
                                  <SelectItem value="suricata">Suricata</SelectItem>
                                </SelectContent>
                              </Select>
                              <Textarea
                                value={singleRule}
                                onChange={(e) => setSingleRule(e.target.value)}
                                placeholder="Paste your rule here..."
                                className="min-h-[200px] font-mono"
                              />
                            </CardContent>
                            <CardFooter>
                              <Button 
                                onClick={handleSingleRuleUpload}
                                disabled={!singleRule.trim()}
                              >
                                <FileUp className="mr-2 h-4 w-4" />
                                Upload Rule
                              </Button>
                            </CardFooter>
                          </Card>
                        </TabsContent>
                      </Tabs>
                    </DialogContent>
                  </Dialog>
                </div>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex justify-between mb-4">
                <div className="relative w-1/3">
                  <Search className="absolute left-2 top-2.5 h-4 w-4 text-primary" />
                  <Input
                    placeholder="Search detections..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-8"
                  />
                </div>
                <div className="flex gap-2">
                  {['YARA', 'SIGMA', 'SURICATA'].map(type => (
                    <Badge
                      key={type}
                      variant={selectedType === type ? 'default' : 'outline'}
                      className="cursor-pointer"
                      onClick={() => setSelectedType(selectedType === type ? null : type)}
                    >
                      {type}
                    </Badge>
                  ))}
                  {selectedType && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setSelectedType(null)}
                      className="text-primary hover:text-primary/90"
                    >
                      <X className="h-4 w-4" />
                    </Button>
                  )}
                </div>
              </div>
              <div ref={listRef} className="h-[500px] overflow-auto pr-4">
                {isLoading ? (
                  <div className="flex justify-center py-8">
                    <Loader2 className="h-8 w-8 animate-spin text-primary" />
                  </div>
                ) : filteredDetections.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">
                    No detections found
                  </div>
                ) : (
                  <div
                    className="relative w-full"
                    style={{ height: listVirtualizer.getTotalSize() }}
                  >
                    {listVirtualizer.getVirtualItems().map((virtualRow) => {
                      const detection = filteredDetections[virtualRow.index]
                      return (
                        <div
                          key={String(detection.id)}
                          data-index={virtualRow.index}
                          ref={listVirtualizer.measureElement}
                          className="absolute left-0 w-full pb-4"
                          style={{ transform: `translateY(${virtualRow.start}px)` }}
                        >
                          <DetectionItem
                            detection={detection}
                            isSelected={selectedDetections.includes(String(detection.id))}
                            onSelect={handleSelectDetection}
                            onView={handleViewDetection}
                          />
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
          <DetectionRuleBrowser
            detection={viewingDetection}
            loading={ruleBrowserLoading}
            open={ruleBrowserOpen}
            onOpenChange={(open) => {
              setRuleBrowserOpen(open)
              if (!open) {
                setViewingDetection(null)
                setRuleBrowserLoading(false)
              }
            }}
          />
        </TabsContent>

        <TabsContent value="groups">
          <Card className="bg-card border-border">
            <CardHeader>
              <CardTitle className="text-foreground">Detection Groups</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {isLoading ? (
                  <div className="flex justify-center py-8">
                    <Loader2 className="h-8 w-8 animate-spin text-primary" />
                  </div>
                ) : groups.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">
                    No groups created yet
                  </div>
                ) : (
                  groups.map(group => (
                    <Card key={group.id} className="bg-card border-border">
                      <CardContent className="p-4">
                        <h3 className="font-medium text-foreground mb-2">{group.name}</h3>
                        <p className="text-sm text-muted-foreground mb-4">{group.description}</p>
                        <div className="flex flex-wrap gap-2">
                          <Badge variant="outline">
                            {group.detection_count} Rules
                          </Badge>
                        </div>
                      </CardContent>
                    </Card>
                  ))
                )}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
} 