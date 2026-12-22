"use client"

import * as React from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { ArrowLeft, Loader2, Play, Save } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"
import { useToast } from "@/hooks/use-toast"
import { apiFetch } from "@/lib/api-client"
import {
  fetchCurrentUserShared,
  fetchOrganizationsShared,
} from "@/lib/shared-api-cache"
import {
  ALL_HOSTS_VALUE,
  compileDetectionSigma,
  createPlatformDetection,
  listDetectionLogSources,
  testDetection,
  updatePlatformDetection,
  canSavePlatformDetection,
  detectionEditorHref,
  detectionTestHostOptions,
  detectionTestPreview,
  applyLogSourceToSigmaContent,
  logSourceIdFromSigmaContent,
  looksLikeStarterSigma,
  newDetectionRuleId,
  starterSigmaYaml,
  titleFromSigmaContent,
  type CompileResponse,
  type DetectionLogSource,
  type DetectionTestRecord,
} from "@/lib/detection-editor"
import { type DetectionLibraryDetail } from "@/lib/detection-library"
import { orgEsqlSearchHref, orgSearchDocumentHref } from "@/lib/org-search-href"
import { HighlightedText } from "@/components/HighlightedText"
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import type { Organization } from "@/types/Organization"

type HostOption = { value: string; label: string }

export function DetectionEditor({
  detection,
}: {
  detection: DetectionLibraryDetail | null
}) {
  const router = useRouter()
  const { toast } = useToast()
  const isNew = detection == null
  const [isStaff, setIsStaff] = React.useState(false)
  const [ruleId] = React.useState(() => newDetectionRuleId())
  const [content, setContent] = React.useState(detection?.content || "")
  const [logSources, setLogSources] = React.useState<DetectionLogSource[]>([])
  const [logSource, setLogSource] = React.useState("")
  const [compile, setCompile] = React.useState<CompileResponse | null>(null)
  const [compiling, setCompiling] = React.useState(false)
  const [saving, setSaving] = React.useState(false)
  const [testing, setTesting] = React.useState(false)
  const [orgs, setOrgs] = React.useState<Organization[]>([])
  const [orgId, setOrgId] = React.useState<string>("")
  const [hosts, setHosts] = React.useState<HostOption[]>([])
  const [host, setHost] = React.useState(ALL_HOSTS_VALUE)
  const [records, setRecords] = React.useState<DetectionTestRecord[]>([])
  const [testError, setTestError] = React.useState<string | null>(null)

  React.useEffect(() => {
    void (async () => {
      try {
        const [me, ls, orgsResult] = await Promise.all([
          fetchCurrentUserShared<{ is_staff?: boolean }>(),
          listDetectionLogSources(),
          fetchOrganizationsShared().catch(() => null),
        ])
        if (me) {
          setIsStaff(Boolean(me.is_staff))
        }
        setLogSources(ls)
        if (isNew) {
          const initialSource = ls.some((row) => row.id === "evtx") ? "evtx" : ls[0]?.id || "evtx"
          setLogSource(initialSource)
          setContent(
            starterSigmaYaml({
              logSourceId: initialSource,
              ruleId,
            })
          )
        } else {
          setLogSource(logSourceIdFromSigmaContent(detection?.content || "", ls))
        }
        if (orgsResult) {
          const data = orgsResult as Organization[]
          setOrgs(Array.isArray(data) ? data : [])
          if (Array.isArray(data) && data.length === 1) {
            setOrgId(String(data[0].id))
          }
        }
      } catch (error) {
        console.error(error)
        setLogSource((current) => current || "evtx")
        if (isNew) {
          setContent((current) =>
            current ||
            starterSigmaYaml({
              logSourceId: "evtx",
              ruleId,
            })
          )
        }
      }
    })()
    // Infer dropdown from saved YAML once; user changes are local state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  React.useEffect(() => {
    if (!orgId) {
      setHosts([{ value: ALL_HOSTS_VALUE, label: "All hosts" }])
      setHost(ALL_HOSTS_VALUE)
      return
    }
    void (async () => {
      try {
        const res = await apiFetch(`/api/organizations/${orgId}/systems/`)
        if (!res.ok) return
        const data = (await res.json()) as Array<{
          id: number
          name?: string
          hostname?: string
          folder_path?: string
          system_name_for_es?: string
          pipeline_status?: string
        }>
        const options = detectionTestHostOptions(Array.isArray(data) ? data : [])
        setHosts(options)
        setHost((current) =>
          options.some((row) => row.value === current) ? current : ALL_HOSTS_VALUE
        )
      } catch (error) {
        console.error(error)
      }
    })()
  }, [orgId])

  React.useEffect(() => {
    if (!logSource) return
    const handle = window.setTimeout(() => {
      void (async () => {
        setCompiling(true)
        try {
          const result = await compileDetectionSigma({
            content,
            log_source: logSource || undefined,
          })
          setCompile(result)
        } catch (error) {
          setCompile({
            valid: false,
            errors: [error instanceof Error ? error.message : "Compile failed"],
            esql: null,
            index: null,
            logsource: null,
          })
        } finally {
          setCompiling(false)
        }
      })()
    }, 400)
    return () => window.clearTimeout(handle)
  }, [content, logSource])

  const handleContentChange = (next: string) => {
    setContent(next)
    if (!logSources.length) return
    const inferred = logSourceIdFromSigmaContent(next, logSources)
    if (inferred && inferred !== logSource) setLogSource(inferred)
  }

  const handleLogSourceChange = (next: string) => {
    setLogSource(next)
    if (looksLikeStarterSigma(content, { logSourceId: logSource || "evtx", ruleId })) {
      setContent(
        starterSigmaYaml({
          logSourceId: next,
          ruleId,
          title: titleFromSigmaContent(content),
        })
      )
      return
    }
    setContent(applyLogSourceToSigmaContent(content, next))
  }
  const canSave = canSavePlatformDetection({
    isStaff,
    isNew,
    sourceRepo: detection?.source_repo,
  })
  const canTest = Boolean(orgId)
  const compiledQuery = compile?.esql || ""

  const handleSave = async () => {
    if (!canSave) return
    setSaving(true)
    try {
      if (isNew) {
        const created = await createPlatformDetection({
          content,
          log_source: logSource,
        })
        toast({ title: "Saved", description: "Detection added to the platform pack." })
        router.replace(detectionEditorHref(created.detection.id))
      } else {
        await updatePlatformDetection(Number(detection.id), {
          content,
          log_source: logSource,
        })
        toast({ title: "Saved", description: "Detection updated." })
      }
    } catch (error) {
      toast({
        title: "Save failed",
        description: error instanceof Error ? error.message : "Could not save",
        variant: "destructive",
      })
    } finally {
      setSaving(false)
    }
  }

  const handleTest = async () => {
    if (!canTest) return
    setTesting(true)
    setTestError(null)
    try {
      const result = await testDetection({
        organization_id: Number(orgId),
        host: host === ALL_HOSTS_VALUE ? "*" : host,
        content,
        log_source: logSource,
      })
      setRecords(result.records || [])
    } catch (error) {
      const message = error instanceof Error ? error.message : "Test failed"
      setRecords([])
      setTestError(message)
      toast({
        title: "Test failed",
        description: message,
        variant: "destructive",
      })
    } finally {
      setTesting(false)
    }
  }

  const handleOpenSearch = () => {
    if (!isStaff || !compiledQuery || !orgId) return
    const href = orgEsqlSearchHref(orgId, {
      q: compiledQuery,
      host: host === ALL_HOSTS_VALUE ? undefined : host,
      index: compile?.index || logSources.find((row) => row.id === logSource)?.index,
    })
    window.open(href, "_blank", "noopener,noreferrer")
  }

  return (
    <div className="flex h-[calc(100vh-4rem)] min-h-[36rem] flex-col gap-3 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Button variant="ghost" size="sm" asChild>
            <Link href="/detections">
              <ArrowLeft className="mr-2 size-4" />
              Detection library
            </Link>
          </Button>
          <h1 className="text-xl font-semibold">
            {isNew ? "Create Detection" : detection.name}
          </h1>
          {!canSave && !isNew && (
            <Badge variant="secondary">Imported — Test only</Badge>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={handleOpenSearch} disabled={!isStaff || !compiledQuery || !orgId}>
            Open in ES|QL search
          </Button>
          <Button
            onClick={handleSave}
            disabled={!canSave || saving}
            title={
              canSave
                ? undefined
                : "Save is limited to platform-pack Detections. Test still runs this buffer."
            }
          >
            {saving ? <Loader2 className="mr-2 size-4 animate-spin" /> : <Save className="mr-2 size-4" />}
            Save
          </Button>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-4">
        <div className="flex flex-col gap-2">
          <Label htmlFor="detection-log-source">Log source</Label>
          <Select value={logSource || undefined} onValueChange={handleLogSourceChange}>
            <SelectTrigger id="detection-log-source">
              <SelectValue placeholder="Log source" />
            </SelectTrigger>
            <SelectContent>
              {logSources.map((row) => (
                <SelectItem key={row.id} value={row.id}>
                  {row.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor="detection-org">Organization</Label>
          <Select value={orgId} onValueChange={setOrgId}>
            <SelectTrigger id="detection-org">
              <SelectValue placeholder="Select organization" />
            </SelectTrigger>
            <SelectContent>
              {orgs.map((org) => (
                <SelectItem key={org.id} value={String(org.id)}>
                  {org.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor="detection-host">Host</Label>
          <Select value={host || ALL_HOSTS_VALUE} onValueChange={setHost} disabled={!orgId}>
            <SelectTrigger id="detection-host">
              <SelectValue placeholder="Select host" />
            </SelectTrigger>
            <SelectContent>
              {hosts.map((row) => (
                <SelectItem key={row.value} value={row.value}>
                  {row.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex items-end">
          <Button className="w-full" onClick={handleTest} disabled={!canTest || testing}>
            {testing ? <Loader2 className="mr-2 size-4 animate-spin" /> : <Play className="mr-2 size-4" />}
            Test
          </Button>
        </div>
      </div>

      <ResizablePanelGroup direction="horizontal" className="min-h-[20rem] flex-1 rounded-lg border">
        <ResizablePanel defaultSize={50} minSize={30}>
          <div className="flex h-full flex-col">
            <div className="border-b px-3 py-2 text-sm text-muted-foreground">Sigma</div>
            <Textarea
              value={content}
              onChange={(event) => handleContentChange(event.target.value)}
              className="h-full min-h-0 resize-none rounded-none border-0 font-mono text-sm"
            />
          </div>
        </ResizablePanel>
        <ResizableHandle withHandle />
        <ResizablePanel defaultSize={50} minSize={30}>
          <div className="flex h-full flex-col">
            <div className="flex items-center justify-between border-b px-3 py-2 text-sm text-muted-foreground">
              <span>ES|QL preview</span>
              {compiling && <Loader2 className="size-3 animate-spin" />}
            </div>
            <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap bg-muted/40 p-3 font-mono text-sm">
              {compiledQuery || (compile?.errors?.length ? compile.errors.join("\n") : "Compile a Sigma rule to preview ES|QL.")}
            </pre>
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>

      {compile && !compile.valid && compile.errors.length > 0 && (
        <p className="text-sm text-destructive">{compile.errors.join("; ")}</p>
      )}
      {testError && (
        <p className="text-sm text-destructive break-words font-mono">{testError}</p>
      )}

      <div className="flex max-h-[16rem] min-h-0 shrink-0 flex-col overflow-hidden rounded-lg border">
        <div className="border-b px-3 py-1.5 text-xs text-muted-foreground">
          {records.length > 0
            ? `${records.length} match${records.length === 1 ? "" : "es"} (does not write Findings)`
            : "Test preview (does not write Findings)"}
        </div>
        <div className="min-h-0 flex-1 overflow-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="h-8">First</TableHead>
              <TableHead className="h-8">Last</TableHead>
              <TableHead className="h-8">Host</TableHead>
              <TableHead className="h-8">Count</TableHead>
              <TableHead className="h-8">Evidence</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {records.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-1.5 text-muted-foreground">
                  {testError
                    ? "Test failed — see the error above."
                    : canTest
                      ? "Run Test to preview matching records."
                      : "Pick an Organization to Test."}
                </TableCell>
              </TableRow>
            ) : (
              records.map((row) => {
                const href =
                  orgId && row._id
                    ? orgSearchDocumentHref(orgId, { docId: row._id, index: row.index })
                    : null
                const preview = detectionTestPreview(row, content)
                const hostLabel = row.system_name || (host === ALL_HOSTS_VALUE ? "—" : host)
                return (
                <TableRow key={row._id || `${row.index}-${row.time}`}>
                  <TableCell className="py-1.5 whitespace-nowrap font-mono text-xs">
                    {href ? (
                      <Link href={href} className="underline-offset-2 hover:underline">
                        {preview.timeLabel}
                      </Link>
                    ) : (
                      preview.timeLabel
                    )}
                  </TableCell>
                  <TableCell className="py-1.5 whitespace-nowrap font-mono text-xs">
                    {preview.lastLabel || "—"}
                  </TableCell>
                  <TableCell className="py-1.5 text-sm">
                    {hostLabel}
                    {row.index ? (
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {` · ${row.index}`}
                      </span>
                    ) : null}
                  </TableCell>
                  <TableCell className="py-1.5 font-mono text-xs">
                    {preview.eventLabel || "—"}
                  </TableCell>
                  <TableCell className="max-w-2xl py-1.5">
                    <div className="line-clamp-2 font-mono text-xs leading-snug">
                      <HighlightedText
                        className="whitespace-normal"
                        text={preview.evidenceText}
                        spans={preview.highlightSpans}
                      />
                    </div>
                  </TableCell>
                </TableRow>
                )
              })
            )}
          </TableBody>
        </Table>
        </div>
      </div>
    </div>
  )
}
