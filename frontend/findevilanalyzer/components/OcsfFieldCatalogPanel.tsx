"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  BookOpen,
  ExternalLink,
  Search,
} from "lucide-react";
import { apiFetch } from "@/lib/api-client";
import type {
  CatalogErrorBody,
  ClassDescriptor,
  FieldDescriptor,
  OcsfCatalogDocument,
  OcsfCatalogListResponse,
  OcsfCatalogSummary,
} from "@/lib/ocsf-catalog";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";

function matchesQuery(field: FieldDescriptor, query: string, prefix?: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  const fullPath = prefix ? `${prefix}.${field.path}` : field.path;
  return (
    fullPath.toLowerCase().includes(q) ||
    field.path.toLowerCase().includes(q) ||
    field.description.toLowerCase().includes(q) ||
    field.type.toLowerCase().includes(q)
  );
}

function IdTile({
  label,
  value,
  hint,
  className,
}: {
  label: string;
  value: string | number;
  hint?: string;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "rounded-md border bg-muted/40 px-3 py-2 min-w-[7.5rem]",
        className
      )}
    >
      <p className="text-[11px] uppercase tracking-wide text-muted-foreground font-medium">
        {label}
      </p>
      <p className="font-mono text-xl font-semibold tabular-nums leading-tight mt-0.5">
        {value}
      </p>
      {hint ? (
        <p className="text-xs text-muted-foreground mt-0.5">{hint}</p>
      ) : null}
    </div>
  );
}

function FieldRows({
  fields,
  pathPrefix,
  query,
  emptyLabel,
}: {
  fields: FieldDescriptor[];
  pathPrefix?: string;
  query: string;
  emptyLabel: string;
}) {
  const filtered = fields.filter((field) =>
    matchesQuery(field, query, pathPrefix)
  );
  if (filtered.length === 0) {
    return <p className="text-sm text-muted-foreground py-4">{emptyLabel}</p>;
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-[28%]">OCSF path</TableHead>
          <TableHead className="w-[12%]">Type</TableHead>
          <TableHead className="w-[10%]">Required</TableHead>
          <TableHead>Description</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {filtered.map((field) => {
          const fullPath = pathPrefix
            ? `${pathPrefix}.${field.path}`
            : field.path;
          return (
            <TableRow key={fullPath}>
              <TableCell className="font-mono text-xs align-top">
                <span className="text-foreground">{fullPath}</span>
                {field.applies_to_class_uids?.length ? (
                  <p className="text-[11px] text-muted-foreground mt-1">
                    class_uid{" "}
                    {field.applies_to_class_uids.join(", ")}
                  </p>
                ) : null}
              </TableCell>
              <TableCell className="text-xs align-top">{field.type}</TableCell>
              <TableCell className="align-top">
                {field.required ? (
                  <Badge variant="secondary" className="text-[10px]">
                    required
                  </Badge>
                ) : (
                  <span className="text-xs text-muted-foreground">optional</span>
                )}
              </TableCell>
              <TableCell className="text-sm align-top">
                {field.description}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

function ClassMappingCard({
  cls,
  activityCount,
}: {
  cls: ClassDescriptor;
  activityCount: number;
}) {
  return (
    <div className="rounded-lg border p-4 flex flex-col gap-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0">
          <p className="text-xs uppercase tracking-wide text-muted-foreground">
            OCSF class
          </p>
          <p className="text-lg font-semibold leading-tight">{cls.name}</p>
          {cls.description ? (
            <p className="text-sm text-muted-foreground">{cls.description}</p>
          ) : null}
        </div>
        {cls.schema_url ? (
          <a
            href={cls.schema_url}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-sm text-primary hover:underline shrink-0"
          >
            <ExternalLink className="size-3.5" />
            schema.ocsf.io
          </a>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-2">
        <IdTile label="class_uid" value={cls.class_uid} hint={cls.name} />
        {typeof cls.category_uid === "number" ? (
          <IdTile
            label="category_uid"
            value={cls.category_uid}
            hint="OCSF category"
          />
        ) : null}
        {activityCount > 0 ? (
          <IdTile
            label="activities"
            value={activityCount}
            hint="mapped below"
          />
        ) : null}
      </div>
    </div>
  );
}

export default function OcsfFieldCatalogPanel() {
  const [summaries, setSummaries] = useState<OcsfCatalogSummary[]>([]);
  const [selectedType, setSelectedType] = useState<string>("");
  const [catalog, setCatalog] = useState<OcsfCatalogDocument | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [fieldQuery, setFieldQuery] = useState("");
  const [dispatchQuery, setDispatchQuery] = useState("");
  const [fieldTab, setFieldTab] = useState("objects");

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoadingList(true);
      setListError(null);
      try {
        const response = await apiFetch("/api/ocsf-catalog/");
        if (!response.ok) {
          throw new Error(`Failed to load catalog list (${response.status})`);
        }
        const data = (await response.json()) as OcsfCatalogListResponse;
        if (cancelled) return;
        setSummaries(data.results || []);
        const firstOk = (data.results || []).find(
          (row) => row.catalog_status === "ok"
        );
        if (firstOk) {
          setSelectedType(firstOk.artifact_type);
        } else if (data.results?.[0]) {
          setSelectedType(data.results[0].artifact_type);
        }
      } catch (err) {
        if (!cancelled) {
          setListError(
            err instanceof Error ? err.message : "Failed to load catalog list"
          );
        }
      } finally {
        if (!cancelled) setLoadingList(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!selectedType) {
      setCatalog(null);
      setDetailError(null);
      return;
    }
    const summary = summaries.find((row) => row.artifact_type === selectedType);
    if (summary && summary.catalog_status !== "ok") {
      setCatalog(null);
      setDetailError(
        summary.error ||
          `Catalog ${summary.catalog_status} for ${selectedType}`
      );
      return;
    }

    let cancelled = false;
    (async () => {
      setLoadingDetail(true);
      setDetailError(null);
      setCatalog(null);
      setFieldQuery("");
      setDispatchQuery("");
      setFieldTab("objects");
      try {
        const response = await apiFetch(
          `/api/ocsf-catalog/${encodeURIComponent(selectedType)}/`
        );
        const body = (await response.json()) as
          | OcsfCatalogDocument
          | CatalogErrorBody;
        if (cancelled) return;
        if (!response.ok) {
          const errBody = body as CatalogErrorBody;
          setDetailError(
            errBody.detail ||
              errBody.code ||
              `Failed to load catalog (${response.status})`
          );
          return;
        }
        setCatalog(body as OcsfCatalogDocument);
      } catch (err) {
        if (!cancelled) {
          setDetailError(
            err instanceof Error ? err.message : "Failed to load catalog"
          );
        }
      } finally {
        if (!cancelled) setLoadingDetail(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedType, summaries]);

  const selectedSummary = useMemo(
    () => summaries.find((row) => row.artifact_type === selectedType),
    [summaries, selectedType]
  );

  const activitiesByClass = useMemo(() => {
    const map = new Map<number, number>();
    for (const cls of catalog?.classes || []) {
      map.set(cls.class_uid, 0);
    }
    for (const row of catalog?.activity_mappings || []) {
      const targets =
        row.applies_to_class_uids?.length
          ? row.applies_to_class_uids
          : Array.from(map.keys());
      for (const uid of targets) {
        map.set(uid, (map.get(uid) || 0) + 1);
      }
    }
    return map;
  }, [catalog]);

  const filteredDispatch = useMemo(() => {
    const rows = catalog?.event_dispatch || [];
    if (!dispatchQuery) return rows;
    const q = dispatchQuery.toLowerCase();
    return rows.filter(
      (row) =>
        row.channel.toLowerCase().includes(q) ||
        String(row.event_id).includes(q) ||
        String(row.class_uid).includes(q) ||
        (row.notes || "").toLowerCase().includes(q) ||
        (row.dossier_path || "").toLowerCase().includes(q)
    );
  }, [catalog, dispatchQuery]);

  const objectFieldCount = useMemo(
    () =>
      (catalog?.objects || []).reduce(
        (sum, group) => sum + (group.fields?.length || 0),
        0
      ),
    [catalog]
  );

  const classNameByUid = useMemo(() => {
    const map = new Map<number, string>();
    for (const cls of catalog?.classes || []) {
      map.set(cls.class_uid, cls.name);
    }
    return map;
  }, [catalog]);

  if (loadingList) {
    return <p className="text-muted-foreground">Loading OCSF catalogs…</p>;
  }

  if (listError) {
    return (
      <div className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/5 p-4 text-sm">
        <AlertCircle className="mt-0.5 size-4 text-destructive" />
        <div>
          <p className="font-medium text-destructive">Unable to load catalogs</p>
          <p className="text-muted-foreground">{listError}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-2 w-full max-w-md">
          <label className="text-sm font-medium" htmlFor="ocsf-artifact">
            Forensic artifact
          </label>
          <Select value={selectedType} onValueChange={setSelectedType}>
            <SelectTrigger id="ocsf-artifact">
              <SelectValue placeholder="Select artifact" />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {summaries.map((row) => (
                  <SelectItem key={row.artifact_type} value={row.artifact_type}>
                    {row.title || row.artifact_type}
                    {row.catalog_status !== "ok"
                      ? ` — ${row.catalog_status}`
                      : ""}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">
            Declared OCSF emission for this parser — not live case data.
          </p>
        </div>
        {selectedSummary && selectedSummary.catalog_status !== "ok" ? (
          <Badge variant="destructive">{selectedSummary.catalog_status}</Badge>
        ) : null}
      </div>

      {detailError && (
        <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-4 text-sm">
          <AlertCircle className="mt-0.5 size-4 text-amber-600" />
          <div>
            <p className="font-medium">Mapping undocumented / catalog missing</p>
            <p className="text-muted-foreground">{detailError}</p>
          </div>
        </div>
      )}

      {loadingDetail && (
        <p className="text-muted-foreground">Loading catalog detail…</p>
      )}

      {catalog && !loadingDetail && (
        <div className="flex flex-col gap-6">
          {/* Mapping overview */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                <span className="font-mono text-xs rounded bg-muted px-1.5 py-0.5">
                  {catalog.artifact_type}
                </span>
                <ArrowRight className="size-3.5" />
                <span>OCSF {catalog.ocsf_version}</span>
              </div>
              <CardTitle className="text-xl">{catalog.title}</CardTitle>
              <CardDescription>
                {catalog.notes?.trim() ||
                  `OCSF field inventory and class mapping for ${catalog.artifact_type}.`}
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="grid gap-3 md:grid-cols-2">
                {catalog.classes.map((cls) => (
                  <ClassMappingCard
                    key={cls.class_uid}
                    cls={cls}
                    activityCount={activitiesByClass.get(cls.class_uid) || 0}
                  />
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-4 text-sm">
                {catalog.documentation_md ? (
                  <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                    <BookOpen className="size-3.5" />
                    Narrative doc:{" "}
                    <span className="font-mono text-xs text-foreground">
                      {catalog.documentation_md}
                    </span>
                  </span>
                ) : null}
                {catalog.examples?.length ? (
                  <span className="text-muted-foreground">
                    {catalog.examples.length} sample fixture
                    {catalog.examples.length === 1 ? "" : "s"}
                  </span>
                ) : null}
              </div>
            </CardContent>
          </Card>

          {/* Activity: source → activity_id */}
          {(catalog.activity_mappings?.length || 0) > 0 && (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">
                  Activity mapping
                </CardTitle>
                <CardDescription>
                  How artifact-native values become OCSF{" "}
                  <span className="font-mono text-xs">activity_id</span> (and
                  usually{" "}
                  <span className="font-mono text-xs">
                    type_uid = class_uid × 100 + activity_id
                  </span>
                  ).
                </CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Artifact source</TableHead>
                      <TableHead className="w-10" />
                      <TableHead>activity_id</TableHead>
                      <TableHead>Meaning</TableHead>
                      <TableHead>Applies to class_uid</TableHead>
                      <TableHead>Example type_uid</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {catalog.activity_mappings!.map((row) => {
                      const classUids =
                        row.applies_to_class_uids?.length
                          ? row.applies_to_class_uids
                          : catalog.classes.map((c) => c.class_uid);
                      const primaryClass = classUids[0];
                      const typeUid =
                        typeof primaryClass === "number"
                          ? primaryClass * 100 + row.activity_id
                          : null;
                      return (
                        <TableRow
                          key={`${row.source}-${row.activity_id}-${classUids.join("-")}`}
                        >
                          <TableCell className="text-sm font-medium">
                            {row.source}
                          </TableCell>
                          <TableCell>
                            <ArrowRight className="size-3.5 text-muted-foreground" />
                          </TableCell>
                          <TableCell>
                            <span className="font-mono text-sm font-semibold tabular-nums">
                              {row.activity_id}
                            </span>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline">{row.meaning}</Badge>
                          </TableCell>
                          <TableCell className="text-xs">
                            {classUids.map((uid) => (
                              <div key={uid} className="font-mono">
                                {uid}
                                {classNameByUid.get(uid)
                                  ? ` · ${classNameByUid.get(uid)}`
                                  : ""}
                              </div>
                            ))}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {typeUid != null ? typeUid : "—"}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}

          {/* EVTX dispatch */}
          {(catalog.event_dispatch?.length || 0) > 0 && (
            <Card>
              <CardHeader className="pb-3 flex flex-col gap-3">
                <div>
                  <CardTitle className="text-base">
                    Event dispatch → class_uid
                  </CardTitle>
                  <CardDescription>
                    Windows (channel, Event ID) pairs map to an OCSF class.
                    Unlisted events fall back per catalog notes (often class
                    1008).
                  </CardDescription>
                </div>
                <div className="relative max-w-sm">
                  <Search className="absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
                  <Input
                    className="pl-8"
                    placeholder="Filter channel, event ID, or class_uid…"
                    value={dispatchQuery}
                    onChange={(e) => setDispatchQuery(e.target.value)}
                  />
                </div>
              </CardHeader>
              <CardContent>
                {filteredDispatch.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No dispatch rows match this filter.
                  </p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Channel</TableHead>
                        <TableHead>Event ID</TableHead>
                        <TableHead />
                        <TableHead>class_uid</TableHead>
                        <TableHead>activity_id</TableHead>
                        <TableHead>Notes</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredDispatch.map((row) => (
                        <TableRow
                          key={`${row.channel}-${row.event_id}-${row.class_uid}`}
                        >
                          <TableCell className="text-xs font-mono max-w-[220px] truncate">
                            {row.channel}
                          </TableCell>
                          <TableCell className="font-mono text-sm font-semibold tabular-nums">
                            {row.event_id}
                          </TableCell>
                          <TableCell>
                            <ArrowRight className="size-3.5 text-muted-foreground" />
                          </TableCell>
                          <TableCell>
                            <div className="font-mono text-sm font-semibold tabular-nums">
                              {row.class_uid}
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              {classNameByUid.get(row.class_uid) || "OCSF class"}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {typeof row.activity_id === "number"
                              ? row.activity_id
                              : "—"}
                          </TableCell>
                          <TableCell className="text-sm text-muted-foreground">
                            {row.notes || row.dossier_path || "—"}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          )}

          {/* Field inventory */}
          <Card>
            <CardHeader className="pb-3 flex flex-col gap-3">
              <div>
                <CardTitle className="text-base">Field inventory</CardTitle>
                <CardDescription>
                  Paths relative to the OCSF event. Object fields use{" "}
                  <span className="font-mono text-xs">object.field</span>;
                  unmapped uses{" "}
                  <span className="font-mono text-xs">unmapped.*</span>; uploader
                  fields are added at Elasticsearch index time.
                </CardDescription>
              </div>
              <div className="relative max-w-sm">
                <Search className="absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
                <Input
                  className="pl-8"
                  placeholder="Search OCSF paths…"
                  value={fieldQuery}
                  onChange={(e) => setFieldQuery(e.target.value)}
                />
              </div>
            </CardHeader>
            <CardContent>
              <Tabs value={fieldTab} onValueChange={setFieldTab}>
                <TabsList className="mb-4 flex h-auto flex-wrap justify-start gap-1">
                  <TabsTrigger value="objects">
                    Objects ({objectFieldCount})
                  </TabsTrigger>
                  <TabsTrigger value="unmapped">
                    Unmapped ({catalog.unmapped?.length || 0})
                  </TabsTrigger>
                  <TabsTrigger value="uploader">
                    Uploader ({catalog.uploader_fields?.length || 0})
                  </TabsTrigger>
                  {(catalog.examples?.length || 0) > 0 ? (
                    <TabsTrigger value="examples">
                      Examples ({catalog.examples.length})
                    </TabsTrigger>
                  ) : null}
                </TabsList>

                <TabsContent value="objects" className="flex flex-col gap-6">
                  {(catalog.objects || []).length === 0 ? (
                    <p className="text-sm text-muted-foreground">
                      No standard OCSF objects declared (classification +
                      unmapped only).
                    </p>
                  ) : (
                    catalog.objects.map((group) => (
                      <div key={group.name} className="flex flex-col gap-2">
                        <div className="flex flex-wrap items-baseline gap-2">
                          <h3 className="text-sm font-semibold font-mono">
                            {group.name}
                          </h3>
                          <span className="text-xs text-muted-foreground">
                            → paths like{" "}
                            <span className="font-mono">
                              {group.name}.…
                            </span>
                          </span>
                          {group.applies_to_class_uids?.length ? (
                            <Badge variant="outline" className="text-[10px]">
                              class_uid{" "}
                              {group.applies_to_class_uids.join(", ")}
                            </Badge>
                          ) : null}
                        </div>
                        {group.description ? (
                          <p className="text-sm text-muted-foreground">
                            {group.description}
                          </p>
                        ) : null}
                        <FieldRows
                          fields={group.fields}
                          pathPrefix={group.name}
                          query={fieldQuery}
                          emptyLabel="No fields match this search."
                        />
                      </div>
                    ))
                  )}
                </TabsContent>

                <TabsContent value="unmapped">
                  <FieldRows
                    fields={catalog.unmapped || []}
                    pathPrefix="unmapped"
                    query={fieldQuery}
                    emptyLabel={
                      (catalog.unmapped || []).length === 0
                        ? "No unmapped fields declared."
                        : "No fields match this search."
                    }
                  />
                </TabsContent>

                <TabsContent value="uploader">
                  <FieldRows
                    fields={catalog.uploader_fields || []}
                    query={fieldQuery}
                    emptyLabel={
                      (catalog.uploader_fields || []).length === 0
                        ? "No uploader fields declared."
                        : "No fields match this search."
                    }
                  />
                </TabsContent>

                {(catalog.examples?.length || 0) > 0 ? (
                  <TabsContent value="examples">
                    <ul className="flex flex-col gap-2">
                      {catalog.examples.map((ex) => (
                        <li
                          key={ex}
                          className="font-mono text-xs rounded-md border bg-muted/30 px-3 py-2"
                        >
                          {ex}
                        </li>
                      ))}
                    </ul>
                  </TabsContent>
                ) : null}
              </Tabs>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
