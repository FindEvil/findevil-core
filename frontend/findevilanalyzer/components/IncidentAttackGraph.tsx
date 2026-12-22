'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import ReactFlow, {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlowProvider,
  getBezierPath,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type EdgeTypes,
  type Node,
  type NodeProps,
  type NodeTypes,
} from 'reactflow';
import 'reactflow/dist/style.css';
import {
  ArrowRight,
  BookmarkCheck,
  BookmarkPlus,
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Filter,
  Globe,
  Link2,
  Loader2,
  MessageSquare,
  Monitor,
  Pause,
  Play,
  Plus,
  RotateCcw,
  Server,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { SheetDescription, SheetTitle } from '@/components/ui/sheet';
import { AcquireWizard } from '@/components/acquire/AcquireWizard';
import type { SearchResult } from '@/components/SearchResults';
import { ResizableDetailSheet } from '@/components/ResizableDetailSheet';
import { getArtifactInfo } from '@/lib/artifacts';
import {
  ATTACK_NODE_HEIGHT,
  ATTACK_NODE_WIDTH,
  ATTACK_TACTICS,
  TACTIC_ORDER,
  buildAttackGraph,
  buildAttackGraphSvg,
  type AttackEdgeModel,
  type AttackGraphSystemInput,
  type AttackNodeModel,
  type AttackTactic,
} from '@/lib/incident-attack-graph';
import {
  buildGapSearchHref,
  extractEventPlainSummary,
  formatIncidentUtcTimestamp,
} from '@/lib/incident-timeline-model';
import {
  fetchOverlayCases,
  fetchOverlayDetections,
  saveIncidentGraphState,
  type CustomGraphEdge,
  type IncidentGraphState,
  type IncidentMilestone,
  type NodeRoleBadge,
  type OverlayDetectionFinding,
} from '@/lib/incident-timeline-phase2-api';
import type { InvestigationCase } from '@/lib/investigation-cases-api';
import { orgSearchHref } from '@/lib/org-search-href';
import {
  recordCommentPresenceKey,
  type LatestCommentPreview,
} from '@/lib/record-comment-keys';
import { cn } from '@/lib/utils';

type NodeRenderData = {
  model: AttackNodeModel;
  selected: boolean;
  dimmed: boolean;
  onInspect: (nodeId: string) => void;
};

type EdgeRenderData = {
  model: AttackEdgeModel;
  selected: boolean;
  dimmed: boolean;
  onInspect: (edgeId: string) => void;
};

const ROLE_BADGE_META: Record<
  Exclude<NodeRoleBadge, ''>,
  { label: string; className: string }
> = {
  patient_zero: {
    label: 'Patient Zero',
    className: 'border-rose-500/60 bg-rose-500/25 text-rose-200',
  },
  crown_jewel: {
    label: 'Crown Jewel',
    className: 'border-amber-500/60 bg-amber-500/25 text-amber-200',
  },
  contained: {
    label: 'Contained',
    className: 'border-emerald-500/60 bg-emerald-500/25 text-emerald-200',
  },
};

const HANDLE_CLS =
  '!w-2 !h-2 !border !border-background !bg-violet-400/80 opacity-0 group-hover:opacity-100 transition-opacity';

function AttackNodeCard({ data }: NodeProps<NodeRenderData>) {
  const { model, selected, dimmed, onInspect } = data;
  const isExternal = model.kind === 'external';
  const isObserved = model.kind === 'observed';
  const isOverlay = model.origin === 'detection' || model.origin === 'case';
  const Icon = isExternal
    ? Globe
    : isObserved
      ? Server
      : model.tactics.includes('defense_evasion')
        ? ShieldAlert
        : Monitor;

  const borderClass = selected
    ? 'border-violet-400 ring-2 ring-violet-500/40 shadow-lg shadow-violet-500/20'
    : isExternal
      ? 'border-sky-500/60 bg-sky-950/25'
      : isObserved
        ? 'border-dashed border-amber-500/65 bg-amber-950/15'
        : isOverlay
          ? 'border-dashed border-violet-400/55 bg-violet-950/15'
          : model.maliciousCount > 0
            ? 'border-rose-500/55 bg-card'
            : 'border-violet-500/45 bg-card';

  const iconColor = isExternal
    ? 'text-sky-300'
    : isObserved
      ? 'text-amber-300'
      : isOverlay
        ? 'text-violet-300'
        : model.maliciousCount > 0
          ? 'text-rose-400'
          : 'text-violet-300';

  const roleMeta = model.badge ? ROLE_BADGE_META[model.badge] : null;

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onInspect(model.id);
      }}
      style={{ width: ATTACK_NODE_WIDTH, height: ATTACK_NODE_HEIGHT }}
      className={cn(
        'group relative flex flex-col justify-between rounded-xl border-[1.5px] px-3 py-2.5 text-left shadow-md transition-all hover:shadow-lg',
        borderClass,
        dimmed ? 'opacity-20' : 'opacity-100'
      )}
    >
      <Handle type="target" position={Position.Left} className={HANDLE_CLS} />
      <Handle type="source" position={Position.Right} className={HANDLE_CLS} />

      {/* Top role pill floating subtly on top edge when annotated */}
      {roleMeta && (
        <span
          className={cn(
            'absolute -top-2.5 left-3 rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide leading-none shadow-sm',
            roleMeta.className
          )}
        >
          {roleMeta.label}
        </span>
      )}

      {/* Top line: icon + hostname + verdict counts */}
      <div className="flex items-center justify-between gap-2 min-w-0">
        <div className="flex items-center gap-2 min-w-0">
          <Icon className={cn('h-4 w-4 shrink-0', iconColor)} />
          <span className="truncate text-[13px] font-semibold text-foreground">
            {model.label}
          </span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {model.maliciousCount > 0 && (
            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none text-rose-300 border border-rose-500/40">
              {model.maliciousCount}M
            </span>
          )}
          {model.suspiciousCount > 0 && (
            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none text-amber-300 border border-amber-500/40">
              {model.suspiciousCount}S
            </span>
          )}
        </div>
      </div>

      {/* Subtitle: IP / role */}
      <div className="flex items-center justify-between gap-1.5 min-w-0">
        <span className="truncate font-mono text-[11px] text-muted-foreground">
          {model.subtitle}
        </span>
        <div className="flex items-center gap-1 shrink-0">
          {model.inChecklist && (
            <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-emerald-300">
              Queued
            </span>
          )}
          {isOverlay ? (
            <span className="rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-violet-300">
              {model.origin === 'detection' ? 'Detection' : 'Case IOC'}
            </span>
          ) : isObserved ? (
            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-amber-300">
              Observed
            </span>
          ) : isExternal ? (
            <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-sky-300">
              External
            </span>
          ) : null}
        </div>
      </div>

      {/* Tactics + tools row */}
      <div className="flex items-center gap-1 overflow-hidden">
        {model.tactics.slice(0, 2).map((t) => (
          <span
            key={t}
            className={cn(
              'shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-medium leading-none',
              ATTACK_TACTICS[t].badgeClass
            )}
          >
            {ATTACK_TACTICS[t].shortLabel}
          </span>
        ))}
        {model.tools[0] && (
          <span className="ml-auto truncate font-mono text-[10px] text-muted-foreground/90">
            {model.tools[0]}
          </span>
        )}
      </div>
    </button>
  );
}

function AttackFlowEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps<EdgeRenderData>) {
  if (!data) {
    const [fallbackPath] = getBezierPath({
      sourceX,
      sourceY,
      sourcePosition,
      targetX,
      targetY,
      targetPosition,
    });
    return <BaseEdge id={id} path={fallbackPath} markerEnd={markerEnd} />;
  }

  const { model, selected, dimmed, onInspect } = data;
  const tacticMeta = ATTACK_TACTICS[model.tactic];
  const primaryAccount = model.accounts[0]?.split('\\').pop() || null;

  const fanOffset =
    model.parallelCount > 1
      ? (model.parallelIndex - (model.parallelCount - 1) / 2) * 86
      : 0;
  const controlX = (sourceX + targetX) / 2;
  const controlY = (sourceY + targetY) / 2 + fanOffset;
  const edgePath =
    model.parallelCount > 1
      ? `M ${sourceX} ${sourceY} Q ${controlX} ${controlY} ${targetX} ${targetY}`
      : getBezierPath({
          sourceX,
          sourceY,
          sourcePosition,
          targetX,
          targetY,
          targetPosition,
        })[0];
  const labelX =
    model.parallelCount > 1
      ? 0.25 * sourceX + 0.5 * controlX + 0.25 * targetX
      : (sourceX + targetX) / 2;
  const labelY =
    model.parallelCount > 1
      ? 0.25 * sourceY + 0.5 * controlY + 0.25 * targetY
      : (sourceY + targetY) / 2;

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: tacticMeta.strokeHex,
          strokeWidth: selected ? 3 : model.isCustom ? 2.2 : 2,
          strokeOpacity: dimmed ? 0.12 : selected ? 1 : 0.85,
          strokeDasharray:
            model.isCustom ||
            model.tactic === 'lateral_movement' ||
            model.tactic === 'initial_access'
              ? model.isCustom
                ? '4 3'
                : '7 4'
              : undefined,
        }}
      />
      <EdgeLabelRenderer>
        <div
          style={{
            position: 'absolute',
            transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
            pointerEvents: 'all',
            zIndex: selected ? 50 : 10 + model.parallelIndex,
          }}
          className={cn('transition-opacity', dimmed ? 'opacity-15' : 'opacity-100')}
        >
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onInspect(model.id);
            }}
            className={cn(
              'flex flex-col items-center rounded-md border px-2 py-0.5 text-[10px] shadow-sm backdrop-blur-sm transition-all hover:scale-105 hover:z-50',
              selected
                ? 'border-violet-400 bg-slate-900 text-white ring-1 ring-violet-400/60'
                : 'border-border/90 bg-slate-950/95 text-slate-100 hover:border-slate-500'
            )}
            style={{
              borderColor: selected ? undefined : `${tacticMeta.strokeHex}88`,
            }}
          >
            <span className="flex items-center gap-1 whitespace-nowrap font-mono font-medium">
              {model.firstStep > 0 && (
                <span style={{ color: tacticMeta.strokeHex }}>#{model.firstStep}</span>
              )}
              <span>{model.protocol}</span>
              {model.count > 1 && (
                <span className="text-[9px] text-muted-foreground">×{model.count}</span>
              )}
            </span>
            {primaryAccount && (
              <span className="whitespace-nowrap text-[9px] text-slate-400">
                {primaryAccount}
              </span>
            )}
          </button>
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

const NODE_TYPES: NodeTypes = {
  attackNode: AttackNodeCard,
};

const EDGE_TYPES: EdgeTypes = {
  attackEdge: AttackFlowEdge,
};

function triggerBlobDownload(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface IncidentAttackGraphProps {
  caseId: string;
  caseName: string;
  events: SearchResult[];
  systems?: AttackGraphSystemInput[];
  milestones?: IncidentMilestone[];
  graphState?: IncidentGraphState | null;
  onGraphStateChange?: (next: IncidentGraphState) => void;
  latestCommentsByKey: Record<string, LatestCommentPreview>;
  onSelectEvent: (event: SearchResult) => void;
  onFilterToHost?: (rawHostName: string) => void;
}

function AttackGraphCanvasInner({
  caseId,
  caseName,
  events,
  systems = [],
  milestones = [],
  graphState = null,
  onGraphStateChange,
  latestCommentsByKey,
  onSelectEvent,
  onFilterToHost,
}: IncidentAttackGraphProps) {
  const { fitView } = useReactFlow();
  const orgIdNum = Number(caseId);
  const canPersist = Number.isFinite(orgIdNum);

  const [tacticFilter, setTacticFilter] = useState<'all' | AttackTactic>('all');
  const [showObserved, setShowObserved] = useState(true);
  const [selection, setSelection] = useState<
    { type: 'node'; id: string } | { type: 'edge'; id: string } | null
  >(null);

  // Overlay toggles (lazy-loaded once toggled on)
  const [showDetections, setShowDetections] = useState(false);
  const [loadingDetections, setLoadingDetections] = useState(false);
  const [overlayDetections, setOverlayDetections] = useState<OverlayDetectionFinding[]>([]);
  const [showCases, setShowCases] = useState(false);
  const [loadingCases, setLoadingCases] = useState(false);
  const [overlayCases, setOverlayCases] = useState<InvestigationCase[]>([]);

  // Saved layout indicator & debounce ref
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved'>('idle');
  const saveTimerRef = useRef<number | null>(null);

  // Add custom link dialog state
  const [addLinkOpen, setAddLinkOpen] = useState(false);
  const [linkSource, setLinkSource] = useState('');
  const [linkTarget, setLinkTarget] = useState('');
  const [linkLabel, setLinkLabel] = useState('');
  const [linkTactic, setLinkTactic] = useState<AttackTactic>('lateral_movement');

  // Acquire wizard for uncollected observed hosts
  const [acquireOpen, setAcquireOpen] = useState(false);

  // Breach replay state: null means "Show All".
  const [replayIndex, setReplayIndex] = useState<number | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);

  const persistGraphState = useCallback(
    async (patch: Partial<Omit<IncidentGraphState, 'updated_at'>>) => {
      if (!canPersist) return;
      setSaveStatus('saving');
      try {
        const next = await saveIncidentGraphState(orgIdNum, patch);
        onGraphStateChange?.(next);
        setSaveStatus('saved');
        window.setTimeout(() => setSaveStatus('idle'), 1800);
      } catch {
        setSaveStatus('idle');
      }
    },
    [canPersist, orgIdNum, onGraphStateChange]
  );

  const toggleDetectionsOverlay = async () => {
    const next = !showDetections;
    setShowDetections(next);
    if (next && overlayDetections.length === 0 && canPersist) {
      setLoadingDetections(true);
      try {
        const res = await fetchOverlayDetections(orgIdNum, 100);
        setOverlayDetections(res.findings);
      } finally {
        setLoadingDetections(false);
      }
    }
  };

  const toggleCasesOverlay = async () => {
    const next = !showCases;
    setShowCases(next);
    if (next && overlayCases.length === 0 && canPersist) {
      setLoadingCases(true);
      try {
        const res = await fetchOverlayCases(orgIdNum);
        setOverlayCases(res);
      } finally {
        setLoadingCases(false);
      }
    }
  };

  const graph = useMemo(
    () =>
      buildAttackGraph(events, systems, {
        milestones,
        graphState,
        overlayDetections: showDetections ? overlayDetections : [],
        overlayCases: showCases ? overlayCases : [],
      }),
    [events, systems, milestones, graphState, showDetections, overlayDetections, showCases, overlayCases]
  );

  const activeReplayStep =
    replayIndex !== null && replayIndex >= 0 && replayIndex < graph.replaySteps.length
      ? graph.replaySteps[replayIndex]
      : null;

  useEffect(() => {
    if (!isPlaying) return;
    if (graph.replaySteps.length === 0) {
      setIsPlaying(false);
      return;
    }
    const timer = window.setInterval(() => {
      setReplayIndex((prev) => {
        const next = prev === null ? 0 : prev + 1;
        if (next >= graph.replaySteps.length) {
          setIsPlaying(false);
          return graph.replaySteps.length - 1;
        }
        return next;
      });
    }, 1600);
    return () => window.clearInterval(timer);
  }, [isPlaying, graph.replaySteps.length]);

  const handleInspectNode = useCallback((nodeId: string) => {
    setSelection({ type: 'node', id: nodeId });
  }, []);

  const handleInspectEdge = useCallback((edgeId: string) => {
    setSelection({ type: 'edge', id: edgeId });
  }, []);

  const visibleNodes = useMemo(() => {
    if (showObserved) return graph.nodes;
    return graph.nodes.filter((n) => n.kind !== 'observed');
  }, [graph.nodes, showObserved]);

  const visibleNodeIds = useMemo(
    () => new Set(visibleNodes.map((n) => n.id)),
    [visibleNodes]
  );

  const visibleEdges = useMemo(
    () =>
      graph.edges.filter(
        (e) => visibleNodeIds.has(e.sourceId) && visibleNodeIds.has(e.targetId)
      ),
    [graph.edges, visibleNodeIds]
  );

  const savedPositions = graphState?.node_positions;

  const buildFlowNodes = useCallback((): Array<Node<NodeRenderData>> => {
    const activeSet = activeReplayStep ? new Set(activeReplayStep.nodeIds) : null;
    return visibleNodes.map((n) => {
      const matchesTactic = tacticFilter === 'all' || n.tactics.includes(tacticFilter);
      const matchesReplay = !activeSet || activeSet.has(n.id);
      const saved = savedPositions?.[n.id];
      return {
        id: n.id,
        type: 'attackNode',
        position: saved ? { x: saved.x, y: saved.y } : { x: n.x, y: n.y },
        data: {
          model: n,
          selected: selection?.type === 'node' && selection.id === n.id,
          dimmed: !matchesTactic || !matchesReplay,
          onInspect: handleInspectNode,
        },
        draggable: true,
      };
    });
  }, [visibleNodes, activeReplayStep, tacticFilter, selection, handleInspectNode, savedPositions]);

  const buildFlowEdges = useCallback((): Array<Edge<EdgeRenderData>> => {
    const activeSet = activeReplayStep ? new Set(activeReplayStep.edgeIds) : null;
    return visibleEdges.map((e) => {
      const matchesTactic = tacticFilter === 'all' || e.tactic === tacticFilter;
      const matchesReplay = !activeSet || activeSet.has(e.id);
      const meta = ATTACK_TACTICS[e.tactic];
      return {
        id: e.id,
        source: e.sourceId,
        target: e.targetId,
        type: 'attackEdge',
        animated:
          !(!matchesTactic || !matchesReplay) &&
          (e.tactic === 'lateral_movement' || e.tactic === 'initial_access'),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: meta.strokeHex,
          width: 18,
          height: 18,
        },
        data: {
          model: e,
          selected: selection?.type === 'edge' && selection.id === e.id,
          dimmed: !matchesTactic || !matchesReplay,
          onInspect: handleInspectEdge,
        },
      };
    });
  }, [visibleEdges, activeReplayStep, tacticFilter, selection, handleInspectEdge]);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<NodeRenderData>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<EdgeRenderData>([]);

  useEffect(() => {
    const nextNodes = buildFlowNodes();
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return nextNodes.map((n) => ({
        ...n,
        position: prevPos.get(n.id) ?? n.position,
      }));
    });
    setRfEdges(buildFlowEdges());
  }, [buildFlowNodes, buildFlowEdges, setRfNodes, setRfEdges]);

  const handleNodeDragStop = useCallback(
    (_event: React.MouseEvent, node: Node) => {
      if (!canPersist) return;
      const nextPositions: Record<string, { x: number; y: number }> = {
        ...(graphState?.node_positions ?? {}),
        [node.id]: { x: Math.round(node.position.x), y: Math.round(node.position.y) },
      };
      if (saveTimerRef.current) window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = window.setTimeout(() => {
        void persistGraphState({ node_positions: nextPositions });
      }, 450);
    },
    [canPersist, graphState?.node_positions, persistGraphState]
  );

  const handleResetLayout = () => {
    const autoNodes = visibleNodes.map((n) => ({
      id: n.id,
      type: 'attackNode',
      position: { x: n.x, y: n.y },
      data: {
        model: n,
        selected: selection?.type === 'node' && selection.id === n.id,
        dimmed: false,
        onInspect: handleInspectNode,
      },
      draggable: true,
    }));
    setRfNodes(autoNodes);
    setRfEdges(buildFlowEdges());
    if (canPersist && graphState && Object.keys(graphState.node_positions ?? {}).length > 0) {
      void persistGraphState({ node_positions: {} });
    }
    window.setTimeout(() => {
      fitView({ padding: 0.16, duration: 250 });
    }, 40);
  };

  const handleSetNodeBadge = (nodeId: string, badge: NodeRoleBadge) => {
    const nextAnnotations = {
      ...(graphState?.node_annotations ?? {}),
      [nodeId]: {
        ...(graphState?.node_annotations?.[nodeId] ?? {}),
        badge,
      },
    };
    void persistGraphState({ node_annotations: nextAnnotations });
  };

  const handleToggleChecklist = (node: AttackNodeModel) => {
    const current = graphState?.collection_checklist ?? [];
    const exists = current.some((item) => item.id === node.id);
    const next = exists
      ? current.filter((item) => item.id !== node.id)
      : [
          ...current,
          {
            id: node.id,
            label: node.label,
            ip: node.ips[0] || undefined,
            added_at: new Date().toISOString(),
          },
        ];
    void persistGraphState({ collection_checklist: next });
  };

  const handleAddCustomEdge = async () => {
    if (!linkSource || !linkTarget || linkSource === linkTarget) return;
    const newEdge: CustomGraphEdge = {
      id: `edge-${Date.now()}`,
      sourceId: linkSource,
      targetId: linkTarget,
      label: linkLabel.trim() || 'Analyst Link',
      tactic: linkTactic,
    };
    const nextEdges = [...(graphState?.custom_edges ?? []), newEdge];
    await persistGraphState({ custom_edges: nextEdges });
    setLinkLabel('');
    setAddLinkOpen(false);
  };

  const handleDeleteCustomEdge = async (customEdgeId: string) => {
    const nextEdges = (graphState?.custom_edges ?? []).filter(
      (e) => e.id !== customEdgeId
    );
    await persistGraphState({ custom_edges: nextEdges });
    setSelection(null);
  };

  const handleExportSvg = () => {
    const positionedGraph = {
      ...graph,
      nodes: visibleNodes.map((n) => {
        const cur = rfNodes.find((r) => r.id === n.id);
        return cur ? { ...n, x: Math.round(cur.position.x), y: Math.round(cur.position.y) } : n;
      }),
      edges: visibleEdges,
    };
    const svg = buildAttackGraphSvg(positionedGraph, `${caseName} — Attack Graph`);
    const slug =
      caseName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') ||
      'incident';
    triggerBlobDownload(
      `${slug}-attack-graph.svg`,
      new Blob([svg], { type: 'image/svg+xml;charset=utf-8' })
    );
  };

  const handleExportPng = () => {
    const positionedGraph = {
      ...graph,
      nodes: visibleNodes.map((n) => {
        const cur = rfNodes.find((r) => r.id === n.id);
        return cur ? { ...n, x: Math.round(cur.position.x), y: Math.round(cur.position.y) } : n;
      }),
      edges: visibleEdges,
    };
    const svg = buildAttackGraphSvg(positionedGraph, `${caseName} — Attack Graph`);
    const img = new Image();
    const svgBlob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(svgBlob);
    img.onload = () => {
      const scale = 2;
      const canvas = document.createElement('canvas');
      canvas.width = img.width * scale;
      canvas.height = img.height * scale;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0);
        canvas.toBlob((pngBlob) => {
          if (pngBlob) {
            const slug =
              caseName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') ||
              'incident';
            triggerBlobDownload(`${slug}-attack-graph.png`, pngBlob);
          }
          URL.revokeObjectURL(url);
        }, 'image/png');
      } else {
        URL.revokeObjectURL(url);
      }
    };
    img.onerror = () => URL.revokeObjectURL(url);
    img.src = url;
  };

  const selectedNode =
    selection?.type === 'node'
      ? graph.nodes.find((n) => n.id === selection.id) ?? null
      : null;
  const selectedEdge =
    selection?.type === 'edge'
      ? graph.edges.find((e) => e.id === selection.id) ?? null
      : null;

  const selectedEdgeSource = selectedEdge
    ? graph.nodes.find((n) => n.id === selectedEdge.sourceId) ?? null
    : null;
  const selectedEdgeTarget = selectedEdge
    ? graph.nodes.find((n) => n.id === selectedEdge.targetId) ?? null
    : null;

  const observedCount = useMemo(
    () => graph.nodes.filter((n) => n.kind === 'observed').length,
    [graph.nodes]
  );

  const togglePlay = () => {
    if (isPlaying) {
      setIsPlaying(false);
      return;
    }
    if (replayIndex === null || replayIndex >= graph.replaySteps.length - 1) {
      setReplayIndex(0);
    }
    setIsPlaying(true);
  };

  if (graph.nodes.length === 0) {
    return (
      <div className="rounded-lg border border-border bg-card p-10 text-center space-y-3">
        <p className="text-sm font-medium text-foreground">No attack path nodes to display</p>
        <p className="text-xs text-muted-foreground">
          Tag Malicious or Suspicious records, add a manual milestone, or toggle Detections / Cases overlays to sketch the attack path.
        </p>
        {canPersist && (
          <div className="flex items-center justify-center gap-2">
            <Button variant="outline" size="sm" onClick={() => void toggleDetectionsOverlay()}>
              + High/Crit Detections
            </Button>
            <Button variant="outline" size="sm" onClick={() => void toggleCasesOverlay()}>
              + Cases
            </Button>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {/* Canvas Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setTacticFilter('all')}
            className={cn(
              'rounded-md border px-2 py-1 text-[11px] font-medium transition-colors',
              tacticFilter === 'all'
                ? 'border-violet-500/60 bg-violet-500/15 text-violet-200'
                : 'border-border bg-muted/20 text-muted-foreground hover:text-foreground'
            )}
          >
            All ({graph.nodes.length} · {graph.edges.length})
          </button>
          {graph.presentTactics.map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTacticFilter((prev) => (prev === t ? 'all' : t))}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium transition-colors',
                tacticFilter === t
                  ? ATTACK_TACTICS[t].badgeClass
                  : 'border-border bg-muted/20 text-muted-foreground hover:text-foreground'
              )}
            >
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: ATTACK_TACTICS[t].strokeHex }}
              />
              {ATTACK_TACTICS[t].shortLabel}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {canPersist && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className={cn(
                  'h-7 gap-1 px-2 text-xs',
                  showDetections && 'border-violet-500/50 bg-violet-500/15 text-violet-200'
                )}
                onClick={() => void toggleDetectionsOverlay()}
              >
                {loadingDetections ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Sparkles className="h-3 w-3" />
                )}
                + Detections
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className={cn(
                  'h-7 gap-1 px-2 text-xs',
                  showCases && 'border-violet-500/50 bg-violet-500/15 text-violet-200'
                )}
                onClick={() => void toggleCasesOverlay()}
              >
                {loadingCases ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Plus className="h-3 w-3" />
                )}
                + Cases
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2 text-xs"
                onClick={() => {
                  if (!linkSource && graph.nodes[0]) setLinkSource(graph.nodes[0].id);
                  if (!linkTarget && graph.nodes[1]) setLinkTarget(graph.nodes[1].id);
                  setAddLinkOpen(true);
                }}
              >
                <Link2 className="h-3 w-3" />
                + Link
              </Button>
            </>
          )}
          {observedCount > 0 && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className={cn(
                'h-7 gap-1 px-2 text-xs',
                showObserved && 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              )}
              onClick={() => setShowObserved((prev) => !prev)}
            >
              {showObserved ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
              Uncollected ({observedCount})
            </Button>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 gap-1 px-2 text-xs"
            onClick={handleResetLayout}
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2 text-xs"
              >
                <Download className="h-3 w-3" />
                Export
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-40">
              <DropdownMenuItem onClick={handleExportPng}>Export PNG (2×)</DropdownMenuItem>
              <DropdownMenuItem onClick={handleExportSvg}>Export SVG</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          {saveStatus !== 'idle' && (
            <span className="text-[11px] text-emerald-300 px-1">
              {saveStatus === 'saving' ? 'Saving…' : 'Layout saved'}
            </span>
          )}
        </div>
      </div>

      {/* Interactive ReactFlow Canvas */}
      <div className="relative h-[540px] w-full overflow-hidden rounded-xl border border-border bg-[#0b0d17]">
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          nodeTypes={NODE_TYPES}
          edgeTypes={EDGE_TYPES}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeDragStop={handleNodeDragStop}
          onPaneClick={() => setSelection(null)}
          fitView
          fitViewOptions={{ padding: 0.16 }}
          minZoom={0.35}
          maxZoom={1.75}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1e2438" gap={24} size={1.2} />
          <Controls className="!bg-card !border-border !shadow-md [&>button]:!bg-card [&>button]:!border-border [&>button]:!text-foreground hover:[&>button]:!bg-muted" />
          <MiniMap
            className="!bg-[#0f1320] !border-border"
            maskColor="rgba(11, 13, 23, 0.72)"
            nodeColor={(n) => {
              const kind = (n.data as NodeRenderData | undefined)?.model?.kind;
              if (kind === 'external') return '#38bdf8';
              if (kind === 'observed') return '#f59e0b';
              return '#fb7185';
            }}
          />
        </ReactFlow>

        {/* Compact legend pill */}
        <div className="pointer-events-none absolute left-3 top-3 flex flex-wrap items-center gap-3 rounded-md border border-border/70 bg-slate-950/80 px-2.5 py-1.5 text-[10px] text-slate-300 backdrop-blur-sm">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-3.5 rounded-[3px] border border-rose-500/80 bg-card" />
            Collected
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-3.5 rounded-[3px] border border-dashed border-amber-400 bg-amber-950/40" />
            Observed (uncollected)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-3.5 rounded-[3px] border border-sky-400 bg-sky-950/50" />
            External / C2
          </span>
          {(showDetections || showCases) && (
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-3.5 rounded-[3px] border border-dashed border-violet-400 bg-violet-950/40" />
              Suggested overlay
            </span>
          )}
        </div>
      </div>

      {/* Breach Replay Scrubber Bar */}
      {graph.replaySteps.length > 0 && (
        <div className="rounded-lg border border-border bg-card px-3.5 py-2.5 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 shrink-0">
              <Button
                type="button"
                variant={isPlaying ? 'default' : 'outline'}
                size="sm"
                className="h-7 gap-1 px-2.5 text-xs"
                onClick={togglePlay}
              >
                {isPlaying ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                {isPlaying ? 'Pause' : 'Replay'}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-7 w-7"
                aria-label="Previous replay step"
                disabled={replayIndex === null || replayIndex <= 0}
                onClick={() => {
                  setIsPlaying(false);
                  setReplayIndex((prev) => (prev === null ? 0 : Math.max(0, prev - 1)));
                }}
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-7 w-7"
                aria-label="Next replay step"
                disabled={
                  replayIndex !== null && replayIndex >= graph.replaySteps.length - 1
                }
                onClick={() => {
                  setIsPlaying(false);
                  setReplayIndex((prev) =>
                    prev === null
                      ? 0
                      : Math.min(graph.replaySteps.length - 1, prev + 1)
                  );
                }}
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
              {replayIndex !== null && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setIsPlaying(false);
                    setReplayIndex(null);
                  }}
                >
                  Show all
                </Button>
              )}
            </div>

            <input
              type="range"
              aria-label="Breach replay step"
              min={0}
              max={Math.max(0, graph.replaySteps.length - 1)}
              value={replayIndex ?? graph.replaySteps.length - 1}
              onChange={(e) => {
                setIsPlaying(false);
                setReplayIndex(Number(e.target.value));
              }}
              className="h-1.5 min-w-[140px] flex-1 cursor-pointer accent-violet-500"
            />

            <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
              {activeReplayStep
                ? `Step ${activeReplayStep.stepNumber}/${graph.replaySteps.length}`
                : `All ${graph.replaySteps.length} steps`}
            </span>
          </div>

          {activeReplayStep && (
            <div className="flex flex-wrap items-center gap-2 rounded-md border border-border/80 bg-muted/25 px-2.5 py-1.5 text-xs">
              <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                {activeReplayStep.timestampLabel}
              </span>
              <Badge
                variant="outline"
                className={cn(
                  'h-5 px-1.5 text-[10px]',
                  ATTACK_TACTICS[activeReplayStep.tactic].badgeClass
                )}
              >
                {activeReplayStep.isMilestone
                  ? 'Milestone'
                  : ATTACK_TACTICS[activeReplayStep.tactic].label}
              </Badge>
              <span className="font-medium text-foreground">{activeReplayStep.title}</span>
              <span className="text-muted-foreground">{activeReplayStep.subtitle}</span>
              {activeReplayStep.event && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="ml-auto h-6 px-2 text-[11px] text-violet-300 hover:text-violet-200"
                  onClick={() => onSelectEvent(activeReplayStep.event!)}
                >
                  Inspect event
                </Button>
              )}
            </div>
          )}
        </div>
      )}

      {/* Add Manual Custom Link Dialog */}
      <Dialog open={addLinkOpen} onOpenChange={setAddLinkOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Add Custom Attack Link</DialogTitle>
            <DialogDescription>
              Connect two nodes with an analyst-annotated edge (persisted for this organization).
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-1">
            <div className="space-y-1.5">
              <Label className="text-xs">From node</Label>
              <Select value={linkSource} onValueChange={setLinkSource}>
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue placeholder="Select source node" />
                </SelectTrigger>
                <SelectContent>
                  {graph.nodes.map((n) => (
                    <SelectItem key={n.id} value={n.id}>
                      {n.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">To node</Label>
              <Select value={linkTarget} onValueChange={setLinkTarget}>
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue placeholder="Select target node" />
                </SelectTrigger>
                <SelectContent>
                  {graph.nodes.map((n) => (
                    <SelectItem key={n.id} value={n.id}>
                      {n.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">Link label</Label>
              <Input
                value={linkLabel}
                onChange={(e) => setLinkLabel(e.target.value)}
                placeholder="e.g., Phishing email, Credentials reused, Data staged"
                className="h-9 text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">Tactic stage</Label>
              <Select
                value={linkTactic}
                onValueChange={(v) => setLinkTactic(v as AttackTactic)}
              >
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {TACTIC_ORDER.map((t) => (
                    <SelectItem key={t} value={t}>
                      {ATTACK_TACTICS[t].label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" size="sm" onClick={() => setAddLinkOpen(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              disabled={!linkSource || !linkTarget || linkSource === linkTarget}
              onClick={() => void handleAddCustomEdge()}
            >
              Add Link
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Node / Edge Evidence Inspector Drawer */}
      <ResizableDetailSheet
        open={selectedNode !== null || selectedEdge !== null}
        onOpenChange={(open) => {
          if (!open) setSelection(null);
        }}
        storageKey="fe.attack-graph-sidebar.width"
        defaultWidth={480}
        resizeLabel="Resize attack graph inspector"
        closeLabel="Close attack graph inspector"
      >
        {selectedNode && (
          <div className="flex h-full min-h-0 flex-col">
            <div className="border-b border-border px-5 py-4 space-y-2.5 shrink-0">
              <div className="flex flex-wrap items-center gap-2">
                <SheetTitle className="text-base font-semibold text-foreground">
                  {selectedNode.label}
                </SheetTitle>
                <Badge
                  variant="outline"
                  className={cn(
                    'h-5 text-[10px]',
                    selectedNode.kind === 'external'
                      ? 'border-sky-500/40 bg-sky-500/15 text-sky-300'
                      : selectedNode.kind === 'observed'
                        ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                        : 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                  )}
                >
                  {selectedNode.kind === 'external'
                    ? 'External / C2'
                    : selectedNode.kind === 'observed'
                      ? 'Observed only — not collected'
                      : 'Collected host'}
                </Badge>
              </div>
              <SheetDescription className="font-mono text-xs text-muted-foreground">
                {selectedNode.ips.length > 0
                  ? `IPs: ${selectedNode.ips.join(', ')}`
                  : selectedNode.subtitle}
              </SheetDescription>

              {/* Node role annotation pills */}
              {canPersist && (
                <div className="flex flex-wrap items-center gap-1 pt-0.5">
                  <span className="text-[10px] uppercase tracking-wider text-muted-foreground mr-1">
                    Role:
                  </span>
                  {(['', 'patient_zero', 'crown_jewel', 'contained'] as const).map((role) => (
                    <button
                      key={role || 'none'}
                      type="button"
                      onClick={() => handleSetNodeBadge(selectedNode.id, role)}
                      className={cn(
                        'rounded border px-2 py-0.5 text-[10px] font-medium transition-colors',
                        (selectedNode.badge || '') === role
                          ? role
                            ? ROLE_BADGE_META[role].className
                            : 'border-violet-500/50 bg-violet-500/15 text-violet-200'
                          : 'border-border bg-muted/20 text-muted-foreground hover:text-foreground'
                      )}
                    >
                      {role ? ROLE_BADGE_META[role].label : 'None'}
                    </button>
                  ))}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                {selectedNode.rawHostNames[0] && onFilterToHost && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 px-2 text-xs"
                    onClick={() => onFilterToHost(selectedNode.rawHostNames[0])}
                  >
                    <Filter className="h-3 w-3" />
                    Filter timeline
                  </Button>
                )}
                {selectedNode.rawHostNames[0] ? (
                  <Button asChild size="sm" variant="outline" className="h-7 gap-1 px-2 text-xs">
                    <Link
                      href={orgSearchHref(caseId, { host: selectedNode.rawHostNames[0] })}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <ExternalLink className="h-3 w-3" />
                      Open in Search
                    </Link>
                  </Button>
                ) : selectedNode.kind === 'observed' ? (
                  <Button asChild size="sm" variant="outline" className="h-7 gap-1 px-2 text-xs">
                    <Link
                      href={orgSearchHref(caseId, { q: selectedNode.ips[0] || selectedNode.label })}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <ExternalLink className="h-3 w-3" />
                      Search mentions
                    </Link>
                  </Button>
                ) : null}

                {selectedNode.kind === 'observed' && canPersist && (
                  <>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className={cn(
                        'h-7 gap-1 px-2 text-xs',
                        selectedNode.inChecklist &&
                          'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      )}
                      onClick={() => handleToggleChecklist(selectedNode)}
                    >
                      {selectedNode.inChecklist ? (
                        <BookmarkCheck className="h-3 w-3" />
                      ) : (
                        <BookmarkPlus className="h-3 w-3" />
                      )}
                      {selectedNode.inChecklist ? 'In checklist' : 'Add to checklist'}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      className="h-7 gap-1 px-2 text-xs"
                      onClick={() => setAcquireOpen(true)}
                    >
                      Acquire host
                    </Button>
                  </>
                )}
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-4">
              {(selectedNode.accounts.length > 0 || selectedNode.tools.length > 0) && (
                <div className="rounded-md border border-border bg-muted/15 p-3 space-y-2 text-xs">
                  {selectedNode.accounts.length > 0 && (
                    <div>
                      <span className="text-muted-foreground">Accounts observed: </span>
                      <span className="font-mono text-foreground">
                        {selectedNode.accounts.join(', ')}
                      </span>
                    </div>
                  )}
                  {selectedNode.tools.length > 0 && (
                    <div>
                      <span className="text-muted-foreground">Key tools / artifacts: </span>
                      <span className="font-mono text-foreground">
                        {selectedNode.tools.join(', ')}
                      </span>
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-2">
                <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  Linked Evidence ({selectedNode.events.length})
                </h3>
                {selectedNode.events.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    No tagged records directly attached — this node comes from a manual milestone, custom link, or overlay.
                  </p>
                ) : (
                  selectedNode.events.map((ev) => {
                    const note =
                      latestCommentsByKey[
                        recordCommentPresenceKey(ev._index ?? '', ev._id ?? '')
                      ];
                    const isMal = Boolean(ev._source?.tags?.includes('m'));
                    return (
                      <button
                        key={`${ev._index}:${ev._id}`}
                        type="button"
                        onClick={() => onSelectEvent(ev)}
                        className="w-full rounded-md border border-border bg-card p-2.5 text-left transition-colors hover:border-violet-500/50 hover:bg-muted/30 space-y-1"
                      >
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                          <span className="font-mono text-muted-foreground tabular-nums">
                            {formatIncidentUtcTimestamp(ev._source?.['@timestamp']) || 'Undated'}
                          </span>
                          <Badge
                            variant="outline"
                            className={cn(
                              'h-4 px-1 text-[10px]',
                              isMal
                                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                                : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                            )}
                          >
                            {isMal ? 'Malicious' : 'Suspicious'}
                          </Badge>
                          <span className="text-muted-foreground">
                            {getArtifactInfo(ev._index ?? '').name}
                          </span>
                        </div>
                        <div className="text-xs text-foreground leading-snug line-clamp-2">
                          {extractEventPlainSummary(ev)}
                        </div>
                        {note?.body && (
                          <div className="flex items-start gap-1.5 text-[11px] text-violet-300/90">
                            <MessageSquare className="mt-0.5 h-3 w-3 shrink-0" />
                            <span className="line-clamp-1">{note.body}</span>
                          </div>
                        )}
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        )}

        {selectedEdge && selectedEdgeSource && selectedEdgeTarget && (
          <div className="flex h-full min-h-0 flex-col">
            <div className="border-b border-border px-5 py-4 space-y-2 shrink-0">
              <SheetTitle className="flex flex-wrap items-center gap-1.5 text-base font-semibold text-foreground">
                <span>{selectedEdgeSource.label}</span>
                <ArrowRight className="h-4 w-4 text-muted-foreground" />
                <span>{selectedEdgeTarget.label}</span>
              </SheetTitle>
              <SheetDescription asChild>
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <Badge
                    variant="outline"
                    className={cn(
                      'h-5 px-1.5 text-[10px]',
                      ATTACK_TACTICS[selectedEdge.tactic].badgeClass
                    )}
                  >
                    {ATTACK_TACTICS[selectedEdge.tactic].label}
                  </Badge>
                  {selectedEdge.isCustom && (
                    <Badge
                      variant="outline"
                      className="h-5 border-violet-500/40 bg-violet-500/15 px-1.5 text-[10px] text-violet-200"
                    >
                      Manual link
                    </Badge>
                  )}
                  <span className="font-mono text-foreground">{selectedEdge.protocol}</span>
                  <span>
                    · {selectedEdge.count} event{selectedEdge.count === 1 ? '' : 's'}
                  </span>
                </div>
              </SheetDescription>

              {selectedEdge.accounts.length > 0 && (
                <div className="text-xs">
                  <span className="text-muted-foreground">Credentials: </span>
                  <span className="font-mono text-foreground">
                    {selectedEdge.accounts.join(', ')}
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                {selectedEdge.firstSeenMs !== null && selectedEdge.lastSeenMs !== null && (
                  <Button asChild size="sm" variant="outline" className="h-7 gap-1 px-2 text-xs">
                    <Link
                      href={buildGapSearchHref(
                        caseId,
                        {
                          startTs: new Date(selectedEdge.firstSeenMs).toISOString(),
                          endTs: new Date(selectedEdge.lastSeenMs).toISOString(),
                        },
                        selectedEdgeTarget.rawHostNames
                      )}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <ExternalLink className="h-3 w-3" />
                      Investigate hop window in Search
                    </Link>
                  </Button>
                )}
                {selectedEdge.isCustom && selectedEdge.customEdgeId && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 px-2 text-xs text-destructive border-destructive/40 hover:bg-destructive/10"
                    onClick={() => void handleDeleteCustomEdge(selectedEdge.customEdgeId!)}
                  >
                    <Trash2 className="h-3 w-3" />
                    Delete custom link
                  </Button>
                )}
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-2">
              <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Supporting Hop Evidence ({selectedEdge.events.length})
              </h3>
              {selectedEdge.events.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  Analyst-added link or milestone connection (no raw log record attached).
                </p>
              ) : (
                selectedEdge.events.map((ev) => (
                  <button
                    key={`${ev._index}:${ev._id}`}
                    type="button"
                    onClick={() => onSelectEvent(ev)}
                    className="w-full rounded-md border border-border bg-card p-2.5 text-left transition-colors hover:border-violet-500/50 hover:bg-muted/30 space-y-1"
                  >
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span className="font-mono text-muted-foreground tabular-nums">
                        {formatIncidentUtcTimestamp(ev._source?.['@timestamp']) || 'Undated'}
                      </span>
                      <span className="text-muted-foreground">
                        {getArtifactInfo(ev._index ?? '').name}
                      </span>
                    </div>
                    <div className="text-xs text-foreground leading-snug line-clamp-2">
                      {extractEventPlainSummary(ev)}
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        )}
      </ResizableDetailSheet>

      {/* Acquire Host Wizard for uncollected pivot hosts */}
      {canPersist && (
        <AcquireWizard
          open={acquireOpen}
          onOpenChange={setAcquireOpen}
          organizationId={orgIdNum}
        />
      )}
    </div>
  );
}

export function IncidentAttackGraph(props: IncidentAttackGraphProps) {
  return (
    <ReactFlowProvider>
      <AttackGraphCanvasInner {...props} />
    </ReactFlowProvider>
  );
}
