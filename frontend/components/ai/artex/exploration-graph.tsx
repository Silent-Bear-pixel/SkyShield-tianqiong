// Adapted from CodeScan-Artex, AGPL-3.0-only; see third_party/artex/SKYSHIELD-NOTICE.md.
"use client";
"use no memo";

import * as React from "react";
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  type EdgeProps,
  type Edge as RFEdge,
  getSmoothStepPath,
  Handle,
  MarkerType,
  MiniMap,
  type Node as RFNode,
  type NodeProps,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useNodesInitialized,
  useReactFlow,
  useStore,
  useUpdateNodeInternals,
  ViewportPortal,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Bug,
  Compass,
  Flag,
  CircleStop,
  FlaskConical,
  Layers,
  Lightbulb,
  type LucideIcon,
  Target,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { computeLayout, explorationEdgeKey, explorationNeighborhood, explorationPorts, explorationStage, explorationStages, graphTopologyKey, prepareExplorationGraph, type ExplorationPort } from "@/lib/artex/exploration-layout";

import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";

import type { Edge, ExploreKind, TaskNode } from "@/types/artex-ai.types";

export const relLabel: Record<string, string> = {
  scope: "任务范围",
  concludes: "结束汇总",
  spawns: "派生",
  derived_from: "推导",
  yields: "产出",
  proves: "证明",
};

export const relColor: Record<string, string> = {
  scope: "#64748b",
  concludes: "#64748b",
  spawns: "#10b981",
  derived_from: "#6366f1",
  yields: "#f59e0b",
  proves: "#ef4444",
};

type TypeMeta = {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  chip: string;
  hex: string;
};

const typeMeta: Record<ExploreKind, TypeMeta> = {
  task: { label: "根任务", icon: Flag, iconBg: "bg-slate-500", chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300", hex: "#64748b" },
  begin: { label: "起点", icon: Flag, iconBg: "bg-slate-500", chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300", hex: "#64748b" },
  end: { label: "结束", icon: CircleStop, iconBg: "bg-slate-500", chip: "bg-muted text-muted-foreground", hex: "#64748b" },
  goal: { label: "目标", icon: Target, iconBg: "bg-emerald-500", chip: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400", hex: "#10b981" },
  hint: { label: "提示", icon: Lightbulb, iconBg: "bg-violet-500", chip: "bg-violet-500/15 text-violet-600 dark:text-violet-400", hex: "#8b5cf6" },
  intent: { label: "意图", icon: Compass, iconBg: "bg-blue-500", chip: "bg-blue-500/15 text-blue-600 dark:text-blue-400", hex: "#3b82f6" },
  fact: { label: "事实", icon: FlaskConical, iconBg: "bg-amber-500", chip: "bg-amber-500/15 text-amber-600 dark:text-amber-400", hex: "#f59e0b" },
  finding: { label: "漏洞", icon: Bug, iconBg: "bg-rose-500", chip: "bg-rose-500/15 text-rose-600 dark:text-rose-400", hex: "#f43f5e" },
  digest: { label: "压缩", icon: Layers, iconBg: "bg-teal-500", chip: "bg-teal-500/15 text-teal-600 dark:text-teal-400", hex: "#14b8a6" },
};

// The task root is an origin fact (kind='fact', state='origin'); render it as "起点".
function viewKind(n: TaskNode): ExploreKind {
  return n.type === "fact" && n.state === "origin" ? "begin" : n.type;
}

function priorityClass(priority: number): string { return priority>=8 ? "bg-destructive/10 text-destructive" : priority>=5 ? "bg-amber-500/10 text-amber-700 dark:text-amber-400" : "bg-muted text-muted-foreground"; }
function StatusBadge({ value, className }: { domain: "goal" | "intent"; value: string; dot?: boolean; className?: string }) {
 const labels: Record<string,string>={pending:"等待结束",ended:"已结束",failed:"异常结束",timeout:"超时结束",interrupted:"中断结束",open:"待执行",running:"运行中",paused:"已暂停",done:"完成",met:"达成",unproven:"未登记证明",blocked:"阻塞",exhausted:"预算用尽",stopped:"已停止",deleted:"已删除",abandoned:"放弃"};
 return <Badge variant={value==="running"?"info":["done","met"].includes(value)?"success":["blocked","exhausted"].includes(value)?"warning":"outline"} className={className}>{labels[value] ?? value}</Badge>;
}

const summaryFields: Record<ExploreKind, string[]> = {
  task: ["summary", "description"],
  begin: ["summary", "description"],
  end: ["summary"],
  goal: ["text"],
  hint: ["text", "summary"],
  intent: ["summary"],
  fact: ["summary"],
  finding: ["name", "summary"],
  digest: ["body"],
};

function nodeSummary(n: TaskNode): string {
  const raw = n.payload ?? "";
  const fields = summaryFields[viewKind(n)] ?? [];
  if (fields.length && raw.trim()) {
    try {
      const obj: unknown = JSON.parse(raw);
      if (obj && typeof obj === "object") {
        for (const f of fields) {
          const v = (obj as Record<string, unknown>)[f];
          if (typeof v === "string" && v.trim()) return v;
        }
      }
    } catch {
      /* 非 JSON：原样显示 */
    }
  }
  return raw;
}

// digestMemberIds reads the fact/intent ids a digest folds from its payload
// (member_ids.{facts,intents}); ids are numbers in JSON, node ids are strings.
function digestMemberIds(n: TaskNode): string[] {
  if (n.type !== "digest" || !n.payload) return [];
  try {
    const p = JSON.parse(n.payload) as {
      member_ids?: { facts?: Array<string | number>; intents?: Array<string | number> };
    };
    return [...(p.member_ids?.facts ?? []), ...(p.member_ids?.intents ?? [])].map(String);
  } catch {
    return [];
  }
}

type ExploreNodeData = { node: TaskNode; inputs: ExplorationPort[]; outputs: ExplorationPort[]; related?: boolean };
type ExploreRFNode = RFNode<ExploreNodeData, "explore">;

// Dify-style node card.
function ExploreNode({ data, selected }: NodeProps<ExploreRFNode>) {
  const n = data.node;
  const kind = viewKind(n);
  const meta = typeMeta[kind] ?? typeMeta.intent;
  const Icon = meta.icon;
  const showState = n.type === "goal" || n.type === "intent" || n.type === "end";
  const showPriority = (n.type === "goal" || n.type === "intent") && n.priority > 0;
  const isLive = !n.inherited && n.type === "intent" && n.state === "running";
  const updateNodeInternals = useUpdateNodeInternals();
  const portKey = JSON.stringify([data.inputs, data.outputs]);
  React.useEffect(() => { updateNodeInternals(n.id); }, [n.id, portKey, updateNodeInternals]);

  return (
    <div
      title={nodeSummary(n)}
      data-related={data.related}
      className={cn(
        "w-[260px] cursor-pointer rounded-2xl border-2 transition-colors",
        selected ? "border-blue-500" : isLive ? "border-blue-400/70" : "border-transparent",
      )}
    >
      <div className="group relative flex h-[144px] flex-col rounded-[14px] border border-black/[0.06] bg-white shadow-sm transition-shadow hover:shadow-lg dark:border-white/10 dark:bg-neutral-900">
        {data.inputs.map(port => <Handle
          key={port.id}
          type="target"
          id={port.id}
          style={{ top: `${port.top}%` }}
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />)}
        <div className="flex items-center gap-2 px-3 pt-3 pb-1.5">
          <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
            <Icon className="size-3.5 text-white" />
          </span>
          <span className="grow truncate text-[13px] font-semibold text-neutral-700 dark:text-neutral-100">
            {meta.label}
          </span>
          {isLive && (
            <span className="relative flex size-2 shrink-0">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-blue-400 opacity-70" />
              <span className="relative inline-flex size-2 rounded-full bg-blue-500" />
            </span>
          )}
          {showPriority && (
            <span className={cn("shrink-0 rounded-md px-1.5 py-0.5 text-[10px] font-semibold tabular-nums", priorityClass(n.priority))}>
              P{n.priority}
            </span>
          )}
        </div>
        <div className="line-clamp-3 break-words px-3 pb-2 text-[13px] leading-snug text-neutral-500 dark:text-neutral-400">
          {nodeSummary(n) || meta.label}
        </div>
        <div className="mt-auto flex items-center justify-between gap-2 px-3 pb-2.5">
          {n.inherited && n.source_task_id ? (
            <Badge variant="outline" className="max-w-32 truncate" title={`继承自任务 #${n.source_task_id}，只读`}>
              来源 #{n.source_task_id}
            </Badge>
          ) : showState ? (
            <StatusBadge domain={n.type === "goal" ? "goal" : "intent"} value={n.state} dot className="px-1.5 py-0 text-[10px]" />
          ) : (
            <span className="text-[10px] text-neutral-400 dark:text-neutral-500">{meta.label}</span>
          )}
          <span className="shrink-0 font-mono text-[10px] text-neutral-400 dark:text-neutral-500">{n.origin === "evidence_projection" ? "证据还原" : `#${n.id}`}</span>
        </div>
        {data.outputs.map(port => <Handle
          key={port.id}
          type="source"
          id={port.id}
          style={{ top: `${port.top}%` }}
          position={Position.Right}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />)}
      </div>
    </div>
  );
}

const nodeTypes = { explore: ExploreNode };

function ReasoningEdge({ id, sourceX, sourceY, targetX, targetY, data, style, markerEnd, label, labelStyle, labelShowBg }: EdgeProps) {
  const fraction = typeof data?.laneFraction === "number" ? data.laneFraction : 0.5;
  const [path, labelX, labelY] = getSmoothStepPath({ sourceX, sourceY, targetX, targetY, sourcePosition: Position.Right, targetPosition: Position.Left, centerX: sourceX + (targetX - sourceX) * fraction, borderRadius: 6 });
  return <BaseEdge id={id} path={path} style={style} markerEnd={markerEnd} label={label} labelX={labelX} labelY={labelY} labelStyle={labelStyle} labelShowBg={labelShowBg} />;
}

function FeedbackEdge({ id, sourceX, sourceY, targetX, targetY, data, style, markerEnd, label, labelStyle, labelShowBg }: EdgeProps) {
  const bottom = useStore(state => Math.max(0, ...Array.from(state.nodeLookup.values(), n => n.internals.positionAbsolute.y + (n.measured.height ?? 148))));
  const rail = bottom + 54 + (typeof data?.lane === "number" ? data.lane : 0) * 14;
  // Return outside the node columns, so fact/hint → next intent is explicit
  // and cannot be mistaken for evidence moving toward the goal.
  const path = `M ${sourceX} ${sourceY} H ${sourceX + 32} V ${rail} H ${targetX - 32} V ${targetY} H ${targetX}`;
  return <BaseEdge id={id} path={path} style={style} markerEnd={markerEnd} label={label} labelX={(sourceX + targetX) / 2} labelY={rail} labelStyle={labelStyle} labelShowBg={labelShowBg} />;
}
const edgeTypes = { reasoning: ReasoningEdge, feedback: FeedbackEdge };

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-1.5 text-sm">
      <span className="text-muted-foreground w-14 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function NodeDetailSheet({
  node,
  nodesById,
  onSelect,
  onOpenChange,
}: {
  node: TaskNode | null;
  nodesById: Map<string, TaskNode>;
  onSelect: (n: TaskNode) => void;
  onOpenChange: (open: boolean) => void;
}) {
  const [copied, setCopied] = React.useState(false);
  const meta = node ? (typeMeta[viewKind(node)] ?? typeMeta.intent) : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const memberIds = node ? digestMemberIds(node) : [];
  const members = memberIds.map((id) => nodesById.get(id)).filter((m): m is TaskNode => !!m);

  const copy = () => {
    void navigator.clipboard?.writeText(raw).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground font-mono text-xs">{node.origin === "evidence_projection" ? "证据还原 · 只读" : node.id}</span>
                </div>
                {node.inherited && node.source_task_id && (
                  <Badge variant="outline" className="ml-auto shrink-0">
                    来源任务 #{node.source_task_id} · 只读
                  </Badge>
                )}
              </div>
            </SheetHeader>

            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">属性</h4>
                  <DetailRow label="类型">{meta.label}</DetailRow>
                  <DetailRow label="状态">
                    {node.type === "goal" || node.type === "intent" ? (
                      <StatusBadge domain={node.type === "goal" ? "goal" : "intent"} value={node.state} dot className="px-1.5 py-0 text-[10px]" />
                    ) : (
                      <span className="font-mono text-xs">{node.state}</span>
                    )}
                  </DetailRow>
                  <DetailRow label="优先级">
                    <span className="tabular-nums">{node.priority}</span>
                  </DetailRow>
                  <DetailRow label="来源">
                    <span className="text-xs">{node.origin === "evidence_projection" ? "已保存证据（只读还原）" : node.origin}</span>
                  </DetailRow>
                  {node.inherited && node.source_task_id && (
                    <DetailRow label="来源任务">
                      <span className="font-mono text-xs">#{node.source_task_id}（继承，只读）</span>
                    </DetailRow>
                  )}
                  <DetailRow label="时间">{new Date(node.ts).toLocaleString("zh-CN")}</DetailRow>
                </section>

                {node.type === "digest" && (
                  <>
                    {nodeSummary(node) && (
                      <section className="border-t pt-3">
                        <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">压缩结论</h4>
                        <p className="text-foreground text-sm leading-relaxed break-words whitespace-pre-wrap">
                          {nodeSummary(node)}
                        </p>
                      </section>
                    )}
                    <section className="border-t pt-3">
                      <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                        压缩的节点（{memberIds.length}）
                      </h4>
                      <div className="flex flex-col gap-1.5">
                        {members.map((m) => {
                          const mMeta = typeMeta[viewKind(m)] ?? typeMeta.intent;
                          const MIcon = mMeta.icon;
                          return (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => onSelect(m)}
                              className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                            >
                              <span className={cn("mt-0.5 flex size-5 shrink-0 items-center justify-center rounded", mMeta.iconBg)}>
                                <MIcon className="size-3 text-white" />
                              </span>
                              <span className="min-w-0 flex-1">
                                <span className="text-foreground line-clamp-2 text-xs leading-snug">
                                  {nodeSummary(m) || mMeta.label}
                                </span>
                                <span className="text-muted-foreground block font-mono text-[10px]">
                                  {mMeta.label} · #{m.id}
                                </span>
                              </span>
                            </button>
                          );
                        })}
                        {members.length < memberIds.length && (
                          <span className="text-muted-foreground text-[10px]">
                            另有 {memberIds.length - members.length} 个成员节点未随当前图加载
                          </span>
                        )}
                      </div>
                    </section>
                  </>
                )}

                <section className="border-t pt-3">
                  <div className="mb-1.5 flex items-center justify-between">
                    <h4 className="text-muted-foreground text-xs font-medium">原始数据</h4>
                    <button type="button" onClick={copy} className="text-muted-foreground hover:text-foreground text-xs transition-colors">
                      {copied ? "已复制" : "复制"}
                    </button>
                  </div>
                  <pre className="bg-muted/50 text-foreground max-w-full overflow-hidden rounded-md border p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                    {raw}
                  </pre>
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ExplorationGraphInner renders the given nodes/edges as a React Flow canvas.
// Positions are auto-laid-out and preserved across prop updates (so a polling
// caller's graph doesn't jump); click a node to open its detail drawer.
function ExplorationGraphInner({
  nodes,
  edges,
  emptyHint = "暂无探索数据",
}: {
  nodes: TaskNode[];
  edges: Edge[];
  emptyHint?: string;
}) {
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<ExploreRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const [selected, setSelected] = React.useState<TaskNode | null>(null);
  const [hovered, setHovered] = React.useState<string | null>(null);
  // Full node index (incl. folded members) so the digest drawer can resolve
  // covered members even though they are not rendered on the canvas.
  const nodesById = React.useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  // Collapsed view: folded members removed, their edges rewired onto the digest.
  const { viewNodes, viewEdges: reasoningEdges, auxiliaryEdges, unlinkedCount } = React.useMemo(() => prepareExplorationGraph(nodes, edges), [nodes, edges]);
  const [showPlanning, setShowPlanning] = React.useState(false);
  const viewEdges = React.useMemo(() => showPlanning ? [...reasoningEdges, ...auxiliaryEdges] : reasoningEdges, [showPlanning, reasoningEdges, auxiliaryEdges]);
  const isEmpty = viewNodes.length === 0;
  const topology = graphTopologyKey(viewNodes, viewEdges);
  const priorTopology = React.useRef("");
  const [layoutRevision, setLayoutRevision] = React.useState(0);
  const { fitBounds, getNodes, zoomTo } = useReactFlow();
  const initialized = useNodesInitialized();
  const fittedRevision = React.useRef<number | undefined>(undefined);
  const fitWholeGraph = React.useCallback(() => {
      const current = getNodes();
      if (!current.length) return;
      const left = Math.min(0, ...current.map(n => n.position.x));
      const top = Math.min(-64, ...current.map(n => n.position.y - 64));
      const right = Math.max((explorationStages.length - 1) * 380 + 260, ...current.map(n => n.position.x + 260));
      const bottom = Math.max(...current.map(n => n.position.y + 148)) + 144;
      void fitBounds({ x: left, y: top, width: right - left, height: bottom - top }, { padding: 0.12, duration: 200 });
  }, [fitBounds, getNodes]);
  React.useEffect(() => {
    if (isEmpty) { fittedRevision.current = undefined; return; }
    if (!initialized || fittedRevision.current === layoutRevision) return;
    const frame = requestAnimationFrame(() => {
      fitWholeGraph();
      fittedRevision.current = layoutRevision;
    });
    return () => cancelAnimationFrame(frame);
  }, [initialized, isEmpty, layoutRevision, fitWholeGraph]);
  const activeNode = selected?.id ?? hovered;
  const related = React.useMemo(() => activeNode ? explorationNeighborhood([...reasoningEdges, ...auxiliaryEdges], activeNode) : null, [activeNode, reasoningEdges, auxiliaryEdges]);

  React.useEffect(() => {
    setSelected((cur) => (cur ? (nodesById.get(cur.id) ?? null) : cur));
    const liveTargets = new Set(
      viewNodes.filter((n) => !n.inherited && n.type === "intent" && n.state === "running").map((n) => n.id),
    );
    const layout = computeLayout(viewNodes, viewEdges);
    const ports = explorationPorts(viewNodes, viewEdges, layout);
    const changed = priorTopology.current !== `${topology}:${layoutRevision}`;
    priorTopology.current = `${topology}:${layoutRevision}`;
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return viewNodes.map((n) => ({
        id: n.id,
        type: "explore" as const,
        position: (!changed ? prevPos.get(n.id) : undefined) ?? layout.get(n.id) ?? { x: 0, y: 0 },
        data: { node: n, ...ports.get(n.id)! },
        zIndex: 2,
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
      }));
    });
    // Each source has its own vertical lane. Sharing a trunk is useful for
    // branches of one fact, but obscures lineage between unrelated facts.
    const laneFractions = new Map<string, number>();
    for (let stage = 0; stage < explorationStages.length; stage++) {
      const sources = viewNodes.filter(n => explorationStage(n) === stage);
      sources.forEach((node, index) => laneFractions.set(node.id, sources.length === 1 ? 0.5 : 0.3 + 0.4 * index / (sources.length - 1)));
    }
    let feedbackIndex = 0;
    setRfEdges(
      viewEdges.map((e) => {
        const color = relColor[e.rel] ?? "#94a3b8";
        const source = nodesById.get(e.src), target = nodesById.get(e.dst);
        const feedback = Boolean(source && target && explorationStage(source) >= explorationStage(target));
        const bypass = feedback || Boolean(source && target && explorationStage(target) - explorationStage(source) > 1);
        const animated = !e.auxiliary && liveTargets.has(e.dst);
        const key = explorationEdgeKey(e);
        return {
          id: key,
          source: e.src,
          target: e.dst,
          sourceHandle: `output:${key}`,
          targetHandle: `input:${key}`,
          data: { ...(bypass ? { lane: feedbackIndex++ % 6 } : { laneFraction: laneFractions.get(e.src) ?? 0.5 }), relation: e.auxiliary === "planning" ? "目标定义" : e.auxiliary === "provenance" ? "执行归属" : relLabel[e.rel] ?? e.rel },
          type: bypass ? "feedback" : "reasoning",
          animated,
          labelShowBg: false,
          labelStyle: { fontSize: 10, fontWeight: 600, fill: color },
          style: { stroke: color, strokeWidth: 2, strokeOpacity: e.auxiliary ? 0.35 : 0.85, strokeDasharray: e.auxiliary || feedback || e.rel === "scope" || e.rel === "concludes" ? "5 5" : undefined, pointerEvents: "none" },
          selectable: false, focusable: false, interactionWidth: 0,
          zIndex: 0,
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
        } satisfies RFEdge;
      }),
    );
  }, [viewNodes, viewEdges, nodesById, setRfNodes, setRfEdges, topology, layoutRevision]);

  // Hover only changes presentation. It must not recalculate layout, replace
  // handle geometry, or lift an interactive edge above the hovered node.
  const displayedNodes = React.useMemo(() => rfNodes.map(node => ({ ...node, data: { ...node.data, related: related ? related.nodes.has(node.id) : undefined }, style: { ...node.style, opacity: related && !related.nodes.has(node.id) ? 0.4 : 1 } })), [rfNodes, related]);
  const displayedEdges = React.useMemo(() => rfEdges.map(edge => ({ ...edge, label: activeNode === edge.source || activeNode === edge.target ? edge.data?.relation as string : undefined, style: { ...edge.style, strokeWidth: related?.edges.has(edge.id) ? 3 : 2, strokeOpacity: related && !related.edges.has(edge.id) ? 0.12 : edge.style?.strokeOpacity } })), [rfEdges, related, activeNode]);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="bg-card shrink-0 space-y-2 border-b px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-muted-foreground">{viewNodes.length} 个节点 · {reasoningEdges.length} 条关系</span>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={fitWholeGraph}>全图概览</Button>
            <Button size="sm" variant="outline" onClick={() => void zoomTo(1, { duration: 200 })}>放大阅读</Button>
            {auxiliaryEdges.length > 0 && <Button size="sm" variant="outline" aria-pressed={showPlanning} onClick={() => setShowPlanning(v => !v)}>{showPlanning ? "隐藏辅助关系" : "显示辅助关系"}</Button>}
            <Button size="sm" variant="outline" onClick={() => setLayoutRevision(v => v + 1)}>重新布局</Button>
          </div>
        </div>
        <div className="text-muted-foreground flex flex-wrap items-center gap-x-4 gap-y-1.5">
          {(["begin", "goal", "intent", "fact", "finding", "hint", "end", "digest"] as ExploreKind[]).map((k) => {
            const m = typeMeta[k], Icon = m.icon;
            return <span key={k} className="inline-flex items-center gap-1.5"><span className={cn("flex size-4 items-center justify-center rounded", m.iconBg)}><Icon className="size-2.5 text-white" /></span>{m.label}</span>;
          })}
          <span>完整展示分叉、汇合与共享事实；悬停高亮上下游，放大后可拖动画布。虚线标注任务范围、回流或结束汇总，目标达成以证明记录为准。</span>
        </div>
        {unlinkedCount > 0 && <p className="text-muted-foreground">{unlinkedCount} 个节点尚无推导关联，保留在所属阶段等待补证。</p>}
        {isEmpty && <p className="text-muted-foreground">{emptyHint}</p>}
      </div>
      <div className="min-h-0 flex-1">
      <ReactFlow
        nodes={displayedNodes}
        edges={displayedEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => setSelected(node.data.node)}
        onNodeMouseEnter={(_, node) => setHovered(node.id)}
        onNodeMouseLeave={() => setHovered(null)}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        deleteKeyCode={null}
        edgesFocusable={false}
        minZoom={0.1}
        className="!bg-[#f0f2f7] dark:!bg-neutral-950"
      >
        <ViewportPortal>
          {explorationStages.map((stage, index) => <div key={stage} data-testid={`exploration-stage-${index}`} className="pointer-events-none absolute w-[260px] border-b-2 border-slate-300 pb-2 text-center text-sm font-semibold text-slate-600 dark:border-slate-600 dark:text-slate-300" style={{ left: index * 380, top: -54 }}>{index + 1}. {stage}</div>)}
        </ViewportPortal>
        <Background variant={BackgroundVariant.Dots} gap={16} size={1} className="text-neutral-400/50 dark:text-neutral-700/60" />
        <Controls showInteractive={false} className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground" />
        <MiniMap
          pannable
          zoomable
          className="!bg-card !rounded-lg !border !shadow-sm"
          maskColor="rgb(148 163 184 / 0.18)"
          nodeColor={(node) => {
            const data = node.data as ExploreNodeData | undefined;
            const k = data?.node ? viewKind(data.node) : "intent";
            return typeMeta[k]?.hex ?? "#94a3b8";
          }}
          nodeStrokeWidth={0}
          nodeBorderRadius={4}
        />
      </ReactFlow>
      </div>
      <NodeDetailSheet
        node={selected}
        nodesById={nodesById}
        onSelect={setSelected}
        onOpenChange={(o) => !o && setSelected(null)}
      />
    </div>
  );
}

// ExplorationGraph is the shared探索图/攻击链路图 canvas — used by the task graph
// tab (full graph, polled) and the finding lineage view (origin→finding subgraph).
export function ExplorationGraph({
  nodes,
  edges,
  className,
  emptyHint,
}: {
  nodes: TaskNode[];
  edges: Edge[];
  className?: string;
  emptyHint?: string;
}) {
  return (
    <div className={cn("w-full overflow-hidden rounded-xl", className)}>
      <ReactFlowProvider>
        <ExplorationGraphInner nodes={nodes} edges={edges} emptyHint={emptyHint} />
      </ReactFlowProvider>
    </div>
  );
}
