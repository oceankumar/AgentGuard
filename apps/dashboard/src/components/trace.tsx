"use client";

import "@xyflow/react/dist/style.css";
import { Handle, type NodeProps, Position, ReactFlow } from "@xyflow/react";
import { AlertTriangle, Ban, Check, EyeOff, Minus } from "lucide-react";
import { useMemo, useState } from "react";
import { Facts } from "@/components/common";
import type { S } from "@/lib/api";
import { ms, words } from "@/lib/format";
import { cn } from "@/lib/utils";

type Stage = S["Stage"];
const LOOK: Record<string, { icon: typeof Check; cls: string; label: string }> = {
  ok: { icon: Check, cls: "text-allow-ink", label: "Passed" },
  flagged: { icon: AlertTriangle, cls: "text-serious-ink", label: "Flagged" },
  redacted: { icon: EyeOff, cls: "text-redact-ink", label: "Redacted" },
  blocked: { icon: Ban, cls: "text-block-ink", label: "Blocked" },
  error: { icon: AlertTriangle, cls: "text-block-ink", label: "Failed" },
  skipped: { icon: Minus, cls: "text-muted-foreground", label: "Skipped" },
};
const W = 190, H = 86;

function StageNode({ data, selected }: NodeProps & { data: { stage: Stage; from: Position; to: Position } }) {
  const { stage } = data;
  const look = LOOK[stage.status] ?? LOOK.ok!;
  const Icon = look.icon;
  return (
    <div className={cn("bg-card w-[164px] rounded-md border px-3 py-2 text-left", selected && "border-ring ring-ring/30 ring-2", stage.status === "skipped" && "border-dashed")}>
      <Handle type="target" position={data.to} className="!border-0 !bg-transparent" />
      <p className="truncate font-medium">{words(stage.stage)}</p>
      <p className={cn("mt-0.5 flex items-center gap-1 text-xs", look.cls)}><Icon className="size-3" aria-hidden />{look.label}<span className="text-muted-foreground ml-auto tabular-nums">{stage.status === "skipped" ? "" : ms(stage.duration_ms)}</span></p>
      <Handle type="source" position={data.from} className="!border-0 !bg-transparent" />
    </div>
  );
}
const TYPES = { stage: StageNode };

const show = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" ? String(v) : JSON.stringify(v));

/** The observable lifecycle of one request, laid out in reading order and wrapping back and forth. */
export function Trace({ trace, columns = 4 }: { trace: S["TraceOut"]; columns?: number }) {
  const [picked, pick] = useState(0);
  const { nodes, edges, rows } = useMemo(() => {
    const at = (i: number) => {
      const row = Math.floor(i / columns), col = i % columns;
      return { row, x: (row % 2 ? columns - 1 - col : col) * W, y: row * H };
    };
    const last = trace.stages.length - 1;
    return {
      rows: Math.ceil(trace.stages.length / columns),
      nodes: trace.stages.map((stage, i) => {
        const p = at(i), forward = p.row % 2 === 0;
        return {
          id: String(i), type: "stage", position: { x: p.x, y: p.y },
          data: {
            stage,
            to: i > 0 && at(i - 1).row !== p.row ? Position.Top : forward ? Position.Left : Position.Right,
            from: i < last && at(i + 1).row !== p.row ? Position.Bottom : forward ? Position.Right : Position.Left,
          },
        };
      }),
      edges: trace.stages.slice(1).map((s, i) => ({ id: `e${i}`, source: String(i), target: String(i + 1), type: "smoothstep", style: { stroke: "var(--input)", strokeDasharray: s.status === "skipped" ? "3 3" : undefined } })),
    };
  }, [trace.stages, columns]);
  const stage = trace.stages[picked];
  if (!stage) return <p className="text-muted-foreground">No trace was recorded.</p>;
  return (
    <div>
      <div style={{ height: rows * H + 24 }}>
        <ReactFlow nodes={nodes.map((n, i) => ({ ...n, selected: i === picked }))} edges={edges} nodeTypes={TYPES} onNodeClick={(_, n) => pick(Number(n.id))}
          fitView fitViewOptions={{ padding: 0.04, maxZoom: 1 }} nodesDraggable={false} nodesConnectable={false} panOnDrag={false} zoomOnScroll={false} zoomOnPinch={false} zoomOnDoubleClick={false} preventScrolling={false} />
      </div>
      <div className="bg-muted/60 mt-2 rounded-md border p-3" aria-live="polite">
        <p className="mb-2 font-medium">{words(stage.stage)}</p>
        <Facts items={[["Status", (LOOK[stage.status] ?? LOOK.ok!).label], ["Duration", ms(stage.duration_ms)], ...Object.entries(stage.detail).map(([k, v]): [string, React.ReactNode] => [words(k), show(v)])]} />
      </div>
    </div>
  );
}
