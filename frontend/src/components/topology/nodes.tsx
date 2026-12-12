import { BaseEdge, EdgeLabelRenderer, Handle, Position, getBezierPath, type EdgeProps, type NodeProps, type Node } from "@xyflow/react";
import { ChevronDown, ChevronRight, Globe, ShieldCheck } from "lucide-react";
import { memo } from "react";
import { TypeIcon, typeMeta } from "../../lib/deviceTypes";
import type { TopoEdge } from "../../lib/types";
import { cn } from "../../lib/utils";
import type { NodeData } from "./layout";

const handle = "!h-1.5 !w-1.5 !min-h-0 !min-w-0 !border-0 !bg-transparent";

function CollapseToggle({ data, id }: { data: NodeData; id: string }) {
  if (!data.childCount || !data.onToggle) return null;
  return (
    <button
      onClick={(e) => { e.stopPropagation(); data.onToggle!(id); }}
      className="absolute -bottom-3 left-1/2 flex -translate-x-1/2 items-center gap-0.5 rounded-full border border-slate-200 bg-white px-1.5 py-px text-[10px] font-medium text-slate-600 shadow-sm hover:text-brand-600 dark:border-white/10 dark:bg-ink-800 dark:text-slate-300"
      title={data.collapsed ? "Expand" : "Collapse"}
    >
      {data.collapsed ? <ChevronRight className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
      {data.collapsed ? `+${data.childCount}` : data.childCount}
    </button>
  );
}

export const DeviceNode = memo(function DeviceNode({ data, selected }: NodeProps<Node<NodeData>>) {
  const n = data.node;
  const m = typeMeta(n.device_type);
  const infra = n.infra;
  return (
    <div
      className={cn(
        "group relative flex h-[60px] w-[196px] items-center gap-2.5 rounded-2xl border px-2.5 transition-all duration-200",
        "bg-white shadow-sm hover:shadow-xl dark:bg-ink-850",
        infra ? "border-slate-300 dark:border-white/15" : "border-slate-200 dark:border-white/[0.08]",
        selected && "ring-2 ring-brand-500",
        data.dim && "opacity-25",
        !n.online && n.kind === "device" && "opacity-60 saturate-50",
      )}
      style={infra ? { boxShadow: `0 10px 30px -14px ${m.color}` } : undefined}
    >
      <Handle type="target" position={Position.Top} className={handle} />
      <div className="relative grid h-10 w-10 shrink-0 place-items-center rounded-xl" style={{ background: `${m.color}1f`, color: m.color }}>
        <TypeIcon type={n.device_type} className="h-5 w-5" />
        {n.kind === "device" && (
          <span className={cn("absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-white dark:ring-ink-850", n.online ? "bg-emerald-500" : "bg-slate-400")} />
        )}
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1">
          <span className={cn("truncate text-[13px] font-medium leading-tight", n.kind === "inferred" && "italic")}>{n.label}</span>
          {n.gateway && <ShieldCheck className="h-3 w-3 shrink-0 text-brand-500" />}
        </div>
        <div className="mono truncate text-[11px] leading-tight text-slate-500">{n.kind === "inferred" ? "inferred" : n.ip || n.mac || ""}</div>
      </div>
      {data.port && (
        <span className="absolute -top-2 right-2 rounded-md bg-slate-800 px-1.5 py-px text-[9px] font-medium text-white shadow dark:bg-ink-600">{data.port}</span>
      )}
      <CollapseToggle data={data} id={n.id} />
      {n.kind === "device" && (
        <div className="pointer-events-none absolute bottom-[calc(100%+10px)] left-1/2 z-50 hidden w-60 -translate-x-1/2 rounded-xl border border-slate-200 bg-white p-3 text-left shadow-2xl group-hover:block dark:border-white/10 dark:bg-ink-800">
          <div className="text-sm font-semibold">{n.label}</div>
          <div className="text-xs" style={{ color: m.color }}>{m.label}</div>
          <dl className="mt-2 space-y-0.5 text-[11px]">
            {([["IP", n.ip], ["MAC", n.mac], ["Vendor", n.vendor], ["Confidence", n.confidence != null ? `${Math.round(n.confidence * 100)}%` : null], ["Port", data.port]] as const)
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <div key={k} className="flex justify-between gap-2"><dt className="text-slate-400">{k}</dt><dd className="mono truncate">{v}</dd></div>
              ))}
          </dl>
          <div className="mt-2 text-[10px] text-slate-400">Click for details</div>
        </div>
      )}
      <Handle type="source" position={Position.Bottom} className={handle} />
    </div>
  );
});

export const InternetNode = memo(function InternetNode({ data }: NodeProps<Node<NodeData>>) {
  return (
    <div className="relative flex h-[60px] w-[196px] items-center justify-center">
      <div className="absolute inset-2 rounded-full bg-sky-400/25 blur-xl" />
      <div className="relative flex items-center gap-2 rounded-full border border-sky-400/40 bg-gradient-to-b from-sky-400/20 to-sky-500/10 px-5 py-3 text-sm font-semibold text-sky-600 backdrop-blur dark:text-sky-300">
        <Globe className="h-5 w-5" /> {data.node.label}
      </div>
      <Handle type="source" position={Position.Bottom} className={handle} />
    </div>
  );
});

export const VlanNode = memo(function VlanNode({ data }: NodeProps<Node<NodeData>>) {
  const n = data.node;
  const color = n.color || "#64748b";
  return (
    <div className={cn("relative flex h-[60px] w-[196px] items-center gap-2.5 rounded-full border-2 border-dashed bg-white px-4 dark:bg-ink-900", data.dim && "opacity-25")} style={{ borderColor: `${color}99`, backgroundImage: `linear-gradient(${color}18, ${color}18)` }}>
      <Handle type="target" position={Position.Top} className={handle} />
      <span className="h-3 w-3 shrink-0 rounded-full" style={{ background: color, boxShadow: `0 0 12px ${color}` }} />
      <div className="min-w-0">
        <div className="truncate text-[13px] font-semibold">{n.label}</div>
        <div className="mono truncate text-[11px] text-slate-500">{[n.cidr, n.vlan_id != null ? `VLAN ${n.vlan_id}` : null].filter(Boolean).join(" · ")}</div>
      </div>
      <CollapseToggle data={data} id={n.id} />
      <Handle type="source" position={Position.Bottom} className={handle} />
    </div>
  );
});

export const GroupNode = memo(function GroupNode({ data }: NodeProps<Node<NodeData>>) {
  return (
    <div className="h-full w-full rounded-3xl border border-slate-300/80 bg-slate-100/60 dark:border-white/[0.07] dark:bg-white/[0.025]">
      <Handle type="target" position={Position.Top} className={handle} />
      <div className="px-4 pt-2 text-[11px] font-medium text-slate-500">{data.node.label}</div>
    </div>
  );
});

export const LEGEND: Record<string, { dash?: string; width: number; label: string; color?: string }> = {
  gateway: { width: 2.5, label: "Internet uplink", color: "#38bdf8" },
  lldp: { width: 2.25, label: "LLDP / CDP neighbor", color: "#818cf8" },
  cdp: { width: 2.25, label: "CDP neighbor", color: "#818cf8" },
  fdb: { width: 1.75, label: "Switch port (MAC table)" },
  manual: { width: 2, label: "Manual link" },
  inferred: { dash: "5 5", width: 1.5, label: "Inferred" },
  virtual: { dash: "2 4", width: 1.5, label: "Virtual (VM/container)" },
  vlan: { dash: "6 6", width: 1.5, label: "Same subnet (port unknown)" },
};

export function LinkEdge({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data, selected }: EdgeProps) {
  const d = data as { edge: TopoEdge; net?: string };
  const e = d.edge;
  const style = LEGEND[e.kind] || LEGEND.fdb;
  const [path, lx, ly] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition });
  const color = e.kind === "vlan" && d.net ? d.net : style.color;
  const label = [e.source_port, e.target_port].filter(Boolean).join(" ↔ ");
  const speed = e.speed ? (e.speed >= 1000 ? `${e.speed / 1000}G` : `${e.speed}M`) : null;
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        style={{ stroke: color, strokeWidth: selected ? style.width + 1 : style.width, strokeDasharray: style.dash, opacity: e.redundant ? 0.4 : color ? 0.8 : undefined }}
      />
      {e.kind === "gateway" && (
        <circle r="3" fill="#38bdf8">
          <animateMotion dur="2.5s" repeatCount="indefinite" path={path} />
        </circle>
      )}
      {(label || speed || e.vlan != null) && (
        <EdgeLabelRenderer>
          <div
            className="nodrag nopan pointer-events-auto absolute flex items-center gap-1 rounded-md border border-slate-200 bg-white/95 px-1.5 py-px text-[10px] font-medium text-slate-600 shadow-sm dark:border-white/10 dark:bg-ink-800/95 dark:text-slate-300"
            style={{ transform: `translate(-50%, -50%) translate(${lx}px, ${ly}px)` }}
            title={`${style.label}`}
          >
            {label && <span className="mono text-[10px]">{label}</span>}
            {speed && <span className="text-emerald-600 dark:text-emerald-400">{speed}</span>}
            {e.vlan != null && <span className="text-brand-500">v{e.vlan}</span>}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}
