import {
  Background, BackgroundVariant, Controls, MiniMap, Panel, ReactFlow, ReactFlowProvider, useEdgesState, useNodesState,
  useNodesInitialized, useReactFlow, type Node, type NodeMouseHandler,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toPng } from "html-to-image";
import { Crosshair, Download, Eye, EyeOff, Info, Layers, LoaderCircle, Network, RotateCcw, Search, Workflow, X } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { useOpenDevice } from "../components/Layout";
import { buildFlow, type NodeData } from "../components/topology/layout";
import { DeviceNode, GroupNode, InternetNode, LEGEND, LinkEdge, VlanNode } from "../components/topology/nodes";
import { Button, Segmented, Tip } from "../components/ui";
import { useTopology } from "../hooks/queries";
import { api } from "../lib/api";
import { typeMeta } from "../lib/deviceTypes";
import { cn } from "../lib/utils";

const nodeTypes = { device: DeviceNode, internet: InternetNode, vlan: VlanNode, group: GroupNode };
const edgeTypes = { link: LinkEdge };
const FIT = { padding: { top: "150px", bottom: "80px", left: "40px", right: "40px" }, duration: 400, maxZoom: 1.1 } as const;

export default function TopologyPage({ dark }: { dark: boolean }) {
  return (
    <ReactFlowProvider>
      <TopologyInner dark={dark} />
    </ReactFlowProvider>
  );
}

function TopologyInner({ dark }: { dark: boolean }) {
  const [view, setView] = useState<"physical" | "logical">((localStorage.getItem("topo.view") as "physical" | "logical") || "physical");
  const { data: topo, isLoading } = useTopology(view);
  const [nodes, setNodes, onNodesChange] = useNodesState<Node<NodeData>>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<any>([]);
  const [hiddenNets, setHiddenNets] = useState<Set<number>>(new Set());
  const [showOffline, setShowOffline] = useState(localStorage.getItem("topo.offline") !== "0");
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [highlight, setHighlight] = useState<string | null>(null);
  const [laying, setLaying] = useState(false);
  const [showLegend, setShowLegend] = useState(false);
  const rf = useReactFlow();
  const openDevice = useOpenDevice();
  const qc = useQueryClient();
  const wrapper = useRef<HTMLDivElement>(null);
  const firstFit = useRef(true);

  const toggle = useCallback((id: string) => setCollapsed((c) => { const n = new Set(c); n.has(id) ? n.delete(id) : n.add(id); return n; }), []);

  useEffect(() => {
    if (!topo) return;
    let cancelled = false;
    setLaying(true);
    buildFlow(topo, { hiddenNetworks: hiddenNets, showOffline, collapsed, highlight }, toggle).then(({ nodes, edges }) => {
      if (cancelled) return;
      setNodes(nodes);
      setEdges(edges);
      setLaying(false);
    });
    return () => { cancelled = true; };
  }, [topo, hiddenNets, showOffline, collapsed, highlight, toggle, setNodes, setEdges, rf]);

  useEffect(() => { firstFit.current = true; }, [view]);
  const initialized = useNodesInitialized();
  useEffect(() => {
    if (initialized && nodes.length && firstFit.current) {
      firstFit.current = false;
      setTimeout(() => rf.fitView(FIT), 80);
    }
  }, [initialized, nodes, rf]);

  const saveLayout = useMutation({
    mutationFn: (positions: Record<string, { x: number; y: number }>) => api.put(`/api/topology/layout/${view}`, { positions }),
  });
  const resetLayout = useMutation({
    mutationFn: () => api.del(`/api/topology/layout/${view}`),
    onSuccess: () => { firstFit.current = true; qc.invalidateQueries({ queryKey: ["topology", view] }); toast.success("Layout reset"); },
  });

  const onNodeDragStop = useCallback((_: unknown, node: Node) => {
    if (node.parentId) return;
    const positions = { ...(topo?.layout || {}) };
    for (const n of rf.getNodes()) if (!n.parentId) positions[n.id] = n.position;
    if (topo) topo.layout = positions;
    saveLayout.mutate(positions);
  }, [rf, topo, saveLayout]);

  const onNodeClick: NodeMouseHandler<Node<NodeData>> = useCallback((_, node) => {
    const id = node.data.node.device_id;
    if (id != null) openDevice(id);
  }, [openDevice]);

  const exportPng = async () => {
    const el = wrapper.current?.querySelector(".react-flow__viewport") as HTMLElement | null;
    if (!el) return;
    rf.fitView({ padding: 0.1 });
    await new Promise((r) => setTimeout(r, 400));
    const url = await toPng(wrapper.current!.querySelector(".react-flow") as HTMLElement, {
      backgroundColor: dark ? "#07080d" : "#f8fafc",
      pixelRatio: 2,
      filter: (n) => !(n instanceof HTMLElement && (n.classList.contains("react-flow__panel") || n.classList.contains("react-flow__minimap") || n.classList.contains("react-flow__controls"))),
    });
    const a = document.createElement("a");
    a.href = url;
    a.download = `identifiarr-${view}-topology.png`;
    a.click();
  };

  const stats = useMemo(() => {
    if (!topo) return null;
    const devs = topo.nodes.filter((n) => n.kind === "device");
    const placed = new Set(topo.edges.filter((e) => ["lldp", "cdp", "fdb", "manual", "inferred", "virtual"].includes(e.kind)).map((e) => e.target));
    return { devices: devs.length, online: devs.filter((d) => d.online).length, placed: devs.filter((d) => placed.has(d.id)).length };
  }, [topo]);

  return (
    <div ref={wrapper} className="absolute inset-0">
      <div className="grid-bg pointer-events-none absolute inset-0 opacity-60" />
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeDragStop={onNodeDragStop}
        onNodeClick={onNodeClick}
        onPaneClick={() => setHighlight(null)}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        forceColorMode={dark ? "dark" : "light"}
        minZoom={0.1}
        maxZoom={2}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color={dark ? "rgba(148,163,184,0.15)" : "rgba(100,116,139,0.22)"} />
        <Controls showInteractive={false} position="bottom-right" />
        <MiniMap
          position="bottom-left"
          pannable
          zoomable
          className="!hidden md:!block"
          style={{ width: 170, height: 110 }}
          nodeColor={(n) => {
            const d = n.data as NodeData;
            if (n.type === "group") return dark ? "rgba(255,255,255,0.05)" : "rgba(15,23,42,0.06)";
            if (n.type === "vlan") return d.node.color || "#64748b";
            return typeMeta(d.node.device_type).color;
          }}
          nodeBorderRadius={8}
          maskColor={dark ? "rgba(7,8,13,0.7)" : "rgba(241,245,249,0.7)"}
        />

        <Panel position="top-left" className="!m-3 sm:!m-4">
          <div className="card flex flex-col gap-3 p-3 sm:w-auto">
            <div className="flex flex-wrap items-center gap-2">
              <Segmented
                value={view}
                onChange={(v) => { setView(v); localStorage.setItem("topo.view", v); setCollapsed(new Set()); }}
                options={[{ value: "physical", label: "Physical", icon: <Network className="h-3.5 w-3.5" /> }, { value: "logical", label: "Logical", icon: <Layers className="h-3.5 w-3.5" /> }]}
              />
              <FocusSearch onFocus={(id) => {
                setHighlight(id);
                const n = rf.getInternalNode(id);
                if (n) {
                  const x = n.internals.positionAbsolute.x + 98;
                  const y = n.internals.positionAbsolute.y + 30;
                  rf.setCenter(x, y, { zoom: 1.2, duration: 600 });
                }
              }} nodes={topo?.nodes || []} />
              {laying && <LoaderCircle className="h-4 w-4 animate-spin text-slate-400" />}
            </div>
            {topo && topo.networks.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {topo.networks.map((n) => {
                  const off = hiddenNets.has(n.id);
                  return (
                    <button
                      key={n.id}
                      onClick={() => setHiddenNets((h) => { const s = new Set(h); s.has(n.id) ? s.delete(n.id) : s.add(n.id); return s; })}
                      className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition", off ? "border-slate-200 text-slate-400 line-through dark:border-white/10" : "border-transparent text-slate-700 dark:text-slate-200")}
                      style={off ? undefined : { background: `${n.color}22`, boxShadow: `inset 0 0 0 1px ${n.color}55` }}
                    >
                      <span className="h-2 w-2 rounded-full" style={{ background: off ? "#94a3b8" : n.color }} />
                      {n.name}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </Panel>

        <Panel position="top-right" className="!m-3 sm:!m-4">
          <div className="card flex items-center gap-1 p-1.5">
            <Tip content={showOffline ? "Hide offline devices" : "Show offline devices"}>
              <Button size="icon" variant="ghost" onClick={() => { setShowOffline(!showOffline); localStorage.setItem("topo.offline", showOffline ? "0" : "1"); }}>
                {showOffline ? <Eye className="h-4 w-4" /> : <EyeOff className="h-4 w-4" />}
              </Button>
            </Tip>
            <Tip content="Fit to screen">
              <Button size="icon" variant="ghost" onClick={() => rf.fitView(FIT)}><Crosshair className="h-4 w-4" /></Button>
            </Tip>
            <Tip content="Reset to automatic layout">
              <Button size="icon" variant="ghost" onClick={() => resetLayout.mutate()}><RotateCcw className="h-4 w-4" /></Button>
            </Tip>
            <Tip content="Export as PNG">
              <Button size="icon" variant="ghost" onClick={exportPng}><Download className="h-4 w-4" /></Button>
            </Tip>
            <Tip content="Legend">
              <Button size="icon" variant={showLegend ? "secondary" : "ghost"} onClick={() => setShowLegend(!showLegend)}><Info className="h-4 w-4" /></Button>
            </Tip>
          </div>
          <AnimatePresence>
            {showLegend && (
              <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }} className="card mt-2 w-64 space-y-2 p-4">
                <div className="label">Links</div>
                {Object.entries(LEGEND).filter(([k]) => k !== "cdp").map(([k, s]) => (
                  <div key={k} className="flex items-center gap-3 text-xs">
                    <svg width="36" height="8"><line x1="0" y1="4" x2="36" y2="4" stroke={s.color || "#94a3b8"} strokeWidth={s.width} strokeDasharray={s.dash} /></svg>
                    {s.label}
                  </div>
                ))}
                <div className="label pt-2">Tips</div>
                <p className="text-xs text-slate-500">Drag nodes to arrange (saved automatically). Click the count under a node to collapse its branch. Click a device for details.</p>
              </motion.div>
            )}
          </AnimatePresence>
        </Panel>

        {stats && view === "physical" && (
          <Panel position="bottom-center" className="!mb-4 hidden sm:block">
            <div className="card flex items-center gap-4 px-4 py-2 text-xs">
              <span><b className="tabular-nums">{stats.online}</b>/<span className="tabular-nums">{stats.devices}</span> online</span>
              <span className="h-3 w-px bg-slate-200 dark:bg-white/10" />
              <span><b className="tabular-nums">{stats.placed}</b> placed on a switch port</span>
              {topo && topo.managed_switches === 0 && (
                <>
                  <span className="h-3 w-px bg-slate-200 dark:bg-white/10" />
                  <Link to="/networks" className="font-medium text-brand-500 hover:underline">Add SNMP switches for port-level mapping →</Link>
                </>
              )}
            </div>
          </Panel>
        )}
      </ReactFlow>
      {isLoading && (
        <div className="absolute inset-0 grid place-items-center">
          <div className="flex items-center gap-2 text-sm text-slate-500"><Workflow className="h-5 w-5 animate-pulse" /> Building map…</div>
        </div>
      )}
    </div>
  );
}

function FocusSearch({ nodes, onFocus }: { nodes: { id: string; label: string; ip?: string | null; kind: string }[]; onFocus: (id: string) => void }) {
  const [q, setQ] = useState("");
  const matches = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return [];
    return nodes.filter((n) => n.kind !== "internet" && [n.label, n.ip].some((v) => v && v.toLowerCase().includes(s))).slice(0, 6);
  }, [q, nodes]);
  return (
    <div className="relative">
      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
      <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find on map…" className="input h-8 w-44 pl-8 pr-7 text-xs" />
      {q && <button className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400" onClick={() => setQ("")}><X className="h-3.5 w-3.5" /></button>}
      {matches.length > 0 && (
        <div className="absolute left-0 top-10 z-50 w-64 rounded-xl border border-slate-200 bg-white p-1 shadow-2xl dark:border-white/10 dark:bg-ink-850">
          {matches.map((m) => (
            <button key={m.id} onClick={() => { onFocus(m.id); setQ(""); }} className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs hover:bg-slate-100 dark:hover:bg-white/[0.06]">
              <span className="truncate font-medium">{m.label}</span>
              <span className="mono shrink-0 text-slate-400">{m.ip}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
