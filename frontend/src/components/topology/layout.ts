import ELK from "elkjs/lib/elk.bundled.js";
import type { Edge, Node } from "@xyflow/react";
import type { TopoEdge, TopoNode, Topology } from "../../lib/types";

export const DEV_W = 196;
export const DEV_H = 60;
const CELL_W = DEV_W + 14;
const CELL_H = DEV_H + 14;
const GROUP_PAD = 14;
const GROUP_HEAD = 30;

const elk = new ELK();

export interface BuildOptions {
  hiddenNetworks: Set<number>;
  showOffline: boolean;
  collapsed: Set<string>;
  highlight: string | null;
}

export interface NodeData extends Record<string, unknown> {
  node: TopoNode;
  port?: string | null;
  childCount?: number;
  collapsed?: boolean;
  dim?: boolean;
  onToggle?: (id: string) => void;
}

/** Filter, collapse, cluster leaves and lay out with ELK. */
export async function buildFlow(topo: Topology, opts: BuildOptions, onToggle: (id: string) => void): Promise<{ nodes: Node<NodeData>[]; edges: Edge[] }> {
  const byId = new Map(topo.nodes.map((n) => [n.id, n]));
  const visible = (n: TopoNode) => {
    if (n.kind === "internet") return true;
    if (n.network_id != null && opts.hiddenNetworks.has(n.network_id)) return false;
    if (n.kind === "device" && !opts.showOffline && !n.online && !n.infra) return false;
    return true;
  };
  let edges = topo.edges.filter((e) => byId.has(e.source) && byId.has(e.target));
  const children = new Map<string, string[]>();
  for (const e of edges) if (!e.redundant) children.set(e.source, [...(children.get(e.source) || []), e.target]);

  const hidden = new Set<string>();
  const hide = (id: string) => (children.get(id) || []).forEach((c) => { if (!hidden.has(c)) { hidden.add(c); hide(c); } });
  opts.collapsed.forEach(hide);
  const descCount = (id: string): number => (children.get(id) || []).reduce((a, c) => a + 1 + descCount(c), 0);

  const keep = new Set(topo.nodes.filter((n) => visible(n) && !hidden.has(n.id)).map((n) => n.id));
  for (const n of topo.nodes) {
    if (n.kind === "vlan" && keep.has(n.id) && !opts.collapsed.has(n.id)) {
      const kids = (children.get(n.id) || []).filter((c) => keep.has(c));
      if (!kids.length) keep.delete(n.id);
    }
  }
  edges = edges.filter((e) => keep.has(e.source) && keep.has(e.target));
  const kids = new Map<string, TopoEdge[]>();
  for (const e of edges) if (!e.redundant) kids.set(e.source, [...(kids.get(e.source) || []), e]);

  const isLeaf = (id: string) => !(kids.get(id) || []).length && !byId.get(id)?.infra && byId.get(id)?.kind === "device";
  const groups = new Map<string, TopoEdge[]>();
  for (const [parent, es] of kids) {
    const leaves = es.filter((e) => isLeaf(e.target));
    if (leaves.length >= 2) groups.set(parent, leaves);
  }
  const grouped = new Set<string>();
  groups.forEach((es) => es.forEach((e) => grouped.add(e.target)));

  const groupDims = (n: number) => {
    const cols = Math.min(4, Math.max(1, Math.ceil(Math.sqrt(n * 1.6))));
    const rows = Math.ceil(n / cols);
    return { cols, rows, w: cols * CELL_W + GROUP_PAD * 2 - 14, h: rows * CELL_H + GROUP_PAD + GROUP_HEAD };
  };

  const elkNodes = [...keep].filter((id) => !grouped.has(id)).map((id) => ({ id, width: DEV_W, height: DEV_H }));
  for (const [parent, es] of groups) {
    const d = groupDims(es.length);
    elkNodes.push({ id: `group:${parent}`, width: d.w, height: d.h });
  }
  const elkEdges: { id: string; sources: string[]; targets: string[] }[] = [];
  for (const e of edges) {
    if (grouped.has(e.target)) continue;
    elkEdges.push({ id: e.id, sources: [e.source], targets: [e.target] });
  }
  for (const parent of groups.keys()) elkEdges.push({ id: `ge:${parent}`, sources: [parent], targets: [`group:${parent}`] });

  const laid = await elk.layout({
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "DOWN",
      "elk.layered.spacing.nodeNodeBetweenLayers": "90",
      "elk.spacing.nodeNode": "48",
      "elk.layered.nodePlacement.strategy": "BRANDES_KOEPF",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
      "elk.separateConnectedComponents": "true",
      "elk.spacing.componentComponent": "80",
    },
    children: elkNodes,
    edges: elkEdges,
  });

  const nodes: Node<NodeData>[] = [];
  const pos = new Map<string, { x: number; y: number }>();
  for (const c of laid.children || []) pos.set(c.id, topo.layout[c.id] || { x: c.x || 0, y: c.y || 0 });

  for (const id of keep) {
    if (grouped.has(id)) continue;
    const n = byId.get(id)!;
    nodes.push({
      id,
      type: n.kind === "internet" ? "internet" : n.kind === "vlan" ? "vlan" : "device",
      position: pos.get(id)!,
      data: { node: n, childCount: descCount(id), collapsed: opts.collapsed.has(id), onToggle, dim: !!opts.highlight && opts.highlight !== id },
    });
  }
  const edgeBy = new Map(edges.map((e) => [e.target, e]));
  for (const [parent, es] of groups) {
    const gid = `group:${parent}`;
    const d = groupDims(es.length);
    const p = byId.get(parent)!;
    nodes.push({
      id: gid,
      type: "group",
      position: pos.get(gid)!,
      style: { width: d.w, height: d.h },
      data: { node: { ...p, id: gid, kind: "inferred", label: `${es.length} devices` }, childCount: es.length },
    });
    es
      .map((e) => byId.get(e.target)!)
      .sort((a, b) => Number(!!b.online) - Number(!!a.online) || (a.label || "").localeCompare(b.label || ""))
      .forEach((n, i) => {
        const e = edgeBy.get(n.id);
        nodes.push({
          id: n.id,
          type: "device",
          parentId: gid,
          extent: "parent",
          position: { x: GROUP_PAD + (i % d.cols) * CELL_W, y: GROUP_HEAD + Math.floor(i / d.cols) * CELL_H },
          data: { node: n, port: e?.source_port, dim: !!opts.highlight && opts.highlight !== n.id },
        });
      });
  }

  const flowEdges: Edge[] = [];
  for (const e of edges) {
    if (grouped.has(e.target)) continue;
    flowEdges.push({ id: e.id, source: e.source, target: e.target, type: "link", data: { edge: e, net: byId.get(e.target)?.color ?? byId.get(e.source)?.color } });
  }
  for (const [parent, es] of groups) {
    const kinds = new Set(es.map((e) => e.kind));
    const first = es[0];
    flowEdges.push({
      id: `ge:${parent}`, source: parent, target: `group:${parent}`, type: "link",
      data: { edge: { ...first, id: `ge:${parent}`, kind: kinds.size === 1 ? first.kind : "fdb", source_port: null, target_port: null, speed: null, vlan: null }, net: byId.get(parent)?.color },
    });
  }
  return { nodes, edges: flowEdges };
}
