import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownUp, Bell, BellOff, Fingerprint, LayoutGrid, List, MonitorSmartphone, Search, ShieldCheck, Trash2, X } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useOpenDevice } from "../components/Layout";
import { Badge, Button, Card, ConfidenceRing, Empty, Segmented, Skeleton, StatusDot, Tip } from "../components/ui";
import { useDevices, useNetworks } from "../hooks/queries";
import { api } from "../lib/api";
import { TypeIcon, typeMeta } from "../lib/deviceTypes";
import type { Device } from "../lib/types";
import { cn, ipSortKey, timeAgo } from "../lib/utils";

type SortKey = "name" | "ip" | "type" | "vendor" | "last_seen" | "first_seen" | "risk";

export default function Devices() {
  const { data: devices = [], isLoading } = useDevices();
  const { data: networks = [] } = useNetworks();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState(params.get("q") || "");
  const [view, setView] = useState<"table" | "grid">((localStorage.getItem("devices.view") as "table" | "grid") || "table");
  const [status, setStatus] = useState<"all" | "online" | "offline" | "untrusted" | "risky">("all");
  const [net, setNet] = useState<number | "all">("all");
  const typeFilter = params.get("type");
  const similarTo = params.get("similar") ? Number(params.get("similar")) : null;
  const unknownOnly = params.get("unknown") === "1";
  const sourceFilter = params.get("source") || "";
  const fbFilter = params.get("fingerbank") || "";
  const similar = useQuery({
    queryKey: ["similar", similarTo],
    queryFn: () => api.get<(Device & { shared: string[] })[]>(`/api/devices/${similarTo}/similar`),
    enabled: similarTo != null,
  });
  const similarIds = useMemo(() => new Set((similar.data || []).map((d) => d.id)), [similar.data]);
  const source = devices.find((d) => d.id === similarTo);
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: "ip", dir: 1 });
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const open = useOpenDevice();
  const qc = useQueryClient();

  const types = useMemo(() => {
    const c = new Map<string, number>();
    devices.forEach((d) => c.set(d.device_type, (c.get(d.device_type) || 0) + 1));
    return [...c.entries()].sort((a, b) => b[1] - a[1]);
  }, [devices]);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    const out = devices.filter((d) => {
      if (typeFilter && d.device_type !== typeFilter) return false;
      if (similarTo != null && !similarIds.has(d.id)) return false;
      if (unknownOnly && !(d.device_type === "unknown" || d.confidence < 0.5)) return false;
      if (sourceFilter && !(d.sources || []).includes(sourceFilter)) return false;
      if (fbFilter && d.fingerbank?.state !== fbFilter) return false;
      if (net !== "all" && d.network_id !== net) return false;
      if (status === "online" && !d.online) return false;
      if (status === "offline" && d.online) return false;
      if (status === "untrusted" && d.trusted) return false;
      if (status === "risky" && d.risk_score <= 0) return false;
      if (!s) return true;
      return [d.display_name, d.ip, d.mac, d.vendor, d.hostname, d.model, d.os, typeMeta(d.device_type).label, ...(d.tags || [])]
        .some((v) => v && String(v).toLowerCase().includes(s));
    });
    const val = (d: Device): string | number => {
      switch (sort.key) {
        case "name": return d.display_name?.toLowerCase() || "";
        case "ip": return ipSortKey(d.ip);
        case "type": return typeMeta(d.device_type).label;
        case "vendor": return (d.vendor || "~").toLowerCase();
        case "last_seen": return d.last_seen;
        case "first_seen": return d.first_seen;
        case "risk": return d.risk_score;
      }
    };
    return out.sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * sort.dir);
  }, [devices, q, typeFilter, net, status, sort, similarTo, similarIds, unknownOnly, sourceFilter, fbFilter]);
  const allSources = useMemo(() => [...new Set(devices.flatMap((d) => d.sources || []))].sort(), [devices]);
  const setParam = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p); };

  const bulk = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post("/api/devices/bulk", { ids: [...selected], ...body }),
    onSuccess: (_r, body) => {
      toast.success(body.delete ? "Devices forgotten" : "Devices updated");
      setSelected(new Set());
      qc.invalidateQueries({ queryKey: ["devices"] });
    },
  });

  const toggleSort = (key: SortKey) => setSort((s) => ({ key, dir: s.key === key ? (s.dir === 1 ? -1 : 1) : 1 }));
  const allSelected = rows.length > 0 && rows.every((r) => selected.has(r.id));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Devices</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {rows.length} of {devices.length} shown · {devices.filter((d) => d.online).length} online
          </p>
        </div>
        <Segmented
          value={view}
          onChange={(v) => { setView(v); localStorage.setItem("devices.view", v); }}
          options={[{ value: "table", label: "Table", icon: <List className="h-3.5 w-3.5" /> }, { value: "grid", label: "Cards", icon: <LayoutGrid className="h-3.5 w-3.5" /> }]}
        />
      </div>

      {(similarTo != null || unknownOnly) && (
        <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-brand-500/20 bg-brand-500/5 px-4 py-3 text-sm">
          {similarTo != null ? (
            <span>
              Devices that look like <b>{source?.display_name ?? `device ${similarTo}`}</b>
              {similar.isLoading ? " …" : `: ${similarIds.size} found`}
              {similar.data?.[0] && <span className="text-slate-500"> (shared: {similar.data[0].shared.join(", ")})</span>}
            </span>
          ) : (
            <span>Showing unknown or uncertain devices. Open one and set its type: look-alikes are then identified automatically.</span>
          )}
          {similarTo != null && source && similarIds.size > 0 && (
            <Button size="sm" variant="primary" onClick={() => bulk.mutate({ ids: [...similarIds], user_type: source.device_type, ...(source.vendor ? { user_vendor: source.vendor } : {}), ...(source.model ? { user_model: source.model } : {}) } as any)}>
              Label all as {source.vendor ? `${source.vendor} ` : ""}{typeMeta(source.device_type).label}
            </Button>
          )}
          <button className="ml-auto text-xs text-brand-500 hover:underline" onClick={() => { const p = new URLSearchParams(params); p.delete("similar"); p.delete("unknown"); setParams(p); }}>
            Clear filter
          </button>
        </div>
      )}

      {/* Filters */}
      <Card className="space-y-3 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-56 flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input className="input pl-9" placeholder="Filter by name, IP, MAC, vendor, tag…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Segmented value={status} onChange={setStatus} options={[
            { value: "all", label: "All" }, { value: "online", label: "Online" }, { value: "offline", label: "Offline" },
            { value: "untrusted", label: "Untrusted" }, { value: "risky", label: "At risk" },
          ]} />
          <select className="input w-auto" value={sourceFilter} onChange={(e) => setParam("source", e.target.value)} aria-label="Identified using">
            <option value="">Identified using: any source</option>
            {allSources.map((s) => <option key={s} value={s}>Identified using: {SOURCE_NAMES[s] || s}</option>)}
          </select>
          {fbFilter && (
            <button className="rounded-full bg-brand-500/10 px-3 py-1.5 text-xs text-brand-600 dark:text-brand-300" onClick={() => setParam("fingerbank", "")}>
              Fingerbank: {fbFilter === "no_match" ? "not in database" : "matched"} ✕
            </button>
          )}
          {networks.length > 1 && (
            <select className="input w-auto" value={net} onChange={(e) => setNet(e.target.value === "all" ? "all" : Number(e.target.value))}>
              <option value="all">All networks</option>
              {networks.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
            </select>
          )}
        </div>
        <div className="flex flex-wrap gap-1.5">
          {types.map(([t, n]) => {
            const active = typeFilter === t;
            const m = typeMeta(t);
            return (
              <button
                key={t}
                onClick={() => { const p = new URLSearchParams(params); if (active) p.delete("type"); else p.set("type", t); setParams(p); }}
                className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition",
                  active ? "border-transparent text-white" : "border-slate-200 text-slate-600 hover:border-slate-300 dark:border-white/10 dark:text-slate-300 dark:hover:border-white/20")}
                style={active ? { background: m.color } : undefined}
              >
                <TypeIcon type={t} className="h-3.5 w-3.5" style={active ? undefined : { color: m.color }} />
                {m.label}
                <span className="opacity-60">{n}</span>
              </button>
            );
          })}
        </div>
      </Card>

      {isLoading ? (
        <Skeleton className="h-96" />
      ) : rows.length === 0 ? (
        <Card><Empty icon={<MonitorSmartphone className="h-6 w-6" />} title={devices.length ? "No devices match" : "No devices yet"}>{devices.length ? "Try clearing some filters." : "Start a scan from the top bar to discover your network."}</Empty></Card>
      ) : view === "table" ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left dark:border-white/[0.06]">
                  <th className="w-10 px-4 py-3"><input type="checkbox" className="accent-brand-500" checked={allSelected} onChange={() => setSelected(allSelected ? new Set() : new Set(rows.map((r) => r.id)))} /></th>
                  <Th k="name" sort={sort} onSort={toggleSort}>Device</Th>
                  <Th k="ip" sort={sort} onSort={toggleSort}>IP / MAC</Th>
                  <Th k="type" sort={sort} onSort={toggleSort}>Type</Th>
                  <Th k="vendor" sort={sort} onSort={toggleSort}>Vendor · OS</Th>
                  <th className="label px-3 py-3">ID</th>
                  <Th k="risk" sort={sort} onSort={toggleSort}>Ports</Th>
                  <Th k="last_seen" sort={sort} onSort={toggleSort}>Seen</Th>
                </tr>
              </thead>
              <tbody>
                <AnimatePresence initial={false}>
                  {rows.map((d) => (
                    <motion.tr
                      key={d.id}
                      layout="position"
                      initial={{ opacity: 0, backgroundColor: "rgba(99,102,241,0.15)" }}
                      animate={{ opacity: 1, backgroundColor: "rgba(99,102,241,0)" }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 0.6 }}
                      onClick={() => open(d.id)}
                      className={cn("cursor-pointer border-b border-slate-100 transition-colors last:border-0 hover:bg-slate-50 dark:border-white/[0.04] dark:hover:bg-white/[0.025]", selected.has(d.id) && "bg-brand-500/5")}
                    >
                      <td className="px-4 py-2.5" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" className="accent-brand-500" checked={selected.has(d.id)} onChange={() => { const s = new Set(selected); s.has(d.id) ? s.delete(d.id) : s.add(d.id); setSelected(s); }} />
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-3">
                          <div className="relative grid h-9 w-9 shrink-0 place-items-center rounded-xl" style={{ background: `${typeMeta(d.device_type).color}1a`, color: typeMeta(d.device_type).color }}>
                            <TypeIcon type={d.device_type} className="h-[18px] w-[18px]" />
                            <StatusDot online={d.online} className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 ring-2 ring-white dark:ring-ink-850" />
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="max-w-[220px] truncate font-medium">{d.display_name}</span>
                              {d.trusted && <ShieldCheck className="h-3.5 w-3.5 text-brand-500" />}
                              {d.notify && <Bell className="h-3.5 w-3.5 text-cyan-500" />}
                              {d.sources?.includes("fingerbank") && <Tip content={`Fingerbank helped identify this${d.fingerbank?.name ? `: ${d.fingerbank.name}` : ""}`}><Fingerprint className="h-3.5 w-3.5 text-violet-500" /></Tip>}
                            </div>
                            <div className="flex gap-1">{d.tags?.slice(0, 3).map((t) => <span key={t} className="text-[10px] text-slate-400">#{t}</span>)}</div>
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5"><div className="mono">{d.ip || "—"}</div><div className="mono text-slate-400">{d.mac || ""}</div></td>
                      <td className="px-3 py-2.5 whitespace-nowrap">{typeMeta(d.device_type).label}</td>
                      <td className="px-3 py-2.5"><div className="max-w-[200px] truncate">{d.vendor || <span className="text-slate-400">Unknown</span>}</div><div className="max-w-[200px] truncate text-xs text-slate-500">{d.os || d.model || ""}</div></td>
                      <td className="px-3 py-2.5"><ConfidenceRing value={d.confidence} size={34} /></td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          <span className="tabular-nums text-slate-500">{d.open_ports ?? 0}</span>
                          {d.risk_score > 0 && <Badge tone={d.risk_score >= 30 ? "red" : "amber"}>{d.risk_score}</Badge>}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap text-xs text-slate-500">{d.online ? "now" : timeAgo(d.last_seen)}</td>
                    </motion.tr>
                  ))}
                </AnimatePresence>
              </tbody>
            </table>
          </div>
        </Card>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
          <AnimatePresence initial={false}>
            {rows.map((d) => <DeviceCard key={d.id} d={d} onClick={() => open(d.id)} />)}
          </AnimatePresence>
        </div>
      )}

      <AnimatePresence>
        {selected.size > 0 && (
          <motion.div initial={{ y: 80, opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: 80, opacity: 0 }}
            className="fixed bottom-6 left-1/2 z-40 flex -translate-x-1/2 items-center gap-2 rounded-2xl border border-slate-200 bg-white/95 p-2 pl-4 shadow-2xl backdrop-blur dark:border-white/10 dark:bg-ink-800/95">
            <span className="text-sm font-medium">{selected.size} selected</span>
            <Button size="sm" variant="primary" icon={<ShieldCheck className="h-4 w-4" />} onClick={() => bulk.mutate({ trusted: true })}>Trust</Button>
            <Button size="sm" onClick={() => bulk.mutate({ trusted: false })}>Untrust</Button>
            <Button size="sm" icon={<Bell className="h-4 w-4" />} onClick={() => bulk.mutate({ notify: true })}>Notify on</Button>
            <Button size="sm" icon={<BellOff className="h-4 w-4" />} onClick={() => bulk.mutate({ notify: false })}>Notify off</Button>
            <Button size="sm" onClick={() => { const t = prompt("Tag to add"); if (t) bulk.mutate({ add_tags: [t] }); }}>Add tag</Button>
            <Button size="sm" variant="danger" icon={<Trash2 className="h-4 w-4" />} onClick={() => confirm(`Forget ${selected.size} devices?`) && bulk.mutate({ delete: true })}>Forget</Button>
            <Button size="icon" variant="ghost" onClick={() => setSelected(new Set())} aria-label="Clear selection"><X className="h-4 w-4" /></Button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

function Th({ k, sort, onSort, children }: { k: SortKey; sort: { key: SortKey; dir: number }; onSort: (k: SortKey) => void; children: React.ReactNode }) {
  return (
    <th className="px-3 py-3">
      <button onClick={() => onSort(k)} className={cn("label inline-flex items-center gap-1 hover:text-slate-800 dark:hover:text-slate-200", sort.key === k && "text-brand-500 dark:text-brand-300")}>
        {children}
        <ArrowDownUp className={cn("h-3 w-3", sort.key !== k && "opacity-30")} />
      </button>
    </th>
  );
}

function DeviceCard({ d, onClick }: { d: Device; onClick: () => void }) {
  const m = typeMeta(d.device_type);
  return (
    <motion.button layout initial={{ opacity: 0, scale: 0.97 }} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0, scale: 0.97 }} onClick={onClick} className="card card-hover relative overflow-hidden p-4 text-left">
      <div className="pointer-events-none absolute -right-10 -top-10 h-28 w-28 rounded-full blur-2xl" style={{ background: `${m.color}30` }} />
      <div className="relative flex items-start gap-3">
        <div className="grid h-11 w-11 shrink-0 place-items-center rounded-2xl" style={{ background: `${m.color}1f`, color: m.color }}>
          <TypeIcon type={d.device_type} className="h-5 w-5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span className="truncate font-medium">{d.display_name}</span>
            {d.trusted && <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-brand-500" />}
            {d.notify && <Bell className="h-3.5 w-3.5 shrink-0 text-cyan-500" />}
          </div>
          <div className="text-xs text-slate-500">{m.label}</div>
        </div>
        <StatusDot online={d.online} />
      </div>
      <div className="relative mt-4 space-y-1 text-xs">
        <div className="flex justify-between"><span className="text-slate-400">IP</span><span className="mono">{d.ip || "—"}</span></div>
        <div className="flex justify-between"><span className="text-slate-400">Vendor</span><span className="max-w-[60%] truncate">{d.vendor || "Unknown"}</span></div>
        <div className="flex justify-between"><span className="text-slate-400">OS</span><span className="max-w-[60%] truncate">{d.os || "—"}</span></div>
      </div>
      <div className="relative mt-3 flex items-center justify-between border-t border-slate-100 pt-3 dark:border-white/[0.05]">
        <span className="text-[11px] text-slate-400">{d.online ? "Online now" : `Seen ${timeAgo(d.last_seen)}`}</span>
        <span className="flex items-center gap-1.5">
          {d.risk_score > 0 && <Badge tone={d.risk_score >= 30 ? "red" : "amber"}>risk {d.risk_score}</Badge>}
          <span className="text-[11px] tabular-nums text-slate-400">{Math.round(d.confidence * 100)}% sure</span>
        </span>
      </div>
    </motion.button>
  );
}

const SOURCE_NAMES: Record<string, string> = {
  oui: "MAC vendor", dhcp: "DHCP", mdns: "mDNS / Bonjour", ssdp: "UPnP", nmap: "OS scan", ports: "Open ports",
  snmp: "SNMP", lldp: "LLDP", netbios: "NetBIOS", dns: "Reverse DNS", mac: "MAC address", net: "Routing",
  inferred: "Inference", user: "Hostname", self: "This server", http: "Web interface", vendor: "Vendor discovery",
  ttl: "Packet TTL", smb: "SMB / NTLM", pihole: "Pi-hole DNS", fingerbank: "Fingerbank", learned: "Your labels",
  llmnr: "LLMNR",
};
