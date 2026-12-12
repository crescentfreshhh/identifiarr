import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cable, Network as NetIcon, Pencil, Plus, Radar, RefreshCw, Router, Trash2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { SnmpForm } from "../components/SnmpForm";
import { Badge, Button, Card, CardHeader, Empty, Field, Modal, Switch } from "../components/ui";
import { useNetworks, useSnmp } from "../hooks/queries";
import { api } from "../lib/api";
import type { Network, SnmpTarget } from "../lib/types";
import { timeAgo } from "../lib/utils";

const COLORS = ["#6366f1", "#22c55e", "#f59e0b", "#ec4899", "#06b6d4", "#a855f7", "#ef4444", "#84cc16", "#14b8a6", "#f97316"];

export default function Networks() {
  const { data: nets = [] } = useNetworks();
  const { data: snmp = [] } = useSnmp();
  const [editing, setEditing] = useState<Partial<Network> | null>(null);
  const [editSnmp, setEditSnmp] = useState<SnmpTarget | null>(null);
  const [addSnmp, setAddSnmp] = useState(false);
  const qc = useQueryClient();
  const scan = useMutation({ mutationFn: (id: number) => api.post(`/api/scan?network_id=${id}`), onSuccess: () => toast.success("Sweep started") });
  const pollSnmp = useMutation({ mutationFn: () => api.post("/api/scan/snmp"), onSuccess: () => toast.success("Polling switches…") });
  const delSnmp = useMutation({ mutationFn: (id: number) => api.del(`/api/snmp/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ["snmp"] }) });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Networks</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">Subnets & VLANs to watch, and the managed gear that tells us how everything is wired.</p>
      </div>

      <Card>
        <CardHeader
          title="Subnets & VLANs"
          subtitle="Direct networks get ARP sweeps + passive listening. Routed networks are probed through your router."
          icon={<NetIcon className="h-4 w-4" />}
          action={<Button size="sm" variant="primary" icon={<Plus className="h-4 w-4" />} onClick={() => setEditing({ name: "", cidr: "", color: COLORS[nets.length % COLORS.length], enabled: true, deep_scan: true })}>Add network</Button>}
        />
        <div className="grid gap-3 p-5 md:grid-cols-2 xl:grid-cols-3">
          {nets.map((n) => (
            <div key={n.id} className="card card-hover relative overflow-hidden p-4">
              <div className="absolute inset-x-0 top-0 h-1" style={{ background: n.color }} />
              <div className="flex items-start justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">{n.name}</span>
                    {!n.enabled && <Badge>Paused</Badge>}
                  </div>
                  <div className="mono mt-0.5 text-slate-500">{n.cidr}</div>
                </div>
                <div className="flex gap-1">
                  <Button size="icon" variant="ghost" onClick={() => scan.mutate(n.id)} aria-label="Sweep now"><Radar className="h-4 w-4" /></Button>
                  <Button size="icon" variant="ghost" onClick={() => setEditing(n)} aria-label="Edit"><Pencil className="h-4 w-4" /></Button>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                <Badge tone={n.mode === "layer2" ? "green" : "cyan"}>{n.mode === "layer2" ? `Direct · ${n.interface}` : "Routed"}</Badge>
                {n.vlan_id != null && <Badge tone="brand">VLAN {n.vlan_id}</Badge>}
                {n.gateway && <Badge>gw {n.gateway}</Badge>}
                {n.auto_detected && <Badge tone="slate">auto-detected</Badge>}
              </div>
              <div className="mt-4 grid grid-cols-3 gap-2 text-center">
                <div className="rounded-xl bg-slate-900/[0.03] py-2 dark:bg-white/[0.03]"><div className="text-lg font-semibold tabular-nums">{n.devices}</div><div className="text-[11px] text-slate-500">devices</div></div>
                <div className="rounded-xl bg-slate-900/[0.03] py-2 dark:bg-white/[0.03]"><div className="text-lg font-semibold tabular-nums text-emerald-500">{n.online}</div><div className="text-[11px] text-slate-500">online</div></div>
                <div className="rounded-xl bg-slate-900/[0.03] py-2 dark:bg-white/[0.03]"><div className="text-sm font-semibold">{timeAgo(n.last_sweep)}</div><div className="text-[11px] text-slate-500">last sweep</div></div>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader
          title="Managed switches, routers & APs (SNMP)"
          subtitle="Read-only SNMP gives MAC tables, ARP tables and LLDP/CDP neighbors: the source of exact port-level topology."
          icon={<Cable className="h-4 w-4" />}
          action={
            <div className="flex gap-2">
              {snmp.length > 0 && <Button size="sm" variant="outline" loading={pollSnmp.isPending} icon={<RefreshCw className="h-4 w-4" />} onClick={() => pollSnmp.mutate()}>Poll now</Button>}
              <Button size="sm" variant="primary" icon={<Plus className="h-4 w-4" />} onClick={() => setAddSnmp(true)}>Add device</Button>
            </div>
          }
        />
        <div className="p-5">
          {snmp.length === 0 ? (
            <Empty icon={<Router className="h-6 w-6" />} title="No SNMP devices yet" action={<Button variant="primary" icon={<Plus className="h-4 w-4" />} onClick={() => setAddSnmp(true)}>Add your first switch</Button>}>
              Enable SNMP (v2c read-only or v3) on your managed switches and add them here to see which port every device uses.
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-left dark:border-white/[0.06]">
                    {["Device", "Role", "Status", "Ports", "MACs", "Neighbors", ""].map((h) => <th key={h} className="label px-3 py-2">{h}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {snmp.map((t) => {
                    const ok = t.last_status?.startsWith("OK");
                    return (
                      <tr key={t.id} className="border-b border-slate-100 last:border-0 dark:border-white/[0.04]">
                        <td className="px-3 py-3">
                          <div className="font-medium">{t.sys_name || t.name}</div>
                          <div className="mono text-slate-500">{t.host} · v{t.version}</div>
                          {t.sys_descr && <div className="max-w-md truncate text-xs text-slate-400">{t.sys_descr}</div>}
                        </td>
                        <td className="px-3 py-3 capitalize">{t.role.replace("_", " ")}</td>
                        <td className="px-3 py-3">
                          {t.last_poll ? <Badge tone={ok ? "green" : "red"} dot>{ok ? `Polled ${timeAgo(t.last_poll)}` : "Error"}</Badge> : <Badge tone="amber" dot>Pending</Badge>}
                          {!ok && t.last_status && <div className="mt-1 max-w-xs truncate text-xs text-rose-500" title={t.last_status}>{t.last_status}</div>}
                        </td>
                        <td className="px-3 py-3 tabular-nums">{t.stats.ports}</td>
                        <td className="px-3 py-3 tabular-nums">{t.stats.macs}</td>
                        <td className="px-3 py-3 tabular-nums">{t.stats.neighbors}</td>
                        <td className="px-3 py-3 text-right">
                          <Button size="icon" variant="ghost" onClick={() => setEditSnmp(t)} aria-label="Edit"><Pencil className="h-4 w-4" /></Button>
                          <Button size="icon" variant="ghost" onClick={() => confirm(`Remove ${t.name}?`) && delSnmp.mutate(t.id)} aria-label="Delete"><Trash2 className="h-4 w-4" /></Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Card>

      <NetworkModal value={editing} onClose={() => setEditing(null)} />
      <Modal open={addSnmp || !!editSnmp} onClose={() => { setAddSnmp(false); setEditSnmp(null); }} title={editSnmp ? `Edit ${editSnmp.name}` : "Add SNMP device"} description="Read-only access is all Identifiarr needs." wide>
        <SnmpForm key={editSnmp?.id ?? "new"} initial={editSnmp ?? undefined} onSaved={() => { qc.invalidateQueries({ queryKey: ["snmp"] }); setAddSnmp(false); setEditSnmp(null); }} />
      </Modal>
    </div>
  );
}

function NetworkModal({ value, onClose }: { value: Partial<Network> | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState<Partial<Network>>({});
  const open = !!value;
  const [lastKey, setLastKey] = useState<unknown>(null);
  if (value !== lastKey) { setLastKey(value); setF(value || {}); }
  const { data: ifaces = [] } = useQuery({ queryKey: ["interfaces"], queryFn: () => api.get<{ interface: string; cidr: string }[]>("/api/networks/interfaces"), enabled: open });
  const save = useMutation({
    mutationFn: () => {
      const body = { name: f.name, cidr: f.cidr, vlan_id: f.vlan_id ?? null, interface: f.interface || null, gateway: f.gateway || null, color: f.color, enabled: f.enabled ?? true, deep_scan: f.deep_scan ?? true };
      return f.id ? api.put(`/api/networks/${f.id}`, body) : api.post("/api/networks", body);
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["networks"] }); toast.success("Network saved"); onClose(); },
    onError: (e: Error) => toast.error(e.message),
  });
  const del = useMutation({
    mutationFn: () => api.del(`/api/networks/${f.id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["networks"] }); onClose(); },
  });
  const set = (k: keyof Network, v: unknown) => setF((p) => ({ ...p, [k]: v }));
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={f.id ? `Edit ${value?.name}` : "Add network"}
      footer={
        <>
          {f.id && <Button variant="danger" className="mr-auto" icon={<Trash2 className="h-4 w-4" />} onClick={() => confirm("Delete this network?") && del.mutate()}>Delete</Button>}
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={save.isPending} disabled={!f.name || !f.cidr} onClick={() => save.mutate()}>Save</Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Name"><input className="input" value={f.name || ""} onChange={(e) => set("name", e.target.value)} placeholder="IoT VLAN" /></Field>
        <Field label="Subnet (CIDR)"><input className="input mono" value={f.cidr || ""} onChange={(e) => set("cidr", e.target.value)} placeholder="10.0.20.0/24" /></Field>
        <Field label="VLAN ID" hint="Optional, for labelling"><input className="input" type="number" value={f.vlan_id ?? ""} onChange={(e) => set("vlan_id", e.target.value ? Number(e.target.value) : null)} /></Field>
        <Field label="Gateway"><input className="input mono" value={f.gateway || ""} onChange={(e) => set("gateway", e.target.value)} placeholder="auto (.1)" /></Field>
        <Field label="Attached interface" hint="Pick one if Unraid has an interface on this VLAN (e.g. br0.20) for ARP + passive sniffing" className="sm:col-span-2">
          <select className="input" value={f.interface || ""} onChange={(e) => set("interface", e.target.value)}>
            <option value="">None: routed scanning</option>
            {ifaces.map((i) => <option key={i.interface + i.cidr} value={i.interface}>{i.interface} ({i.cidr})</option>)}
          </select>
        </Field>
        <div className="sm:col-span-2">
          <div className="mb-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">Color</div>
          <div className="flex gap-2">
            {COLORS.map((c) => (
              <button key={c} onClick={() => set("color", c)} className="h-7 w-7 rounded-full ring-offset-2 ring-offset-white transition dark:ring-offset-ink-850" style={{ background: c, boxShadow: f.color === c ? `0 0 0 2px ${c}` : undefined }} aria-label={c} />
            ))}
          </div>
        </div>
        <div className="flex items-center justify-between sm:col-span-2">
          <span className="text-sm">Scan this network</span>
          <Switch checked={f.enabled ?? true} onChange={(v) => set("enabled", v)} />
        </div>
        <div className="flex items-center justify-between sm:col-span-2">
          <span className="text-sm">Nightly deep scans (ports, OS, CVEs)</span>
          <Switch checked={f.deep_scan ?? true} onChange={(v) => set("deep_scan", v)} />
        </div>
      </div>
    </Modal>
  );
}
