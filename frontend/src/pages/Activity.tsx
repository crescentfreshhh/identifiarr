import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity as ActivityIcon, BellRing, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { useOpenDevice } from "../components/Layout";
import { Badge, Button, Card, CardHeader, Empty, Field, Modal, Segmented, Select, Switch } from "../components/ui";
import { useEvents, useNetworks, useRules } from "../hooks/queries";
import { api } from "../lib/api";
import { TypeIcon } from "../lib/deviceTypes";
import type { AlertRule, EventItem } from "../lib/types";
import { cn, fmtDate, parseTs, timeAgo } from "../lib/utils";

const KIND_META: Record<string, { label: string; color: string }> = {
  new_device: { label: "New device", color: "#6366f1" },
  online: { label: "Online", color: "#10b981" },
  offline: { label: "Offline", color: "#94a3b8" },
  ip_change: { label: "IP change", color: "#06b6d4" },
  new_port: { label: "New port", color: "#f59e0b" },
  new_cve: { label: "Vulnerability", color: "#f43f5e" },
};

export default function Activity() {
  const [tab, setTab] = useState<"events" | "rules">("events");
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Activity & Alerts</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">Everything that changed on your network, and what gets pushed to your phone.</p>
        </div>
        <Segmented value={tab} onChange={setTab} options={[{ value: "events", label: "Timeline", icon: <ActivityIcon className="h-3.5 w-3.5" /> }, { value: "rules", label: "Alert rules", icon: <BellRing className="h-3.5 w-3.5" /> }]} />
      </div>
      {tab === "events" ? <Timeline /> : <Rules />}
    </div>
  );
}

function Timeline() {
  const [kind, setKind] = useState<string>("");
  const { data = [] } = useEvents(kind || undefined);
  const open = useOpenDevice();
  const days = useMemo(() => {
    const g = new Map<string, EventItem[]>();
    for (const e of data) {
      const k = parseTs(e.ts)!.toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric" });
      g.set(k, [...(g.get(k) || []), e]);
    }
    return [...g.entries()];
  }, [data]);
  return (
    <Card>
      <div className="flex flex-wrap gap-1.5 border-b border-slate-100 p-4 dark:border-white/5">
        {[["", "All"], ...Object.entries(KIND_META).map(([k, v]) => [k, v.label])].map(([k, label]) => (
          <button key={k} onClick={() => setKind(k)} className={cn("rounded-full px-3 py-1 text-xs font-medium transition", kind === k ? "bg-brand-500 text-white" : "bg-slate-900/5 text-slate-600 hover:bg-slate-900/10 dark:bg-white/5 dark:text-slate-300")}>
            {label}
          </button>
        ))}
      </div>
      {data.length === 0 ? (
        <Empty icon={<ActivityIcon className="h-6 w-6" />} title="Nothing yet">Events appear as devices join, leave, change IPs or open ports.</Empty>
      ) : (
        <div className="p-5">
          {days.map(([day, evs]) => (
            <div key={day} className="mb-6 last:mb-0">
              <div className="label mb-3">{day}</div>
              <ol className="relative space-y-1 border-l border-slate-200 pl-6 dark:border-white/10">
                {evs.map((e) => {
                  const m = KIND_META[e.kind] || { label: e.kind, color: "#94a3b8" };
                  return (
                    <li key={e.id} className="relative">
                      <span className="absolute -left-[31px] top-3 h-3 w-3 rounded-full ring-4 ring-white dark:ring-ink-850" style={{ background: m.color }} />
                      <button onClick={() => e.device_id && open(e.device_id)} className="flex w-full items-center gap-3 rounded-xl px-3 py-2 text-left hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                        {e.device?.type && <TypeIcon type={e.device.type} className="h-4 w-4 shrink-0 text-slate-400" />}
                        <span className="min-w-0 flex-1 text-sm">{e.message}</span>
                        <Badge tone={e.severity === "critical" ? "red" : e.severity === "warning" ? "amber" : "slate"}>{m.label}</Badge>
                        <span className="w-20 shrink-0 text-right text-xs text-slate-400" title={fmtDate(e.ts)}>{timeAgo(e.ts)}</span>
                      </button>
                    </li>
                  );
                })}
              </ol>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

function Rules() {
  const { data: rules = [] } = useRules();
  const qc = useQueryClient();
  const [edit, setEdit] = useState<Partial<AlertRule> | null>(null);
  const update = useMutation({
    mutationFn: (r: AlertRule) => api.put(`/api/alerts/rules/${r.id}`, r),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }),
  });
  return (
    <>
      <Card>
        <CardHeader title="Alert rules" subtitle={'By default you only hear about new devices. Turn on "Notify me" in a device\'s panel to also get alerts when it goes offline or comes back.'} icon={<BellRing className="h-4 w-4" />}
          action={<Button size="sm" variant="primary" icon={<Plus className="h-4 w-4" />} onClick={() => setEdit({ name: "", event_kinds: ["new_device"], channels: ["pushbullet"], min_severity: "info", enabled: true, cooldown_s: 0, network_ids: [] })}>New rule</Button>} />
        <div className="space-y-2 p-5">
          {rules.map((r) => (
            <div key={r.id} className="flex items-center gap-4 rounded-2xl border border-slate-200 p-4 dark:border-white/[0.07]">
              <Switch checked={r.enabled} onChange={(v) => update.mutate({ ...r, enabled: v })} />
              <div className="min-w-0 flex-1">
                <div className="font-medium">{r.name}</div>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {r.event_kinds.map((k) => <Badge key={k} tone="brand">{KIND_META[k]?.label || k}</Badge>)}
                  {r.only_trusted && <Badge>trusted devices only</Badge>}
                  {r.only_untrusted && <Badge>untrusted only</Badge>}
                  {r.only_watched && <Badge tone="cyan">devices with "Notify me" on</Badge>}
                  {r.cooldown_s > 0 && <Badge>cooldown {Math.round(r.cooldown_s / 60)}m</Badge>}
                  <span className="text-xs text-slate-400">→ {r.channels.join(", ") || "no channel"}</span>
                </div>
              </div>
              <Button size="icon" variant="ghost" onClick={() => setEdit(r)} aria-label="Edit"><Pencil className="h-4 w-4" /></Button>
            </div>
          ))}
        </div>
      </Card>
      <RuleModal value={edit} onClose={() => setEdit(null)} />
    </>
  );
}

function RuleModal({ value, onClose }: { value: Partial<AlertRule> | null; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: nets = [] } = useNetworks();
  const { data: kinds = [] } = useQuery({ queryKey: ["alert-kinds"], queryFn: () => api.get<{ id: string; label: string }[]>("/api/alerts/kinds") });
  const [f, setF] = useState<Partial<AlertRule>>({});
  const [last, setLast] = useState<unknown>(null);
  if (value !== last) { setLast(value); setF(value || {}); }
  const save = useMutation({
    mutationFn: () => (f.id ? api.put(`/api/alerts/rules/${f.id}`, f) : api.post("/api/alerts/rules", f)),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["rules"] }); toast.success("Rule saved"); onClose(); },
    onError: (e: Error) => toast.error(e.message),
  });
  const del = useMutation({ mutationFn: () => api.del(`/api/alerts/rules/${f.id}`), onSuccess: () => { qc.invalidateQueries({ queryKey: ["rules"] }); onClose(); } });
  const toggleIn = (key: "event_kinds" | "channels" | "network_ids", v: any) =>
    setF((p) => { const arr = new Set<any>(p[key] || []); arr.has(v) ? arr.delete(v) : arr.add(v); return { ...p, [key]: [...arr] }; });
  const scope = f.only_watched ? "watched" : f.only_trusted ? "trusted" : f.only_untrusted ? "untrusted" : "all";
  return (
    <Modal open={!!value} onClose={onClose} title={f.id ? "Edit rule" : "New alert rule"} wide
      footer={<>
        {f.id && <Button variant="danger" className="mr-auto" icon={<Trash2 className="h-4 w-4" />} onClick={() => del.mutate()}>Delete</Button>}
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" loading={save.isPending} disabled={!f.name || !f.event_kinds?.length} onClick={() => save.mutate()}>Save rule</Button>
      </>}>
      <div className="space-y-5">
        <Field label="Name"><input className="input" value={f.name || ""} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Unknown devices on IoT VLAN" /></Field>
        <div>
          <div className="mb-2 text-xs font-medium text-slate-600 dark:text-slate-300">When this happens</div>
          <div className="flex flex-wrap gap-2">
            {kinds.map((k) => (
              <button key={k.id} onClick={() => toggleIn("event_kinds", k.id)} className={cn("rounded-full border px-3 py-1.5 text-xs transition", f.event_kinds?.includes(k.id) ? "border-brand-500 bg-brand-500/10 text-brand-600 dark:text-brand-300" : "border-slate-200 dark:border-white/10")}>
                {k.label}
              </button>
            ))}
          </div>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="For devices">
            <Select value={scope} onChange={(v) => setF({ ...f, only_trusted: v === "trusted", only_untrusted: v === "untrusted", only_watched: v === "watched" })} options={[{ value: "all", label: "Any device" }, { value: "watched", label: "Devices with \"Notify me\" on" }, { value: "trusted", label: "Trusted devices only" }, { value: "untrusted", label: "Untrusted devices only" }]} />
          </Field>
          <Field label="Minimum severity">
            <Select value={f.min_severity || "info"} onChange={(v) => setF({ ...f, min_severity: v })} options={[{ value: "info", label: "Info" }, { value: "warning", label: "Warning" }, { value: "critical", label: "Critical" }]} />
          </Field>
          <Field label="Cooldown per device (minutes)" hint="Avoid repeat alerts for flapping devices">
            <input className="input" type="number" min={0} value={Math.round((f.cooldown_s || 0) / 60)} onChange={(e) => setF({ ...f, cooldown_s: Number(e.target.value) * 60 })} />
          </Field>
          <div>
            <div className="mb-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">Send to</div>
            <div className="flex gap-2">
              {["pushbullet", "webhook"].map((c) => (
                <button key={c} onClick={() => toggleIn("channels", c)} className={cn("h-10 flex-1 rounded-xl border text-sm capitalize transition", f.channels?.includes(c) ? "border-brand-500 bg-brand-500/10 text-brand-600 dark:text-brand-300" : "border-slate-200 dark:border-white/10")}>{c}</button>
              ))}
            </div>
          </div>
        </div>
        {nets.length > 1 && (
          <div>
            <div className="mb-2 text-xs font-medium text-slate-600 dark:text-slate-300">Only on these networks (none selected = all)</div>
            <div className="flex flex-wrap gap-2">
              {nets.map((n) => (
                <button key={n.id} onClick={() => toggleIn("network_ids", n.id)} className={cn("inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs", f.network_ids?.includes(n.id) ? "border-brand-500 bg-brand-500/10" : "border-slate-200 dark:border-white/10")}>
                  <span className="h-2 w-2 rounded-full" style={{ background: n.color }} />{n.name}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
