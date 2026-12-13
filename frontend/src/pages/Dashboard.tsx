import { Activity, AlertTriangle, ArrowRight, Fingerprint, MonitorSmartphone, Radar, ShieldAlert, Sparkles, Wifi } from "lucide-react";
import { useMutation } from "@tanstack/react-query";
import { motion } from "motion/react";
import { toast } from "sonner";
import { api } from "../lib/api";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useOpenDevice } from "../components/Layout";
import { Badge, Bar, Button, Card, CardHeader, Empty, Skeleton, StatusDot } from "../components/ui";
import { useDashboard, useEvents } from "../hooks/queries";
import { TypeIcon, typeMeta } from "../lib/deviceTypes";
import type { Device } from "../lib/types";
import { cn, parseTs, timeAgo } from "../lib/utils";

export default function DashboardPage() {
  const { data, isLoading } = useDashboard();
  if (isLoading || !data) {
    return (
      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-32" />)}</div>
        <Skeleton className="h-72" />
      </div>
    );
  }
  const t = data.totals;
  const maxType = Math.max(1, ...data.types.map((x) => x.count));
  const maxVendor = Math.max(1, ...data.vendors.map((x) => x.count));
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Network overview</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {t.devices} devices across {data.networks.length} network{data.networks.length === 1 ? "" : "s"}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScannerHealth s={data.scanner} />
          {t.unknown > 0 && <RefingerprintButton count={t.unknown} />}
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat icon={<MonitorSmartphone />} label="Devices online" value={t.online} sub={`of ${t.devices} known`} tone="brand" progress={t.devices ? t.online / t.devices : 0} />
        <Stat icon={<Sparkles />} label="New in 24h" value={t.new_24h} sub={t.untrusted_online ? `${t.untrusted_online} online & untrusted` : "everything trusted"} tone="cyan" />
        <Link to="/devices?unknown=1" className="block"><Stat icon={<Fingerprint />} label="Identified" value={`${t.identified_pct}%`} sub={t.unknown ? `${t.unknown} unknown or uncertain: view` : "everything identified"} tone="green" progress={t.identified_pct / 100} /></Link>
        <Stat icon={<ShieldAlert />} label="At risk" value={t.at_risk} sub={t.cves ? `${t.cves} known CVEs` : "no known CVEs"} tone={t.at_risk ? "red" : "green"} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader title="Devices online" subtitle="Last 48 hours" icon={<Activity className="h-4 w-4" />} />
          <div className="h-64 px-2 pb-3 pt-4">
            {data.history.length < 2 ? (
              <div className="grid h-full place-items-center text-sm text-slate-500">Collecting history: check back in a few minutes.</div>
            ) : (
              <ResponsiveContainer>
                <AreaChart data={data.history.map((h) => ({ ...h, t: parseTs(h.ts)!.getTime() }))} margin={{ left: 0, right: 16, top: 8, bottom: 0 }}>
                  <defs>
                    <linearGradient id="onl" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#6366f1" stopOpacity={0.35} />
                      <stop offset="100%" stopColor="#6366f1" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid vertical={false} stroke="currentColor" className="text-slate-200 dark:text-white/[0.06]" />
                  <XAxis dataKey="t" type="number" domain={["dataMin", "dataMax"]} scale="time" tickFormatter={(v) => new Date(v).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} tick={{ fontSize: 11, fill: "#94a3b8" }} axisLine={false} tickLine={false} minTickGap={40} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#94a3b8" }} axisLine={false} tickLine={false} width={36} />
                  <Tooltip
                    cursor={{ stroke: "#94a3b8", strokeDasharray: "3 3" }}
                    content={({ active, payload }) =>
                      active && payload?.length ? (
                        <div className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs shadow-xl dark:border-white/10 dark:bg-ink-800">
                          <div className="text-slate-500">{new Date(payload[0].payload.t).toLocaleString()}</div>
                          <div className="mt-0.5 font-semibold">{payload[0].payload.online} online <span className="font-normal text-slate-500">/ {payload[0].payload.total}</span></div>
                        </div>
                      ) : null
                    }
                  />
                  <Area type="monotone" dataKey="online" stroke="#6366f1" strokeWidth={2} fill="url(#onl)" activeDot={{ r: 4, strokeWidth: 2, stroke: "#fff" }} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader title="Recently joined" subtitle="Newest devices first" icon={<Sparkles className="h-4 w-4" />} action={<Link to="/devices" className="text-xs text-brand-500 hover:underline">All devices</Link>} />
          <div className="p-2">
            {data.recent.length ? data.recent.slice(0, 6).map((d, i) => <DeviceRow key={d.id} d={d} i={i} meta={timeAgo(d.first_seen)} />) : (
              <Empty icon={<Radar className="h-6 w-6" />} title="No devices yet">Run a scan to discover your network.</Empty>
            )}
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <Card>
          <CardHeader title="Networks" subtitle="Per VLAN / subnet" icon={<Wifi className="h-4 w-4" />} action={<Link to="/networks" className="text-xs text-brand-500 hover:underline">Manage</Link>} />
          <div className="space-y-2 p-4">
            {data.networks.map((n) => (
              <div key={n.id} className="rounded-xl border border-slate-200/80 p-3 dark:border-white/[0.06]">
                <div className="flex items-center gap-2">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ background: n.color }} />
                  <span className="text-sm font-medium">{n.name}</span>
                  {n.vlan_id != null && <Badge tone="slate">VLAN {n.vlan_id}</Badge>}
                  <span className="mono ml-auto text-slate-500">{n.cidr}</span>
                </div>
                <div className="mt-2 flex items-center gap-3">
                  <Bar value={n.total ? n.online / n.total : 0} color="bg-emerald-500" />
                  <span className="shrink-0 text-xs tabular-nums text-slate-500">{n.online}/{n.total} online</span>
                </div>
                <div className="mt-1 flex justify-between text-[11px] text-slate-400">
                  <span>Swept {timeAgo(n.last_sweep)}</span>
                  {n.at_risk > 0 && <span className="text-rose-500">{n.at_risk} at risk</span>}
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader title="Device types" subtitle="What's on your network" icon={<MonitorSmartphone className="h-4 w-4" />} />
          <div className="space-y-2.5 p-5">
            {data.types.slice(0, 9).map((x) => (
              <Link key={x.type} to={`/devices?type=${x.type}`} className="group flex items-center gap-3">
                <TypeIcon type={x.type} className="h-4 w-4 shrink-0" style={{ color: typeMeta(x.type).color }} />
                <span className="w-32 shrink-0 truncate text-sm group-hover:text-brand-500">{typeMeta(x.type).label}</span>
                <Bar value={x.count / maxType} />
                <span className="w-6 shrink-0 text-right text-sm tabular-nums text-slate-500">{x.count}</span>
              </Link>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader title="Needs attention" subtitle="Highest risk devices" icon={<AlertTriangle className="h-4 w-4" />} />
          <div className="p-2">
            {data.risky.length ? data.risky.map((d, i) => <DeviceRow key={d.id} d={d} i={i} meta={<Badge tone={d.risk_score >= 30 ? "red" : "amber"}>risk {d.risk_score}</Badge>} />) : (
              <Empty icon={<ShieldAlert className="h-6 w-6" />} title="Nothing risky found">Deep scans check open ports and known vulnerabilities nightly.</Empty>
            )}
            {data.vendors.length > 0 && (
              <div className="border-t border-slate-100 px-3 pb-2 pt-4 dark:border-white/5">
                <div className="label mb-3">Top manufacturers</div>
                <div className="space-y-2">
                  {data.vendors.slice(0, 5).map((v) => (
                    <div key={v.vendor} className="flex items-center gap-3">
                      <span className="w-32 shrink-0 truncate text-sm">{v.vendor}</span>
                      <Bar value={v.count / maxVendor} color="bg-cyan-500" />
                      <span className="w-6 shrink-0 text-right text-sm tabular-nums text-slate-500">{v.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </Card>
      </div>
      <RecentActivity />
    </div>
  );
}

function Stat({ icon, label, value, sub, tone, progress }: { icon: ReactNode; label: string; value: ReactNode; sub: string; tone: "brand" | "cyan" | "green" | "red"; progress?: number }) {
  const tones = {
    brand: "from-brand-500/20 text-brand-500 dark:text-brand-300",
    cyan: "from-cyan-500/20 text-cyan-500 dark:text-cyan-300",
    green: "from-emerald-500/20 text-emerald-500 dark:text-emerald-300",
    red: "from-rose-500/20 text-rose-500 dark:text-rose-300",
  };
  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="card card-hover relative overflow-hidden p-5">
      <div className={cn("pointer-events-none absolute -right-8 -top-8 h-32 w-32 rounded-full bg-gradient-to-br to-transparent blur-2xl", tones[tone])} />
      <div className="relative flex items-start justify-between">
        <div>
          <div className="label">{label}</div>
          <div className="mt-2 text-3xl font-semibold tabular-nums tracking-tight">{value}</div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{sub}</div>
        </div>
        <div className={cn("grid h-10 w-10 place-items-center rounded-xl bg-gradient-to-br [&>svg]:h-5 [&>svg]:w-5", tones[tone])}>{icon}</div>
      </div>
      {progress != null && <Bar value={progress} className="relative mt-4" color={tone === "green" ? "bg-emerald-500" : "bg-brand-500"} />}
    </motion.div>
  );
}

function DeviceRow({ d, i, meta }: { d: Device; i: number; meta: ReactNode }) {
  const open = useOpenDevice();
  const m = typeMeta(d.device_type);
  return (
    <motion.button
      initial={{ opacity: 0, x: -6 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ delay: i * 0.03 }}
      onClick={() => open(d.id)}
      className="flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition hover:bg-slate-100 dark:hover:bg-white/[0.04]"
    >
      <div className="grid h-9 w-9 shrink-0 place-items-center rounded-xl" style={{ background: `${m.color}1a`, color: m.color }}>
        <TypeIcon type={d.device_type} className="h-[18px] w-[18px]" />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="truncate text-sm font-medium">{d.display_name}</span>
          <StatusDot online={d.online} className="h-2 w-2" />
        </div>
        <div className="mono truncate text-slate-500">{[d.ip, d.vendor].filter(Boolean).join(" · ")}</div>
      </div>
      <div className="shrink-0 text-xs text-slate-400">{meta}</div>
    </motion.button>
  );
}

function ScannerHealth({ s }: { s: import("../lib/types").ScannerStatus }) {
  const items = [
    { ok: s.nmap, label: "nmap" },
    { ok: s.passive.running, label: "Passive" },
    { ok: s.mdns.running, label: "mDNS" },
    ...(s.pihole && (s.pihole.last_ok || s.pihole.error) ? [{ ok: !s.pihole.error, label: "Pi-hole" }] : []),
  ];
  return (
    <div className="flex items-center gap-2">
      {items.map((x) => (
        <Badge key={x.label} tone={x.ok ? "green" : "amber"} dot>{x.label}</Badge>
      ))}
    </div>
  );
}

function RecentActivity() {
  const { data = [] } = useEvents();
  const open = useOpenDevice();
  if (!data.length) return null;
  return (
    <Card>
      <CardHeader title="Recent activity" icon={<Activity className="h-4 w-4" />} action={<Link to="/activity" className="inline-flex items-center gap-1 text-xs text-brand-500 hover:underline">View all <ArrowRight className="h-3 w-3" /></Link>} />
      <div className="divide-y divide-slate-100 p-2 dark:divide-white/[0.04]">
        {data.slice(0, 6).map((e) => (
          <button key={e.id} onClick={() => e.device_id && open(e.device_id)} className="flex w-full items-center gap-3 px-3 py-2.5 text-left text-sm hover:bg-slate-50 dark:hover:bg-white/[0.02]">
            <EventIcon kind={e.kind} />
            <span className="min-w-0 flex-1 truncate">{e.message}</span>
            <span className="shrink-0 text-xs text-slate-400">{timeAgo(e.ts)}</span>
          </button>
        ))}
      </div>
    </Card>
  );
}

export function EventIcon({ kind }: { kind: string }) {
  const map: Record<string, string> = {
    new_device: "bg-brand-500", online: "bg-emerald-500", offline: "bg-slate-400", ip_change: "bg-cyan-500",
    new_port: "bg-amber-500", new_cve: "bg-rose-500",
  };
  return <span className={cn("h-2 w-2 shrink-0 rounded-full", map[kind] || "bg-slate-400")} />;
}

function RefingerprintButton({ count }: { count: number }) {
  const run = useMutation({
    mutationFn: () => api.post<{ devices: number; deep_scans: number }>("/api/scan/refingerprint"),
    onSuccess: (r) => toast.success(`Re-fingerprinting ${r.devices} devices`, {
      description: "Web, vendor-protocol, mDNS, SMB, SNMP probes plus deep scans. Results arrive over the next few minutes.",
    }),
  });
  return (
    <Button size="sm" variant="outline" loading={run.isPending} icon={<Fingerprint className="h-4 w-4" />} onClick={() => run.mutate()}>
      Re-fingerprint {count} unknown
    </Button>
  );
}
