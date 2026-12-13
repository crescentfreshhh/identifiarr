import * as Popover from "@radix-ui/react-popover";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Bell, BellOff, Check, ChevronDown, Copy, Fingerprint, History, House, Pencil, Radar, ShieldAlert, ShieldCheck, Tag, Trash2, X,
  Clock, Code2, CircleHelp, Wrench, ExternalLink, CircleCheck,
} from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { useDevice, useNetworks } from "../hooks/queries";
import { api } from "../lib/api";
import { SELECTABLE_TYPES, TypeIcon, typeMeta } from "../lib/deviceTypes";
import type { Device, DeviceDetail, Evidence, Guide, Remediation } from "../lib/types";
import { cn, copyText, fmtDate, parseTs, timeAgo } from "../lib/utils";
import { useLiveState } from "./Layout";
import { Badge, Bar, Button, ConfidenceRing, Sheet, Skeleton, Switch, Tip } from "./ui";

const SOURCE_LABEL: Record<string, string> = {
  oui: "MAC vendor", dhcp: "DHCP", mdns: "mDNS / Bonjour", ssdp: "UPnP", nmap: "OS scan", ports: "Open ports",
  snmp: "SNMP", lldp: "LLDP", netbios: "NetBIOS", dns: "DNS", mac: "MAC address", net: "Routing", inferred: "Inference",
  user: "Hostname", self: "This server", http: "Web interface", vendor: "Vendor discovery", ttl: "Packet TTL",
  smb: "SMB / NTLM", pihole: "DNS lookups (Pi-hole)", fingerbank: "Fingerbank", learned: "Your labels", llmnr: "LLMNR",
};
const FIELD_LABEL: Record<string, string> = { device_type: "Device type", vendor: "Manufacturer", os: "Operating system", model: "Model" };

export function DeviceSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  return (
    <Sheet open={id != null} onClose={onClose}>
      {id != null && <DeviceBody id={id} onClose={onClose} />}
    </Sheet>
  );
}

function DeviceBody({ id, onClose }: { id: number; onClose: () => void }) {
  const { data: d, isLoading, error } = useDevice(id);
  const qc = useQueryClient();
  const navigate = useNavigate();
  const live = useLiveState();
  const scanning = live.jobs[`portscan:${id}`]?.status === "running";

  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api.patch<Device & { similar?: { id: number; display_name: string; shared: string[] }[] }>(`/api/devices/${id}`, body),
    onSuccess: (res, body) => {
      qc.invalidateQueries({ queryKey: ["device", id] });
      qc.invalidateQueries({ queryKey: ["devices"] });
      qc.invalidateQueries({ queryKey: ["topology"] });
      const labelled = ["user_type", "user_vendor", "user_model"].some((k) => k in body && body[k]);
      const similar = res.similar || [];
      if (labelled && similar.length) {
        toast(`${similar.length} similar device${similar.length > 1 ? "s" : ""} found`, {
          description: `They share ${similar[0].shared.join(", ")} with this one. Identifiarr will now identify them the same way; you can also apply your label to them.`,
          duration: 12000,
          action: {
            label: "Apply label",
            onClick: () =>
              api.post("/api/devices/bulk", {
                ids: similar.map((s) => s.id),
                user_type: res.device_type,
                ...(res.vendor ? { user_vendor: res.vendor } : {}),
                ...(res.model ? { user_model: res.model } : {}),
              }).then(() => {
                toast.success(`Labelled ${similar.length} device${similar.length > 1 ? "s" : ""}`);
                qc.invalidateQueries({ queryKey: ["devices"] });
              }),
          },
        });
      }
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const rescan = useMutation({
    mutationFn: () => api.post(`/api/devices/${id}/scan?deep=true`),
    onSuccess: () => toast.success("Deep scan queued", { description: "Ports, services and OS detection. This can take a few minutes." }),
    onError: (e: Error) => toast.error(e.message),
  });
  const del = useMutation({
    mutationFn: () => api.del(`/api/devices/${id}`),
    onSuccess: () => {
      toast.success("Device removed");
      qc.invalidateQueries({ queryKey: ["devices"] });
      onClose();
    },
  });

  if (isLoading || !d) {
    return (
      <div className="space-y-4 p-6">
        {error ? <p className="text-sm text-rose-500">{(error as Error).message}</p> : null}
        <Skeleton className="h-20 w-full" />
        <Skeleton className="h-32 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  const meta = typeMeta(d.device_type);
  return (
    <>
      {/* Header */}
      <div className="relative overflow-hidden border-b border-slate-200 dark:border-white/[0.06]">
        <div className="absolute inset-0 opacity-60" style={{ background: `radial-gradient(600px 200px at 0% 0%, ${meta.color}33, transparent 70%)` }} />
        <div className="relative flex items-start gap-4 p-6">
          <div
            className="grid h-16 w-16 shrink-0 place-items-center rounded-2xl ring-1 ring-inset"
            style={{ background: `${meta.color}1f`, color: meta.color, boxShadow: `0 10px 30px -10px ${meta.color}80`, borderColor: `${meta.color}55` }}
          >
            <TypeIcon type={d.device_type} className="h-8 w-8" />
          </div>
          <div className="min-w-0 flex-1">
            <EditableName value={d.name} placeholder={d.display_name} onSave={(name) => patch.mutate({ name })} />
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              <TypePicker value={d.device_type} auto={d.auto.device_type} onChange={(t) => patch.mutate({ user_type: t })} />
              <Badge tone={d.online ? "green" : "slate"} dot>
                {d.online ? "Online" : `Offline · ${timeAgo(d.last_seen)}`}
              </Badge>
              {d.trusted ? <Badge tone="brand"><ShieldCheck className="h-3 w-3" />Trusted</Badge> : <Badge tone="amber">Not yet trusted</Badge>}
              {d.risk_score > 0 && <Badge tone={d.risk_score >= 30 ? "red" : "amber"}><ShieldAlert className="h-3 w-3" />Risk {d.risk_score}</Badge>}
              {d.notify && <Badge tone="cyan"><Bell className="h-3 w-3" />Notifying</Badge>}
              {d.random_mac && <Badge tone="pink">Private MAC</Badge>}
            </div>
          </div>
          <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close">
            <X className="h-5 w-5" />
          </Button>
        </div>
        <div className="relative flex flex-wrap gap-2 px-6 pb-4">
          <Button size="sm" variant={d.trusted ? "secondary" : "primary"} icon={<ShieldCheck className="h-4 w-4" />} onClick={() => patch.mutate({ trusted: !d.trusted })}>
            {d.trusted ? "Untrust" : "Mark as trusted"}
          </Button>
          <Tip content={d.notify ? "Stop online/offline notifications for this device" : "Get a push when this device goes offline or comes back online"}>
            <Button size="sm" variant={d.notify ? "secondary" : "outline"} icon={d.notify ? <BellOff className="h-4 w-4" /> : <Bell className="h-4 w-4" />} onClick={() => patch.mutate({ notify: !d.notify })}>
              {d.notify ? "Stop notifying" : "Notify me"}
            </Button>
          </Tip>
          <Button size="sm" variant="outline" loading={rescan.isPending} disabled={scanning || !d.ip} icon={<Radar className={cn("h-4 w-4", scanning && "animate-scan")} />} onClick={() => rescan.mutate()}>
            {scanning ? "Scanning…" : "Deep scan"}
          </Button>
          <Tip content="Show other devices that look like this one">
            <Button size="sm" variant="ghost" icon={<Copy className="h-4 w-4" />} onClick={() => { onClose(); navigate(`/devices?similar=${d.id}`); }}>
              Find similar
            </Button>
          </Tip>
          <div className="ml-auto" />
          <Tip content="Forget this device (it will reappear if seen again)">
            <Button size="sm" variant="danger" icon={<Trash2 className="h-4 w-4" />} onClick={() => confirm("Forget this device?") && del.mutate()}>
              Forget
            </Button>
          </Tip>
        </div>
      </div>

      <div className="flex-1 space-y-6 overflow-y-auto p-6">
        <Facts d={d} />
        <Identification d={d} />
        <Uptime d={d} />
        <Ports d={d} onRescan={() => rescan.mutate()} scanning={scanning || rescan.isPending} />
        <Organize d={d} onPatch={(b) => patch.mutate(b)} />
        <HistorySection d={d} />
        <RawObservations d={d} />
      </div>
    </>
  );
}

function Section({ title, icon, children, action }: { title: string; icon: ReactNode; children: ReactNode; action?: ReactNode }) {
  return (
    <section>
      <div className="mb-3 flex items-center justify-between">
        <h3 className="flex items-center gap-2 text-sm font-semibold">
          <span className="text-brand-500 dark:text-brand-300">{icon}</span>
          {title}
        </h3>
        {action}
      </div>
      {children}
    </section>
  );
}

function Copyable({ value, mono = true }: { value: string | null; mono?: boolean }) {
  if (!value) return <span className="text-slate-400">—</span>;
  return (
    <button
      className={cn("group inline-flex max-w-full items-center gap-1.5 truncate text-left hover:text-brand-500", mono && "mono")}
      onClick={async () => {
        if (await copyText(value)) toast.success("Copied", { description: value, duration: 1500 });
        else toast.error("Couldn't copy: select the text and press Ctrl+C");
      }}
    >
      <span className="truncate">{value}</span>
      <Copy className="h-3 w-3 shrink-0 opacity-0 transition group-hover:opacity-60" />
    </button>
  );
}

function Facts({ d }: { d: DeviceDetail }) {
  const { data: nets = [] } = useNetworks();
  const net = nets.find((n) => n.id === d.network_id);
  const rows: [string, ReactNode][] = [
    ["IP address", <Copyable value={d.ip} />],
    ["MAC address", <Copyable value={d.mac} />],
    ["Hostname", <Copyable value={d.hostname} mono={false} />],
    ["Manufacturer", d.vendor || <span className="text-slate-400">Unknown</span>],
    ["Model", d.model || <span className="text-slate-400">—</span>],
    ["Operating system", d.os || <span className="text-slate-400">—</span>],
    [
      "Network",
      net ? (
        <span className="inline-flex items-center gap-2">
          <span className="h-2 w-2 rounded-full" style={{ background: net.color }} />
          {net.name}
          {net.vlan_id != null && <span className="text-slate-400">VLAN {net.vlan_id}</span>}
        </span>
      ) : (
        <span className="text-slate-400">—</span>
      ),
    ],
    ["First seen", <Tip content={fmtDate(d.first_seen)}><span>{timeAgo(d.first_seen)}</span></Tip>],
    ["Last seen", <Tip content={fmtDate(d.last_seen)}><span>{timeAgo(d.last_seen)}</span></Tip>],
  ];
  return (
    <div className="grid grid-cols-1 gap-px overflow-hidden rounded-2xl border border-slate-200 bg-slate-200 dark:border-white/[0.06] dark:bg-white/[0.06] sm:grid-cols-3">
      {rows.map(([k, v]) => (
        <div key={k} className="bg-white px-4 py-3 dark:bg-ink-900">
          <div className="label">{k}</div>
          <div className="mt-1 truncate text-sm">{v}</div>
        </div>
      ))}
    </div>
  );
}

function Identification({ d }: { d: DeviceDetail }) {
  const grouped = useMemo(() => {
    const g: Record<string, Evidence[]> = {};
    for (const e of d.evidence || []) (g[e.field] ||= []).push(e);
    return g;
  }, [d.evidence]);
  const sources = Array.from(new Set((d.evidence || []).map((e) => e.source)));
  const [expanded, setExpanded] = useState<string | null>("device_type");
  const [focus, setFocus] = useState<string | null>(null);
  const focused = (d.evidence || []).filter((e) => e.source === focus);
  return (
    <Section title="How we identified this" icon={<Fingerprint className="h-4 w-4" />}>
      <div className="card overflow-hidden">
        <div className="flex items-center gap-4 border-b border-slate-100 p-4 dark:border-white/[0.05]">
          <ConfidenceRing value={d.confidence} size={52} />
          <div className="min-w-0">
            <div className="text-sm font-semibold">
              {d.confidence >= 0.75 ? "Confident identification" : d.confidence >= 0.45 ? "Probable identification" : "Weak identification"}
            </div>
            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {sources.length ? <>Based on {sources.length} signal source{sources.length > 1 ? "s" : ""}. Click one to see exactly what it contributed.</> : "Not enough information yet. A deep scan may help."}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5 border-b border-slate-100 px-4 py-3 dark:border-white/[0.05]">
          {sources.map((s) => (
            <button
              key={s}
              onClick={() => setFocus(focus === s ? null : s)}
              className={cn("rounded-full px-2.5 py-1 text-[11px] font-medium ring-1 ring-inset transition",
                focus === s ? "bg-brand-500 text-white ring-brand-500" : "bg-emerald-500/10 text-emerald-700 ring-emerald-500/25 hover:bg-emerald-500/20 dark:text-emerald-300")}
            >
              ✓ {SOURCE_LABEL[s] || s}
            </button>
          ))}
          <FingerbankChip fb={d.fingerbank} contributed={sources.includes("fingerbank")} />
        </div>
        {focus && (
          <div className="space-y-1.5 border-b border-slate-100 bg-brand-500/[0.04] px-4 py-3 dark:border-white/[0.05]">
            <div className="text-xs font-semibold">What {SOURCE_LABEL[focus] || focus} contributed</div>
            {focused.map((e, i) => (
              <div key={i} className="flex items-start gap-2 text-xs">
                <span className="w-24 shrink-0 text-slate-500">{FIELD_LABEL[e.field]}</span>
                <span className="w-28 shrink-0 truncate font-medium">{e.field === "device_type" ? typeMeta(e.value).label : e.value}</span>
                <span className="mono w-10 shrink-0 text-right text-emerald-600 dark:text-emerald-400">+{e.weight.toFixed(2)}</span>
                <span className="min-w-0 flex-1 text-slate-500">{e.reason}</span>
              </div>
            ))}
          </div>
        )}
        {(["device_type", "vendor", "os", "model"] as const).map((field) => {
          const evs = grouped[field] || [];
          if (!evs.length) return null;
          const byValue = new Map<string, Evidence[]>();
          for (const e of evs) {
            const k = e.value;
            byValue.set(k, [...(byValue.get(k) || []), e]);
          }
          const ranked = [...byValue.entries()]
            .map(([v, es]) => ({ v, es, score: 1 - es.reduce((p, e) => p * (1 - Math.min(e.weight, 0.99)), 1) }))
            .sort((a, b) => b.score - a.score);
          const open = expanded === field;
          return (
            <div key={field} className="border-b border-slate-100 last:border-0 dark:border-white/[0.05]">
              <button className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-slate-50 dark:hover:bg-white/[0.02]" onClick={() => setExpanded(open ? null : field)}>
                <div className="w-32 shrink-0 text-xs text-slate-500 dark:text-slate-400">{FIELD_LABEL[field]}</div>
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  {field === "device_type" && <TypeIcon type={ranked[0].v} className="h-4 w-4 text-slate-400" />}
                  <span className="truncate text-sm font-medium">{field === "device_type" ? typeMeta(ranked[0].v).label : ranked[0].v}</span>
                  {ranked.length > 1 && <span className="text-xs text-slate-400">+{ranked.length - 1} alternative{ranked.length > 2 ? "s" : ""}</span>}
                </div>
                <Bar value={ranked[0].score} className="w-20" color={ranked[0].score >= 0.75 ? "bg-emerald-500" : ranked[0].score >= 0.45 ? "bg-amber-500" : "bg-rose-500"} />
                <ChevronDown className={cn("h-4 w-4 text-slate-400 transition", open && "rotate-180")} />
              </button>
              {open && (
                <div className="space-y-3 bg-slate-50/60 px-4 py-3 dark:bg-white/[0.015]">
                  {ranked.slice(0, 4).map(({ v, es, score }, i) => (
                    <div key={v}>
                      <div className="mb-1.5 flex items-center justify-between text-xs">
                        <span className={cn("font-medium", i === 0 ? "text-slate-900 dark:text-white" : "text-slate-500")}>
                          {field === "device_type" ? typeMeta(v).label : v}
                        </span>
                        <span className="tabular-nums text-slate-400">{Math.round(score * 100)}%</span>
                      </div>
                      <ul className="space-y-1">
                        {es.slice(0, 5).map((e, j) => (
                          <li key={j} className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-400">
                            <span className="mt-0.5 shrink-0 rounded-md bg-slate-200/70 px-1.5 py-px text-[10px] font-medium text-slate-600 dark:bg-white/[0.07] dark:text-slate-300">
                              {SOURCE_LABEL[e.source] || e.source}
                            </span>
                            <span className="min-w-0 flex-1">{e.reason}</span>
                            <Tip content="Strength of this clue (0–1). Clues for the same answer combine.">
                              <span className="mono shrink-0 text-[10px] text-slate-400">+{e.weight.toFixed(2)}</span>
                            </Tip>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
        {!d.evidence?.length && (
          <div className="flex items-center gap-2 p-4 text-sm text-slate-500">
            <CircleHelp className="h-4 w-4" /> No fingerprint evidence collected yet.
          </div>
        )}
      </div>
    </Section>
  );
}

function Uptime({ d }: { d: DeviceDetail }) {
  const segs = d.uptime?.segments || [];
  const start = parseTs(segs[0]?.from)?.getTime() ?? Date.now();
  const end = Date.now();
  const span = Math.max(1, end - start);
  return (
    <Section title="Presence (last 7 days)" icon={<Clock className="h-4 w-4" />} action={<span className="text-sm font-semibold tabular-nums">{d.uptime?.percent ?? 0}%</span>}>
      <div className="card p-4">
        <div className="flex h-7 w-full overflow-hidden rounded-lg bg-slate-200 dark:bg-white/[0.06]">
          {segs.map((s, i) => {
            const a = parseTs(s.from)!.getTime();
            const b = parseTs(s.to)!.getTime();
            return (
              <Tip key={i} content={`${s.online ? "Online" : "Offline"}: ${fmtDate(s.from)} → ${fmtDate(s.to)}`}>
                <div
                  className={cn("h-full transition-opacity hover:opacity-80", s.online ? "bg-gradient-to-b from-emerald-400 to-emerald-500" : "bg-transparent")}
                  style={{ width: `${(100 * (b - a)) / span}%` }}
                />
              </Tip>
            );
          })}
        </div>
        <div className="mt-2 flex justify-between text-[11px] text-slate-400">
          <span>{new Date(start).toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" })}</span>
          <span>now</span>
        </div>
      </div>
    </Section>
  );
}

const RISK_TONE: Record<string, "slate" | "amber" | "red" | "brand"> = { info: "slate", low: "brand", medium: "amber", high: "red", critical: "red" };

function Ports({ d, onRescan, scanning }: { d: DeviceDetail; onRescan: () => void; scanning: boolean }) {
  const [openCve, setOpenCve] = useState<number | null>(null);
  const [openFix, setOpenFix] = useState<number | null>(null);
  const fixable = d.services.filter((s) => s.remediation).length;
  return (
    <Section
      title={`Open ports & services (${d.services.length})`}
      icon={<ShieldAlert className="h-4 w-4" />}
      action={
        fixable ? (
          <span className="flex items-center gap-1 text-xs text-amber-600 dark:text-amber-400">
            <Wrench className="h-3.5 w-3.5" />{fixable} to fix: click the wrench for instructions
          </span>
        ) : (
          <span className="text-xs text-slate-400">{d.last_port_scan ? `Scanned ${timeAgo(d.last_port_scan)}` : "Not scanned yet"}</span>
        )
      }
    >
      {d.services.length === 0 ? (
        <div className="card p-4 text-sm text-slate-500">
          {d.last_port_scan ? "No open TCP ports found. 🎉" : "Run a deep scan to discover services, versions and vulnerabilities."}
        </div>
      ) : (
        <div className="card divide-y divide-slate-100 overflow-hidden dark:divide-white/[0.05]">
          {d.services.map((s) => {
            const fix = s.remediation;
            return (
              <div key={`${s.port}/${s.protocol}`}>
                <div className="flex items-center gap-3 px-4 py-2.5">
                  <span className="mono w-20 shrink-0 font-semibold">
                    {s.port}
                    <span className="text-slate-400">/{s.protocol}</span>
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm">{s.name || "unknown"}</div>
                    {(s.product || s.version) && <div className="truncate text-xs text-slate-500">{[s.product, s.version].filter(Boolean).join(" ")}</div>}
                  </div>
                  {s.risk && s.risk !== "info" && (
                    <Tip
                      content={
                        <div className="space-y-1">
                          <div>{s.risk_reason}</div>
                          {fix && <div className="font-medium text-emerald-300">Fix: {fix.guide.summary}</div>}
                          {fix && <div className="text-slate-400">Click for step-by-step instructions</div>}
                        </div>
                      }
                    >
                      <button onClick={() => fix && setOpenFix(openFix === s.port ? null : s.port)}>
                        <Badge tone={RISK_TONE[s.risk]}>{s.risk}</Badge>
                      </button>
                    </Tip>
                  )}
                  {s.cves.length > 0 && (
                    <button onClick={() => setOpenCve(openCve === s.port ? null : s.port)}>
                      <Badge tone="red">{s.cves.length} CVE{s.cves.length > 1 ? "s" : ""}</Badge>
                    </button>
                  )}
                  {fix && (
                    <Tip content={`How to fix: ${fix.guide.summary}`}>
                      <Button size="icon" variant={openFix === s.port ? "secondary" : "ghost"} className="h-8 w-8" aria-label="How to fix" onClick={() => setOpenFix(openFix === s.port ? null : s.port)}>
                        <Wrench className="h-4 w-4" />
                      </Button>
                    </Tip>
                  )}
                </div>
                {openFix === s.port && fix && <FixPanel fix={fix} port={s.port} onRescan={onRescan} scanning={scanning} />}
                {openCve === s.port && (
                  <div className="space-y-2 bg-rose-500/[0.03] px-4 py-3">
                    {s.cves.slice(0, 10).map((c) => (
                      <a key={c.id} href={`https://nvd.nist.gov/vuln/detail/${c.id}`} target="_blank" rel="noreferrer" className="block rounded-lg p-2 hover:bg-white dark:hover:bg-white/[0.04]">
                        <div className="flex items-center gap-2 text-xs">
                          <span className="mono font-semibold">{c.id}</span>
                          {c.cvss != null && <Badge tone={c.cvss >= 9 ? "red" : c.cvss >= 7 ? "amber" : "slate"}>CVSS {c.cvss}</Badge>}
                          {c.kev && <Badge tone="red">Actively exploited</Badge>}
                        </div>
                        <p className="mt-1 line-clamp-2 text-xs text-slate-500">{c.summary}</p>
                      </a>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Section>
  );
}

function FixPanel({ fix, port, onRescan, scanning }: { fix: Remediation; port: number; onRescan: () => void; scanning: boolean }) {
  const options = [{ platform: fix.platform, label: fix.platform_label, guide: fix.guide }, ...fix.alternatives];
  const [sel, setSel] = useState(fix.platform);
  const cur = options.find((o) => o.platform === sel) ?? options[0];
  return (
    <div className="space-y-3 border-t border-emerald-500/20 bg-emerald-500/[0.04] px-4 py-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex items-center gap-1.5 text-sm font-semibold">
          <Wrench className="h-4 w-4 text-emerald-500" />
          {fix.kind === "update" ? "How to patch" : `How to fix port ${port}`}
        </span>
        <span className="text-xs text-slate-500">Instructions for</span>
        <select value={sel} onChange={(e) => setSel(e.target.value)} className="h-7 rounded-lg border border-slate-200 bg-white px-2 text-xs dark:border-white/10 dark:bg-ink-900">
          {options.map((o) => (
            <option key={o.platform} value={o.platform}>
              {o.label}{o.platform === fix.detected_platform ? " (detected)" : ""}
            </option>
          ))}
        </select>
      </div>
      <GuideView g={cur.guide} />
      {fix.update && (
        <div className="rounded-xl border border-rose-500/20 bg-rose-500/[0.04] p-3">
          <div className="mb-1 text-xs font-semibold text-rose-600 dark:text-rose-400">Also patch the known vulnerabilities</div>
          <GuideView g={fix.update} compact />
        </div>
      )}
      <div className="flex justify-end">
        <Button size="sm" variant="outline" loading={scanning} icon={<Radar className="h-4 w-4" />} onClick={onRescan}>
          Deep scan to confirm it's fixed
        </Button>
      </div>
    </div>
  );
}

function GuideView({ g, compact }: { g: Guide; compact?: boolean }) {
  return (
    <div className="space-y-2.5">
      {!compact && <p className="text-sm font-medium">{g.summary}</p>}
      <ol className="list-decimal space-y-1.5 pl-5 text-sm text-slate-700 dark:text-slate-300">
        {g.steps.map((st, i) => <li key={i}>{st}</li>)}
      </ol>
      {g.commands.map((c, i) => <CommandBlock key={i} cmd={c} />)}
      {g.verify && (
        <div className="flex items-start gap-1.5 text-xs text-slate-500">
          <CircleCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500" />{g.verify}
        </div>
      )}
      {g.link && (
        <a href={g.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-xs text-brand-500 hover:underline">
          Official documentation <ExternalLink className="h-3 w-3" />
        </a>
      )}
    </div>
  );
}

function CommandBlock({ cmd }: { cmd: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="group relative">
      <pre className="mono overflow-x-auto whitespace-pre rounded-lg bg-slate-900 py-2.5 pl-3 pr-10 text-[12px] text-slate-100 dark:bg-black/50">{cmd}</pre>
      <button
        onClick={async () => {
          if (await copyText(cmd)) {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          } else toast.error("Couldn't copy: select the text and press Ctrl+C");
        }}
        className="absolute right-1.5 top-1.5 rounded-md bg-slate-900 p-1.5 text-slate-400 shadow-[-8px_0_8px_rgb(15_23_42)] hover:text-white dark:bg-ink-950 dark:shadow-[-8px_0_8px_rgb(7_8_13)]"
        aria-label="Copy command"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  );
}

function Organize({ d, onPatch }: { d: DeviceDetail; onPatch: (b: Record<string, unknown>) => void }) {
  const [notes, setNotes] = useState(d.notes || "");
  const [tag, setTag] = useState("");
  useEffect(() => setNotes(d.notes || ""), [d.notes]);
  return (
    <Section title="Organize" icon={<Tag className="h-4 w-4" />}>
      <div className="card space-y-4 p-4">
        <div>
          <div className="label mb-2">Tags</div>
          <div className="flex flex-wrap items-center gap-2">
            {d.tags.map((t) => (
              <span key={t} className="inline-flex items-center gap-1 rounded-full bg-brand-500/10 px-2.5 py-1 text-xs text-brand-600 dark:text-brand-300">
                {t}
                <button onClick={() => onPatch({ tags: d.tags.filter((x) => x !== t) })} aria-label={`Remove ${t}`}>
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
            <input
              value={tag}
              onChange={(e) => setTag(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && tag.trim()) {
                  onPatch({ tags: Array.from(new Set([...d.tags, tag.trim()])) });
                  setTag("");
                }
              }}
              placeholder="Add tag…"
              className="h-7 w-28 rounded-full border border-dashed border-slate-300 bg-transparent px-3 text-xs outline-none focus:border-brand-400 dark:border-white/15"
            />
          </div>
        </div>
        <div>
          <div className="label mb-2">Notes</div>
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            onBlur={() => notes !== (d.notes || "") && onPatch({ notes })}
            rows={2}
            placeholder="Where is it? Who owns it?"
            className="input h-auto py-2"
          />
        </div>
        <div className="flex items-center justify-between">
          <div>
            <div className="flex items-center gap-2 text-sm font-medium">
              <House className="h-4 w-4 text-slate-400" />
              Track presence in Home Assistant
            </div>
            <div className="text-xs text-slate-500">Publishes a device_tracker over MQTT (enable MQTT in Settings).</div>
          </div>
          <Switch checked={d.ha_tracking} onChange={(v) => onPatch({ ha_tracking: v })} />
        </div>
      </div>
    </Section>
  );
}

const EVENT_DOT: Record<string, string> = {
  new_device: "bg-brand-500", online: "bg-emerald-500", offline: "bg-slate-400", ip_change: "bg-cyan-500",
  new_port: "bg-amber-500", new_cve: "bg-rose-500",
};

function HistorySection({ d }: { d: DeviceDetail }) {
  const ips = d.addresses.filter((a) => a.kind === "ip");
  const names = d.addresses.filter((a) => a.kind === "hostname");
  return (
    <Section title="History" icon={<History className="h-4 w-4" />}>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="card p-4">
          <div className="label mb-2">IP addresses</div>
          {ips.map((a) => (
            <div key={a.value} className="flex justify-between py-1 text-sm">
              <span className="mono">{a.value}</span>
              <span className="text-xs text-slate-400">{timeAgo(a.last_seen)}</span>
            </div>
          ))}
          {!ips.length && <div className="text-sm text-slate-400">—</div>}
          <div className="label mb-2 mt-4">Names</div>
          {names.map((a) => (
            <div key={a.value} className="flex justify-between gap-2 py-1 text-sm">
              <span className="truncate">{a.value}</span>
              <span className="shrink-0 text-xs text-slate-400">{timeAgo(a.last_seen)}</span>
            </div>
          ))}
          {!names.length && <div className="text-sm text-slate-400">—</div>}
        </div>
        <div className="card max-h-72 overflow-y-auto p-4">
          <div className="label mb-3">Timeline</div>
          <ol className="relative space-y-3 border-l border-slate-200 pl-4 dark:border-white/10">
            {d.events.map((e) => (
              <li key={e.id} className="relative">
                <span className={cn("absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full ring-4 ring-white dark:ring-ink-850", EVENT_DOT[e.kind] || "bg-slate-400")} />
                <div className="text-xs">{e.message}</div>
                <div className="text-[11px] text-slate-400">{fmtDate(e.ts)}</div>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Section>
  );
}

function RawObservations({ d }: { d: DeviceDetail }) {
  const [open, setOpen] = useState(false);
  return (
    <section>
      <button onClick={() => setOpen(!open)} className="flex items-center gap-2 text-xs font-medium text-slate-500 hover:text-slate-800 dark:hover:text-slate-200">
        <Code2 className="h-3.5 w-3.5" /> Raw signals {open ? "▾" : "▸"}
      </button>
      {open && (
        <pre className="mono mt-2 max-h-96 overflow-auto rounded-xl bg-slate-900 p-4 text-[11px] text-slate-300 dark:bg-black/40">
          {JSON.stringify(d.observations, null, 2)}
        </pre>
      )}
    </section>
  );
}

function EditableName({ value, placeholder, onSave }: { value: string | null; placeholder: string; onSave: (v: string) => void }) {
  const [editing, setEditing] = useState(false);
  const [v, setV] = useState(value || "");
  useEffect(() => setV(value || ""), [value]);
  if (editing) {
    return (
      <form
        className="flex items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          onSave(v);
          setEditing(false);
        }}
      >
        <input autoFocus value={v} onChange={(e) => setV(e.target.value)} placeholder={placeholder} className="input h-9 text-lg font-semibold" onBlur={() => { onSave(v); setEditing(false); }} />
        <Button size="icon" variant="primary" type="submit" aria-label="Save"><Check className="h-4 w-4" /></Button>
      </form>
    );
  }
  return (
    <button className="group flex max-w-full items-center gap-2 text-left" onClick={() => setEditing(true)}>
      <h2 className="truncate text-xl font-semibold tracking-tight">{value || placeholder}</h2>
      <Pencil className="h-3.5 w-3.5 shrink-0 text-slate-400 opacity-0 transition group-hover:opacity-100" />
    </button>
  );
}

function TypePicker({ value, auto, onChange }: { value: string; auto: string | null; onChange: (t: string | null) => void }) {
  const [open, setOpen] = useState(false);
  const meta = typeMeta(value);
  const overridden = auto !== value;
  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger asChild>
        <button className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ring-1 ring-inset transition hover:brightness-110" style={{ background: `${meta.color}1a`, color: meta.color, borderColor: meta.color }}>
          <TypeIcon type={value} className="h-3 w-3" />
          {meta.label}
          <ChevronDown className="h-3 w-3" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content sideOffset={6} align="start" className="z-[60] w-[420px] rounded-2xl border border-slate-200 bg-white p-3 shadow-2xl dark:border-white/10 dark:bg-ink-850">
          <div className="mb-2 flex items-center justify-between px-1">
            <span className="text-xs font-semibold">Set device type</span>
            {overridden && (
              <button className="text-xs text-brand-500 hover:underline" onClick={() => { onChange(null); setOpen(false); }}>
                Reset to auto ({typeMeta(auto).label})
              </button>
            )}
          </div>
          <div className="grid max-h-80 grid-cols-3 gap-1 overflow-y-auto">
            {SELECTABLE_TYPES.map((t) => (
              <button
                key={t.id}
                onClick={() => { onChange(t.id); setOpen(false); }}
                className={cn("flex items-center gap-2 rounded-lg px-2 py-1.5 text-left text-xs hover:bg-slate-100 dark:hover:bg-white/[0.06]", t.id === value && "bg-brand-500/10 text-brand-600 dark:text-brand-300")}
              >
                <t.icon className="h-3.5 w-3.5 shrink-0" style={{ color: t.color }} />
                <span className="truncate">{t.label}</span>
              </button>
            ))}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

function FingerbankChip({ fb, contributed }: { fb?: import("../lib/types").FingerbankState | null; contributed: boolean }) {
  if (contributed) return null; // already shown as a contributing source
  const text = !fb
    ? "Fingerbank: not checked yet (off, outside the lookup scope, or waiting for the next run)"
    : fb.state === "no_match"
      ? `Fingerbank: checked ${timeAgo(fb.checked_at)}, not in its database`
      : `Fingerbank: ${fb.name}`;
  return (
    <span className="rounded-full bg-slate-500/10 px-2.5 py-1 text-[11px] text-slate-500 ring-1 ring-inset ring-slate-500/20 dark:text-slate-400">
      {text}
    </span>
  );
}
