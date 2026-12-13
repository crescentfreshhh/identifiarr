import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, Copy, House, KeyRound, Radar, Save, Send, ShieldAlert, Trash2, UserRound, Webhook } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { Badge, Button, Card, CardHeader, Field, Select, Switch } from "../components/ui";
import { useSettings } from "../hooks/queries";
import { api } from "../lib/api";
import type { Settings } from "../lib/types";
import { cn, copyText, timeAgo } from "../lib/utils";

const TABS = [
  { id: "scanning", label: "Scanning", icon: Radar },
  { id: "notifications", label: "Notifications", icon: BellRing },
  { id: "homeassistant", label: "Home Assistant / MQTT", icon: House },
  { id: "security", label: "Vulnerabilities", icon: ShieldAlert },
  { id: "account", label: "Account & API", icon: UserRound },
] as const;

export default function SettingsPage() {
  const { data } = useSettings();
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("scanning");
  const [draft, setDraft] = useState<Settings>({});
  const qc = useQueryClient();
  useEffect(() => { if (data) setDraft(data); }, [data]);
  const dirty = data && Object.keys(draft).some((k) => draft[k] !== data[k]);
  const save = useMutation({
    mutationFn: () => api.put<Settings>("/api/settings", Object.fromEntries(Object.entries(draft).filter(([k, v]) => data?.[k] !== v))),
    onSuccess: (s) => { qc.setQueryData(["settings"], s); toast.success("Settings saved"); },
    onError: (e: Error) => toast.error(e.message),
  });
  const set = (k: string, v: unknown) => setDraft((d) => ({ ...d, [k]: v }));
  const p = { s: draft, set };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">Everything is configurable here. No config files needed.</p>
        </div>
        {tab !== "account" && <Button variant="primary" icon={<Save className="h-4 w-4" />} disabled={!dirty} loading={save.isPending} onClick={() => save.mutate()}>Save changes</Button>}
      </div>
      <div className="grid gap-6 lg:grid-cols-[220px_1fr]">
        <nav className="flex gap-1 overflow-x-auto lg:flex-col">
          {TABS.map((t) => (
            <button key={t.id} onClick={() => setTab(t.id)} className={cn("flex shrink-0 items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-sm font-medium transition", tab === t.id ? "bg-brand-500/10 text-brand-600 ring-1 ring-inset ring-brand-500/20 dark:text-brand-300" : "text-slate-500 hover:bg-slate-900/5 dark:text-slate-400 dark:hover:bg-white/5")}>
              <t.icon className="h-4 w-4" /> {t.label}
            </button>
          ))}
        </nav>
        <div className="min-w-0 space-y-6">
          {!data ? null : tab === "scanning" ? <Scanning {...p} /> : tab === "notifications" ? <Notifications {...p} dirty={!!dirty} onSave={() => save.mutateAsync()} /> : tab === "homeassistant" ? <Mqtt {...p} /> : tab === "security" ? <Security {...p} /> : <Account />}
        </div>
      </div>
    </div>
  );
}

type P = { s: Settings; set: (k: string, v: unknown) => void };

function Row({ title, desc, children }: { title: string; desc?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 border-b border-slate-100 px-5 py-4 last:border-0 dark:border-white/[0.05] sm:flex-row sm:items-center sm:justify-between">
      <div className="max-w-xl">
        <div className="text-sm font-medium">{title}</div>
        {desc && <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{desc}</div>}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

function Minutes({ value, onChange, min = 1 }: { value: number; onChange: (v: number) => void; min?: number }) {
  return (
    <div className="flex items-center gap-2">
      <input className="input w-24 text-right" type="number" min={min} value={Math.round(value / 60)} onChange={(e) => onChange(Math.max(min, Number(e.target.value)) * 60)} />
      <span className="text-sm text-slate-500">min</span>
    </div>
  );
}

function Scanning({ s, set }: P) {
  return (
    <>
      <Card>
        <CardHeader title="Active discovery" subtitle="How often Identifiarr looks for devices" icon={<Radar className="h-4 w-4" />} />
        <div className="mt-3">
          <Row title="Network sweep interval" desc="ARP sweep on direct networks, ping probes on routed ones."><Minutes value={s["scan.arp_interval"]} onChange={(v) => set("scan.arp_interval", v)} /></Row>
          <Row title="Mark offline after" desc="A device not seen for this long is considered offline."><Minutes value={s["scan.offline_after"]} onChange={(v) => set("scan.offline_after", v)} /></Row>
          <Row title="SNMP poll interval" desc="How often switch MAC/LLDP tables are refreshed."><Minutes value={s["scan.snmp_interval"]} onChange={(v) => set("scan.snmp_interval", v)} /></Row>
          <Row title="Quick port scan new devices" desc="Top-100 TCP ports with service detection as soon as something new appears."><Switch checked={s["scan.quick_ports_on_new"]} onChange={(v) => set("scan.quick_ports_on_new", v)} /></Row>
          <Row title="Nightly deep scans" desc="Top-1000 ports, service versions, OS fingerprinting and CVE lookup.">
            <div className="flex items-center gap-3">
              <Select className="w-28" value={String(s["scan.deep_scan_hour"])} onChange={(v) => set("scan.deep_scan_hour", Number(v))} options={Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, "0")}:00` }))} />
              <Switch checked={s["scan.deep_scan_enabled"]} onChange={(v) => set("scan.deep_scan_enabled", v)} />
            </div>
          </Row>
          <Row title="OS detection" desc="nmap TCP/IP stack fingerprinting during deep scans."><Switch checked={s["scan.os_detection"]} onChange={(v) => set("scan.os_detection", v)} /></Row>
        </div>
      </Card>
      <Card>
        <CardHeader title="Fingerprinting sources" subtitle="Each adds evidence to identify devices (restart the container to apply)" />
        <div className="mt-3">
          <Row title="Passive listening" desc="DHCP, ARP, mDNS, SSDP, LLDP/CDP broadcasts: identifies devices without touching them."><Switch checked={s["scan.passive_enabled"]} onChange={(v) => set("scan.passive_enabled", v)} /></Row>
          <Row title="mDNS / Bonjour browsing" desc="AirPlay, Chromecast, HomeKit, printers, ESPHome…"><Switch checked={s["scan.mdns_enabled"]} onChange={(v) => set("scan.mdns_enabled", v)} /></Row>
          <Row title="UPnP / SSDP discovery" desc="Reads manufacturer and model from UPnP device descriptions."><Switch checked={s["scan.ssdp_enabled"]} onChange={(v) => set("scan.ssdp_enabled", v)} /></Row>
          <Row title="NetBIOS name queries" desc="Windows and Samba host names."><Switch checked={s["scan.netbios_enabled"]} onChange={(v) => set("scan.netbios_enabled", v)} /></Row>
        </div>
      </Card>
      <Card>
        <CardHeader title="Retention" />
        <div className="mt-3">
          <Row title="Keep events for"><div className="flex items-center gap-2"><input className="input w-24 text-right" type="number" value={s["retention.events_days"]} onChange={(e) => set("retention.events_days", Number(e.target.value))} /><span className="text-sm text-slate-500">days</span></div></Row>
          <Row title="Keep presence history for"><div className="flex items-center gap-2"><input className="input w-24 text-right" type="number" value={s["retention.presence_days"]} onChange={(e) => set("retention.presence_days", Number(e.target.value))} /><span className="text-sm text-slate-500">days</span></div></Row>
        </div>
      </Card>
    </>
  );
}

function Notifications({ s, set, dirty, onSave }: P & { dirty: boolean; onSave: () => Promise<unknown> }) {
  const test = useMutation({
    mutationFn: async (channel: string) => { if (dirty) await onSave(); return api.post("/api/notifications/test", { channel }); },
    onSuccess: () => toast.success("Test notification sent"),
    onError: (e: Error) => toast.error(e.message),
  });
  const devices = useQuery({
    queryKey: ["pb-devices", s["pushbullet.token"]],
    queryFn: () => api.get<{ iden: string; nickname: string }[]>("/api/notifications/pushbullet/devices"),
    enabled: !!s["pushbullet.token"] && s["pushbullet.token"] === "••••••••",
    retry: false,
  });
  return (
    <>
      <Card>
        <CardHeader title="Pushbullet" subtitle="Push alerts to your phone and browser" icon={<BellRing className="h-4 w-4" />} action={<Switch checked={s["pushbullet.enabled"]} onChange={(v) => set("pushbullet.enabled", v)} />} />
        <div className="grid gap-4 p-5 sm:grid-cols-2">
          <Field label="Access token" hint="pushbullet.com → Settings → Account → Create Access Token">
            <input className="input mono" type="password" value={s["pushbullet.token"] || ""} onChange={(e) => set("pushbullet.token", e.target.value)} placeholder="o.xxxxxxxx" />
          </Field>
          <Field label="Send to" hint="All devices, or just one">
            <Select value={s["pushbullet.device_iden"] || ""} onChange={(v) => set("pushbullet.device_iden", v)} options={[{ value: "", label: "All my devices" }, ...(devices.data || []).map((d) => ({ value: d.iden, label: d.nickname }))]} />
          </Field>
          <div className="sm:col-span-2">
            <Button size="sm" variant="outline" icon={<Send className="h-4 w-4" />} loading={test.isPending && test.variables === "pushbullet"} disabled={!s["pushbullet.token"]} onClick={() => test.mutate("pushbullet")}>Send test push</Button>
          </div>
        </div>
      </Card>
      <Card>
        <CardHeader title="Webhook" subtitle="POST JSON to any URL: Apprise, n8n, Node-RED, Discord bridges…" icon={<Webhook className="h-4 w-4" />} action={<Switch checked={s["webhook.enabled"]} onChange={(v) => set("webhook.enabled", v)} />} />
        <div className="grid gap-4 p-5 sm:grid-cols-2">
          <Field label="URL"><input className="input mono" value={s["webhook.url"] || ""} onChange={(e) => set("webhook.url", e.target.value)} placeholder="https://example.com/hook" /></Field>
          <Field label="Signing secret" hint="Optional. Adds an X-Identifiarr-Signature HMAC header"><input className="input mono" type="password" value={s["webhook.secret"] || ""} onChange={(e) => set("webhook.secret", e.target.value)} /></Field>
          <div className="sm:col-span-2">
            <Button size="sm" variant="outline" icon={<Send className="h-4 w-4" />} loading={test.isPending && test.variables === "webhook"} disabled={!s["webhook.url"]} onClick={() => test.mutate("webhook")}>Send test webhook</Button>
          </div>
        </div>
      </Card>
    </>
  );
}

function Mqtt({ s, set }: P) {
  const status = useQuery({ queryKey: ["status"], queryFn: () => api.get<{ mqtt: { connected: boolean; error: string | null } }>("/api/status"), refetchInterval: 5000 });
  const mq = status.data?.mqtt;
  return (
    <Card>
      <CardHeader
        title="MQTT & Home Assistant"
        subtitle="Publishes presence, device info and events. Home Assistant discovery creates device trackers for devices you opt in."
        icon={<House className="h-4 w-4" />}
        action={<div className="flex items-center gap-3">{s["mqtt.enabled"] && <Badge tone={mq?.connected ? "green" : "amber"} dot>{mq?.connected ? "Connected" : mq?.error || "Connecting…"}</Badge>}<Switch checked={s["mqtt.enabled"]} onChange={(v) => set("mqtt.enabled", v)} /></div>}
      />
      <div className="grid gap-4 p-5 sm:grid-cols-2">
        <Field label="Broker host"><input className="input mono" value={s["mqtt.host"] || ""} onChange={(e) => set("mqtt.host", e.target.value)} placeholder="192.168.1.10" /></Field>
        <Field label="Port"><input className="input" type="number" value={s["mqtt.port"]} onChange={(e) => set("mqtt.port", Number(e.target.value))} /></Field>
        <Field label="Username"><input className="input" value={s["mqtt.username"] || ""} onChange={(e) => set("mqtt.username", e.target.value)} /></Field>
        <Field label="Password"><input className="input" type="password" value={s["mqtt.password"] || ""} onChange={(e) => set("mqtt.password", e.target.value)} /></Field>
        <Field label="Base topic"><input className="input mono" value={s["mqtt.base_topic"] || ""} onChange={(e) => set("mqtt.base_topic", e.target.value)} /></Field>
        <Field label="Discovery prefix"><input className="input mono" value={s["mqtt.ha_prefix"] || ""} onChange={(e) => set("mqtt.ha_prefix", e.target.value)} /></Field>
        <div className="flex items-center justify-between rounded-xl bg-slate-900/[0.03] p-3 dark:bg-white/[0.03] sm:col-span-2">
          <div>
            <div className="text-sm font-medium">Home Assistant discovery</div>
            <div className="text-xs text-slate-500">Turn on "Track presence in Home Assistant" on individual devices to create device_tracker entities.</div>
          </div>
          <Switch checked={s["mqtt.ha_discovery"]} onChange={(v) => set("mqtt.ha_discovery", v)} />
        </div>
      </div>
    </Card>
  );
}

function Security({ s, set }: P) {
  const deep = useMutation({ mutationFn: () => api.post<{ queued: number }>("/api/scan/deep"), onSuccess: (r) => toast.success(`Queued ${r.queued} devices for deep scans`) });
  return (
    <Card>
      <CardHeader title="Vulnerability checks" subtitle="Service versions from deep scans are matched against the NIST National Vulnerability Database." icon={<ShieldAlert className="h-4 w-4" />} />
      <div className="mt-3">
        <Row title="CVE lookups" desc="Uses CPE identifiers reported by nmap. Results are cached for a week."><Switch checked={s["security.cve_enabled"]} onChange={(v) => set("security.cve_enabled", v)} /></Row>
        <Row title="NVD API key" desc={<>Optional but ~10× faster. Free at nvd.nist.gov/developers/request-an-api-key</>}>
          <input className="input mono w-72" type="password" value={s["nvd.api_key"] || ""} onChange={(e) => set("nvd.api_key", e.target.value)} />
        </Row>
        <Row title="Run deep scans now" desc="Queues every online device that hasn't had a deep scan in the last 20 hours.">
          <Button variant="outline" size="sm" icon={<Radar className="h-4 w-4" />} loading={deep.isPending} onClick={() => deep.mutate()}>Scan all now</Button>
        </Row>
      </div>
    </Card>
  );
}

function Account() {
  const qc = useQueryClient();
  const [cur, setCur] = useState("");
  const [nw, setNw] = useState("");
  const [name, setName] = useState("");
  const [created, setCreated] = useState<string | null>(null);
  const pw = useMutation({ mutationFn: () => api.post("/api/auth/password", { current: cur, new: nw }), onSuccess: () => { toast.success("Password changed"); setCur(""); setNw(""); }, onError: (e: Error) => toast.error(e.message) });
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => api.get<{ id: number; name: string; prefix: string; created_at: string; last_used: string | null }[]>("/api/auth/tokens") });
  const create = useMutation({ mutationFn: () => api.post<{ token: string }>("/api/auth/tokens", { name }), onSuccess: (r) => { setCreated(r.token); setName(""); qc.invalidateQueries({ queryKey: ["tokens"] }); } });
  const del = useMutation({ mutationFn: (id: number) => api.del(`/api/auth/tokens/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }) });
  return (
    <>
      <Card>
        <CardHeader title="Change password" icon={<KeyRound className="h-4 w-4" />} />
        <form className="grid gap-4 p-5 sm:grid-cols-3" onSubmit={(e) => { e.preventDefault(); pw.mutate(); }}>
          <Field label="Current password"><input className="input" type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" /></Field>
          <Field label="New password" hint="At least 8 characters"><input className="input" type="password" value={nw} onChange={(e) => setNw(e.target.value)} autoComplete="new-password" /></Field>
          <div className="flex items-end"><Button type="submit" variant="primary" disabled={!cur || nw.length < 8} loading={pw.isPending}>Update password</Button></div>
        </form>
      </Card>
      <Card>
        <CardHeader title="API tokens" subtitle={<>For scripts and integrations: send as <code className="mono">Authorization: Bearer …</code>. API docs at <a className="text-brand-500 hover:underline" href="/api/docs" target="_blank">/api/docs</a></>} icon={<KeyRound className="h-4 w-4" />} />
        <div className="space-y-3 p-5">
          {created && (
            <div className="rounded-xl bg-emerald-500/10 p-3 text-sm">
              <div className="font-medium text-emerald-700 dark:text-emerald-300">Copy your new token now: it won't be shown again.</div>
              <button className="mono mt-2 flex w-full items-center justify-between gap-2 rounded-lg bg-white px-3 py-2 text-left dark:bg-ink-900" onClick={async () => { (await copyText(created)) ? toast.success("Copied") : toast.error("Couldn't copy: select the text and press Ctrl+C"); }}>
                <span className="truncate">{created}</span><Copy className="h-4 w-4 shrink-0" />
              </button>
            </div>
          )}
          {(tokens.data || []).map((t) => (
            <div key={t.id} className="flex items-center gap-3 rounded-xl border border-slate-200 px-4 py-3 dark:border-white/[0.07]">
              <KeyRound className="h-4 w-4 text-slate-400" />
              <div className="min-w-0 flex-1"><div className="text-sm font-medium">{t.name}</div><div className="mono text-slate-500">{t.prefix}… · last used {timeAgo(t.last_used)}</div></div>
              <Button size="icon" variant="ghost" onClick={() => del.mutate(t.id)} aria-label="Revoke"><Trash2 className="h-4 w-4" /></Button>
            </div>
          ))}
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (name) create.mutate(); }}>
            <input className="input" placeholder="Token name (e.g. Home Assistant)" value={name} onChange={(e) => setName(e.target.value)} />
            <Button type="submit" disabled={!name} loading={create.isPending}>Create token</Button>
          </form>
        </div>
      </Card>
    </>
  );
}
