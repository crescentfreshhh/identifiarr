import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, CircleCheck, CircleX, Fingerprint, Plug, Copy, House, KeyRound, Radar, Save, Send, ShieldAlert, Trash2, UserRound, Webhook } from "lucide-react";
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
  { id: "integrations", label: "Pi-hole & Fingerbank", icon: Fingerprint },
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
          {!data ? null : tab === "scanning" ? <Scanning {...p} /> : tab === "notifications" ? <Notifications {...p} dirty={!!dirty} onSave={() => save.mutateAsync()} /> : tab === "integrations" ? <Integrations {...p} dirty={!!dirty} onSave={() => save.mutateAsync()} /> : tab === "homeassistant" ? <Mqtt {...p} /> : tab === "security" ? <Security {...p} /> : <Account />}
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
          <Row title="Web interface probing" desc="Reads page titles, server headers, login realms, icons and HTTPS certificates: cameras, NAS, printers and routers usually name themselves here."><Switch checked={s["scan.http_probe"]} onChange={(v) => set("scan.http_probe", v)} /></Row>
          <Row title="Vendor discovery protocols" desc="Asks smart devices for their exact model: TP-Link Kasa, Tuya, Xiaomi, LIFX, Yeelight, Ubiquiti, Hikvision, WS-Discovery (ONVIF cameras, printers, Windows), Roku, Chromecast, Shelly, WLED, Hue, Sonos, Samsung TVs."><Switch checked={s["scan.vendor_probes"]} onChange={(v) => set("scan.vendor_probes", v)} /></Row>
          <Row title="Direct mDNS / LLMNR queries" desc="Asks each device for its name and services directly, so it also works across VLANs and routed subnets."><Switch checked={s["scan.unicast_mdns"]} onChange={(v) => set("scan.unicast_mdns", v)} /></Row>
          <Row title="OS hints (TTL & SMB)" desc="Packet TTL and an anonymous SMB handshake reveal Windows versions and computer names."><Switch checked={s["scan.os_hints"]} onChange={(v) => set("scan.os_hints", v)} /></Row>
          <Row title='Try SNMP "public" on every device' desc="Printers, NAS and UPS cards often answer with their exact model (once a day, read-only)."><Switch checked={s["scan.snmp_public"]} onChange={(v) => set("scan.snmp_public", v)} /></Row>
          <Row title="Re-fingerprint interval" desc="How often the probes above are repeated for every device (new devices are probed immediately)."><Minutes value={s["scan.enrich_interval"]} onChange={(v) => set("scan.enrich_interval", v)} min={10} /></Row>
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

type TestResult = { ok: boolean; error?: string; version?: number; clients?: number; queries?: number; sample?: { name?: string } | null };

function ResultLine({ r }: { r: TestResult | undefined }) {
  if (!r) return null;
  return (
    <div className={cn("flex items-start gap-2 rounded-xl p-3 text-sm sm:col-span-2", r.ok ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" : "bg-rose-500/10 text-rose-700 dark:text-rose-300")}>
      {r.ok ? <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" /> : <CircleX className="mt-0.5 h-4 w-4 shrink-0" />}
      <span>
        {r.ok
          ? r.version != null
            ? `Connected to Pi-hole v${r.version}: ${r.queries} queries from ${r.clients} clients in the last hour.`
            : `API key works${r.sample?.name ? ` (sample lookup: ${r.sample.name})` : ""}.`
          : r.error}
      </span>
    </div>
  );
}

function Integrations({ s, set, dirty, onSave }: P & { dirty: boolean; onSave: () => Promise<unknown> }) {
  const status = useQuery({ queryKey: ["status"], queryFn: () => api.get<{ pihole: any; fingerbank: any }>("/api/status"), refetchInterval: 10000 });
  const ph = useMutation({ mutationFn: () => api.post<TestResult>("/api/integrations/pihole/test", { url: s["pihole.url"], password: s["pihole.password"] }) });
  const phPoll = useMutation({
    mutationFn: async () => { if (dirty) await onSave(); return api.post<any>("/api/integrations/pihole/poll"); },
    onSuccess: (r) => r?.error ? toast.error(r.error) : toast.success(`Matched ${r?.matched ?? 0} devices to their DNS lookups`),
  });
  const fb = useMutation({ mutationFn: () => api.post<TestResult>("/api/integrations/fingerbank/test", { api_key: s["fingerbank.api_key"] }) });
  const fbRun = useMutation({
    mutationFn: async () => { if (dirty) await onSave(); return api.post<any>("/api/integrations/fingerbank/run"); },
    onSuccess: (r) => {
      status.refetch();
      if (r?.state === "disabled") toast.error("Turn on the Fingerbank switch first");
      else if (r?.error) toast.error(r.error);
      else toast.success(`Fingerbank: ${r?.lookups ?? 0} looked up, ${r?.matched ?? 0} identified`);
    },
  });
  const pst = status.data?.pihole || {};
  const fst = status.data?.fingerbank || {};
  return (
    <>
      <Card>
        <CardHeader
          title="Pi-hole"
          subtitle="The internet domains each device looks up are a strong fingerprint: a plug talking to tuyaus.com is a Tuya device, one talking to roku.com is a Roku."
          icon={<Fingerprint className="h-4 w-4" />}
          action={<div className="flex items-center gap-3">{s["pihole.enabled"] && (pst.last_ok || pst.error) && <Badge tone={pst.error ? "red" : "green"} dot>{pst.error ? "Error" : `${pst.matched ?? 0} devices matched · ${timeAgo(pst.last_ok)}`}</Badge>}<Switch checked={s["pihole.enabled"]} onChange={(v) => set("pihole.enabled", v)} /></div>}
        />
        <div className="grid gap-4 p-5 sm:grid-cols-2">
          <Field label="Pi-hole address" hint="e.g. http://192.168.1.53 (v6 and v5 both work)"><input className="input mono" value={s["pihole.url"] || ""} onChange={(e) => set("pihole.url", e.target.value)} placeholder="http://pi.hole" /></Field>
          <Field label="Password / app password" hint="v6: web password or an app password (Settings → Web interface / API). v5: the API token."><input className="input mono" type="password" value={s["pihole.password"] || ""} onChange={(e) => set("pihole.password", e.target.value)} /></Field>
          <ResultLine r={ph.data} />
          {pst.error && !ph.data && <ResultLine r={{ ok: false, error: pst.error }} />}
          <div className="flex gap-2 sm:col-span-2">
            <Button size="sm" variant="outline" icon={<Plug className="h-4 w-4" />} disabled={!s["pihole.url"]} loading={ph.isPending} onClick={() => ph.mutate()}>Test connection</Button>
            <Button size="sm" variant="outline" disabled={!s["pihole.enabled"] || !s["pihole.url"]} loading={phPoll.isPending} onClick={() => phPoll.mutate()}>Save & import last 24h now</Button>
          </div>
          <p className="text-xs text-slate-500 sm:col-span-2">
            Tip: devices must use Pi-hole as their DNS server and Pi-hole must see real client IPs (not your router's), so set your router's DHCP to hand out Pi-hole as DNS.
          </p>
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Fingerbank (optional, online)"
          subtitle="A large public database of device fingerprints. Each device is looked up at most once a month, and its answer is weighed together with everything else Identifiarr knows."
          icon={<Fingerprint className="h-4 w-4" />}
          action={<Switch checked={s["fingerbank.enabled"]} onChange={(v) => set("fingerbank.enabled", v)} />}
        />
        <div className="grid gap-4 p-5 sm:grid-cols-2">
          <Field label="API key" hint="Free at fingerbank.org → sign up → API key"><input className="input mono" type="password" value={s["fingerbank.api_key"] || ""} onChange={(e) => { set("fingerbank.api_key", e.target.value); if (e.target.value && !s["fingerbank.api_key"]) set("fingerbank.enabled", true); }} /></Field>
          <div className="rounded-xl bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200">
            <b>What is sent to Fingerbank:</b> the first half of the MAC address (the manufacturer prefix only, the rest is zeroed), the DHCP fingerprint, the DHCP vendor class and the device's hostname. No IP addresses, full MACs or traffic.
          </div>
          <Field label="Look up" hint="Devices you've labelled yourself are never sent." className="sm:col-span-2">
            <Select
              value={s["fingerbank.scope"] || "all"}
              onChange={(v) => set("fingerbank.scope", v)}
              options={[
                { value: "all", label: "All devices (recommended): Fingerbank's opinion is added to every identification" },
                { value: "uncertain", label: "Unknown, generic (\"IoT device\") or less than 75% confident" },
                { value: "unknown", label: "Only unknown devices or less than 50% confident" },
              ]}
            />
          </Field>
          <ResultLine r={fb.data} />
          <FingerbankStatus st={fst} enabled={!!s["fingerbank.enabled"]} hasKey={!!s["fingerbank.api_key"]} dirty={dirty} />
          <div className="flex flex-wrap gap-2 sm:col-span-2">
            <Button size="sm" variant="outline" icon={<Plug className="h-4 w-4" />} disabled={!s["fingerbank.api_key"]} loading={fb.isPending} onClick={() => fb.mutate()}>Test API key</Button>
            <Button size="sm" variant="primary" icon={<Fingerprint className="h-4 w-4" />} disabled={!s["fingerbank.api_key"] || !s["fingerbank.enabled"]} loading={fbRun.isPending} onClick={() => fbRun.mutate()}>
              {dirty ? "Save & look up unknown devices now" : "Look up unknown devices now"}
            </Button>
          </div>
        </div>
      </Card>
    </>
  );
}

function inMinutes(ts?: string | null) {
  if (!ts) return null;
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(ts) ? ts : ts + "Z").getTime() - Date.now();
  if (d <= 60_000) return "any moment";
  return `in ${Math.round(d / 60_000)} min`;
}

function FingerbankStatus({ st, enabled, hasKey, dirty }: { st: any; enabled: boolean; hasKey: boolean; dirty: boolean }) {
  let text: React.ReactNode;
  let tone = "bg-slate-500/10 text-slate-600 dark:text-slate-300";
  if (!hasKey) text = "Add your API key to start.";
  else if (!enabled) text = "Turn on the switch (top right) and save to start lookups.";
  else if (dirty) text = "Save changes to start lookups: a first pass runs immediately.";
  else if (!st?.state || st.state === "disabled" || st.state === "no_key") text = "Starting: the first lookups run within a minute of saving.";
  else if (st.state === "running") text = `Looking up ${st.queued} devices…`;
  else {
    tone = st.error ? "bg-rose-500/10 text-rose-700 dark:text-rose-300" : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    text = (
      <>
        Last run {timeAgo(st.last_run)}: {st.eligible} devices in scope · {st.lookups} looked up · {st.matched} identified
        {st.no_match ? ` · ${st.no_match} not in Fingerbank` : ""}
        {st.cached ? ` · ${st.cached} already checked this month` : ""}
        {st.skipped_no_mac ? ` · ${st.skipped_no_mac} skipped (no MAC address: devices on routed VLANs)` : ""}
        {st.skipped_private ? ` · ${st.skipped_private} skipped (private/randomized MAC with no hostname or DHCP fingerprint yet)` : ""}
        {st.remaining ? ` · ${st.remaining} more next run` : ""}
        {st.next_run ? `. Next run ${inMinutes(st.next_run)}.` : "."}
        <div className="mt-1.5 flex flex-wrap gap-3">
          <a className="font-medium underline" href="/devices?source=fingerbank">View devices Fingerbank helped identify</a>
          {st.no_match ? <a className="font-medium underline" href="/devices?fingerbank=no_match">View devices not in Fingerbank</a> : null}
        </div>
        {st.error && <div className="mt-1 font-medium">Error: {st.error}</div>}
      </>
    );
  }
  return <div className={cn("rounded-xl p-3 text-xs sm:col-span-2", tone)}>{text}</div>;
}
