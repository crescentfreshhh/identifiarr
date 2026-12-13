import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, BellRing, Check, Network as NetIcon, Plus, Radar, ShieldCheck, Sparkles, Trash2, UserRound } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useState } from "react";
import { toast } from "sonner";
import { AuthShell } from "../components/AuthShell";
import { SnmpForm } from "../components/SnmpForm";
import { Badge, Button, Field, Switch } from "../components/ui";
import { api } from "../lib/api";
import type { Network, SnmpTarget } from "../lib/types";
import { cn } from "../lib/utils";

const STEPS = [
  { id: "account", label: "Account", icon: UserRound },
  { id: "networks", label: "Networks", icon: NetIcon },
  { id: "switches", label: "Switches", icon: ShieldCheck },
  { id: "alerts", label: "Alerts", icon: BellRing },
  { id: "scan", label: "Scan", icon: Radar },
];

export default function Setup({ accountExists, onAccountCreated, onDone }: { accountExists: boolean; onAccountCreated: () => void; onDone: () => void }) {
  const [step, setStep] = useState(accountExists ? 1 : 0);
  return (
    <AuthShell wide>
      <div className="mb-6 flex items-center justify-center gap-1 sm:gap-2">
        {STEPS.map((s, i) => (
          <div key={s.id} className="flex items-center gap-1 sm:gap-2">
            <div
              className={cn(
                "flex items-center gap-2 rounded-full px-2.5 py-1.5 text-xs font-medium transition sm:px-3",
                i === step ? "bg-brand-500 text-white shadow-lg shadow-brand-500/30" : i < step ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "bg-slate-900/5 text-slate-500 dark:bg-white/5",
              )}
            >
              {i < step ? <Check className="h-3.5 w-3.5" /> : <s.icon className="h-3.5 w-3.5" />}
              <span className="hidden sm:inline">{s.label}</span>
            </div>
            {i < STEPS.length - 1 && <div className={cn("h-px w-4 sm:w-8", i < step ? "bg-emerald-500/50" : "bg-slate-300 dark:bg-white/10")} />}
          </div>
        ))}
      </div>
      <div className="card overflow-hidden">
        <AnimatePresence mode="wait">
          <motion.div key={step} initial={{ opacity: 0, x: 20 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -20 }} transition={{ duration: 0.2 }}>
            {step === 0 && <AccountStep onNext={() => { onAccountCreated(); setStep(1); }} />}
            {step === 1 && <NetworksStep onNext={() => setStep(2)} />}
            {step === 2 && <SwitchesStep onBack={() => setStep(1)} onNext={() => setStep(3)} />}
            {step === 3 && <AlertsStep onBack={() => setStep(2)} onNext={() => setStep(4)} />}
            {step === 4 && <ScanStep onDone={onDone} />}
          </motion.div>
        </AnimatePresence>
      </div>
    </AuthShell>
  );
}

function StepHeader({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border-b border-slate-100 px-6 py-5 dark:border-white/5">
      <h2 className="text-lg font-semibold">{title}</h2>
      <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{children}</p>
    </div>
  );
}

function Footer({ onBack, onNext, nextLabel = "Continue", loading, disabled }: { onBack?: () => void; onNext: () => void; nextLabel?: string; loading?: boolean; disabled?: boolean }) {
  return (
    <div className="flex items-center justify-between border-t border-slate-100 px-6 py-4 dark:border-white/5">
      {onBack ? <Button variant="ghost" icon={<ArrowLeft className="h-4 w-4" />} onClick={onBack}>Back</Button> : <span />}
      <Button variant="primary" onClick={onNext} loading={loading} disabled={disabled}>
        {nextLabel} <ArrowRight className="h-4 w-4" />
      </Button>
    </div>
  );
}

function AccountStep({ onNext }: { onNext: () => void }) {
  const [u, setU] = useState("admin");
  const [p, setP] = useState("");
  const [p2, setP2] = useState("");
  const create = useMutation({ mutationFn: () => api.post("/api/auth/setup", { username: u, password: p }), onSuccess: onNext, onError: (e: Error) => toast.error(e.message) });
  const ok = u.length >= 3 && p.length >= 8 && p === p2;
  return (
    <form onSubmit={(e) => { e.preventDefault(); if (ok) create.mutate(); }}>
      <StepHeader title="Create your admin account">Identifiarr always requires a login: it knows a lot about your network.</StepHeader>
      <div className="grid gap-4 px-6 py-5 sm:grid-cols-3">
        <Field label="Username"><input className="input" value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" /></Field>
        <Field label="Password" hint="At least 8 characters"><input className="input" type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete="new-password" autoFocus /></Field>
        <Field label="Confirm password" hint={p2 && p !== p2 ? <span className="text-rose-500">Passwords don't match</span> : undefined}>
          <input className="input" type="password" value={p2} onChange={(e) => setP2(e.target.value)} autoComplete="new-password" />
        </Field>
      </div>
      <div className="flex justify-end border-t border-slate-100 px-6 py-4 dark:border-white/5">
        <Button variant="primary" type="submit" disabled={!ok} loading={create.isPending}>Create account <ArrowRight className="h-4 w-4" /></Button>
      </div>
    </form>
  );
}

function NetworksStep({ onNext }: { onNext: () => void }) {
  const qc = useQueryClient();
  const { data: nets = [], isLoading } = useQuery({ queryKey: ["networks"], queryFn: () => api.get<Network[]>("/api/networks") });
  const [cidr, setCidr] = useState("");
  const [name, setName] = useState("");
  const add = useMutation({
    mutationFn: () => api.post("/api/networks", { name: name || `Subnet ${cidr}`, cidr }),
    onSuccess: () => { setCidr(""); setName(""); qc.invalidateQueries({ queryKey: ["networks"] }); },
    onError: (e: Error) => toast.error(e.message),
  });
  const toggle = useMutation({
    mutationFn: (n: Network) => api.put(`/api/networks/${n.id}`, { ...n, enabled: !n.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["networks"] }),
  });
  const remove = useMutation({ mutationFn: (id: number) => api.del(`/api/networks/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ["networks"] }) });
  return (
    <>
      <StepHeader title="Which networks should we watch?">
        We found these from the server's interfaces. Add other VLANs/subnets that are reachable through your router; they're scanned with routed probes, and your switches fill in MAC addresses.
      </StepHeader>
      <div className="space-y-2 px-6 py-5">
        {isLoading && <p className="text-sm text-slate-500">Detecting interfaces…</p>}
        {nets.map((n) => (
          <div key={n.id} className="flex items-center gap-3 rounded-xl border border-slate-200 px-4 py-3 dark:border-white/[0.07]">
            <span className="h-3 w-3 rounded-full" style={{ background: n.color }} />
            <div className="min-w-0 flex-1">
              <div className="text-sm font-medium">{n.name}</div>
              <div className="mono text-slate-500">{n.cidr}{n.interface ? ` · ${n.interface}` : ""}</div>
            </div>
            <Badge tone={n.mode === "layer2" ? "green" : "cyan"}>{n.mode === "layer2" ? "Direct (L2)" : "Routed"}</Badge>
            {n.vlan_id != null && <Badge tone="brand">VLAN {n.vlan_id}</Badge>}
            <Switch checked={n.enabled} onChange={() => toggle.mutate(n)} />
            {!n.auto_detected && (
              <Button variant="ghost" size="icon" onClick={() => remove.mutate(n.id)} aria-label="Remove"><Trash2 className="h-4 w-4" /></Button>
            )}
          </div>
        ))}
        <form className="flex flex-col gap-2 pt-2 sm:flex-row" onSubmit={(e) => { e.preventDefault(); if (cidr) add.mutate(); }}>
          <input className="input sm:w-44" placeholder="Name (e.g. IoT VLAN)" value={name} onChange={(e) => setName(e.target.value)} />
          <input className="input mono flex-1" placeholder="10.0.20.0/24" value={cidr} onChange={(e) => setCidr(e.target.value)} />
          <Button type="submit" icon={<Plus className="h-4 w-4" />} loading={add.isPending}>Add subnet</Button>
        </form>
      </div>
      <Footer onNext={onNext} disabled={!nets.length} />
    </>
  );
}

function SwitchesStep({ onBack, onNext }: { onBack: () => void; onNext: () => void }) {
  const qc = useQueryClient();
  const { data: targets = [] } = useQuery({ queryKey: ["snmp"], queryFn: () => api.get<SnmpTarget[]>("/api/snmp") });
  return (
    <>
      <StepHeader title="Add your managed switches (recommended)">
        With SNMP read access, Identifiarr learns exactly which switch port every device is plugged into and how switches connect (LLDP/CDP). Optional, but it makes the map accurate.
      </StepHeader>
      <div className="space-y-3 px-6 py-5">
        {targets.map((t) => (
          <div key={t.id} className="flex items-center gap-3 rounded-xl border border-slate-200 px-4 py-3 dark:border-white/[0.07]">
            <NetIcon className="h-4 w-4 text-brand-500" />
            <div className="flex-1 text-sm"><span className="font-medium">{t.name}</span> <span className="mono text-slate-500">{t.host}</span></div>
            <Badge tone="green">Added</Badge>
          </div>
        ))}
        <SnmpForm compact onSaved={() => qc.invalidateQueries({ queryKey: ["snmp"] })} />
      </div>
      <Footer onBack={onBack} onNext={onNext} nextLabel={targets.length ? "Continue" : "Skip for now"} />
    </>
  );
}

function AlertsStep({ onBack, onNext }: { onBack: () => void; onNext: () => void }) {
  const [token, setToken] = useState("");
  const save = useMutation({
    mutationFn: () => api.put("/api/settings", { "pushbullet.token": token, "pushbullet.enabled": true }),
  });
  const test = useMutation({
    mutationFn: async () => { await save.mutateAsync(); return api.post("/api/notifications/test", { channel: "pushbullet" }); },
    onSuccess: () => toast.success("Test push sent! Check your phone."),
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <>
      <StepHeader title="Get notified on your phone">
        By default Pushbullet alerts you when a new device joins your network. You can turn on online/offline alerts for individual devices later with their "Notify me" button. Find your access token at pushbullet.com → Settings → Account.
      </StepHeader>
      <div className="space-y-3 px-6 py-5">
        <Field label="Pushbullet access token">
          <input className="input mono" placeholder="o.xxxxxxxxxxxxxxxxxxxxxxxx" value={token} onChange={(e) => setToken(e.target.value)} />
        </Field>
        <Button variant="outline" size="sm" disabled={!token} loading={test.isPending} onClick={() => test.mutate()} icon={<BellRing className="h-4 w-4" />}>
          Send test notification
        </Button>
      </div>
      <Footer onBack={onBack} onNext={async () => { if (token) await save.mutateAsync(); onNext(); }} nextLabel={token ? "Save & continue" : "Skip for now"} loading={save.isPending} />
    </>
  );
}

function ScanStep({ onDone }: { onDone: () => void }) {
  const qc = useQueryClient();
  const start = useMutation({
    mutationFn: async () => {
      await api.put("/api/settings", { "ui.setup_complete": true });
      await api.post("/api/scan");
    },
    onSuccess: () => {
      qc.invalidateQueries();
      onDone();
    },
  });
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      <div className="relative mb-6 grid h-28 w-28 place-items-center">
        <div className="absolute inset-0 rounded-full bg-brand-500/10" />
        <div className="absolute inset-3 rounded-full border border-brand-500/30" />
        <div className="absolute inset-0 animate-scan rounded-full" style={{ background: "conic-gradient(from 0deg, transparent, rgb(99 102 241 / 0.5) 50deg, transparent 80deg)" }} />
        <Sparkles className="relative h-9 w-9 text-brand-500" />
      </div>
      <h2 className="text-xl font-semibold">You're all set</h2>
      <p className="mt-2 max-w-md text-sm text-slate-500 dark:text-slate-400">
        The first sweep finds devices in seconds. Identification keeps improving as Identifiarr hears DHCP, mDNS and UPnP traffic and runs port scans in the background.
      </p>
      <Button variant="primary" size="lg" className="mt-8" loading={start.isPending} onClick={() => start.mutate()} icon={<Radar className="h-5 w-5" />}>
        Start discovering
      </Button>
    </div>
  );
}
