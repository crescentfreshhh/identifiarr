import { useMutation } from "@tanstack/react-query";
import { CircleCheck, CircleX, Plug, Plus, Save } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "../lib/api";
import type { SnmpTarget } from "../lib/types";
import { Button, Field, Segmented, Select } from "./ui";

export function SnmpForm({ initial, onSaved, compact }: { initial?: SnmpTarget; onSaved: () => void; compact?: boolean }) {
  const [f, setF] = useState({
    name: initial?.name ?? "",
    host: initial?.host ?? "",
    port: initial?.port ?? 161,
    version: initial?.version ?? "2c",
    community: "",
    v3_user: initial?.v3_user ?? "",
    v3_auth_proto: initial?.v3_auth_proto ?? "sha",
    v3_auth_key: "",
    v3_priv_proto: initial?.v3_priv_proto ?? "aes",
    v3_priv_key: "",
    role: initial?.role ?? "switch",
    enabled: initial?.enabled ?? true,
  });
  const set = (k: string, v: unknown) => setF((p) => ({ ...p, [k]: v }));
  const [result, setResult] = useState<{ ok: boolean; sys_descr?: string; sys_name?: string; error?: string } | null>(null);
  const body = { ...f, name: f.name || f.host, community: f.community || undefined };
  const test = useMutation({
    mutationFn: () =>
      initial && !f.community && !f.v3_auth_key
        ? api.post<typeof result>(`/api/snmp/${initial.id}/test`)
        : api.post<typeof result>("/api/snmp/test", body),
    onSuccess: (r) => setResult(r),
  });
  const save = useMutation({
    mutationFn: () => (initial ? api.put(`/api/snmp/${initial.id}`, body) : api.post("/api/snmp", body)),
    onSuccess: () => {
      toast.success(initial ? "Saved" : "Switch added. Polling now.");
      if (!initial) setF((p) => ({ ...p, name: "", host: "", community: "" }));
      setResult(null);
      onSaved();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <div className="space-y-4 rounded-2xl border border-dashed border-slate-300 p-4 dark:border-white/10">
      <div className="grid gap-3 sm:grid-cols-4">
        <Field label="Name" className="sm:col-span-1">
          <input className="input" placeholder="Core switch" value={f.name} onChange={(e) => set("name", e.target.value)} />
        </Field>
        <Field label="IP / hostname" className="sm:col-span-2">
          <input className="input mono" placeholder="192.168.1.2" value={f.host} onChange={(e) => set("host", e.target.value)} />
        </Field>
        <Field label="Role">
          <Select value={f.role} onChange={(v) => set("role", v)} options={[
            { value: "switch", label: "Switch" }, { value: "router", label: "Router" },
            { value: "access_point", label: "Access point" }, { value: "firewall", label: "Firewall" },
          ]} />
        </Field>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <div className="mb-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">SNMP version</div>
          <Segmented value={f.version} onChange={(v) => set("version", v)} options={[{ value: "1", label: "v1" }, { value: "2c", label: "v2c" }, { value: "3", label: "v3" }]} />
        </div>
        {f.version !== "3" ? (
          <Field label="Community" className="min-w-48 flex-1" hint={initial?.has_community ? "Leave blank to keep the saved community" : "Usually 'public' for read-only"}>
            <input className="input mono" type="password" placeholder={initial?.has_community ? "••••••" : "public"} value={f.community} onChange={(e) => set("community", e.target.value)} />
          </Field>
        ) : (
          <>
            <Field label="Username"><input className="input" value={f.v3_user} onChange={(e) => set("v3_user", e.target.value)} /></Field>
            <Field label="Auth">
              <div className="flex gap-2">
                <Select className="w-24" value={f.v3_auth_proto} onChange={(v) => set("v3_auth_proto", v)} options={["md5", "sha", "sha256", "sha512"].map((x) => ({ value: x, label: x.toUpperCase() }))} />
                <input className="input" type="password" placeholder="auth key" value={f.v3_auth_key} onChange={(e) => set("v3_auth_key", e.target.value)} />
              </div>
            </Field>
            <Field label="Privacy">
              <div className="flex gap-2">
                <Select className="w-24" value={f.v3_priv_proto} onChange={(v) => set("v3_priv_proto", v)} options={["des", "aes", "aes256"].map((x) => ({ value: x, label: x.toUpperCase() }))} />
                <input className="input" type="password" placeholder="priv key" value={f.v3_priv_key} onChange={(e) => set("v3_priv_key", e.target.value)} />
              </div>
            </Field>
          </>
        )}
        {!compact && (
          <Field label="Port" className="w-24"><input className="input" type="number" value={f.port} onChange={(e) => set("port", Number(e.target.value))} /></Field>
        )}
      </div>
      {result && (
        <div className={`flex items-start gap-2 rounded-xl p-3 text-sm ${result.ok ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" : "bg-rose-500/10 text-rose-700 dark:text-rose-300"}`}>
          {result.ok ? <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" /> : <CircleX className="mt-0.5 h-4 w-4 shrink-0" />}
          <div className="min-w-0">
            {result.ok ? <><b>{result.sys_name || "Connected"}</b><div className="truncate text-xs opacity-80">{result.sys_descr}</div></> : <>Could not reach it: {result.error || "timeout"}. Check the IP, community, and that SNMP is enabled on the switch.</>}
          </div>
        </div>
      )}
      <div className="flex gap-2">
        <Button size="sm" variant="outline" disabled={!f.host} loading={test.isPending} onClick={() => test.mutate()} icon={<Plug className="h-4 w-4" />}>Test connection</Button>
        <Button size="sm" variant="primary" disabled={!f.host} loading={save.isPending} onClick={() => save.mutate()} icon={initial ? <Save className="h-4 w-4" /> : <Plus className="h-4 w-4" />}>
          {initial ? "Save" : "Add device"}
        </Button>
      </div>
    </div>
  );
}
