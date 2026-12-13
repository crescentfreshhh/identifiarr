import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import type { Device, EventItem, Job } from "../lib/types";

export interface LiveState {
  connected: boolean;
  jobs: Record<string, Job>;
}

/** One WebSocket for the whole app: patches the React Query cache and raises toasts. */
export function useLive(enabled: boolean): LiveState {
  const qc = useQueryClient();
  const [connected, setConnected] = useState(false);
  const [jobs, setJobs] = useState<Record<string, Job>>({});
  const retry = useRef(1000);
  const invalidateTimer = useRef<number | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let ws: WebSocket | null = null;
    let closed = false;
    let timer: number | undefined;

    const scheduleInvalidate = (keys: string[][]) => {
      if (invalidateTimer.current) window.clearTimeout(invalidateTimer.current);
      invalidateTimer.current = window.setTimeout(() => {
        keys.forEach((k) => qc.invalidateQueries({ queryKey: k }));
      }, 800);
    };

    const connect = () => {
      const proto = location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${location.host}/api/ws`);
      ws.onopen = () => {
        setConnected(true);
        retry.current = 1000;
      };
      ws.onclose = () => {
        setConnected(false);
        if (!closed) timer = window.setTimeout(connect, (retry.current = Math.min(retry.current * 2, 15000)));
      };
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data) as { type: string; data: any };
        switch (msg.type) {
          case "device_new":
          case "device_update": {
            const d = msg.data as Device;
            qc.setQueryData<Device[]>(["devices"], (old) => {
              if (!old) return old;
              const i = old.findIndex((x) => x.id === d.id);
              if (i === -1) return [...old, { ...d, open_ports: 0 }];
              const copy = old.slice();
              copy[i] = { ...copy[i], ...d };
              return copy;
            });
            qc.invalidateQueries({ queryKey: ["device", d.id] });
            scheduleInvalidate([["dashboard"], ["topology"], ["networks"]]);
            break;
          }
          case "devices_changed":
            qc.invalidateQueries({ queryKey: ["devices"] });
            scheduleInvalidate([["dashboard"], ["topology"]]);
            break;
          case "event": {
            const e = msg.data as EventItem;
            qc.setQueryData<EventItem[]>(["events", "recent"], (old) => (old ? [e, ...old].slice(0, 100) : old));
            scheduleInvalidate([["events"]]);
            if (e.kind === "new_device") toast(e.message, { description: "A new device joined your network" });
            else if (e.kind === "new_cve") toast.warning(e.message);
            else if (e.kind === "new_port" && e.severity !== "info") toast.warning(e.message);
            else if (e.kind === "offline" && e.severity === "warning") toast(e.message);
            break;
          }
          case "job": {
            const j = msg.data as Job;
            setJobs((prev) => ({ ...prev, [j.name]: j }));
            if (j.status === "done" && (j.name === "sweep" || j.name === "snmp")) {
              scheduleInvalidate([["devices"], ["dashboard"], ["topology"], ["networks"], ["snmp"]]);
            }
            if (j.name.startsWith("portscan:") && j.status === "done") {
              qc.invalidateQueries({ queryKey: ["device", Number(j.name.split(":")[1])] });
            }
            break;
          }
          case "topology":
            scheduleInvalidate([["topology"], ["snmp"]]);
            break;
          case "fingerbank":
            qc.invalidateQueries({ queryKey: ["status"] });
            break;
          case "stats":
            scheduleInvalidate([["dashboard"]]);
            break;
        }
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(timer);
      ws?.close();
    };
  }, [enabled, qc]);

  return { connected, jobs };
}
