import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import type { AlertRule, Dashboard, Device, DeviceDetail, EventItem, Network, Settings, SnmpTarget, Topology } from "../lib/types";

export const useDevices = () => useQuery({ queryKey: ["devices"], queryFn: () => api.get<Device[]>("/api/devices") });
export const useDevice = (id: number | null) =>
  useQuery({ queryKey: ["device", id], queryFn: () => api.get<DeviceDetail>(`/api/devices/${id}`), enabled: id != null });
export const useDashboard = () =>
  useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<Dashboard>("/api/dashboard"), refetchInterval: 60_000 });
export const useNetworks = () => useQuery({ queryKey: ["networks"], queryFn: () => api.get<Network[]>("/api/networks") });
export const useSnmp = () => useQuery({ queryKey: ["snmp"], queryFn: () => api.get<SnmpTarget[]>("/api/snmp") });
export const useTopology = (view: string) =>
  useQuery({ queryKey: ["topology", view], queryFn: () => api.get<Topology>(`/api/topology?view=${view}`) });
export const useEvents = (kind?: string) =>
  useQuery({
    queryKey: kind ? ["events", kind] : ["events", "recent"],
    queryFn: () => api.get<EventItem[]>(`/api/events?limit=200${kind ? `&kind=${kind}` : ""}`),
  });
export const useSettings = () => useQuery({ queryKey: ["settings"], queryFn: () => api.get<Settings>("/api/settings") });
export const useRules = () => useQuery({ queryKey: ["rules"], queryFn: () => api.get<AlertRule[]>("/api/alerts/rules") });
