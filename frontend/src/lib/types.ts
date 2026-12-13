export interface FingerbankState {
  state: "matched" | "no_match";
  name?: string;
  score?: number | null;
  path?: string[];
  checked_at?: string | null;
}

export interface Device {
  id: number;
  mac: string | null;
  ip: string | null;
  hostname: string | null;
  name: string | null;
  display_name: string;
  vendor: string | null;
  os: string | null;
  device_type: string;
  model: string | null;
  auto: { vendor: string | null; device_type: string | null; model: string | null };
  confidence: number;
  network_id: number | null;
  online: boolean;
  trusted: boolean;
  tags: string[];
  notes: string | null;
  random_mac: boolean;
  is_infrastructure: boolean;
  ha_tracking: boolean;
  notify: boolean;
  sources: string[];
  fingerbank?: FingerbankState | null;
  first_seen: string;
  last_seen: string;
  risk_score: number;
  open_ports?: number;
}

export interface Evidence {
  field: string;
  value: string;
  weight: number;
  source: string;
  reason: string;
}

export interface Guide {
  summary: string;
  steps: string[];
  commands: string[];
  verify: string | null;
  link: string | null;
}

export interface Remediation {
  kind: "risk" | "update";
  platform: string;
  detected_platform: string;
  platform_label: string;
  guide: Guide;
  alternatives: { platform: string; label: string; guide: Guide }[];
  update?: Guide;
}

export interface Service {
  port: number;
  protocol: string;
  name: string | null;
  product: string | null;
  version: string | null;
  risk: string | null;
  risk_reason: string | null;
  cves: { id: string; cvss: number | null; severity: string | null; summary: string; kev?: boolean }[];
  first_seen: string;
  last_seen: string;
  remediation?: Remediation | null;
}

export interface DeviceDetail extends Device {
  evidence: Evidence[];
  services: Service[];
  addresses: { kind: string; value: string; first_seen: string; last_seen: string }[];
  observations: Record<string, Record<string, unknown>>;
  events: EventItem[];
  last_port_scan: string | null;
  last_deep_scan: string | null;
  uptime: { days: number; percent: number; segments: { from: string; to: string; online: boolean }[] };
}

export interface EventItem {
  id: number;
  ts: string;
  kind: string;
  severity: string;
  message: string;
  device_id: number | null;
  device?: { name: string; type: string } | null;
  data?: Record<string, unknown> | null;
}

export interface Network {
  id: number;
  name: string;
  cidr: string;
  vlan_id: number | null;
  interface: string | null;
  gateway: string | null;
  color: string;
  enabled: boolean;
  auto_detected: boolean;
  deep_scan: boolean;
  last_sweep: string | null;
  devices: number;
  online: number;
  mode: "layer2" | "routed";
}

export interface SnmpTarget {
  id: number;
  name: string;
  host: string;
  port: number;
  version: string;
  role: string;
  enabled: boolean;
  v3_user: string | null;
  v3_auth_proto: string | null;
  v3_priv_proto: string | null;
  has_community: boolean;
  last_poll: string | null;
  last_status: string | null;
  sys_descr: string | null;
  sys_name: string | null;
  device_id: number | null;
  stats: { macs: number; arp: number; neighbors: number; ports: number };
}

export interface Job {
  name: string;
  status: "running" | "done" | "error";
  progress: number | null;
  message: string;
  started?: string;
  updated?: string;
}

export interface ScannerStatus {
  jobs: Job[];
  port_queue: number;
  passive: { running: boolean; packets: number; interfaces: string[] };
  mdns: { running: boolean; service_types: number };
  mqtt: { connected: boolean; error: string | null };
  nmap: boolean;
  oui: { prefixes: number; source: string };
  pihole: { last_ok?: string; error?: string | null; version?: number; clients?: number; matched?: number; queries?: number };
  fingerbank: { last_ok?: string; error?: string | null; lookups?: number };
}

export interface Dashboard {
  totals: {
    devices: number;
    online: number;
    new_24h: number;
    at_risk: number;
    untrusted_online: number;
    identified_pct: number;
    unknown: number;
    cves: number;
  };
  types: { type: string; count: number }[];
  vendors: { vendor: string; count: number }[];
  networks: {
    id: number; name: string; cidr: string; vlan_id: number | null; color: string;
    total: number; online: number; last_sweep: string | null; at_risk: number; enabled: boolean;
  }[];
  recent: Device[];
  risky: Device[];
  history: { ts: string; online: number; total: number }[];
  scanner: ScannerStatus;
}

export interface TopoNode {
  id: string;
  kind: "device" | "internet" | "vlan" | "inferred";
  label: string;
  device_type: string;
  device_id?: number;
  ip?: string | null;
  mac?: string | null;
  vendor?: string | null;
  online?: boolean;
  network_id?: number | null;
  confidence?: number;
  infra?: boolean;
  gateway?: boolean;
  managed?: boolean;
  risk_score?: number;
  cidr?: string | null;
  vlan_id?: number | null;
  color?: string;
  description?: string;
}

export interface TopoEdge {
  id: string;
  source: string;
  target: string;
  source_port?: string | null;
  target_port?: string | null;
  kind: string;
  speed?: number | null;
  vlan?: number | null;
  redundant?: boolean;
}

export interface Topology {
  nodes: TopoNode[];
  edges: TopoEdge[];
  layout: Record<string, { x: number; y: number }>;
  networks: { id: number; name: string; cidr: string; vlan_id: number | null; color: string }[];
  managed_switches: number;
}

export type Settings = Record<string, any>;

export interface AlertRule {
  id: number;
  name: string;
  event_kinds: string[];
  min_severity: string;
  only_trusted: boolean;
  only_untrusted: boolean;
  only_watched: boolean;
  network_ids: number[];
  channels: string[];
  enabled: boolean;
  cooldown_s: number;
}
