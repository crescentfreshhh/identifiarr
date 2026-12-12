import {
  AppWindow, Bell, Boxes, Camera, Car, Cctv, Cloud, Cpu, Disc3, DoorOpen, Gamepad2, Globe, HardDrive, Laptop,
  Lightbulb, Lock, type LucideIcon, Monitor, Network, Phone, Plug, Printer, Radio, Router, ScanLine, Server,
  ServerCog, Shield, Smartphone, Speaker, Sun, Tablet, Thermometer, Tv, Watch, Wifi, BookOpen, BatteryCharging,
  Bot, Waves, Microchip, CircleHelp, Cast, Container, Rss, House,
} from "lucide-react";

export interface TypeMeta {
  label: string;
  icon: LucideIcon;
  color: string; // tailwind-compatible hex for charts/nodes
  group: string;
}

export const TYPES: Record<string, TypeMeta> = {
  internet: { label: "Internet", icon: Globe, color: "#38bdf8", group: "Infrastructure" },
  router: { label: "Router", icon: Router, color: "#818cf8", group: "Infrastructure" },
  firewall: { label: "Firewall", icon: Shield, color: "#f87171", group: "Infrastructure" },
  switch: { label: "Switch", icon: Network, color: "#a78bfa", group: "Infrastructure" },
  access_point: { label: "Access Point", icon: Wifi, color: "#22d3ee", group: "Infrastructure" },
  modem: { label: "Modem", icon: Rss, color: "#60a5fa", group: "Infrastructure" },
  server: { label: "Server", icon: Server, color: "#34d399", group: "Servers" },
  nas: { label: "NAS", icon: HardDrive, color: "#10b981", group: "Servers" },
  hypervisor: { label: "Hypervisor", icon: ServerCog, color: "#14b8a6", group: "Servers" },
  vm: { label: "Virtual Machine", icon: Boxes, color: "#2dd4bf", group: "Servers" },
  container: { label: "Container", icon: Container, color: "#5eead4", group: "Servers" },
  media_server: { label: "Media Server", icon: Disc3, color: "#4ade80", group: "Servers" },
  sbc: { label: "Single-Board Computer", icon: Microchip, color: "#84cc16", group: "Servers" },
  desktop: { label: "Desktop", icon: Monitor, color: "#60a5fa", group: "Computers" },
  laptop: { label: "Laptop", icon: Laptop, color: "#3b82f6", group: "Computers" },
  phone: { label: "Phone", icon: Smartphone, color: "#f472b6", group: "Mobile" },
  tablet: { label: "Tablet", icon: Tablet, color: "#ec4899", group: "Mobile" },
  watch: { label: "Watch", icon: Watch, color: "#db2777", group: "Mobile" },
  ereader: { label: "E-Reader", icon: BookOpen, color: "#be185d", group: "Mobile" },
  tv: { label: "TV", icon: Tv, color: "#fb923c", group: "Entertainment" },
  streaming: { label: "Streaming Device", icon: Cast, color: "#f97316", group: "Entertainment" },
  game_console: { label: "Game Console", icon: Gamepad2, color: "#fb7185", group: "Entertainment" },
  speaker: { label: "Speaker", icon: Speaker, color: "#fdba74", group: "Entertainment" },
  smart_speaker: { label: "Smart Speaker", icon: Radio, color: "#fbbf24", group: "Smart Home" },
  camera: { label: "Camera", icon: Cctv, color: "#ef4444", group: "Security" },
  nvr: { label: "NVR", icon: Camera, color: "#dc2626", group: "Security" },
  doorbell: { label: "Doorbell", icon: Bell, color: "#f43f5e", group: "Security" },
  lock: { label: "Smart Lock", icon: Lock, color: "#e11d48", group: "Security" },
  printer: { label: "Printer", icon: Printer, color: "#94a3b8", group: "Peripherals" },
  scanner: { label: "Scanner", icon: ScanLine, color: "#64748b", group: "Peripherals" },
  voip: { label: "VoIP Phone", icon: Phone, color: "#a3a3a3", group: "Peripherals" },
  ups: { label: "UPS", icon: BatteryCharging, color: "#facc15", group: "Peripherals" },
  iot: { label: "IoT Device", icon: Cpu, color: "#eab308", group: "Smart Home" },
  plug: { label: "Smart Plug", icon: Plug, color: "#f59e0b", group: "Smart Home" },
  light: { label: "Smart Light", icon: Lightbulb, color: "#fde047", group: "Smart Home" },
  thermostat: { label: "Thermostat", icon: Thermometer, color: "#fb923c", group: "Smart Home" },
  hub: { label: "Smart Home Hub", icon: House, color: "#facc15", group: "Smart Home" },
  sensor: { label: "Sensor", icon: Waves, color: "#a3e635", group: "Smart Home" },
  vacuum: { label: "Robot Vacuum", icon: Bot, color: "#bef264", group: "Smart Home" },
  appliance: { label: "Appliance", icon: DoorOpen, color: "#d9f99d", group: "Smart Home" },
  energy: { label: "Energy / Solar", icon: Sun, color: "#fcd34d", group: "Smart Home" },
  car: { label: "Vehicle", icon: Car, color: "#c084fc", group: "Other" },
  vlan: { label: "Network", icon: Cloud, color: "#64748b", group: "Infrastructure" },
  app: { label: "App", icon: AppWindow, color: "#64748b", group: "Other" },
  unknown: { label: "Unknown", icon: CircleHelp, color: "#64748b", group: "Other" },
};

export function typeMeta(t: string | null | undefined): TypeMeta {
  return TYPES[t || "unknown"] || TYPES.unknown;
}

export function TypeIcon({ type, className, style }: { type: string | null | undefined; className?: string; style?: React.CSSProperties }) {
  const Icon = typeMeta(type).icon;
  return <Icon className={className} style={style} />;
}

export const SELECTABLE_TYPES = Object.entries(TYPES)
  .filter(([k]) => !["internet", "vlan", "app"].includes(k))
  .map(([id, m]) => ({ id, ...m }));
