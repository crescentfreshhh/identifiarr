import { useMutation } from "@tanstack/react-query";
import {
  Activity as ActivityIcon, LayoutDashboard, LogOut, Menu, Moon, Network as NetIcon, Radar, Search, Settings,
  SunMedium, Workflow, X, MonitorSmartphone,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useDevices } from "../hooks/queries";
import { useLive, type LiveState } from "../hooks/useLive";
import { api } from "../lib/api";
import { TypeIcon } from "../lib/deviceTypes";
import { cn } from "../lib/utils";
import logo from "../logo.svg";
import { DeviceSheet } from "./DeviceSheet";
import { Button, StatusDot, Tip } from "./ui";

const LiveCtx = createContext<LiveState>({ connected: false, jobs: {} });
export const useLiveState = () => useContext(LiveCtx);

export function useOpenDevice() {
  const [params, setParams] = useSearchParams();
  return (id: number | null) => {
    const p = new URLSearchParams(params);
    if (id == null) p.delete("device");
    else p.set("device", String(id));
    setParams(p, { replace: id == null });
  };
}

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/topology", label: "Topology", icon: Workflow },
  { to: "/devices", label: "Devices", icon: MonitorSmartphone },
  { to: "/networks", label: "Networks", icon: NetIcon },
  { to: "/activity", label: "Activity & Alerts", icon: ActivityIcon },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Layout({ children, user, theme }: { children: ReactNode; user: string; theme: { dark: boolean; toggle: () => void } }) {
  const live = useLive(true);
  const [params] = useSearchParams();
  const openDevice = useOpenDevice();
  const deviceId = params.get("device") ? Number(params.get("device")) : null;
  const [mobileNav, setMobileNav] = useState(false);
  const location = useLocation();
  useEffect(() => setMobileNav(false), [location.pathname]);
  const fullBleed = location.pathname === "/topology";

  return (
    <LiveCtx.Provider value={live}>
      <div className="app-bg flex h-full">
        {/* Sidebar */}
        <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200/70 bg-white/60 backdrop-blur-xl dark:border-white/[0.06] dark:bg-ink-900/60 lg:flex">
          <Sidebar user={user} connected={live.connected} />
        </aside>
        <AnimatePresence>
          {mobileNav && (
            <>
              <motion.div className="fixed inset-0 z-40 bg-black/50 lg:hidden" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setMobileNav(false)} />
              <motion.aside
                className="fixed inset-y-0 left-0 z-50 flex w-72 flex-col border-r border-white/10 bg-white dark:bg-ink-900 lg:hidden"
                initial={{ x: "-100%" }} animate={{ x: 0 }} exit={{ x: "-100%" }} transition={{ type: "spring", damping: 30, stiffness: 300 }}
              >
                <Sidebar user={user} connected={live.connected} />
              </motion.aside>
            </>
          )}
        </AnimatePresence>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-30 flex h-16 shrink-0 items-center gap-3 border-b border-slate-200/70 bg-white/70 px-4 backdrop-blur-xl dark:border-white/[0.06] dark:bg-ink-950/60 sm:px-6">
            <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setMobileNav(true)} aria-label="Menu">
              <Menu className="h-5 w-5" />
            </Button>
            <GlobalSearch />
            <div className="ml-auto flex items-center gap-2">
              <ScanButton />
              <Tip content={theme.dark ? "Light mode" : "Dark mode"}>
                <Button variant="ghost" size="icon" onClick={theme.toggle} aria-label="Toggle theme">
                  {theme.dark ? <SunMedium className="h-[18px] w-[18px]" /> : <Moon className="h-[18px] w-[18px]" />}
                </Button>
              </Tip>
            </div>
          </header>
          <main className={cn("min-h-0 flex-1", fullBleed ? "relative overflow-hidden" : "overflow-y-auto")}>
            <motion.div
              key={location.pathname}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25 }}
              className={cn(fullBleed ? "h-full" : "mx-auto max-w-[1500px] px-4 py-6 sm:px-6 lg:px-8")}
            >
              {children}
            </motion.div>
          </main>
        </div>
      </div>
      <DeviceSheet id={deviceId} onClose={() => openDevice(null)} />
    </LiveCtx.Provider>
  );
}

function Sidebar({ user, connected }: { user: string; connected: boolean }) {
  const logout = useMutation({
    mutationFn: () => api.post("/api/auth/logout"),
    onSuccess: () => window.location.reload(),
  });
  return (
    <>
      <div className="flex h-16 items-center gap-3 px-5">
        <div className="relative">
          <div className="absolute inset-0 rounded-xl bg-brand-500/40 blur-md" />
          <img src={logo} alt="" className="relative h-9 w-9" />
        </div>
        <div>
          <div className="text-[15px] font-semibold tracking-tight">Identifiarr</div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Network intelligence</div>
        </div>
      </div>
      <nav className="mt-2 flex-1 space-y-1 px-3">
        {NAV.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            className={({ isActive }) =>
              cn(
                "group relative flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition",
                isActive
                  ? "text-slate-900 dark:text-white"
                  : "text-slate-500 hover:bg-slate-900/[0.04] hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/[0.04] dark:hover:text-white",
              )
            }
          >
            {({ isActive }) => (
              <>
                {isActive && (
                  <motion.span
                    layoutId="nav-active"
                    className="absolute inset-0 rounded-xl bg-gradient-to-r from-brand-500/15 to-brand-500/5 ring-1 ring-inset ring-brand-500/20"
                    transition={{ type: "spring", duration: 0.4 }}
                  />
                )}
                <Icon className={cn("relative h-[18px] w-[18px]", isActive && "text-brand-500 dark:text-brand-300")} />
                <span className="relative">{label}</span>
              </>
            )}
          </NavLink>
        ))}
      </nav>
      <div className="m-3 rounded-2xl border border-slate-200/70 bg-white/60 p-3 dark:border-white/[0.06] dark:bg-white/[0.03]">
        <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <StatusDot online={connected} />
          {connected ? "Live updates connected" : "Reconnecting…"}
        </div>
        <div className="mt-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="grid h-8 w-8 place-items-center rounded-full bg-gradient-to-br from-brand-400 to-cyan-400 text-xs font-bold uppercase text-white">
              {user.slice(0, 2)}
            </div>
            <span className="text-sm font-medium">{user}</span>
          </div>
          <Tip content="Sign out">
            <Button variant="ghost" size="icon" onClick={() => logout.mutate()} aria-label="Sign out">
              <LogOut className="h-4 w-4" />
            </Button>
          </Tip>
        </div>
      </div>
    </>
  );
}

function ScanButton() {
  const { jobs } = useLiveState();
  const sweep = jobs["sweep"];
  const running = sweep?.status === "running";
  const portJobs = Object.values(jobs).filter((j) => j.name.startsWith("portscan:") && j.status === "running").length;
  const scan = useMutation({
    mutationFn: () => api.post("/api/scan"),
    onSuccess: () => toast.success("Network sweep started"),
  });
  return (
    <div className="flex items-center gap-2">
      <AnimatePresence>
        {(running || portJobs > 0) && (
          <motion.div
            initial={{ opacity: 0, x: 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 10 }}
            className="hidden items-center gap-2 rounded-full bg-brand-500/10 px-3 py-1.5 text-xs text-brand-600 ring-1 ring-inset ring-brand-500/20 dark:text-brand-300 md:flex"
          >
            <Radar className="h-3.5 w-3.5 animate-scan" />
            <span className="max-w-[260px] truncate">
              {running ? sweep?.message : `${portJobs} port scan${portJobs > 1 ? "s" : ""} running`}
            </span>
            {running && sweep?.progress != null && <span className="tabular-nums opacity-70">{Math.round(sweep.progress * 100)}%</span>}
          </motion.div>
        )}
      </AnimatePresence>
      <Button variant="primary" size="sm" onClick={() => scan.mutate()} loading={scan.isPending} disabled={running} icon={<Radar className={cn("h-4 w-4", running && "animate-scan")} />}>
        <span className="hidden sm:inline">{running ? "Scanning" : "Scan now"}</span>
      </Button>
    </div>
  );
}

function GlobalSearch() {
  const { data: devices = [] } = useDevices();
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState(0);
  const ref = useRef<HTMLInputElement>(null);
  const openDevice = useOpenDevice();
  const navigate = useNavigate();
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !(e.target instanceof HTMLInputElement) && !(e.target instanceof HTMLTextAreaElement))) {
        e.preventDefault();
        ref.current?.focus();
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);
  const results = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return [];
    return devices
      .filter((d) =>
        [d.display_name, d.ip, d.mac, d.vendor, d.hostname, d.model, d.device_type, ...(d.tags || [])].some((v) => v && String(v).toLowerCase().includes(s)),
      )
      .slice(0, 8);
  }, [q, devices]);
  useEffect(() => setSel(0), [q]);
  const choose = (id: number) => {
    openDevice(id);
    setQ("");
    setOpen(false);
    ref.current?.blur();
  };
  return (
    <div className="relative w-full max-w-md">
      <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
      <input
        ref={ref}
        value={q}
        onChange={(e) => {
          setQ(e.target.value);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 150)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") setSel((s) => Math.min(s + 1, results.length - 1));
          if (e.key === "ArrowUp") setSel((s) => Math.max(s - 1, 0));
          if (e.key === "Enter" && results[sel]) choose(results[sel].id);
          if (e.key === "Enter" && !results.length && q) navigate(`/devices?q=${encodeURIComponent(q)}`);
          if (e.key === "Escape") ref.current?.blur();
        }}
        placeholder="Search devices, IPs, MACs, vendors…"
        className="input h-10 pl-9 pr-16"
      />
      {q ? (
        <button className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600" onClick={() => setQ("")} aria-label="Clear">
          <X className="h-4 w-4" />
        </button>
      ) : (
        <kbd className="pointer-events-none absolute right-3 top-1/2 hidden -translate-y-1/2 rounded-md border border-slate-200 px-1.5 py-0.5 text-[10px] text-slate-400 dark:border-white/10 sm:block">
          Ctrl K
        </kbd>
      )}
      <AnimatePresence>
        {open && results.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            className="absolute left-0 right-0 top-12 z-50 overflow-hidden rounded-2xl border border-slate-200 bg-white p-1.5 shadow-2xl dark:border-white/10 dark:bg-ink-850"
          >
            {results.map((d, i) => (
              <button
                key={d.id}
                onMouseDown={() => choose(d.id)}
                onMouseEnter={() => setSel(i)}
                className={cn("flex w-full items-center gap-3 rounded-xl px-3 py-2 text-left", i === sel && "bg-slate-100 dark:bg-white/[0.06]")}
              >
                <TypeIcon type={d.device_type} className="h-4 w-4 text-slate-500" />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-medium">{d.display_name}</div>
                  <div className="mono truncate text-slate-500">{[d.ip, d.vendor].filter(Boolean).join(" · ")}</div>
                </div>
                <StatusDot online={d.online} />
              </button>
            ))}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
