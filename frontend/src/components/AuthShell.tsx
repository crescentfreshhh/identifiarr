import { motion } from "motion/react";
import type { ReactNode } from "react";
import logo from "../logo.svg";

export function AuthShell({ children, wide }: { children: ReactNode; wide?: boolean }) {
  return (
    <div className="app-bg relative flex min-h-full items-center justify-center overflow-hidden p-4">
      <div className="grid-bg pointer-events-none absolute inset-0 [mask-image:radial-gradient(ellipse_at_center,black_20%,transparent_70%)]" />
      <RadarGlow />
      <motion.div
        initial={{ opacity: 0, y: 12, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.4 }}
        className={wide ? "relative w-full max-w-3xl" : "relative w-full max-w-md"}
      >
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="relative mb-4">
            <div className="absolute inset-0 rounded-2xl bg-brand-500/50 blur-2xl" />
            <img src={logo} alt="" className="relative h-14 w-14" />
          </div>
          <h1 className="bg-gradient-to-r from-slate-900 to-slate-600 bg-clip-text text-3xl font-bold tracking-tight text-transparent dark:from-white dark:to-slate-400">
            Identifiarr
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">See every device. Know what it is. Map how it connects.</p>
        </div>
        {children}
      </motion.div>
    </div>
  );
}

function RadarGlow() {
  return (
    <div className="pointer-events-none absolute left-1/2 top-1/2 h-[900px] w-[900px] -translate-x-1/2 -translate-y-1/2 opacity-40 dark:opacity-60">
      {[1, 2, 3].map((i) => (
        <div key={i} className="absolute inset-0 rounded-full border border-brand-500/10" style={{ transform: `scale(${i / 3})` }} />
      ))}
      <div className="absolute inset-0 animate-scan rounded-full" style={{ background: "conic-gradient(from 0deg, transparent 0deg, rgb(99 102 241 / 0.18) 40deg, transparent 70deg)", animationDuration: "6s" }} />
    </div>
  );
}
