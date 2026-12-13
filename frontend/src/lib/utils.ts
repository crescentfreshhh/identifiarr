import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** Backend timestamps are naive UTC. */
export function parseTs(ts: string | null | undefined): Date | null {
  if (!ts) return null;
  return new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(ts) ? ts : ts + "Z");
}

export function timeAgo(ts: string | null | undefined): string {
  const d = parseTs(ts);
  if (!d) return "never";
  const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.round(s / 86400)}d ago`;
  return d.toLocaleDateString();
}

export function fmtDate(ts: string | null | undefined): string {
  const d = parseTs(ts);
  return d ? d.toLocaleString() : "—";
}

export function ipSortKey(ip: string | null): number {
  if (!ip) return Number.MAX_SAFE_INTEGER;
  return ip.split(".").reduce((acc, p) => acc * 256 + (parseInt(p, 10) || 0), 0);
}

export function pct(n: number) {
  return `${Math.round(n * 100)}%`;
}

export function confidenceTone(c: number) {
  if (c >= 0.75) return "text-emerald-500";
  if (c >= 0.45) return "text-amber-500";
  return "text-rose-500";
}

/**
 * Copy text to the clipboard. navigator.clipboard only exists on HTTPS/localhost,
 * and Identifiarr is usually opened over plain http://<unraid-ip>, so fall back
 * to a hidden textarea + execCommand("copy").
 */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (window.isSecureContext && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to legacy path */
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "0";
  ta.style.left = "0";
  ta.style.opacity = "0";
  // Radix dialogs trap focus; append inside the open dialog when there is one.
  const host = (document.activeElement?.closest("[role=dialog]") as HTMLElement | null) ?? document.body;
  host.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  host.removeChild(ta);
  return ok;
}
