import logo from "../logo.svg";

export function Splash() {
  return (
    <div className="app-bg grid h-full place-items-center">
      <div className="flex flex-col items-center gap-4">
        <div className="relative h-16 w-16">
          <div className="absolute inset-0 rounded-2xl bg-brand-500/30 blur-xl" />
          <img src={logo} className="relative h-16 w-16 animate-float" alt="" />
        </div>
        <div className="text-sm text-slate-500">Loading Identifiarr…</div>
      </div>
    </div>
  );
}
