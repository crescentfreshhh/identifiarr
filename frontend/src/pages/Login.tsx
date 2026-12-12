import { useMutation } from "@tanstack/react-query";
import { KeyRound, LogIn } from "lucide-react";
import { useState } from "react";
import { AuthShell } from "../components/AuthShell";
import { Button, Field } from "../components/ui";
import { api } from "../lib/api";

export default function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setU] = useState("");
  const [password, setP] = useState("");
  const login = useMutation({ mutationFn: () => api.post("/api/auth/login", { username, password }), onSuccess: onLogin });
  return (
    <AuthShell>
      <form
        className="card space-y-4 p-6"
        onSubmit={(e) => {
          e.preventDefault();
          login.mutate();
        }}
      >
        <div className="flex items-center gap-2 text-sm font-semibold">
          <KeyRound className="h-4 w-4 text-brand-500" /> Sign in
        </div>
        <Field label="Username">
          <input className="input" autoFocus autoComplete="username" value={username} onChange={(e) => setU(e.target.value)} />
        </Field>
        <Field label="Password">
          <input className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setP(e.target.value)} />
        </Field>
        {login.error && <p className="text-sm text-rose-500">{(login.error as Error).message}</p>}
        <Button variant="primary" className="w-full" type="submit" loading={login.isPending} icon={<LogIn className="h-4 w-4" />}>
          Sign in
        </Button>
      </form>
    </AuthShell>
  );
}
