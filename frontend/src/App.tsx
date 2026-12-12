import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Toaster } from "sonner";
import { Layout } from "./components/Layout";
import { useTheme } from "./hooks/useTheme";
import { api } from "./lib/api";
import Activity from "./pages/Activity";
import DashboardPage from "./pages/Dashboard";
import Devices from "./pages/Devices";
import Login from "./pages/Login";
import Networks from "./pages/Networks";
import SettingsPage from "./pages/Settings";
import Setup from "./pages/Setup";
import TopologyPage from "./pages/Topology";
import { Splash } from "./components/Splash";

export default function App() {
  const qc = useQueryClient();
  const theme = useTheme();
  const status = useQuery({ queryKey: ["auth-status"], queryFn: () => api.get<{ setup_required: boolean }>("/api/auth/status") });
  const me = useQuery({
    queryKey: ["me"],
    queryFn: () => api.get<{ username: string }>("/api/auth/me"),
    enabled: status.data?.setup_required === false,
    retry: false,
  });
  const [wizard, setWizard] = useState(false);

  useEffect(() => {
    const h = () => qc.setQueryData(["me"], null);
    window.addEventListener("identifiarr:unauthorized", h);
    return () => window.removeEventListener("identifiarr:unauthorized", h);
  }, [qc]);

  const toaster = <Toaster theme={theme.dark ? "dark" : "light"} position="bottom-right" richColors closeButton />;

  if (status.isLoading || (status.data?.setup_required === false && me.isLoading)) return <Splash />;
  if (status.data?.setup_required || wizard) {
    return (
      <>
        <Setup
          accountExists={!status.data?.setup_required}
          onAccountCreated={() => {
            setWizard(true);
            qc.invalidateQueries({ queryKey: ["auth-status"] });
            qc.invalidateQueries({ queryKey: ["me"] });
          }}
          onDone={() => setWizard(false)}
        />
        {toaster}
      </>
    );
  }
  if (!me.data) {
    return (
      <>
        <Login onLogin={() => qc.invalidateQueries({ queryKey: ["me"] })} />
        {toaster}
      </>
    );
  }
  return (
    <>
      <Layout user={me.data.username} theme={theme}>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/topology" element={<TopologyPage dark={theme.dark} />} />
          <Route path="/devices" element={<Devices />} />
          <Route path="/networks" element={<Networks />} />
          <Route path="/activity" element={<Activity />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
      {toaster}
    </>
  );
}
