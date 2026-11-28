import { useEffect, useState } from "react";
import { api } from "./api/client";
import type { Me } from "./api/types";
import { BrandMark } from "./components/Icons";
import { Shell } from "./components/Layout";
import { Skeleton } from "./components/States";
import { AlertDetail } from "./pages/AlertDetail";
import { Alerts } from "./pages/Alerts";
import { DeviceDetail } from "./pages/DeviceDetail";
import { Devices } from "./pages/Devices";
import { Groups } from "./pages/Groups";
import { Hunts } from "./pages/Hunts";
import { Lists } from "./pages/Lists";
import { Settings } from "./pages/Settings";
import { Vulnerabilities } from "./pages/Vulnerabilities";
import { Overview } from "./pages/Overview";
import { PoliciesPage } from "./pages/Policies";
import { Audit, Incidents } from "./pages/Simple";

const ROUTES = ["overview", "devices", "vulnerabilities", "groups", "alerts", "incidents", "hunts", "policies", "lists", "settings", "audit"] as const;

/** Query part of the hash route (#/devices?group=<uuid>). Values are validated by the pages. */
export function routeQuery(): URLSearchParams {
  const h = window.location.hash;
  const i = h.indexOf("?");
  return new URLSearchParams(i >= 0 ? h.slice(i + 1) : "");
}

function readRoute(): string {
  const h = window.location.hash.replace(/^#\//, "").split("?")[0]!;
  if (/^(alert|device)\/[0-9a-f-]{36}$/.test(h)) return h;
  return (ROUTES as readonly string[]).includes(h) ? h : "overview";
}

export function App() {
  const [route, setRoute] = useState(readRoute());
  const [me, setMe] = useState<Me | null>(null);
  const [authError, setAuthError] = useState(false);
  useEffect(() => {
    const onHash = () => { setRoute(readRoute()); window.scrollTo(0, 0); };
    window.addEventListener("hashchange", onHash);
    api.me().then(setMe).catch(() => setAuthError(true));
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  useEffect(() => {
    const name = route.startsWith("alert/") ? "Alert" : route.startsWith("device/") ? "Device" : route[0]!.toUpperCase() + route.slice(1);
    document.title = `${name} · Hachiman`;
  }, [route]);

  if (authError) {
    return (
      <main className="grid min-h-screen place-items-center p-6">
        <div className="max-w-sm text-center">
          <div className="flex justify-center"><BrandMark /></div>
          <h1 className="mt-3 text-base font-semibold">You don't have access to this deployment</h1>
          <p className="mt-1 text-sm text-muted">Sign in through your organisation's identity provider, or ask an administrator to add you.</p>
        </div>
      </main>
    );
  }
  const canWrite = me?.role === "admin" || me?.role === "analyst";
  return (
    <Shell me={me} active={route}>
      {!me ? <div className="p-8"><Skeleton rows={5} label="Signing in" /></div> : (
        <>
          {route === "overview" && <Overview />}
          {route === "alerts" && <Alerts onOpen={(id) => { window.location.hash = `/alert/${id}`; }} />}
          {route.startsWith("alert/") && <AlertDetail id={route.slice(6)} canWrite={canWrite} isAdmin={me.role === "admin"} />}
          {route === "incidents" && <Incidents />}
          {route === "devices" && <Devices key={window.location.hash} isAdmin={me.role === "admin"} initialGroup={routeQuery().get("group") ?? ""} />}
          {route === "groups" && <Groups isAdmin={me.role === "admin"} />}
          {route === "hunts" && <Hunts isAdmin={me.role === "admin"} />}
          {route.startsWith("device/") && <DeviceDetail id={route.slice(7)} isAdmin={me.role === "admin"} />}
          {route === "policies" && <PoliciesPage isAdmin={me.role === "admin"} />}
          {route === "lists" && (me.role === "admin" ? <Lists /> : <Overview />)}
          {route === "vulnerabilities" && <Vulnerabilities />}
          {route === "settings" && (me.role === "admin" ? <Settings /> : <Overview />)}
          {route === "audit" && (me.role === "admin" ? <Audit /> : <Overview />)}
        </>
      )}
    </Shell>
  );
}
