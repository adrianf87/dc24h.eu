import { useEffect, useState } from "react";
import type { Copy } from "../languages/us";
import { adminGrantExpiresAt, adminHeaders } from "../lib/adminAccess";
import { parseManagement } from "../lib/management";
import type { ManagementCatalog } from "../lib/management";
import { readBoundedJson } from "../lib/read-bounded-json";

const copy = {
  accounts: { title: "managementAccounts", body: "managementAccountsBody" },
  roles: { title: "managementRoles", body: "managementRolesBody" },
  bans: { title: "managementBans", body: "managementBansBody" },
} as const;

export function Management({ t }: { t: Copy }) {
  const [catalog, setCatalog] = useState<ManagementCatalog | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const headers = adminHeaders();
    if (!headers["X-DC24H-Admin-Grant"]) return;

    const expiresAt = adminGrantExpiresAt();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    const expiry = setTimeout(() => {
      controller.abort();
      setCatalog(null);
      setLoading(false);
    }, Math.max(0, expiresAt - Date.now()));
    let mounted = true;
    setLoading(true);

    void (async () => {
      try {
        const response = await fetch("./admin-api/v1/management", {
          signal: controller.signal,
          cache: "no-store",
          credentials: "same-origin",
          redirect: "error",
          headers,
        });
        if (!response.ok) {
          void response.body?.cancel().catch(() => {});
          return;
        }
        const parsed = parseManagement(await readBoundedJson(response));
        if (mounted && !controller.signal.aborted && Date.now() < expiresAt) setCatalog(parsed);
      } catch {
        if (mounted) setCatalog(null);
      } finally {
        clearTimeout(timeout);
        if (mounted) setLoading(false);
      }
    })();
    return () => {
      mounted = false;
      controller.abort();
      clearTimeout(timeout);
      clearTimeout(expiry);
    };
  }, []);

  return <section className="card management-card" data-testid="management" aria-label={t.managementTitle}>
    <div className="card-heading"><div><h2>{t.managementAreas}</h2></div></div>
    <p className="management-note">{t.managementNote}</p>
    {!catalog && <p role="status">{loading ? t.managementLoading : t.managementUnavailable}</p>}
    {catalog && <div className="management-areas">
      {catalog.areas.map(area => {
        if (area.key === "configuration" || area.key === "hub") return null;
        const text = copy[area.key];
        const canOpen = area.implemented && area.allowed;
        return <article key={area.key} data-testid={`management-${area.key}`}>
          <h3>{t[text.title]}</h3>
          <p>{t[text.body]}</p>
          <p>{t.managementPermission} <code>{area.permission}</code></p>
          <p>{area.allowed ? t.managementAllowed : t.managementDenied}</p>
          {(canOpen || area.key === "roles") && <p className="management-links">
            {canOpen && area.key !== "bans" && <a href="#accounts">{t.managementOpenAccounts}</a>}
            {canOpen && area.key === "bans" && <a href="#bans">{t.managementOpenBans}</a>}
            {area.key === "roles" && <a href="#roles">{t.managementOpenRoles}</a>}
          </p>}
        </article>;
      })}
    </div>}
  </section>;
}
