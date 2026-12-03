import { useEffect, useState } from "react";
import { Activity } from "lucide-react";
import type { Copy } from "../languages/us";

type Health = "apiHealthChecking" | "apiHealthOk" | "apiHealthUnavailable";

export function ApiHealth({ t, version }: { t: Copy; version?: string }) {
  const [check, setCheck] = useState(0);
  const [health, setHealth] = useState<Health>("apiHealthChecking");

  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
      setHealth("apiHealthUnavailable");
    }, 4_000);
    async function readHealth() {
      try {
        const response = await fetch("./admin-api/v1/health", {
          cache: "no-store",
          credentials: "same-origin",
          redirect: "error",
          signal: controller.signal,
        });
        if (!response.ok || !response.headers.get("content-type")?.startsWith("application/json")) {
          throw new Error("API health unavailable");
        }
        const result: unknown = await response.json();
        if (result === null || typeof result !== "object" || !("status" in result) || result.status !== "ok") {
          throw new Error("Invalid API health response");
        }
        if (!controller.signal.aborted) setHealth("apiHealthOk");
      } catch {
        if (!controller.signal.aborted) setHealth("apiHealthUnavailable");
      } finally {
        clearTimeout(timer);
      }
    }
    void readHealth();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [check]);

  return (
    <section className="card details-card">
      <div className="card-heading">
        <h2>{t.apiHealthTitle}</h2>
        <button className="button secondary" type="button" disabled={health === "apiHealthChecking"}
          onClick={() => { setHealth("apiHealthChecking"); setCheck(value => value + 1); }}>
          <Activity size={16} aria-hidden="true" />
          {t.apiHealthCheck}
        </button>
      </div>
      <p role="status">{t[health]}</p>
      <dl>
        <div><dt>{t.apiVersion}</dt><dd>{version ?? "—"}</dd></div>
      </dl>
    </section>
  );
}
