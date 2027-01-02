import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ArrowLeft, ArrowRight } from "lucide-react";
import type { PublicAdminInput, PublicAdminOperation, PublicAdminResult } from "../../../server/public-admin.ts";
import { pl } from "../../languages/pl/index.ts";
import { us } from "../../languages/us/index.ts";
import { MAXMINDDB_UPLOAD_TIMEOUT } from "../../lib/maxminddb.ts";
import { readBoundedJson } from "../../lib/read-bounded-json.ts";

const polish = document.documentElement.lang.toLowerCase().startsWith("pl");
export const local = (english: string, translated: string) => polish ? translated : english;
export const t = polish ? pl : us;
export const locale = polish ? "pl-PL" : "en-US";
export const formatter = new Intl.NumberFormat(locale);
export const number = (value: number | string | undefined) =>
  value === undefined ? "—" : formatter.format(typeof value === "string" ? BigInt(value) : value);
export const roleLabel = (role: keyof typeof roleRank) => t[`role_${role}`];
export const roleRank = { pinger: -1, registered: 1, vip: 2, moderator: 3, operator: 4, administrator: 5, owner: 6 };

export class ApiError extends Error {
  constructor(readonly status: number, readonly outcomeUnknown: boolean, readonly code = "") { super("API unavailable"); }
}

export async function api<T>(endpoint: string, signal: AbortSignal, csrf?: string, input?: object, background = false): Promise<T> {
  const upload = input instanceof Blob;
  const timeout = upload ? MAXMINDDB_UPLOAD_TIMEOUT + 10_000 : (endpoint.startsWith("tls/") ? 26_000 : 18_000);
  const reply = await fetch("/stage4/v1/" + endpoint, {
    method: input ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]),
    ...(input ? { headers: { "Content-Type": upload ? "application/octet-stream" : "application/json",
      "X-DC24H-Stage4-Csrf": csrf ?? "" }, body: upload ? input : JSON.stringify(input) }
      : background ? { headers: { "X-DC24H-Background-Refresh": "1" } } : {}),
  });
  if (reply.status === 401 && !signal.aborted) document.dispatchEvent(new Event("stage4:expired"));
  if (!reply.headers.get("content-type")?.startsWith("application/json")) throw new ApiError(reply.status, !!input);
  // The gateway's bounded C++ status response gains a small JSON envelope.
  const raw: unknown = endpoint === "hub/status"
    ? await readBoundedJson(reply, 65_600).catch(() => { throw new ApiError(reply.status, false); })
    : await reply.json();
  const payload = raw as { schema?: number; data?: T; error?: string } | null;
  if (!reply.ok || payload?.schema !== 1 || payload.data === undefined)
    throw new ApiError(reply.status, payload?.error === "outcome_unknown", payload?.error);
  return payload.data;
}

export const labels = {
  denied: local("Access denied or invalid request.", "Odmowa dostępu lub nieprawidłowe żądanie."),
  stale: local("The record changed. Reload it before making changes.", "Rekord się zmienił. Wczytaj go przed ponowną zmianą."),
  expired: local("Session expired. Sign in again.", "Sesja wygasła. Zaloguj się ponownie."),
  limit: local("Request limit reached. Wait a minute.", "Osiągnięto limit żądań. Poczekaj minutę."),
  unknown: local("Could not confirm the outcome. Reload the record before retrying.", "Nie można potwierdzić wyniku. Wczytaj rekord przed ponowną próbą."),
  down: local("API unavailable.", "API niedostępne."),
  loading: local("Loading…", "Wczytywanie…"),
  confirm: local("I confirm this change.", "Potwierdzam tę zmianę."),
  saved: local("Change saved.", "Zapisano zmianę."),
  refresh: local("Refresh", "Odśwież"),
};
function errorMessage(error: unknown, writes: boolean) {
  if (error instanceof ApiError) {
    if (error.code === "already_closing")
      return local("The selected session is already closing.", "Wybrana sesja jest już zamykana.");
    if (error.code === "stale_session")
      return local("The selected session has changed or ended.", "Wybrana sesja zmieniła się lub zakończyła.");
    if (error.code === "operation_conflict")
      return local("This request ID belongs to an earlier decision.", "Ten identyfikator należy do wcześniejszej decyzji.");
    if (error.code === "ban_capacity")
      return local("The active ban catalog is full.", "Katalog aktywnych blokad jest pełny.");
    if (error.code === "ban_preview_changed")
      return local("The preview changed. Check the latest matches and confirm again.",
        "Podgląd się zmienił. Sprawdź bieżące dopasowania i potwierdź ponownie.");
    if (error.code === "approval_required")
      return local("Submit this ban for a second approval.", "Przekaż tę blokadę do drugiej akceptacji.");
    if (error.code === "maxminddb_unavailable")
      return local("MaxMindDB storage is unavailable.", "Magazyn MaxMindDB jest niedostępny.");
    if (error.code === "maxminddb_busy")
      return local("A GeoLite2 installation is already in progress.", "Instalacja baz GeoLite2 już trwa.");
    if (error.code === "maxminddb_not_configured")
      return local("Save your MaxMind account ID and license key first.", "Najpierw zapisz identyfikator konta i klucz MaxMind.");
    if (error.code === "invalid_maxminddb_settings")
      return local("Check the MaxMind account ID and license key.", "Sprawdź identyfikator konta i klucz MaxMind.");
    if (error.code === "invalid_archives")
      return local("Select all three GeoLite2 .tar.gz archives.", "Wybierz wszystkie trzy archiwa GeoLite2 .tar.gz.");
    const invalidArchive = /^invalid_(asn|city|country)_archive$/.exec(error.code)?.[1];
    if (invalidArchive) {
      const suffix = invalidArchive === "asn" ? "ASN" : invalidArchive[0]!.toUpperCase() + invalidArchive.slice(1);
      return local(`Select a valid GeoLite2-${suffix} .tar.gz archive.`,
        `Wybierz poprawne archiwum GeoLite2-${suffix} .tar.gz.`);
    }
    if (error.status === 413)
      return local("The three archives must fit within 128 MiB.", "Trzy archiwa muszą się zmieścić w limicie 128 MiB.");
    if (error.code === "tls_unavailable")
      return local("The host TLS renewal service is unavailable.", "Usługa odnawiania certyfikatów na serwerze jest niedostępna.");
    if (error.code === "certificates_unavailable")
      return local("Certificate settings are unavailable.", "Ustawienia certyfikatów są niedostępne.");
    if (error.code === "hublist_limit_in_use")
      return local("Remove entries above the new limit first.", "Najpierw usuń pozycje o numerach powyżej nowego limitu.");
    if (error.code === "invalid_share_limits")
      return local("The share limits must leave a valid range for every role.",
        "Limity udziału muszą zostawić prawidłowy zakres dla każdej rangi.");
    if (error.code === "invalid_certificate")
      return local("Select a valid certificate and matching key for this domain.",
        "Wybierz ważny certyfikat dla tej domeny i pasujący klucz.");
    if (error.status === 401) return labels.expired;
    if (error.status === 409) return labels.stale;
    if (error.status === 429) return labels.limit;
    if (error.outcomeUnknown) return labels.unknown;
    if ([400, 403, 404].includes(error.status)) return labels.denied;
  }
  return writes ? labels.unknown : labels.down;
}

export function useOperation(successMessage = labels.saved, describeError = errorMessage) {
  const current = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  useEffect(() => () => current.current?.abort(), []);
  async function run<T>(task: (signal: AbortSignal) => Promise<T>, apply: (value: T) => void, writes = false,
      messageOnSuccess = successMessage) {
    if (current.current) return;
    const request = new AbortController();
    current.current = request;
    setBusy(true);
    setMessage("");
    try {
      const result = await task(request.signal);
      if (!request.signal.aborted) { apply(result); if (writes) setMessage(messageOnSuccess); }
    } catch (error) {
      if (!request.signal.aborted) setMessage(describeError(error, writes));
    } finally {
      current.current = null;
      if (!request.signal.aborted) setBusy(false);
    }
  }
  return { run, busy, message };
}

export function Notice({ busy, message, busyMessage = labels.loading }:
  { busy: boolean; message: string; busyMessage?: string }) {
  return <p className="operation-notice" role="status">{busy ? busyMessage : message}</p>;
}

export function Confirm() {
  return <label className="api-confirm"><input type="checkbox" required/>{labels.confirm}</label>;
}

export function Pages({ next, busy, load }: { next: string | null; busy: boolean; load: (after: string) => void }) {
  return <div className="table-pagination">
    <button type="button" disabled={busy} onClick={() => load("0")}><ArrowLeft size={15} aria-hidden="true"/>{t.accountsFirst}</button>
    <button type="button" disabled={busy || !next} onClick={() => next && load(next)}>{t.accountsNext}<ArrowRight size={15} aria-hidden="true"/></button>
  </div>;
}

export function RecordStatus({ children, tone }: { children: ReactNode; tone: "positive" | "warning" | "neutral" }) {
  return <span className={`record-status status-${tone}`}>{children}</span>;
}

export function useAdmin(csrf: string) {
  return <K extends PublicAdminOperation>(operation: K, input: PublicAdminInput<K>, signal: AbortSignal) =>
    api<PublicAdminResult<K>>("admin", signal, csrf, { ...input, operation });
}

export function useModerationRequest(kind: "kick" | "ban") {
  const key = "dc24h.stage4.last-" + kind;
  const [current, setCurrent] = useState(() => {
    try { return sessionStorage.getItem(key); }
    catch { return null; }
  });
  function remember(id: string | null) {
    setCurrent(id);
    try {
      if (id) sessionStorage.setItem(key, id);
      else sessionStorage.removeItem(key);
    } catch { /* The current page still holds the request ID. */ }
  }
  return { current, remember };
}
