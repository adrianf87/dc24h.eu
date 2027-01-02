import { PRODUCT_NAME } from "../lib/branding.ts";
import { useEffect, useRef, useState } from "react";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { parseRemoteSummaryResponse } from "../lib/remote-status.ts";
import { call, type Device, failure, type Language, type SessionLifetime, type Status, summaryFreshnessMs, type SummaryRead, validSession } from "./remote-client.ts";
import { labels } from "./remote-copy.ts";
import { useRemoteClockUpdates } from "./useRemoteClockUpdates.ts";
import { RemoteSignIn } from "./RemoteSignIn.tsx";
import { RemoteMetrics } from "./RemoteMetrics.tsx";
import { RemoteDevices } from "./RemoteDevices.tsx";

export function RemoteApp() {
  const [language, setLanguage] = useState<Language>(navigator.language.toLowerCase().startsWith("pl") ? "pl" : "us");
  const [state, setState] = useState<Status>("loading");
  const [csrf, setCsrf] = useState("");
  const [actor, setActor] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [summaryRead, setSummaryRead] = useState<SummaryRead | null>(null);
  const [devices, setDevices] = useState<Device[] | null>(null);
  const [deviceLabels, setDeviceLabels] = useState<Record<string, string>>({});
  const [pendingRevoke, setPendingRevoke] = useState<string | null>(null);
  const [deviceMutationBusy, setDeviceMutationBusy] = useState<string | null>(null);
  const [sessionLifetime, setSessionLifetime] = useState<SessionLifetime | null>(null);
  // A wall-clock adjustment must not extend the displayed lifetime of a
  // server-issued session. Use a monotonic browser clock for the countdown.
  const [clock, setClock] = useState(() => performance.now());
  const [actionMessage, setActionMessage] = useState("");
  const [incidentAcknowledged, setIncidentAcknowledged] = useState(false);
  // An older HTTP response must never modify a newer authenticated session.
  const sessionEpoch = useRef(0);
  // A prior refresh must also not replace the latest result within a session.
  const summaryRequest = useRef(0);
  const deviceRequest = useRef(0);
  // Same-origin tabs can hold an already-rendered snapshot when a sibling
  // signs out. Broadcast only a fixed invalidation signal, never session or
  // CSRF material. The server still independently authorizes every request.
  const sessionChannel = useRef<BroadcastChannel | null>(null);
  const t = labels[language];
  const displayTime = (time: number | null) => time === null ? t.neverUsed :
    new Date(time).toLocaleString(language === "pl" ? "pl-PL" : "en-US");
  const updateSessionLifetime = (
    { startedAt, remainingMs }: Awaited<ReturnType<typeof call>>, fallbackSeconds?: number,
  ) => {
    const duration = remainingMs ?? (fallbackSeconds === undefined ? null : fallbackSeconds * 1000);
    if (duration === null) return;
    // Include delivery time in the countdown. A delayed response must not
    // extend the browser's estimate of the server deadline.
    const next = { startedAt, deadline: startedAt + duration, fromHeader: remainingMs !== null };
    setClock(performance.now());
    setSessionLifetime(previous => !previous || next.startedAt >= previous.startedAt ? next : previous);
  };

  const invalidate = (next: Status) => {
    sessionEpoch.current++;
    summaryRequest.current++;
    deviceRequest.current++;
    setSummaryRead(null);
    setDevices(null);
    setDeviceLabels({});
    setPendingRevoke(null);
    setDeviceMutationBusy(null);
    setSessionLifetime(null);
    setActionMessage("");
    setIncidentAcknowledged(false);
    setCsrf("");
    setState(next);
  };
  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") return;
    const channel = new BroadcastChannel("dc24h-remote-session");
    sessionChannel.current = channel;
    channel.onmessage = event => {
      if (event.data === "session-revoked") invalidate("expired");
    };
    return () => { sessionChannel.current = null; channel.close(); };
  }, []);
  useEffect(() => {
    let canceled = false;
    const epoch = sessionEpoch.current;
    call("session").then(result => {
      if (canceled || epoch !== sessionEpoch.current) return;
      const { status, data } = result;
      if (status === 200 && validSession(data)) {
        setCsrf(data.csrf); updateSessionLifetime(result, data.expires_in);
        setState("authorized");
      }
      else setState(status === 401 ? "unauthorized" : failure(status));
    }).catch(() => { if (!canceled && epoch === sessionEpoch.current) setState("unavailable"); });
    return () => { canceled = true; };
  }, []);
  const summaryDeadline = summaryRead ? summaryRead.receivedAt + summaryFreshnessMs - summaryRead.ageAtReceiptMs : null;
  const sessionDeadline = sessionLifetime?.deadline ?? null;
  useRemoteClockUpdates(summaryDeadline, sessionDeadline, setClock);
  const load = async () => {
    const epoch = sessionEpoch.current;
    const requestId = ++summaryRequest.current;
    try {
      const result = await call("summary");
      const { status, data, startedAt } = result;
      if (epoch !== sessionEpoch.current || requestId !== summaryRequest.current) return;
      const parsed = status === 200 ? parseRemoteSummaryResponse(data) : null;
      if (parsed) {
        const receivedAt = performance.now();
        // The gateway reports age when it builds the reply. The whole
        // request gives a conservative bound on time spent delivering it.
        const ageAtReceiptMs = parsed.observation
          ? parsed.observation.source_age_ms + receivedAt - startedAt
          : 0;
        setClock(receivedAt);
        updateSessionLifetime(result);
        setSummaryRead({ summary: parsed, receivedAt, ageAtReceiptMs });
        // An acknowledgment belongs to what was on screen, not to a future
        // source refresh. Never persist it or send a mutation to the hub.
        setIncidentAcknowledged(false);
        return;
      }
      invalidate(status === 200 ? "unavailable" : failure(status));
    } catch {
      if (epoch === sessionEpoch.current && requestId === summaryRequest.current) invalidate("unavailable");
    }
  };
  const acceptSessionRotation = (nextCsrf: string) => {
    // A privileged passkey change replaced the server-side cookie. Reads
    // issued with the old cookie may still finish with 401/403: they must
    // not clear the newly authenticated session or its new CSRF secret.
    const epoch = ++sessionEpoch.current;
    summaryRequest.current++;
    deviceRequest.current++;
    setCsrf(nextCsrf);
    setSessionLifetime(null);
    setDevices(null);
    setPendingRevoke(null);
    setDeviceMutationBusy(null);
    setActionMessage("");
    setSummaryRead(null);
    setIncidentAcknowledged(false);
    sessionChannel.current?.postMessage("session-revoked");
    // Only the server can establish the lifetime of the rotated cookie. A
    // stale or failed inspection cannot overwrite the new CSRF identifier.
    void call("session").then(result => {
      if (epoch !== sessionEpoch.current) return;
      const { status, data } = result;
      if (status === 200 && validSession(data) && data.csrf === nextCsrf)
        updateSessionLifetime(result, data.expires_in);
      else if (status === 401) invalidate("expired");
    }).catch(() => { /* Remain unknown until the next explicit sign-in. */ });
    void load();
  };
  useEffect(() => {
    if (state !== "authorized") return;
    void load();
    const timer = window.setInterval(() => { void load(); }, 15000);
    return () => {
      window.clearInterval(timer);
      // invalidate() and session rotation already advance the epoch. Advancing
      // it here races a pending logout when authorized -> loading rerenders.
    };
    // Session changes drive polling; no retry is scheduled on auth failure.
  }, [state]);
  const login = async (event: React.FormEvent) => {
    event.preventDefault();
    const proof = password;
    const code = otp;
    setPassword(""); // Do not retain a password after a failed challenge.
    setOtp("");
    invalidate("loading");
    const epoch = sessionEpoch.current;
    try {
      const challenge = await call("challenge");
      if (epoch !== sessionEpoch.current) return;
      if (challenge.status !== 200 || !challenge.data || typeof challenge.data !== "object" ||
        !("csrf" in challenge.data) || typeof challenge.data.csrf !== "string") {
        setState(failure(challenge.status)); return;
      }
      const result = await call("login", {
        method: "POST", headers: {
          "Content-Type": "application/json", "X-DC24H-Remote-CSRF": challenge.data.csrf,
        }, body: JSON.stringify({ actor_id: actor, password: proof, otp: code }),
      });
      if (epoch !== sessionEpoch.current) return;
      if (result.status === 200 && validSession(result.data)) {
        // A fresh cookie can replace the authority shared by sibling tabs.
        // Invalidate their cached metrics without broadcasting any session,
        // account, CSRF, password or TOTP material.
        sessionChannel.current?.postMessage("session-revoked");
        setCsrf(result.data.csrf); updateSessionLifetime(result, result.data.expires_in);
        setState("authorized");
      } else { invalidate(result.status === 200 ? "unavailable" : failure(result.status)); }
    } catch { if (epoch === sessionEpoch.current) invalidate("unavailable"); }
  };
  const logout = async () => {
    if (!csrf) return;
    const token = csrf;
    invalidate("loading");
    const epoch = sessionEpoch.current;
    try {
      const result = await call("logout", {
        method: "POST", headers: { "Content-Type": "application/json", "X-DC24H-Remote-CSRF": token },
        body: "{}",
      });
      if (epoch !== sessionEpoch.current) return;
      if (result.status !== 200) { invalidate(failure(result.status)); return; }
      sessionChannel.current?.postMessage("session-revoked");
      invalidate("unauthorized"); setActor("");
    } catch { if (epoch === sessionEpoch.current) invalidate("unavailable"); }
  };
  const passkeyRequest = (path: string, data: unknown, token: string) => call(path, {
    method: "POST", headers: { "Content-Type": "application/json", "X-DC24H-Remote-CSRF": token },
    body: JSON.stringify(data),
  });
  const passkeyLogin = async () => {
    const proof = password;
    setPassword(""); setOtp("");
    invalidate("loading");
    const epoch = sessionEpoch.current;
    try {
      const issued = await call("challenge");
      if (epoch !== sessionEpoch.current) return;
      if (issued.status !== 200 || !issued.data || typeof issued.data !== "object" ||
          !("csrf" in issued.data) || typeof issued.data.csrf !== "string") {
        invalidate(failure(issued.status)); return;
      }
      const token = issued.data.csrf;
      const options = await passkeyRequest("passkey/login/options", { actor_id: actor, password: proof }, token);
      if (epoch !== sessionEpoch.current) return;
      if (options.status !== 200) { invalidate(failure(options.status)); return; }
      const answer = await startAuthentication({ optionsJSON: options.data as Parameters<typeof startAuthentication>[0]["optionsJSON"] });
      if (epoch !== sessionEpoch.current) return;
      const result = await passkeyRequest("passkey/login/finish", { response: answer }, token);
      if (epoch !== sessionEpoch.current) return;
      if (result.status === 200 && validSession(result.data)) {
        sessionChannel.current?.postMessage("session-revoked");
        setCsrf(result.data.csrf); updateSessionLifetime(result, result.data.expires_in);
        setState("authorized");
      } else invalidate(failure(result.status));
    } catch { if (epoch === sessionEpoch.current) invalidate("unavailable"); }
  };
  const loadDevices = async (successMessage = "") => {
    const epoch = sessionEpoch.current;
    const requestId = ++deviceRequest.current;
    try {
      const result = await call("passkey/devices");
      if (epoch !== sessionEpoch.current || requestId !== deviceRequest.current) return;
      if (result.status === 401 || result.status === 403) { invalidate(failure(result.status)); return; }
      if (result.status !== 200 || !result.data || typeof result.data !== "object" ||
          !("devices" in result.data) || !Array.isArray(result.data.devices)) throw Error();
      const list = result.data.devices as Device[];
      if (list.length > 8 || list.some(d => !d || typeof d.id !== "string" || typeof d.name !== "string")) throw Error();
      updateSessionLifetime(result);
      setDevices(list); setActionMessage(successMessage);
      setPendingRevoke(previous => list.some(device => device.id === previous) ? previous : null);
    } catch {
      if (epoch === sessionEpoch.current && requestId === deviceRequest.current) {
        setDevices(null); setPendingRevoke(null); setActionMessage(t.devicesUnavailable);
      }
    }
  };
  const enroll = async () => {
    if (!csrf) return;
    const epoch = sessionEpoch.current;
    setActionMessage("");
    try {
      const options = await passkeyRequest("passkey/enroll/options", {}, csrf);
      if (epoch !== sessionEpoch.current) return;
      if (options.status !== 200) throw Error();
      const answer = await startRegistration({ optionsJSON: options.data as Parameters<typeof startRegistration>[0]["optionsJSON"] });
      if (epoch !== sessionEpoch.current) return;
      const result = await passkeyRequest("passkey/enroll/finish", { response: answer }, csrf);
      if (result.status !== 200) throw Error();
      if (epoch !== sessionEpoch.current) return;
      if (!result.data || typeof result.data !== "object" || !("csrf" in result.data) ||
          typeof result.data.csrf !== "string" || !/^[0-9a-f]{64}$/.test(result.data.csrf)) throw Error();
      acceptSessionRotation(result.data.csrf);
      await loadDevices(t.actionDone);
    } catch { if (epoch === sessionEpoch.current) setActionMessage(t.actionFailed); }
  };
  const changeDevice = async (id: string, revoke: boolean) => {
    if (!csrf || deviceMutationBusy) return;
    const epoch = sessionEpoch.current;
    setDeviceMutationBusy(id);
    try {
      const result = await passkeyRequest(revoke ? "passkey/device/revoke" : "passkey/device/rename",
        revoke ? { id } : { id, name: deviceLabels[id] ?? "" }, csrf);
      if (epoch !== sessionEpoch.current) return;
      if (result.status !== 200) throw Error();
      if (revoke) {
        sessionChannel.current?.postMessage("session-revoked");
        invalidate("unauthorized"); setActionMessage(t.revoked);
      }
      else {
        if (!result.data || typeof result.data !== "object" || !("csrf" in result.data) ||
            typeof result.data.csrf !== "string" || !/^[0-9a-f]{64}$/.test(result.data.csrf)) throw Error();
        acceptSessionRotation(result.data.csrf);
        setDeviceLabels(previous => ({ ...previous, [id]: "" }));
        await loadDevices(t.actionDone);
      }
    } catch { if (epoch === sessionEpoch.current) setActionMessage(t.actionFailed); }
    finally { if (epoch === sessionEpoch.current) setDeviceMutationBusy(null); }
  };
  const needsRevalidation = sessionDeadline === null || clock >= sessionDeadline;
  // Older gateways only publish a lifetime at sign-in or inspection. Their
  // successful live reads still authorize the view once that estimate lapses.
  const hideSessionDetails = sessionLifetime?.fromHeader && needsRevalidation;
  const sinceReceiptMs = summaryRead ? clock - summaryRead.receivedAt : 0;
  const freshSummary = summaryRead && summaryDeadline !== null && sinceReceiptMs >= 0 && clock < summaryDeadline
    ? summaryRead.summary : null;
  const sourceAgeSeconds = summaryRead ? Math.floor((summaryRead.ageAtReceiptMs + sinceReceiptMs) / 1000) : 0;
  const secondsSinceReceipt = Math.floor(sinceReceiptMs / 1000);
  return (
    <main className="remote-shell" lang={language === "pl" ? "pl" : "en"}>
      <header className="remote-head">
        <div><strong>{PRODUCT_NAME}</strong><h1>{t.title}</h1><p>{t.mode}</p></div>
        <div className="remote-actions">
          <button type="button" aria-label="English" onClick={() => setLanguage("us")}>EN</button>
          <button type="button" aria-label="Polski" onClick={() => setLanguage("pl")}>PL</button>
          {state === "authorized" && <button type="button" onClick={() => void logout()}>{t.signOut}</button>}
        </div>
      </header>
      {/* Announce discrete status messages, not the entire metric dashboard:
          its counters and incident ages re-render every second. */}
      <section className="remote-panel">
        {state !== "authorized" && <p role="status">{state === "loading" ? t.loading : state === "unauthorized" ? t.unauthorized :
          state === "forbidden" ? t.forbidden : state === "expired" ? t.expired :
          state === "rate-limited" ? t.limited : t.unavailable}</p>}
        {state !== "authorized" && actionMessage && <p role="status">{actionMessage}</p>}
        {state !== "authorized" && state !== "loading" && <RemoteSignIn t={t} state={state}
          actor={actor} password={password} otp={otp} setActor={setActor} setPassword={setPassword}
          setOtp={setOtp} login={login} passkeyLogin={passkeyLogin} />}
        {state === "authorized" && <>
          <div className="remote-toolbar"><span>{t.mode}</span><button type="button" onClick={() => void load()}>{t.refresh}</button></div>
          <p className="remote-hint" role="status">{needsRevalidation ? t.sessionUnverified :
            `${t.sessionRemaining}: ${Math.ceil((sessionDeadline - clock) / 60_000)} ${t.minutes}`}</p>
        </>}
        {state === "authorized" && !hideSessionDetails && <>
          <RemoteMetrics t={t} freshSummary={freshSummary} summarySeen={summaryRead !== null}
            sourceAgeSeconds={sourceAgeSeconds} secondsSinceReceipt={secondsSinceReceipt}
            incidentAcknowledged={incidentAcknowledged} acknowledge={() => setIncidentAcknowledged(true)} />
          <RemoteDevices t={t} devices={devices} deviceLabels={deviceLabels} deviceMutationBusy={deviceMutationBusy}
            pendingRevoke={pendingRevoke} actionMessage={actionMessage} displayTime={displayTime}
            loadDevices={loadDevices} enroll={enroll} changeDevice={changeDevice} setPendingRevoke={setPendingRevoke}
            changeLabel={(id, value) => setDeviceLabels(previous => ({ ...previous, [id]: value }))} />
        </>}
      </section>
    </main>
  );
}
