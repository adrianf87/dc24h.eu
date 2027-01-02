import { useEffect, useState } from "react";
import { SessionFilters } from "./SessionFilters";
import type { Copy } from "../languages/us";
import type { HubSnapshot } from "../lib/status";
import { MAX_USERS_RESPONSE_BYTES, decideSession, emptySessionFilter, filterSessions, parseHubUsers } from "../lib/users";
import type { HubUsersDirectory, SessionDecision } from "../lib/users";
import { ROLE_KEYS } from "../lib/roles";
import type { RoleKey } from "../lib/roles";
import { readBoundedJson } from "../lib/read-bounded-json";
import { MAX_SAMPLE_AGE } from "../lib/useHub";

type DirectoryResult =
  | { check: number; state: "ready"; directory: HubUsersDirectory }
  | { check: number; state: "unavailable" | "expired" };

export function HubUsers({ snapshot, t, enabled, completedChecks, canOpenBans }: {
  snapshot: HubSnapshot | null; t: Copy; enabled: boolean; completedChecks: number; canOpenBans: boolean;
}) {
  const [result, setResult] = useState<DirectoryResult>();
  const [filter, setFilter] = useState(emptySessionFilter);
  const [actor, setActor] = useState<RoleKey>("moderator");
  const roles = snapshot?.configuration?.roles;
  const current = result?.check === completedChecks ? result : undefined;
  const directory = current?.state === "ready" ? current.directory : undefined;
  const visibleUsers = filterSessions(directory?.users ?? [], filter);

  useEffect(() => {
    if (!enabled || completedChecks === 0) return;
    let alive = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    let cleanupExpiry: (() => void) | undefined;
    void (async () => {
      try {
        const response = await fetch("./admin-api/v1/users", { signal: controller.signal, cache: "no-store", credentials: "same-origin", redirect: "error" });
        if (!response.ok) {
          void response.body?.cancel().catch(() => {});
          throw new Error("User directory unavailable");
        }
        const directory = parseHubUsers(await readBoundedJson(response, MAX_USERS_RESPONSE_BYTES));
        if (!alive) return;
        controller.signal.throwIfAborted();
        const received = Date.now();
        let monotonicStart = performance.now();
        let expiry: ReturnType<typeof setTimeout> | undefined;
        const checkExpiry = () => {
          clearTimeout(expiry);
          const monotonicNow = performance.now();
          const age = Math.max(Date.now() - received, monotonicNow - monotonicStart);
          // Keep the age observed after suspension if the wall clock is adjusted later.
          monotonicStart = monotonicNow - age;
          const remaining = MAX_SAMPLE_AGE - age;
          if (remaining > 0) {
            expiry = setTimeout(checkExpiry, remaining);
            return;
          }
          cleanupExpiry?.();
          setResult({ check: completedChecks, state: "expired" });
        };
        document.addEventListener("visibilitychange", checkExpiry);
        window.addEventListener("pageshow", checkExpiry);
        cleanupExpiry = () => {
          clearTimeout(expiry);
          document.removeEventListener("visibilitychange", checkExpiry);
          window.removeEventListener("pageshow", checkExpiry);
        };
        setResult({ check: completedChecks, state: "ready", directory });
        checkExpiry();
      } catch {
        if (alive) setResult({ check: completedChecks, state: "unavailable" });
      } finally {
        clearTimeout(timer);
      }
    })();
    return () => {
      alive = false;
      controller.abort();
      clearTimeout(timer);
      cleanupExpiry?.();
    };
  }, [enabled, completedChecks]);

  function decision(target: RoleKey, operation: "kick" | "mute" | "unmute"): SessionDecision | null {
    if (!roles) return null;
    return decideSession(actor, target, operation, roles);
  }

  function label(value: SessionDecision | null): string {
    if (value === "allowed") return t.usersAllowed;
    if (value === "not_lower") return t.usersNotLower;
    if (value === "missing_permission") return t.usersMissingPermission;
    return t.usersDecisionUnavailable;
  }

  return <section className="card" data-testid="hub-users" aria-label={t.usersTitle}>
    <div className="card-heading"><div><h2>{t.usersTable}</h2><p>{t.usersSub}</p></div></div>
    <p className="users-note">{t.usersNote}</p>
    {(!enabled || current?.state === "unavailable") && <p role="status">{t.usersUnavailable}</p>}
    {enabled && !current && <p role="status">{t.usersLoading}</p>}
    {enabled && current?.state === "expired" && <p role="status">{t.usersExpired}</p>}
    {enabled && <SessionFilters t={t} filter={filter} onChange={setFilter} includeSid
      counts={directory && { visible: visibleUsers.length, total: directory.users.length }}/>}
    {enabled && directory && <>
      {directory.truncated && <p>{t.usersTruncated}</p>}
      {roles && <label>{t.usersActor}
        <select aria-label={t.usersActor} value={actor} onChange={(event) => setActor(event.target.value as RoleKey)}>
          {ROLE_KEYS.map((role) => <option key={role} value={role}>{t[`role_${role}`]}</option>)}
        </select>
      </label>}
      {!roles && <p>{t.usersDecisionUnavailable}</p>}
      <p>{t.usersSelfNote} {canOpenBans && t.usersBanNote}</p>
      <div className="accounts-table-wrap"><table>
        <caption>{t.usersTable}</caption>
        <thead><tr>
          <th>{t.usersNickname}</th><th>{t.usersSid}</th><th>{t.usersTransport}</th><th>{t.usersRole}</th>
          <th>{t.usersPublicMute}</th><th>{t.usersPrivateMute}</th><th>{t.usersActions}</th>
        </tr></thead>
        <tbody>
          {visibleUsers.map((user) => <tr key={user.session} data-testid="hub-user-row">
            <td>{user.nickname}</td>
            <td><code>{user.sid}</code></td>
            <td>{user.transport === "adcs" ? "ADCS" : "ADC"}</td>
            <td>{t[`role_${user.role}`]}</td>
            <td>{user.public_muted ? t.usersMuted : t.usersOpen}</td>
            <td>{user.private_muted ? t.usersMuted : t.usersOpen}</td>
            <td className="users-actions">
              {(["kick", "mute", "unmute"] as const).map((operation) => <span key={operation} data-operation={operation}>
                <code className="users-command" dir="ltr">+{operation} <bdi>{user.nickname}</bdi></code>
                {" "}{label(decision(user.role, operation))}
              </span>)}
            </td>
          </tr>)}
        </tbody>
      </table></div>
      {directory.users.length === 0 && <p>{t.usersEmpty}</p>}
      <p className="users-links">
        <a href="#kick">{t.usersOpenKick}</a>
        <a href="#mute">{t.usersOpenMute}</a>
        {canOpenBans && <a href="#bans">{t.usersOpenBans}</a>}
      </p>
    </>}
  </section>;
}
