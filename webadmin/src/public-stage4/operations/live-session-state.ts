import type { PublicAdminInput } from "../../../server/public-admin.ts";
import type { HubUser } from "../../lib/users.ts";
import { ApiError, labels, local } from "./shared.tsx";

export type PresenceUser = Omit<HubUser, "session" | "sid"> & { session?: string };

export type Presence = {
  truncated: boolean;
  moderation_instance?: string;
  users: PresenceUser[];
};

type SessionView = {
  presence: Presence | null;
  selected: PresenceUser | null;
  picked: string[];
  batch: boolean;
  selectionChanged: boolean;
  unavailable: boolean;
};

export const emptySessionView: SessionView = {
  presence: null, selected: null, picked: [], batch: false, selectionChanged: false, unavailable: false,
};

export function updateSessionView(current: SessionView, presence: Presence): SessionView {
  const targets = current.selected?.session ? [...current.picked, current.selected.session] : current.picked;
  const selectionChanged = targets.length > 0 && (
    current.presence?.moderation_instance !== presence.moderation_instance ||
    targets.some(session => {
      const previous = current.presence?.users.find(user => user.session === session);
      return !previous || !presence.users.some(user => user.session === session && user.role === previous.role &&
        user.nickname === previous.nickname && user.transport === previous.transport);
    })
  );
  return selectionChanged
    ? { ...emptySessionView, presence, selectionChanged: true }
    : { ...current, presence };
}

export function removeSessions(current: SessionView, instance: string, sessions: readonly string[]): SessionView {
  if (!sessions.length || current.presence?.moderation_instance !== instance) return current;
  return {
    ...current,
    selected: current.selected?.session && sessions.includes(current.selected.session) ? null : current.selected,
    picked: current.picked.filter(id => !sessions.includes(id)),
    presence: { ...current.presence, users: current.presence.users.filter(user => !user.session || !sessions.includes(user.session)) },
  };
}

export const inactiveResults = new Set(["closing", "already_closing", "session_ended"]);

export function moderationRequestRefused(error: unknown): error is ApiError {
  if (!(error instanceof ApiError) || error.outcomeUnknown) return false;
  const { status, code } = error;
  return (status === 409 && ["already_closing", "stale_session", "operation_conflict"].includes(code)) ||
    (status === 404 && code === "stale_session") ||
    (status === 400 && code === "bad_request") ||
    (status === 403 && (code === "forbidden" || code === "csrf_required")) ||
    ([400, 403, 404, 409].includes(status) && code === "operation_refused");
}

export const finalBatchLabels = new Map([
  ["closing", local("Closing started", "Rozpoczęto zamykanie")],
  ["already_closing", local("Already closing", "Sesja zamykana")],
  ["session_ended", local("Session ended", "Sesja zakończona")],
  ["stale", labels.stale],
  ["forbidden", labels.denied],
  ["invalid_reason", labels.denied],
  ["invalid_input", labels.denied],
  ["unauthorized", labels.expired],
]);
export const transientBatchLabels = new Map([["unavailable", labels.down], ["rate_limited", labels.limit]]);

export type KickSubmission =
  | { operation: "kick.live"; input: PublicAdminInput<"kick.live"> & { operation_id: string } }
  | { operation: "kicks.delay" | "kicks.technical" | "kicks.conditional"; input: PublicAdminInput<"kicks.delay"> }
  | { operation: "kicks.redirect"; input: PublicAdminInput<"kicks.redirect"> };
