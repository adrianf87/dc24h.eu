export function createSessionActivity({ call, getCsrf, leave, message, defaultIdleSeconds, maxIdleSeconds }) {
  // Renew the session following browser interaction. The server owns the deadline.
  let idleMs = defaultIdleSeconds * 1000;
  let idleTimer, activityTimer, lastActivity = 0, lastRenewal = 0;
  let tracking = false;

  function stopActivityTracking() {
    tracking = false;
    clearTimeout(idleTimer);
    clearTimeout(activityTimer);
    activityTimer = undefined;
  }

  function scheduleIdle() {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      if (!tracking) return;
      if (Date.now() - lastActivity < idleMs) { scheduleIdle(); return; }
      expireSession();
    }, Math.max(0, idleMs - (Date.now() - lastActivity)));
  }

  function updateIdleTimeout(seconds) {
    if (!Number.isInteger(seconds) || seconds < 1 || seconds > maxIdleSeconds || idleMs === seconds * 1000) return;
    idleMs = seconds * 1000;
    clearTimeout(activityTimer);
    activityTimer = undefined;
    if (tracking) scheduleIdle();
  }

  function expireSession() {
    if (!tracking) return;
    leave();
    message("Sesja wygasła. Zaloguj się ponownie.");
  }
  document.addEventListener("stage4:expired", expireSession);

  function renewActivity() {
    activityTimer = undefined;
    if (!tracking || Date.now() - lastActivity >= idleMs) return;
    lastRenewal = Date.now();
    // Renew only following a real browser interaction. Network failures do not
    // themselves end a session; the independent server deadline still applies.
    const sessionCsrf = getCsrf();
    void call("session").then(session => {
      if (getCsrf() === sessionCsrf) updateIdleTimeout(session.expires_in);
    }).catch(() => {});
  }

  function noteActivity(event) {
    if (!tracking || !event.isTrusted) return;
    const now = Date.now();
    if (now - lastActivity >= idleMs) { scheduleIdle(); return; }
    lastActivity = now;
    scheduleIdle();
    if (activityTimer === undefined) {
      const activityIntervalMs = Math.min(15_000, idleMs / 2);
      activityTimer = setTimeout(renewActivity, Math.max(0, activityIntervalMs - (now - lastRenewal)));
    }
  }

  function startActivityTracking() {
    stopActivityTracking();
    tracking = true;
    lastActivity = lastRenewal = Date.now();
    scheduleIdle();
  }

  for (const name of ["pointerdown", "pointermove", "keydown", "wheel", "input"]) {
    document.addEventListener(name, noteActivity, { passive: true });
  }

  return { expireSession, startActivityTracking, stopActivityTracking, updateIdleTimeout };
}
