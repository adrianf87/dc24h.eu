// Stage IV public client: C++ password proof, then an eight-digit email code.
// No client-provided recipient, WebAuthn fallback, privileged API or browser storage.
const api = "/stage4/v1/";
const $ = selector => document.querySelector(selector);
const roleLabels = new Map([
  ["owner", "Właściciel"], ["administrator", "Administrator"], ["operator", "Operator"],
  ["moderator", "Moderator"], ["vip", "VIP"], ["registered", "Zarejestrowany"],
]);
const accountPasswordRule = "Użyj hasła o długości co najmniej 15 znaków, najwyżej 1024 bajtów i bez znaków sterujących.";
const accountPassword = value =>
  typeof value === "string" && [...value].length >= 15 && new TextEncoder().encode(value).length <= 1024 &&
  !/[\u0000-\u001f\u007f\ud800-\udfff]/u.test(value);
const message = text => {
  const settingsOpen = $("#session-settings").open;
  $("#message").textContent = settingsOpen ? "" : text;
  $("#settings-message").textContent = settingsOpen ? text : "";
};
let csrf = "", pendingCsrf = "", registering = false, resetToken = "";
let capabilities;

// Renew the session following browser interaction. The server owns the deadline.
const defaultIdleSeconds = 1800;
const maxIdleSeconds = Number($("#session-idle-seconds").max);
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
  const sessionCsrf = csrf;
  void call("session").then(session => {
    if (csrf === sessionCsrf) updateIdleTimeout(session.expires_in);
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

let httpTransportApproved = false;

async function call(path, data, token = "") {
  const post = data !== undefined;
  const needsTransportApproval = !window.isSecureContext && !httpTransportApproved;
  if (needsTransportApproval && (window.location.protocol !== "http:" || post || (path !== "challenge" && path !== "session"))) {
    throw Error("Wymagane HTTPS.");
  }
  const sessionCsrf = csrf;
  const response = await fetch(api + path, {
    method: post ? "POST" : "GET", credentials: "same-origin", cache: "no-store",
    headers: post ? { "Content-Type": "application/json", "X-DC24H-Stage4-Csrf": token } : {},
    ...(post ? { body: JSON.stringify(data) } : {}),
  });
  const result = await response.json();
  if (needsTransportApproval) {
    if (result.transport !== "http") throw Error("Wymagane HTTPS.");
    httpTransportApproved = true;
  }
  if (response.status === 401 && sessionCsrf) {
    if (csrf === sessionCsrf) expireSession();
    throw Error("Sesja wygasła. Zaloguj się ponownie.");
  }
  if (!response.ok) {
    if (result.error === "outcome_unknown")
      throw Error(path === "password/change" || path === "password/reset/confirm"
        ? "Nie można potwierdzić wyniku. Sprawdź, czy nowe hasło działa, zanim spróbujesz ponownie."
        : "Nie można potwierdzić wyniku. Sprawdź stan konta, zanim spróbujesz ponownie.");
    if (result.error === "unavailable") throw Error("Usługa jest chwilowo niedostępna. Spróbuj ponownie później.");
    if (result.error === "rate_limited") throw Error("Zbyt wiele prób. Spróbuj później.");
    if (result.error === "terms_required") throw Error("Odśwież formularz i zaakceptuj aktualny regulamin huba.");
    if (result.error === "reset_refused") throw Error("Link jest nieprawidłowy, wygasł lub został już użyty. Poproś o nowy link.");
    if (path === "password/reset/confirm" && result.error === "password_refused")
      throw Error("Wybierz inne, trudne do odgadnięcia hasło o długości co najmniej 15 znaków.");
    throw Error("Operacja odrzucona.");
  }
  return result;
}

async function initialChallenge() {
  const initial = await call("challenge");
  return initial.csrf;
}

async function send(event) {
  event.preventDefault();
  const submit = $("#login-form button");
  submit.disabled = true;
  message("Sprawdzanie hasła i wysyłanie kodu…");
  try {
    const initialCsrf = await initialChallenge();
    const username = $("#actor").value;
    const password = $("#password").value;
    if (!accountPassword(password)) {
      message(accountPasswordRule);
      submit.disabled = false;
      return;
    }
    $("#password").value = "";
    const result = await call("login/send", { username, password }, initialCsrf);
    registering = false;
    pendingCsrf = result.csrf;
    $("#login").hidden = true;
    $("#verification").hidden = false;
    $("#email-code").focus();
    message("Jeśli konto ma zweryfikowany adres e-mail, kod został wysłany.");
  } catch (error) { message(error instanceof Error ? error.message : "Nie można wysłać kodu."); }
  finally { $("#password").value = ""; submit.disabled = false; }
}

async function verify(event) {
  event.preventDefault();
  const submit = $("#code-form button");
  submit.disabled = true;
  try {
    const code = $("#email-code").value;
    $("#email-code").value = "";
    if (registering) {
      await call("register/verify", { code }, pendingCsrf);
      leave();
      message("Adres e-mail potwierdzony. Zaloguj się, aby otrzymać nowy kod.");
    } else {
      const session = await call("login/verify", { code }, pendingCsrf);
      enter(session);
    }
  } catch (error) { message(error instanceof Error ? error.message : "Kod nieprawidłowy lub wygasł."); }
  finally { $("#email-code").value = ""; submit.disabled = false; }
}

function enter(session, showMessage = true) {
  csrf = session.csrf;
  capabilities = session.capabilities;
  pendingCsrf = "";
  $("#login").hidden = true;
  $("#verification").hidden = true;
  $("#dashboard").hidden = false;
  $("#dashboard").dataset.role = session.role;
  $("#registration").hidden = true;
  $("#refresh").hidden = !["owner", "administrator"].includes(session.role);
  $("#role").textContent = roleLabels.get(session.role) ?? session.role;
  if (showMessage) message("Zalogowano: hasło i kod e-mail potwierdzone.");
  updateIdleTimeout(session.expires_in ?? defaultIdleSeconds);
  startActivityTracking();
  announceSession();
}
function announceSession() {
  if (!csrf || $("#dashboard").hidden) return;
  document.dispatchEvent(new CustomEvent("stage4:authenticated", {
    detail: { role: $("#dashboard").dataset.role, csrf, capabilities },
  }));
}
document.addEventListener("stage4:session-request", announceSession);
function leave() {
  stopActivityTracking();
  document.dispatchEvent(new Event("stage4:logout"));
  csrf = "";
  capabilities = undefined;
  pendingCsrf = "";
  registering = false;
  resetToken = "";
  $("#password-reset-request").hidden = true;
  $("#password-reset").hidden = true;
  $("#password-reset-request-form").reset();
  $("#password-reset-form").reset();
  $("#registration-form").reset();
  $("#registration").hidden = true;
  $("#dashboard").hidden = true;
  $("#session-settings").close();
  delete $("#dashboard").dataset.role;
  $("#verification").hidden = true;
  $("#login").hidden = false;
  $("#result").textContent = "";
  $("#password").value = "";
  $("#email-code").value = "";
}
async function action(fn) {
  try { await fn(); }
  catch (error) { message(error instanceof Error ? error.message : "Operacja odrzucona."); }
}

$("#login-form").addEventListener("submit", send);
$("#code-form").addEventListener("submit", verify);
$("#restart-login").addEventListener("click", () => { leave(); message("Rozpocznij logowanie ponownie."); });
$("#start-password-reset").addEventListener("click", () => {
  $("#reset-login").value = $("#actor").value;
  $("#password").value = "";
  $("#login").hidden = true;
  $("#password-reset-request").hidden = false;
  $("#reset-login").focus();
  message("");
});
for (const cancel of document.querySelectorAll("[data-cancel-password-reset]")) {
  cancel.addEventListener("click", () => { leave(); message(""); $("#actor").focus(); });
}
$("#password-reset-request-form").addEventListener("submit", event => {
  event.preventDefault();
  const username = $("#reset-login").value;
  const submit = event.currentTarget.querySelector("button");
  submit.disabled = true;
  void action(async () => {
    try {
      const initialCsrf = await initialChallenge();
      if ($("#password-reset-request").hidden) return;
      await call("password/reset/send", { username }, initialCsrf);
      if ($("#password-reset-request").hidden) return;
      leave();
      message("Jeśli konto ma zweryfikowany adres e-mail, otrzymasz link do ustawienia nowego hasła.");
    } finally { submit.disabled = false; }
  });
});
$("#password-reset-form").addEventListener("submit", event => {
  event.preventDefault();
  const password = $("#reset-password").value;
  if (!accountPassword(password)) {
    message(accountPasswordRule);
    $("#reset-password").focus();
    return;
  }
  if (password !== $("#reset-password-confirmation").value) {
    message("Wpisane hasła się różnią.");
    $("#reset-password-confirmation").focus();
    return;
  }
  const token = resetToken;
  const submit = event.currentTarget.querySelector("button");
  submit.disabled = true;
  $("#password-reset-form").reset();
  void action(async () => {
    try {
      const initialCsrf = await initialChallenge();
      if (resetToken !== token) return;
      await call("password/reset/confirm", { token, password }, initialCsrf);
      if (resetToken !== token) return;
      leave();
      message("Hasło zostało zmienione. Zaloguj się nowym hasłem.");
      $("#actor").focus();
    } finally { submit.disabled = false; }
  });
});
$("#show-settings").addEventListener("click", () => {
  message("");
  $("#session-settings").showModal();
  if (!["owner", "administrator"].includes($("#dashboard").dataset.role)) return;
  const sessionCsrf = csrf;
  void action(async () => {
    const { data } = await call("admin", { operation: "session.idle.get" }, sessionCsrf);
    if (csrf !== sessionCsrf || !$("#session-settings").open) return;
    $("#session-idle-seconds").value = String(data.seconds);
    $("#session-timeout-form").hidden = false;
  });
});
$("#close-settings").addEventListener("click", () => $("#session-settings").close());
$("#session-settings").addEventListener("close", () => {
  $("#session-timeout-form").hidden = true;
  $("#password-form").reset();
  $("#settings-message").textContent = "";
});
$("#session-timeout-form").addEventListener("submit", event => {
  event.preventDefault();
  const submit = event.currentTarget.querySelector("button");
  submit.disabled = true;
  void action(async () => {
    try {
      const seconds = String($("#session-idle-seconds").valueAsNumber);
      const { data } = await call("admin", { operation: "session.idle.set", seconds }, csrf);
      $("#session-idle-seconds").value = String(data.seconds);
      updateIdleTimeout(data.seconds);
      message("Zapisano czas bezczynności.");
    } finally { submit.disabled = false; }
  });
});
$("#refresh").addEventListener("click", () => action(async () => {
  const { summary } = await call("summary");
  $("#result").textContent = summary.account_service === "available" ?
    "Usługa kont działa." : "Usługa kont jest niedostępna.";
}));
$("#revoke-sessions").addEventListener("click", () => action(async () => {
  await call("sessions/revoke", {}, csrf); leave(); message("Sesje unieważnione.");
}));
$("#logout").addEventListener("click", () => action(async () => {
  await call("logout", {}, csrf); leave(); message("Wylogowano.");
}));

$("#start-registration").addEventListener("click", () => {
  $("#login").hidden = true;
  $("#registration").hidden = false;
  $("#new-username").focus();
  message("");
});
$("#cancel-registration").addEventListener("click", () => { leave(); message(""); });
$("#registration-form").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const terms = $("#registration-terms");
  if (!terms.checked) {
    terms.reportValidity();
    return;
  }
  const submit = form.querySelector("button[type=submit]");
  const registration = {
    username: $("#new-username").value,
    password: $("#new-password").value,
    email: $("#email").value,
    termsVersion: terms.value,
  };
  if (!accountPassword(registration.password)) {
    message(accountPasswordRule);
    return;
  }
  submit.disabled = true;
  $("#new-password").value = "";
  void action(async () => {
    try {
      const initialCsrf = await initialChallenge();
      if ($("#registration").hidden || !terms.checked) return;
      const result = await call("register/send", registration, initialCsrf);
      if ($("#registration").hidden) return;
      registering = true;
      pendingCsrf = result.csrf;
      $("#registration").hidden = true;
      $("#verification").hidden = false;
      $("#email-code").focus();
      message("Sprawdź pocztę, jeśli można założyć konto z podanymi danymi.");
    } finally { submit.disabled = false; }
  });
});
$("#password-form").addEventListener("submit", event => {
  event.preventDefault();
  const password = $("#replacement-password").value;
  if (!accountPassword(password)) {
    message(accountPasswordRule);
    return;
  }
  $("#replacement-password").value = "";
  void action(async () => {
    await call("password/change", { password }, csrf);
    leave();
    message("Hasło zmienione. Zaloguj się ponownie.");
  });
});
function readPasswordResetLink() {
  const hash = window.location.hash;
  if (!hash.startsWith("#password-reset=")) return false;
  const token = hash.match(/^#password-reset=([0-9a-f]{64})$/)?.[1];
  // The fragment never goes to the server and is removed from browser history.
  history.replaceState(history.state, "", window.location.pathname + window.location.search);
  leave();
  if (!token) {
    message("Link do resetowania hasła jest nieprawidłowy.");
    return true;
  }
  resetToken = token;
  $("#login").hidden = true;
  $("#password-reset").hidden = false;
  $("#reset-password").focus();
  message("");
  return true;
}
window.addEventListener("hashchange", readPasswordResetLink);
if (!readPasswordResetLink()) call("session").then(session => {
  if (!$("#login").hidden) enter(session, false);
}).catch(() => {});
