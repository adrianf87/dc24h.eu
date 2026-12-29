import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:tls";

const initialCookie = "__Host-dc24h_stage4_email_init";
const pendingCookie = "__Host-dc24h_stage4_email_pending";
const sessionCookie = "__Host-dc24h_stage4_session";

function cookie(reply, name) {
  const found = reply.cookies.filter(value => new RegExp("^" + name + "=[0-9a-f]{64};").test(value));
  assert.equal(found.length, 1);
  return found[0].split(";", 1)[0];
}

export async function proveWindowsSmtp(dispatch, fixture, describe = () => {}) {
  const peers = new Set();
  const delivered = [];
  let tlsError = "";
  const server = createServer({ cert: fixture.certificate, key: fixture.key, minVersion: "TLSv1.2" }, socket => {
    let text = "", message = null, from = false, recipient = false, authenticated = false;
    peers.add(socket);
    socket.setEncoding("utf8");
    socket.setTimeout(8000, () => socket.destroy());
    socket.once("close", () => peers.delete(socket));
    socket.on("error", () => socket.destroy());
    socket.write("220 localhost fixture SMTP\r\n");
    socket.on("data", chunk => {
      text += chunk;
      if (text.length > 32768 || (message && message.length > 25)) { socket.destroy(); return; }
      for (let end; (end = text.indexOf("\r\n")) !== -1;) {
        const line = text.slice(0, end);
        text = text.slice(end + 2);
        if (message) {
          if (line === ".") {
            delivered.push(message.join("\n"));
            message = null;
            socket.write("250 queued\r\n");
          } else message.push(line);
        } else if (line.startsWith("EHLO ")) {
          socket.write("250-localhost\r\n250 AUTH PLAIN\r\n");
        } else if (line.startsWith("AUTH PLAIN ")) {
          const parts = Buffer.from(line.slice(11), "base64").toString("utf8").split("\0");
          authenticated = parts.length === 3 && parts[1] === fixture.user && parts[2] === fixture.password;
          socket.write(authenticated ? "235 authenticated\r\n" : "535 refused\r\n");
        } else if (authenticated && line === "MAIL FROM:<" + fixture.sender + ">") {
          from = true;
          socket.write("250 accepted\r\n");
        } else if (from && line === "RCPT TO:<" + fixture.recipient + ">") {
          recipient = true;
          socket.write("250 accepted\r\n");
        } else if (recipient && line === "DATA") {
          message = [];
          socket.write("354 send message\r\n");
        } else if (line === "QUIT") { socket.end("221 closing\r\n"); }
        else socket.end("550 outside local fixture\r\n");
      }
    });
  });
  server.on("tlsClientError", error => {
    tlsError = /^[A-Z0-9_]{1,80}$/.test(error.code ?? "") ? error.code : "tls_handshake_refused";
  });
  const expect = (label, response, status) => {
    if (response.status !== status) {
      const error = response.body?.error;
      describe(label + " returned " + response.status + (/^[a-z_]{1,48}$/.test(error ?? "") ? " " + error : "") +
        (tlsError ? " and SMTP reported " + tlsError : ""));
    }
    assert.equal(response.status, status);
  };
  try {
    describe("binding the SMTP listener");
    await once(server.listen(fixture.port, "127.0.0.1"), "listening");
    describe("requesting the HTTPS challenge");
    const challenge = await dispatch("", "challenge");
    expect("HTTPS challenge", challenge, 200);
    describe("requesting sign-in code delivery");
    const sent = await dispatch(cookie(challenge, initialCookie), "login/send",
      { username: fixture.account, password: fixture.accountPassword }, challenge.body.csrf);
    expect("sign-in code delivery", sent, 200);
    assert.equal(sent.body.sent, true);
    assert.equal(delivered.length, 1);
    const code = /sign-in code is: ([0-9]{8})/.exec(delivered[0])?.[1];
    assert.equal(typeof code, "string");
    describe("redeeming the received code and checking CSRF");
    const pending = cookie(sent, pendingCookie);
    expect("verification without CSRF", await dispatch(pending, "login/verify", { code }), 403);
    const verified = await dispatch(pending, "login/verify", { code }, sent.body.csrf);
    expect("verification with CSRF", verified, 200);
    assert.equal(verified.body.role, "owner");
    describe("checking the signed-in Owner, replay rejection, and logout");
    const session = cookie(verified, sessionCookie);
    expect("Owner session", await dispatch(session, "session"), 200);
    expect("code replay", await dispatch(pending, "login/verify", { code }, sent.body.csrf), 403);
    expect("Owner logout", await dispatch(session, "logout", {}, verified.body.csrf), 200);
    expect("logged-out session", await dispatch(session, "session"), 401);
    process.stdout.write("Windows Stage IV sent the sign-in code over local SMTP TLS and authenticated the Owner\n");
  } finally {
    for (const peer of peers) peer.destroy();
    await new Promise(resolve => server.close(resolve));
  }
}
