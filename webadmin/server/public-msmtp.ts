import { spawn } from "node:child_process";
import { lstatSync } from "node:fs";
import { join } from "node:path";

const hubHome = process.env.DC24H_HUB_HOME;
const mailDirectory = hubHome ? join(hubHome, "webadmin/mail") : "/var/lib/dc24h-stage4";
const mailConfiguration = mailDirectory + "/.msmtprc";

// Never fall back to root's ~/.msmtprc, a system-wide account or SMTP
// configuration supplied by an HTTP request. Secrets belong to this UID only.
export function dedicatedMsmtpConfigReady(): boolean {
  try {
    const uid = process.geteuid?.();
    const parent = lstatSync(mailDirectory), file = lstatSync(mailConfiguration);
    return uid !== undefined && uid !== 0 && parent.isDirectory() &&
      parent.uid === uid && (parent.mode & 0o777) === 0o700 &&
      file.isFile() && file.uid === uid && file.nlink === 1 &&
      (file.mode & 0o777) === 0o600 && file.size > 0 && file.size <= 16384;
  } catch { return false; }
}

const mailboxPattern = /^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
export const isSafeMailbox = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 254 && mailboxPattern.test(value) &&
  !value.includes("..") && !value.includes("\r") && !value.includes("\n");

export function createLoginMessage(recipient: string, code: string, sender = "admin@dc24h.eu"): string {
  if (!isSafeMailbox(sender) || !isSafeMailbox(recipient) || !/^[0-9]{8}$/.test(code)) throw Error("Unsafe email message");
  return "From: " + sender + "\nTo: " + recipient +
    "\nSubject: dc24h.eu WebAdmin login code\n" +
    "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n" +
    "\nYour dc24h.eu WebAdmin sign-in code is: " + code +
    "\nThis code expires after 5 minutes. Do not share it.\n";
}

export function createPasswordResetMessage(recipient: string, link: string, sender = "admin@dc24h.eu"): string {
  const url = new URL(link);
  if (!isSafeMailbox(sender) || !isSafeMailbox(recipient) ||
      !["http:", "https:"].includes(url.protocol) || url.href !== link || url.pathname !== "/" ||
      url.username || url.password || url.search || !/^#password-reset=[0-9a-f]{64}$/.test(url.hash))
    throw Error("Unsafe email message");
  return "From: " + sender + "\nTo: " + recipient +
    "\nSubject: dc24h.eu WebAdmin password reset\n" +
    "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n" +
    "\nOpen this link to set a new WebAdmin password:\n\n" + url.href +
    "\n\nThe link expires after 15 minutes and can be used once. " +
    "If you did not request a reset, you can ignore this message.\n";
}
export function createModerationMessage(recipient: string, _value: string, sender = "admin@dc24h.eu"): string {
  if (!isSafeMailbox(sender) || !isSafeMailbox(recipient)) throw Error("Unsafe email message");
  return "From: " + sender + "\nTo: " + recipient +
    "\nSubject: dc24h.eu account access update\n" +
    "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n" +
    "\nSign in to WebAdmin and open My hub access to read the decision.\n" +
    "Zaloguj się do WebAdmina i otwórz Mój dostęp do huba, aby odczytać decyzję.\n";
}

/** Matches `printf 'From: ...\nTo: ...\n...' | msmtp -t` without a shell.
 * The gateway supplies the recipient from its verified account records.
 */
function createMailer(binary: string, sender: string,
  message: (recipient: string, value: string, sender: string) => string) {
  if (binary !== "/usr/bin/msmtp" || !isSafeMailbox(sender)) throw Error("Invalid msmtp settings");
  return async (recipient: string, value: string): Promise<boolean> => {
    let content: string;
    try {
      content = message(recipient, value, sender);
      if (!dedicatedMsmtpConfigReady()) throw Error("SMTP configuration unavailable");
    } catch {
      process.stderr.write("[stage4] SMTP refused: invalid input or private configuration\n");
      return false;
    }
    return new Promise(resolve => {
      let finished = false, timedOut = false;
      const complete = (ok: boolean) => {
        if (finished) return;
        finished = true; clearTimeout(timer); resolve(ok);
      };
      const child = spawn(binary, ["--file=" + mailConfiguration, "-t"], {
        shell: false, stdio: ["pipe", "ignore", "ignore"],
        env: { HOME: mailDirectory, PATH: "/usr/bin:/bin", LANG: "C.UTF-8" },
      });
      const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, 10_000);
      child.once("error", () => {
        if (!finished) process.stderr.write("[stage4] SMTP subprocess could not start\n");
        complete(false);
      });
      child.once("close", exitCode => {
        if (!finished && (timedOut || exitCode !== 0))
          process.stderr.write(timedOut ? "[stage4] SMTP submission timed out\n" :
            "[stage4] SMTP submission failed (exit=" + (exitCode ?? "signal") + ")\n");
        complete(!timedOut && exitCode === 0);
      });
      child.stdin.on("error", () => {
        if (!finished) process.stderr.write("[stage4] SMTP message input failed\n");
        complete(false);
      });
      child.stdin.end(content);
    });
  };
}

export function createMsmtpSender(binary = "/usr/bin/msmtp", sender = "admin@dc24h.eu") {
  return createMailer(binary, sender, createLoginMessage);
}

export function createMsmtpPasswordResetSender(binary = "/usr/bin/msmtp", sender = "admin@dc24h.eu") {
  return createMailer(binary, sender, createPasswordResetMessage);
}
export function createMsmtpModerationSender(binary = "/usr/bin/msmtp", sender = "admin@dc24h.eu") {
  const mail = createMailer(binary,sender,createModerationMessage);
  return (recipient: string) => mail(recipient,"");
}
