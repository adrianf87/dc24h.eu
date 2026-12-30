import nodemailer from "nodemailer";
import { createLoginMessage, createModerationMessage, createPasswordResetMessage, isSafeMailbox } from "./public-msmtp.ts";

const smtpHost = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const smtpField = (value: unknown) => typeof value === "string" && value.length > 0 && value.length <= 1024 &&
  !/[\x00-\x1f\x7f]/.test(value);

export type WindowsStage4Smtp = {
  host: string; port: number; mode: "implicit-tls" | "starttls"; user: string; password: string;
};

export function windowsStage4Mailer(config: WindowsStage4Smtp, sender: string) {
  if (!config || typeof config.host !== "string" || !smtpHost.test(config.host) ||
      !Number.isInteger(config.port) || config.port < 1 || config.port > 65535 ||
      !["implicit-tls", "starttls"].includes(config.mode) || !smtpField(config.user) || !smtpField(config.password) ||
      !isSafeMailbox(sender)) throw Error("Invalid private Stage IV SMTP configuration");
  const smtp = nodemailer.createTransport({
    host: config.host, port: config.port,
    secure: config.mode === "implicit-tls", requireTLS: config.mode === "starttls",
    tls: { minVersion: "TLSv1.2", rejectUnauthorized: true, servername: config.host },
    auth: { user: config.user, pass: config.password },
    disableFileAccess: true, disableUrlAccess: true,
    dnsTimeout: 2500, connectionTimeout: 2500, greetingTimeout: 2500, socketTimeout: 6000,
  });
  let active = 0;
  const send = async (recipient: string, value: string, message: typeof createLoginMessage) => {
    if (active >= 8) return false;
    active++;
    try {
      const raw = message(recipient, value, sender).replaceAll("\n", "\r\n");
      const result = await smtp.sendMail({ envelope: { from: sender, to: [recipient] }, raw });
      return result.accepted.length === 1 && result.rejected.length === 0;
    } catch { return false; }
    finally { active--; }
  };
  return {
    sendCode: (recipient: string, code: string) => send(recipient, code, createLoginMessage),
    sendResetLink: (recipient: string, link: string) => send(recipient, link, createPasswordResetMessage),
    sendModeration: (recipient: string) => send(recipient, "", createModerationMessage),
  };
}
