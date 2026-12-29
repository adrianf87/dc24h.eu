export const CERTIFICATE_TARGETS = ["hub", "webadmin"] as const;
export type CertificateTarget = typeof CERTIFICATE_TARGETS[number];
export type CertificateMode = "custom" | "letsencrypt";
export type CertificateSelection = {
  domain: string;
  mode: CertificateMode;
  directory: string;
  staged_directory: string;
};

export const isCertbotDirectory = (value: string) =>
  /^\/etc\/letsencrypt\/live\/[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/.test(value);
export const isWindowsAcmeDirectory = (value: string) =>
  /^\/windows-acme\/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value) && !value.endsWith(".");
export const isWindowsCertificateDirectory = (value: string) =>
  /^[A-Za-z]:\\(?:[A-Za-z0-9_][A-Za-z0-9_. -]*\\)*dc24h-maintenance\\certificates\\(?:hub|webadmin|public-webadmin)(?:\\custom)?$/i.test(value);

function selection(value: unknown): CertificateSelection | null {
  if (value === null) return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid TLS selection");
  const { domain, mode, directory, staged_directory } = value as Record<string, unknown>;
  const localDirectory = (entry: unknown): entry is string =>
    typeof entry === "string" && entry.length <= 512 && (isWindowsCertificateDirectory(entry) ||
      (/^(?:\/[A-Za-z0-9._-]+)+$/.test(entry) && !entry.split("/").some(part => part === "." || part === "..")));
  if (typeof domain !== "string" || !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(domain) ||
      (mode !== "custom" && mode !== "letsencrypt") || !localDirectory(directory) ||
      !localDirectory(staged_directory) || (mode === "letsencrypt" && !isCertbotDirectory(directory) &&
        !(isWindowsCertificateDirectory(staged_directory) && isWindowsAcmeDirectory(directory)))) {
    throw Error("Invalid TLS selection");
  }
  return { domain, mode, directory, staged_directory };
}

export function parseCertificateSettings(value: unknown) {
  if (!value || typeof value !== "object" || !("hub" in value) || !("webadmin" in value)) {
    throw Error("Invalid TLS settings");
  }
  return { hub: selection(value.hub), webadmin: selection(value.webadmin) };
}
