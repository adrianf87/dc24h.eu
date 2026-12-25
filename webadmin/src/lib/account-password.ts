// Hub account-password policy: valid Unicode scalars, 15 minimum, 1024 UTF-8
// bytes maximum, no NUL/C0/DEL. Spaces, case and composition stay exact.
export const accountPasswordRule = {
  en: "Use a password with at least 15 characters, at most 1024 bytes and no control characters.",
  pl: "Użyj hasła o długości co najmniej 15 znaków, najwyżej 1024 bajtów i bez znaków sterujących.",
} as const;

export function accountPassword(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (/[\u0000-\u001f\u007f\ud800-\udfff]/u.test(value)) return false;
  if ([...value].length < 15) return false;
  return new TextEncoder().encode(value).length <= 1024;
}
