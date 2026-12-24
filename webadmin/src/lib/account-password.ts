// Hub account-password policy: valid Unicode scalars, 15 minimum, 1024 UTF-8
// bytes maximum, no NUL/C0/DEL. Spaces, case and composition stay exact.
export function accountPassword(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (/[\u0000-\u001f\u007f\ud800-\udfff]/u.test(value)) return false;
  if ([...value].length < 15) return false;
  return new TextEncoder().encode(value).length <= 1024;
}
