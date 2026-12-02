export const MAX_HUB_NAME_BYTES = 64;

export function isHubName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_HUB_NAME_BYTES &&
    !value.startsWith(" ") && !value.endsWith(" ") && value === value.normalize("NFC") &&
    !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) && !/\p{Zs}/u.test(value.replaceAll(" ", "")) &&
    new TextEncoder().encode(value).length <= MAX_HUB_NAME_BYTES;
}

export function parseHubName(value: unknown): { name: string; editable: boolean } {
  if (!value || typeof value !== "object" || !("name" in value) || !isHubName(value.name) ||
      !("editable" in value) || typeof value.editable !== "boolean") {
    throw Error("Invalid hub name response");
  }
  return { name: value.name, editable: value.editable };
}
