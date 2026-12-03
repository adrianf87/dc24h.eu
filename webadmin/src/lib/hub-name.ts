export const MAX_HUB_NAME_BYTES = 64;
export const MAX_HUB_PROFILE_FIELD_BYTES = 256;

const publicText = (value: string, limit: number) => value.length <= limit &&
  value === value.normalize("NFC") && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) &&
  new TextEncoder().encode(value).length <= limit;

export function isHubName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && publicText(value, MAX_HUB_NAME_BYTES) &&
    !value.startsWith(" ") && !value.endsWith(" ") && !/\p{Zs}/u.test(value.replaceAll(" ", ""));
}

export function isHubProfileField(value: unknown): value is string {
  return typeof value === "string" && publicText(value, MAX_HUB_PROFILE_FIELD_BYTES);
}

export function isBotNickname(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && !value.includes(" ") && publicText(value, MAX_HUB_NAME_BYTES);
}

export function parseBotProfile(nickname: unknown, description: unknown) {
  if (nickname === undefined && description === undefined) return {};
  if (!isBotNickname(nickname) || !isHubProfileField(description)) throw Error("Invalid bot profile response");
  return { bot_nickname: nickname, bot_description: description };
}

export function parseHubName(value: unknown): { name: string; editable: boolean } {
  if (!value || typeof value !== "object" || !("name" in value) || !isHubName(value.name) ||
      !("editable" in value) || typeof value.editable !== "boolean") {
    throw Error("Invalid hub name response");
  }
  return { name: value.name, editable: value.editable };
}

export function parseHubProfile(value: unknown) {
  const identity = parseHubName(value);
  const profile = value as { description?: unknown; topic?: unknown; bot_nickname?: unknown; bot_description?: unknown };
  if (!isHubProfileField(profile.description) || !isHubProfileField(profile.topic)) {
    throw Error("Invalid hub profile response");
  }
  return { ...identity, description: profile.description, topic: profile.topic,
    ...parseBotProfile(profile.bot_nickname, profile.bot_description) };
}
