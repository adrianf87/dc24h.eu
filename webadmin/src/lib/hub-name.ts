export const MAX_HUB_NAME_BYTES = 64;
export const MAX_HUB_PROFILE_FIELD_BYTES = 256;
export const MAX_BOT_NICKNAME_BYTES = 256;

function publicText(value: string, limit: number, field = ""): boolean {
  if (value.length > limit || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)) return false;
  const parameter = field + value;
  return parameter === parameter.normalize("NFC") && new TextEncoder().encode(value).length <= limit;
}

export function isHubName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && publicText(value, MAX_HUB_NAME_BYTES, "NI") &&
    !value.startsWith(" ") && !value.endsWith(" ") && !/\p{Zs}/u.test(value.replaceAll(" ", ""));
}

export function isHubProfileField(value: unknown): value is string {
  return typeof value === "string" && publicText(value, MAX_HUB_PROFILE_FIELD_BYTES);
}

export function isHubDescription(value: unknown): value is string {
  return typeof value === "string" && publicText(value, MAX_HUB_PROFILE_FIELD_BYTES, "DE");
}

export function isBotNickname(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && !value.includes(" ") && publicText(value, MAX_BOT_NICKNAME_BYTES, "NI");
}

export function isSendUserInfo(value: unknown): value is 0 | 1 {
  return value === 0 || value === 1;
}

export function parseBotProfile(nickname: unknown, description: unknown) {
  if (nickname === undefined && description === undefined) return {};
  if (!isBotNickname(nickname) || !isHubDescription(description)) throw Error("Invalid bot profile response");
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
  const profile = value as {
    description?: unknown; topic?: unknown; bot_nickname?: unknown; bot_description?: unknown; send_user_info?: unknown;
  };
  if (!isHubDescription(profile.description) || !isHubProfileField(profile.topic) ||
      (profile.send_user_info !== undefined && !isSendUserInfo(profile.send_user_info))) {
    throw Error("Invalid hub profile response");
  }
  return { ...identity, description: profile.description, topic: profile.topic,
    ...parseBotProfile(profile.bot_nickname, profile.bot_description),
    ...(profile.send_user_info === undefined ? {} : { send_user_info: profile.send_user_info }) };
}
