import { parseSnapshot } from "../src/lib/status.ts";
import { MAX_USERS_RESPONSE_BYTES, parseHubUsers } from "../src/lib/users.ts";
import { decodeJson, InvalidPrivateApiResponse } from "./private-api-json.ts";

// Match the native pipe's body limits. The command-line bridge adds a
// newline, which Windows text-mode stdout can expand to CRLF.
const MAX_STATUS_BODY_BYTES = 16_384;
export const MAX_WINDOWS_STATUS_BYTES = MAX_STATUS_BODY_BYTES + 2;
export const MAX_WINDOWS_USERS_BYTES = MAX_USERS_RESPONSE_BYTES + 2;

function parseBridgeJson(bytes: Buffer, maxBodyBytes: number): unknown {
  if (bytes.at(-1) !== 10 || bytes.length > maxBodyBytes + 2) throw new InvalidPrivateApiResponse();
  const end = bytes.at(-2) === 13 ? bytes.length - 2 : bytes.length - 1;
  if (end === 0 || end > maxBodyBytes) throw new InvalidPrivateApiResponse();
  return decodeJson(bytes.subarray(0, end));
}

export function parseWindowsStatus(bytes: Buffer) {
  return parseSnapshot(parseBridgeJson(bytes, MAX_STATUS_BODY_BYTES), Date.now());
}

export function parseWindowsUsers(bytes: Buffer) {
  const { schema, truncated, users } = parseHubUsers(parseBridgeJson(bytes, MAX_USERS_RESPONSE_BYTES));
  return { schema, truncated, users };
}
