import { parseSnapshot } from "../src/lib/status.ts";
import { decodeJson, InvalidPrivateApiResponse } from "./private-api-json.ts";

// Match the native pipe's 16 KiB body limit. The command-line bridge adds
// a newline; Windows text-mode stdout may expand it to CRLF.
const MAX_BODY_BYTES = 16_384;
export const MAX_WINDOWS_STATUS_BYTES = MAX_BODY_BYTES + 2;

export function parseWindowsStatus(bytes: Buffer) {
  if (bytes.at(-1) !== 10 || bytes.length > MAX_WINDOWS_STATUS_BYTES) throw new InvalidPrivateApiResponse();
  const end = bytes.at(-2) === 13 ? bytes.length - 2 : bytes.length - 1;
  if (end === 0 || end > MAX_BODY_BYTES) throw new InvalidPrivateApiResponse();
  return parseSnapshot(decodeJson(bytes.subarray(0, end)));
}
