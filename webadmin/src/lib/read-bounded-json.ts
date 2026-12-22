import { isJsonContentType } from "./json-content-type";

export async function readBoundedJson(response: Response, maxBytes = 16_384): Promise<unknown> {
  if (!isJsonContentType(response.headers.get("content-type"))) {
    void response.body?.cancel().catch(() => {});
    throw new Error("Invalid content type");
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Missing body");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "", size = 0;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > maxBytes) throw new Error("Response too large");
      text += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    void reader.cancel().catch(() => {});
  }
}
