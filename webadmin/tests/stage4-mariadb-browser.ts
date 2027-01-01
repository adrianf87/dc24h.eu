import assert from "node:assert/strict";
import { request } from "node:http";

export function stage4FixtureBrowser(origin: string, port: number, ip: string) {
  const cookies = new Map<string, string>();
  let csrf = "";
  const fetchApi = async (path: string, data?: object, useCsrf = true) => {
    const text = data ? JSON.stringify(data) : null;
    const response = await new Promise<{ status: number; cookies: string[]; json: Record<string, unknown> }>(
      (resolve, reject) => {
        const connection = request({ hostname: "127.0.0.1", port, path: "/stage4/v1/" + path,
          method: text ? "POST" : "GET", headers: {
            host: "127.0.0.1:4278", origin,
            "x-dc24h-stage4-ip": ip, cookie: [...cookies].map(([k, v]) => k + "=" + v).join("; "),
            ...(text ? { "content-type": "application/json", "content-length": Buffer.byteLength(text),
              ...(useCsrf ? { "x-dc24h-stage4-csrf": csrf } : {}) } : {}),
          },
        }, incoming => {
          const chunks: Buffer[] = [];
          incoming.on("data", part => chunks.push(part as Buffer));
          incoming.on("error", reject);
          incoming.on("end", () => {
            try {
              resolve({ status: incoming.statusCode!, cookies: incoming.headers["set-cookie"] ?? [],
                json: JSON.parse(Buffer.concat(chunks).toString()) as Record<string, unknown> });
            } catch (error) { reject(error); }
          });
        });
        connection.on("error", reject);
        connection.end(text);
      });
    const { json } = response;
    for (const item of response.cookies) {
      const [name, value] = item.split(";")[0]!.split("=");
      const attributes = item.split(";").slice(1).map(attribute => attribute.trim().toLowerCase());
      assert(attributes.includes("secure") && attributes.includes("httponly") &&
        attributes.includes("samesite=strict") && attributes.includes("path=/"));
      assert(!attributes.some(attribute => attribute.startsWith("domain=")));
      if (value) cookies.set(name!, value);
      else cookies.delete(name!);
    }
    if (typeof json.csrf === "string") csrf = json.csrf;
    return { status: response.status, json };
  };
  const send = async (path: string, data: object) => {
    assert.equal((await fetchApi("challenge")).status, 200);
    return fetchApi(path, data);
  };
  return { request: fetchApi, send, cookies };
}
