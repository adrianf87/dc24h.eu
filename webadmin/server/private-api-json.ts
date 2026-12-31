import type { IncomingMessage } from "node:http";
import { isJsonContentType } from "../src/lib/json-content-type.ts";

export class InvalidPrivateApiResponse extends Error {
  constructor() { super("invalid_api_response"); }
}

export class PublicUpstreamError extends Error {
  constructor(readonly status: number, readonly code?: unknown) { super("upstream_denied"); }
}

export function decodeJson(bytes: Buffer): unknown {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

export function readPrivateApiJson(response: IncomingMessage, maxBytes: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bytes = 0;
    let failed = false;
    const scrub = () => {
      for (const chunk of chunks) chunk.fill(0);
      chunks.length = 0;
    };
    const fail = (error: Error) => {
      failed = true;
      scrub();
      reject(error);
    };
    response.once("error", fail);
    response.once("close", () => {
      if (!response.readableEnded && !failed) fail(new Error("incomplete_api_response"));
    });

    // Keep this handler active until the response is closed so bytes already
    // arriving with rejected headers are erased while the caller aborts it.
    response.on("data", (part: Buffer) => {
      if (failed || bytes + part.length > maxBytes) {
        part.fill(0);
        if (!failed) fail(new InvalidPrivateApiResponse());
        return;
      }
      bytes += part.length;
      chunks.push(part);
    });
    // Node's ordinary headers object discards repeated Content-Type fields.
    const mediaTypes = response.headersDistinct["content-type"];
    const declaredBytes = response.headersDistinct["content-length"]?.[0];
    if (mediaTypes?.length !== 1 || !isJsonContentType(mediaTypes[0]) ||
        (declaredBytes !== undefined && Number(declaredBytes) > maxBytes)) {
      fail(new InvalidPrivateApiResponse());
      return;
    }
    response.once("end", () => {
      if (failed) return;
      if (!response.complete) {
        fail(new Error("incomplete_api_response"));
        return;
      }
      let assembled: Buffer | undefined;
      try {
        assembled = Buffer.concat(chunks, bytes);
        resolve(decodeJson(assembled));
      } catch {
        reject(new InvalidPrivateApiResponse());
      } finally {
        assembled?.fill(0);
        scrub();
      }
    });
  });
}
