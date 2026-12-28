import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer as createVite } from "vite";

if (process.argv.includes("--fixtures")) {
  delete process.env.DC24H_API_BRIDGE;
  delete process.env.DC24H_API_SOCKET;
  delete process.env.DC24H_API_TOKEN_FILE;
  process.env.DC24H_DEV_ADMIN = "1";
} else {
  delete process.env.DC24H_DEV_ADMIN;
}

const cacheDir = await mkdtemp(join(tmpdir(), "dc24h-vite-test-"));
const http = createServer();
let vite;
const boot = (async () => {
  vite = await createVite({
    cacheDir,
    envDir: false,
    server: { middlewareMode: true, ws: { server: http }, hmr: false, watch: null },
  });
  http.on("request", vite.middlewares);
  const started = once(http, "listening");
  http.listen(0, "127.0.0.1");
  await started;
})();

async function stop() {
  await boot.catch(() => {});
  if (http.listening) {
    http.close();
    http.closeAllConnections();
  }
  try {
    await vite?.close();
  } finally {
    await rm(cacheDir, { recursive: true, force: true });
  }
}
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
try {
  await boot;
  if (http.listening) console.log("WebAdmin test server ready http://127.0.0.1:" + http.address().port);
} catch (error) {
  console.error(error instanceof Error ? error.message : "Vite startup failed");
  process.exitCode = 1;
  await stop();
}
