import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";

if (!process.argv[2]) throw new Error("Expected the hub executable");
const hub = resolve(process.argv[2]);
if (process.platform === "win32") {
  if (!process.argv[3]) throw new Error("Expected the Windows integration fixture");
  const { windowsIntegration } = await import("./windows-hub.ts");
  await windowsIntegration(hub, resolve(process.argv[3]));
} else {
  const root = resolve(import.meta.dirname, "..");
  const result = spawnSync(join(dirname(hub), "webadmin_live_process_tests"), [hub, root, process.execPath], { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}
