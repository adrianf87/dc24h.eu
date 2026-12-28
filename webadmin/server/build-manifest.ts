import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { WEBADMIN_VERSION } from "../src/lib/status.ts";

const source = join(import.meta.dirname, "../..");
const dist = join(source, "webadmin/dist");
const git = (...args: string[]) => spawnSync("git", args, { cwd: source, encoding: "utf8" });
const revision = git("rev-parse", "--verify", "HEAD");
const status = git("status", "--porcelain", "--untracked-files=normal", "--", "webadmin");
const files: Record<string, string> = {};
for (const entry of readdirSync(dist, { recursive: true, withFileTypes: true })
  .filter(entry => !entry.isDirectory())) {
  if (!entry.isFile()) throw new Error("Unexpected entry in WebAdmin dist");
  const path = join(entry.parentPath, entry.name);
  const key = relative(dist, path).split(sep).join("/");
  if (key === ".dc24h-build.json") continue;
  files[key] = createHash("sha256").update(readFileSync(path)).digest("hex");
}

writeFileSync(join(dist, ".dc24h-build.json"), JSON.stringify({
  schema: 1,
  version: WEBADMIN_VERSION,
  commit: revision.status === 0 ? revision.stdout.trim() : null,
  clean: status.status === 0 && !status.stdout,
  files,
}, null, 2) + "\n");
