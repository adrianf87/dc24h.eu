import { build } from "esbuild";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const { config } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const profiles = {
  windows: ["windows-local"],
  remote: ["remote-main"],
  tools: ["remote-private-init", "remote-mfa-tool", "remote-passkey-recovery"],
  public: ["public-main"],
  init: ["stage4-init"],
  enrollment: ["public-email-enroll-main"],
};
const profile = process.argv[2] as keyof typeof profiles;
if (!Object.hasOwn(profiles, profile) || config.stage4_bundle_dir !== "dist-server") {
  throw new Error("Invalid Stage IV build profile");
}
await build({
  absWorkingDir: root,
  entryPoints: profiles[profile].map(name => join("server", name + ".ts")),
  bundle: true,
  platform: "node",
  target: profile === "remote" || profile === "tools" ? "node22" : "node24",
  format: "esm",
  packages: "external",
  outExtension: { ".js": ".mjs" },
  outdir: join(root, config.stage4_bundle_dir),
});
