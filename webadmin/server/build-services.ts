import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const { config } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const profiles = {
  windows: ["windows-local"],
  "windows-stage4": ["windows-stage4", "windows-stage4-database"],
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
  packages: profile === "windows-stage4" ? "bundle" : "external",
  banner: profile === "windows-stage4" ? {
    js: 'import { createRequire } from "node:module"; const require = createRequire(import.meta.url);',
  } : undefined,
  outExtension: { ".js": ".mjs" },
  outdir: join(root, config.stage4_bundle_dir),
});
if (profile === "windows-stage4") {
  const dependencies = ["denque", "iconv-lite", "lru-cache", "mariadb", "nodemailer", "safer-buffer"];
  const notices = dependencies.map(name => {
    const file = name === "lru-cache" ? "LICENSE.md" : "LICENSE";
    return `## ${name}\n\n` + readFileSync(join(root, "node_modules", name, file), "utf8").trim();
  });
  writeFileSync(join(root, config.stage4_bundle_dir, "windows-stage4-third-party.txt"), notices.join("\n\n") + "\n");
}
