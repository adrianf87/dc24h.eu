import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";
import { isBuiltin } from "node:module";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const { config } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const profiles = {
  windows: ["windows-local"],
  "windows-stage4": ["windows-stage4", "windows-stage4-database"],
  "windows-remote": ["windows-remote", "remote-private-init", "remote-mfa-tool", "remote-passkey-recovery",
    "remote-audit-archive", "remote-incident-journal"],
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
const bundleDependencies = profile === "windows-stage4" || profile === "windows-remote";
const compilation = await build({
  absWorkingDir: root,
  entryPoints: profiles[profile].map(name => join("server", name + ".ts")),
  bundle: true,
  platform: "node",
  target: profile === "remote" || profile === "tools" ? "node22" : "node24",
  format: "esm",
  packages: bundleDependencies ? "bundle" : "external",
  metafile: profile === "windows" || profile === "windows-remote",
  banner: bundleDependencies ? {
    js: 'import { createRequire as dc24hBundleRequire } from "node:module"; const require = dc24hBundleRequire(import.meta.url);',
  } : undefined,
  outExtension: { ".js": ".mjs" },
  outdir: join(root, config.stage4_bundle_dir),
});
if (profile === "windows" && compilation.metafile) {
  // The installed local panel runs without node_modules.
  for (const output of Object.values(compilation.metafile.outputs)) {
    for (const entry of output.imports) {
      if (entry.external && !isBuiltin(entry.path))
        throw Error("Unexpected Windows local WebAdmin dependency " + entry.path);
    }
  }
}
if (profile === "windows-stage4") {
  const dependencies = ["denque", "iconv-lite", "lru-cache", "mariadb", "nodemailer", "safer-buffer"];
  const notices = dependencies.map(name => {
    const file = name === "lru-cache" ? "LICENSE.md" : "LICENSE";
    return `## ${name}\n\n` + readFileSync(join(root, "node_modules", name, file), "utf8").trim();
  });
  writeFileSync(join(root, config.stage4_bundle_dir, "windows-stage4-third-party.txt"), notices.join("\n\n") + "\n");
}
if (profile === "windows-remote" && compilation.metafile) {
  const dependencies = new Set(["node-api-headers"]);
  for (const file of Object.keys(compilation.metafile.inputs)) {
    const dependency = /^node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(file.replaceAll("\\", "/"))?.[1];
    if (dependency) dependencies.add(dependency);
  }
  const notices = [...dependencies].sort().map(name => {
    const directory = join(root, "node_modules", name);
    for (const file of ["LICENSE", "LICENSE.md", "LICENSE.txt", "license", "license.md"]) {
      try { return `## ${name}\n\n` + readFileSync(join(directory, file), "utf8").trim(); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    }
    throw Error("Missing bundled dependency license for " + name);
  });
  writeFileSync(join(root, config.stage4_bundle_dir, "windows-remote-third-party.txt"), notices.join("\n\n") + "\n");
}
