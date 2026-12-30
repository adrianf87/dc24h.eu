import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const webadmin = join(root, "webadmin");
const manifestName = ".dc24h-build.json";
const viteManifestName = ".dc24h-vite.json";
// CMake builds the native WebAdmin verifier during configuration.
const commandTimeoutMs = 90_000;
const digest = data => createHash("sha256").update(data).digest("hex");

function run(command, args) {
  execFileSync(command, args, { cwd: root, stdio: "inherit", timeout: commandTimeoutMs });
}

function install(folder) {
  const build = join(folder, "cmake");
  const prefix = join(folder, "custom prefix");
  const apacheOptions = [
    ...(process.env.APACHE2_EXECUTABLE ? ["-DAPACHE2_EXECUTABLE=" + process.env.APACHE2_EXECUTABLE] : []),
    ...(process.env.APACHE2_MODULE_DIR ? ["-DAPACHE2_MODULE_DIR=" + process.env.APACHE2_MODULE_DIR] : []),
  ];
  run("cmake", ["-S", root, "-B", build, "-DBUILD_TESTING=ON", "-DDC24H_INSTALL_WEBADMIN=ON", ...apacheOptions]);
  run("cmake", ["--build", build, "--target", "apache_static_preview", "--parallel", String(availableParallelism())]);
  const assets = join(prefix, "share/dc24h/webadmin");
  mkdirSync(assets, { recursive: true });
  writeFileSync(join(assets, "stale.css"), "old asset");
  writeFileSync(join(assets, "local-note.txt"), "existing operator file");
  const args = ["--install", build, "--component", "WebAdmin", "--prefix", prefix];
  const backupDirectory = join(assets, "..");
  const backups = () => readdirSync(backupDirectory).filter(name => name.startsWith(".webadmin-"));
  run("cmake", args);
  assert.equal(existsSync(join(assets, "stale.css")), false);
  assert.deepEqual(readFileSync(join(assets, viteManifestName)), readFileSync(join(webadmin, "dist", viteManifestName)));
  const initial = backups();
  assert.equal(initial.length, 1);
  assert.equal(readFileSync(join(backupDirectory, initial[0], "webadmin/local-note.txt"), "utf8"), "existing operator file");
  run("cmake", args);
  assert.deepEqual(backups(), initial);
  return { build, configs: join(prefix, "etc/dc24h"), assets, update: ["cmake", ...args] };
}

function addPreviousBuildAssets(assets) {
  const manifest = join(assets, manifestName);
  const release = JSON.parse(readFileSync(manifest, "utf8"));
  release.version = "previous-fixture";
  release.commit = "0".repeat(40);
  const preview = join(assets, "preview.html");
  let markup = readFileSync(preview, "utf8");
  for (const [extension, content] of [
    ["js", "window.dc24hPreviousBuild = true;"],
    ["css", ":root { --dc24h-previous-build: present; }"],
  ]) {
    const checksum = digest(content);
    const name = "assets/previous-" + checksum.slice(0, 12) + "." + extension;
    writeFileSync(join(assets, name), content);
    release.files[name] = checksum;
    const element = extension === "js" ? '<script type="module" src="./' + name + '"></script>'
      : '<link rel="stylesheet" href="./' + name + '">';
    markup = markup.replace("</head>", element + "</head>");
  }
  writeFileSync(preview, markup);
  release.files["preview.html"] = digest(markup);
  writeFileSync(manifest, JSON.stringify(release));
}

function checkRejections(folder) {
  const checkout = join(folder, "checkout");
  run("git", ["clone", "--quiet", "--shared", root, checkout]);
  const revision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
  run("git", ["-C", checkout, "checkout", "--quiet", "--detach", revision]);
  const dist = join(checkout, "webadmin/dist");
  cpSync(join(webadmin, "dist"), dist, { recursive: true });
  const manifest = join(dist, manifestName);
  const original = readFileSync(manifest, "utf8");
  const config = ["-S", checkout, "-B", join(folder, "bad"), "-DBUILD_TESTING=OFF", "-DDC24H_INSTALL_WEBADMIN=ON"];

  function rejected(args, expected) {
    const result = spawnSync("cmake", args, { cwd: root, encoding: "utf8", timeout: commandTimeoutMs });
    if (result.error) throw result.error;
    assert.ok(result.status !== null && result.status !== 0 && result.stderr.includes(expected), result.stdout + result.stderr);
  }

  rmSync(manifest);
  rejected(config, manifestName);
  for (const [field, value] of [["version", "0.0.0"], ["commit", "0".repeat(40)]]) {
    writeFileSync(manifest, JSON.stringify({ ...JSON.parse(original), [field]: value }));
    rejected(config, "must match the clean WebAdmin sources");
  }
  writeFileSync(manifest, original);
  const script = readdirSync(join(dist, "assets")).find(path => path.endsWith(".js"));
  assert.ok(script, "Expected a compiled JavaScript asset");
  const asset = join(dist, "assets", script);
  const contents = readFileSync(asset);
  rmSync(asset);
  rejected(config, "does not match the files");
  writeFileSync(asset, contents);
  run("cmake", config);

  const prefix = join(folder, "rejected-prefix");
  const installArgs = ["--install", join(folder, "bad"), "--component", "WebAdmin", "--prefix", prefix];
  const viteManifest = join(dist, viteManifestName);
  const viteContents = readFileSync(viteManifest);
  writeFileSync(viteManifest, "{}\n");
  rejected(installArgs, "checksum does not match");
  writeFileSync(viteManifest, viteContents);
  writeFileSync(asset, Buffer.concat([contents, Buffer.from("\n")]));
  rejected(installArgs, "checksum does not match");
  writeFileSync(asset, contents);
  writeFileSync(join(dist, "extra.txt"), "unexpected file");
  rejected(installArgs, "does not match the files");
  assert.equal(existsSync(prefix), false);
}

function testInBrowser({ build, configs, assets, update }) {
  execFileSync(join(build, "apache_static_preview"), [
    join(configs, "apache2-webadmin.conf.example"), join(configs, "apache2-webadmin-https.conf.example"),
    assets, process.execPath, "tests/static-preview.mjs", ...update,
  ], { cwd: webadmin, stdio: "inherit" });
}

const folder = mkdtempSync(join(tmpdir(), "dc24h-apache-preview-"));
try {
  chmodSync(folder, 0o755);
  const installResult = install(folder);
  checkRejections(folder);
  addPreviousBuildAssets(installResult.assets);
  testInBrowser(installResult);
} finally {
  rmSync(folder, { recursive: true, force: true });
}
