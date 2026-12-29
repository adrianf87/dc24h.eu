import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { localApiPlugin } from "./server/local-api.ts";

const revision = spawnSync("git", ["rev-parse", "--verify", "HEAD"], {
  cwd: import.meta.dirname, encoding: "utf8",
}).stdout?.trim();

export default defineConfig({
  base: "./",
  plugins: [react(), localApiPlugin()],
  define: {
    __WEBADMIN_DOC_REF__: JSON.stringify(revision && /^[a-f0-9]{40}$/.test(revision) ? revision : "main"),
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    cors: false,
    allowedHosts: ["localhost"],
    fs: {
      strict: true,
      allow: [import.meta.dirname],
      deny: [
        "**/.env*",
        "**/.git/**",
        "**/*.token",
        "**/*.password",
        "**/*.key",
        "**/*.pem",
        "**/*.crt",
      ],
    },
  },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
  build: {
    sourcemap: false, target: "es2022",
    // Keep the checksummed chunk inventory alongside the other build metadata.
    manifest: ".dc24h-vite.json",
    rollupOptions: { input: {
      local: resolve(import.meta.dirname, "index.html"),
      preview: resolve(import.meta.dirname, "preview.html"),
      remote: resolve(import.meta.dirname, "remote.html"),
    } },
  },
});
