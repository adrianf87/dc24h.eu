#!/usr/bin/env bash
set -Eeuo pipefail
. /etc/os-release
test "$ID" = debian

if [[ "$VERSION_ID" == 11 ]]; then
  # Install native Bullseye libraries and use the Linux amd64 headless shell
  # selected by the locked Playwright version's Debian 12 download entry.
  bash .github/scripts/install-ci-deps.sh fonts-liberation libasound2 libatk1.0-0 libatk-bridge2.0-0 \
    libatspi2.0-0 libcairo2 libcups2 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0 libnspr4 libnss3 \
    libpango-1.0-0 libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2
  cd webadmin
  PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=debian12-x64 npx --no-install playwright install --only-shell chromium
else
  cd webadmin
  npx --no-install playwright install --with-deps chromium
fi

timeout 60s node --input-type=module <<'JS'
import assert from "node:assert/strict";
import { chromium } from "@playwright/test";

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.setContent("<title>Debian Chromium preflight</title>");
  assert.equal(await page.title(), "Debian Chromium preflight");
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
  } });
  console.log(`Chromium ${browser.version()} launch and virtual WebAuthn passed`);
} finally {
  await browser.close();
}
JS
