# Apache2 HTTPS static preview

The [HTTPS example](../../config/apache2-webadmin-https.conf.example), introduced in alpha-0.1.11 and hardened in RC.2 Build 58, serves the production WebAdmin build in static preview mode. It provides a configurable HTTP-to-HTTPS redirect, TLS 1.2/1.3, separate cipher lists, certificate paths and security headers. Use the [HTTPS proxy guide](APACHE2_PROXY.md) for the separate loopback API adapter.

## Files and prerequisites

- `config/apache2-webadmin-https.conf.example` configures HTTP port 80 and HTTPS port 443 with `dc24h.eu` as the example hostname.
- `config/apache2-webadmin.conf.example` serves the standalone loopback HTTP preview on port 8080.

The Stage IV installer also ships both static preview templates in `/opt/dc24h/config` during installation and upgrade.
- `webadmin/dist/` contains the production build. Use the Node/npm toolchain from [WEBADMIN.md](WEBADMIN.md).
- Use Apache 2.4.42 or later with OpenSSL 1.1.1 or later and the ssl, headers, alias, dir, mime, authz_core and authz_host modules.

Debian and Ubuntu configure the listeners in `ports.conf`. Check the actual addresses and ports before enabling the site. On a dedicated Apache instance, bind HTTPS to `127.0.0.1:443` and optionally `[::1]:443` in the listener and virtual-host configuration. On a shared instance, use a dedicated address or port if the existing listeners must serve other sites.

Set both `DocumentRoot` and `Directory` to the installed WebAdmin directory, which defaults to `/usr/local/share/dc24h/webadmin`. Give Apache workers read access and reserve write access for the installer or operator. Keep certificates, configuration, tokens, logs and other operational files outside this directory.

## Build and installation

```sh
npm --prefix webadmin ci
npm --prefix webadmin run build
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DDC24H_INSTALL_WEBADMIN=ON
cmake --build build-release --parallel 2
sudo cmake --install build-release --prefix /usr/local
```

Build the frontend from the same clean Git checkout used for installation. CMake verifies the build manifest and publishes the complete tree atomically. Apache sees a fresh document root, and the previous tree is retained privately beside it. Both example files are included in the optional `WebAdmin` installation component. A default C++ install also ships the HTTPS template in `etc/dc24h`.

## Customize and enable on Debian or Ubuntu

Set both `ServerName` entries and the fixed redirect destination to the certificate hostname. The permanent 301 redirect preserves the path and query even when the request uses a different Host header. Use `Redirect temp` for a 302 during configuration testing to avoid caching the redirect permanently.

Replace `SSLCertificateFile` and `SSLCertificateKeyFile` with the applicable paths. The defaults are `/etc/dc24h/webadmin-tls/fullchain.pem` and `/etc/dc24h/webadmin-tls/privkey.pem`. Put the leaf first, followed by its intermediate certificates. The certificate must cover the selected hostname. Keep the key outside the document root and Git with mode 0600 for the Apache startup identity.

```sh
sudo a2enmod ssl headers alias
sudo install -m 0644 /usr/local/etc/dc24h/apache2-webadmin-https.conf.example \
  /etc/apache2/sites-available/dc24h-webadmin-https.conf
sudoedit /etc/apache2/sites-available/dc24h-webadmin-https.conf
```

Check expiry and compare the two public-key hashes before enabling the site.

```sh
openssl x509 -in /etc/dc24h/webadmin-tls/fullchain.pem -noout -subject -issuer -dates -checkend 0
openssl x509 -in /etc/dc24h/webadmin-tls/fullchain.pem -pubkey -noout |
  openssl pkey -pubin -outform DER | openssl dgst -sha256
sudo openssl pkey -in /etc/dc24h/webadmin-tls/privkey.pem -pubout -outform DER |
  openssl dgst -sha256
sudo a2ensite dc24h-webadmin-https
sudo apache2ctl configtest && sudo systemctl reload apache2
```

Confirm the certificate name and full chain served by the selected virtual host after provisioning or renewal. With a trusted CA and the example hostname, run `curl --resolve dc24h.eu:443:127.0.0.1 https://dc24h.eu/`.

## Access and response policy

The HTTPS site requires both the client address and the underlying TCP peer to be on IPv4 or IPv6 loopback. `AuthMerging And` combines the URL requirement with existing authorization rules. The site serves `preview.html`, the favicon and flat CSS and JS paths under `/assets/`, with a check that each URL maps to its expected file in the document root. `Options None` clears inherited indexes, symlink following and other directory options. The API namespaces, other application entry points, hidden paths and common secret suffixes return 403.

Use direct loopback access. A tunnel or public reverse proxy connecting from loopback can make remote users appear local if it hides the original address. Keep such forwarding off this site and review global Apache mappings and virtual-host selection on shared listeners. See [Apache authorization by host](https://httpd.apache.org/docs/2.4/mod/mod_authz_host.html#reqlocal) and [configuration section merging](https://httpd.apache.org/docs/2.4/sections.html#merging).

TLS 1.2 uses ECDHE and AEAD suites, and TLS 1.3 has its own AEAD list. TLS compression and session tickets are disabled. The preview enforces same-origin scripts and CSS, blocks form submissions and framing, and restricts camera, microphone, geolocation, payment and USB through Permissions-Policy. HTTPS responses, including errors, carry HSTS with `max-age=300`. See [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html).

## Automated verification

```sh
cmake -S . -B build -DBUILD_TESTING=ON -DDC24H_REQUIRE_APACHE_TESTS=ON
ctest --test-dir build -R '^apache2\.https$' --no-tests=error --output-on-failure
npm --prefix webadmin run test:static-preview
```

CMake registers the HTTPS test when Apache, its modules and OpenSSL are present. CI requires those dependencies and both address-family checks. The protocol tests use independent loopback listeners and disposable certificates. They verify inherited aliases and symlink restrictions, non-loopback source rejection, IPv6 loopback, bounded startup retries, TLS 1.2/1.3 suites with RSA and ECDSA, and certificate expiry, chain, name and key handling.

Run the browser test after `npm ci`, `npm run build` and `npx playwright install chromium` in `webadmin`. It installs the verified production assets into a temporary prefix and exercises them through Apache HTTPS in Chromium. It checks JS and CSS responses, React rendering and navigation, API 403, security headers and the browser console.
