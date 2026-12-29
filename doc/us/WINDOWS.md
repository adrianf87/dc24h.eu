# Windows Server 2022 and 2025 x64

Build 92 introduces an experimental Windows profile. The native hub shares C++20 ADC login, Tiger/192, accounts, chat, search, transfers, bans, quotas, SQL migrations and OpenSSL policy with Linux. Winsock and an IOCP loop own the Windows connections. TLS uses memory BIOs so a 64-bit socket never passes through an integer file descriptor. The Linux service keeps its epoll reactor.

The Windows profile supports a console process, a Service Control Manager service and local read-only WebAdmin health and status. Stage IV administration, the remote gateway, automated certificate renewal, Linux backup utilities and the Linux installer remain Linux features. The two profiles have separate installation inventories. Production approval requires qualification on both Windows Server images.

## Build from one checkout

Use Node.js 24 and PowerShell 7.4 or newer. From the repository root build the React/TypeScript panel and the local Node adapter.

```powershell
npm --prefix webadmin ci --no-audit --no-fund
npm --prefix webadmin run build
npm --prefix webadmin run build:windows
```

In an up-to-date MSYS2 UCRT64 shell run the following commands. Use a separate directory for each toolchain. The [Windows workflow](../../.github/workflows/windows.yml) also runs the two dependency-free C++20 tests in `cmake/portable` with MSVC.

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,libgcrypt,libutf8proc,openssl,libmariadbclient,nlohmann-json}
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel 4
ctest --test-dir build-win --output-on-failure --no-tests=error
./build-win/dc24h.exe --version
./build-win/dc24h.exe
```

The default console listens on `127.0.0.1:1511` for ADC. Stop with Ctrl+C. A separate build with `-DDC24H_ENABLE_DATABASE=OFF` rejects any database configuration. Package the same revision in PowerShell, adjusting the MSYS2 bin directory if necessary.

```powershell
./packaging/windows/package.ps1 -Build build-win -Runtime C:\msys64\ucrt64\bin -Destination build-package
./build-package/install.ps1 -VerifyOnly
```

## Install and update

Use a trusted ZIP from the intended commit. The SHA-256 inventory detects changes within the package. Verify the source separately before running scripts as administrator. Extract to a new directory. In elevated PowerShell run `./install.ps1` from that directory. The script installs the `dc24h` service under `NT SERVICE\dc24h`, starts it and checks the reported version through the private pipe.

- `%ProgramFiles%\dc24h` holds the EXE, dependent DLLs, WebAdmin, SQL catalog, translations and [profile](../../packaging/windows/profile.json).
- `%ProgramData%\dc24h` holds `dc24h.json`, `api.token` and the installed inventory. Keep private files on a local drive with one link, no reparse points, and access confined to SYSTEM, Administrators and the service. When adding a secret to this directory, inherit its ACL and use `icacls.exe <file> /setowner *S-1-5-32-544` in elevated PowerShell.
- Start the panel with `node "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"` from an authorized account. Open `http://127.0.0.1:5173/`. If you change `api_token_file` in the hub configuration, set `DC24H_API_TOKEN_FILE` to the same token's absolute path before starting the panel. Other local users may reach the read-only HTTP adapter. Use a trusted host. The native bridge authenticates the pipe peer and verifies the response. The token stays outside the web root and the browser.

Back up data and private files before an update. Close the local panel, extract the new package and run its installer. Build 93 accepts an installed Build 92 or Build 93 with matching migration levels. The installer verifies both inventories, waits for the service process to stop, swaps directories and checks the new hub through the configured token. After a successful check it restores the prior service state. A failed startup or status check restores the former directory and restarts a previously running service. Compatible updates leave SQL, secrets, ACLs and operator settings in place. Cross-platform upgrades and automatic schema changes are unsupported.

The installer refuses concurrent `dc24h` installation or upgrade attempts. After an unexpected termination, inspect the service, program directories and inventory before retrying. Rebuild the ZIP and inventory for every corrected Build 93 revision, including the EXE, DLLs and `windows-local.mjs` adapter. Migration levels remain 14 for the hub and 11 for WebAdmin.

## Configuration

Use `--config FILE` for the console. Service settings start from [dc24h.example.json](../../packaging/windows/dc24h.example.json). File paths resolve relative to the JSON file. Restart the service after changes with `Restart-Service dc24h`.

- Set `address` to an IPv4 or IPv6 literal. Set `adc_port` to zero for TLS only. For ADCS set a distinct positive `adcs_port`, `certificate` to a PEM server chain, and `private_key` to its protected PEM key. Keep at least one listener. The default TLS handshake timeout is 10 seconds.
- Console mode can omit `api_token_file`. The installed profile needs the generated 64-hex-character token for its health check. Test it with `dc24h.exe --status PATH_TO_TOKEN`.
- For local MariaDB add a `database` object with `name`, `user`, `port`, and `password_file`. Use a TLS-capable server such as the tested MariaDB 11.4.14. For a new empty hub database, stop the hub and run `dc24h.exe --config FILE --migrate` with migration privileges. Normal startup requires clean hub schema 14. WebAdmin migration 11 remains the Stage IV compatibility marker. Windows status does not need the Stage IV database.
- For registered accounts add `account_key_file` to `database` and enable ADCS. Use the existing protected 64-character lowercase hex key matching the enrolled credentials. Account and ban snapshots refresh on a SQL worker. A failed account refresh suspends registered access until revalidation.
