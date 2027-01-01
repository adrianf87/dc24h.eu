# Architecture history

[Back to the guide](ARCHITECTURE.md)

## Dependencies — alpha-0.9.17

`dependencies.audit` reads the dynamic section of the three hub binaries and compares it with the allowed sonames. It also checks the WebAdmin lockfile and the security tests CMake always registers. The hub executable does not gain a library for this check. See [Dependencies](DEPENDENCIES.md).

## Stress testing — alpha-0.9.16

`dc24h_stress` repeats the existing frame, peer, login, chat and session limits for a fixed number of rounds and checks that occupancy returns to zero. The hub executable does not link this library and does not run it at startup. See [Stress testing](STRESS.md).

## Memory safety — alpha-0.9.15

`DC24H_SANITIZER` selects AddressSanitizer, UndefinedBehaviorSanitizer or ThreadSanitizer for the whole build. The normal build leaves the switch empty. See [Memory safety](MEMORY_SAFETY.md).

## Optimization — alpha-0.9.14

Routed frames use one `std::make_shared` allocation for the frame and its control block. The initial user list keeps the encoding measured for its output budget, and login queues those bytes. See [Optimization](OPTIMIZATION.md).

## Profiling — alpha-0.9.13

`dc24h_profile` times `allows`, `moderate` and the existing role predicates for a fixed input sequence, then names the slowest stage. The hub executable does not link this library and does not run it at startup. See [Profiling](PROFILING.md).

## Benchmark — alpha-0.9.12

`dc24h_benchmark` times `allows` and `moderate` for a fixed input sequence. The hub executable does not link this library and does not run it at startup. See [Benchmark](BENCHMARK.md).

## Process sample — alpha-0.9.11

The status route reads `/proc/self/stat` on the API thread and copies session gauges and latency samples from the reactor. The existing `dashboard` object is unchanged. See [Monitoring](MONITORING.md).

## Logging security — alpha-0.9.10

The logger creates a mode `0600` file or appends to an existing file with that mode, one link and the same owner. Security outcomes use a separate 32-record window and do not include peer data. See [Logging security](LOGGING_SECURITY.md).

## System security — alpha-0.9.9

The shipped unit is `Type=simple` and starts the same foreground process. systemd applies the sandbox; the process still stops on SIGTERM and still does not install itself. See [System security](SYSTEM_SECURITY.md).

## Database security — alpha-0.9.8

`backup` starts `START TRANSACTION WITH CONSISTENT SNAPSHOT`, writes a private checksummed file, and rolls the snapshot back. `restore` checks the trailer before any SQL and inserts into empty application tables. A lost commit acknowledgement stays `outcome_unknown`. See [Database security](DATABASE_SECURITY.md).

## API security — alpha-0.9.7

`AccessGate::authorize` compares the session id and the CSRF secret on every maintenance call, including a read. The password proof does not call `authorize`. The loopback adapter refuses a presented grant that lacks both values before it opens the Unix socket. Status and health stay bearer-only. See [API security](API_SECURITY.md).

## Account security — alpha-0.9.6

`AdcAuthenticationDirectory::prepare` identifies the account and leaves the ADC secret sealed. `LoginHub` calls `open_challenge` only after the account ban check and `admit_account`. Enrollment refuses an identical account and ADC password after the scrypt proof. The Unix API socket is unchanged. See [Account security](ACCOUNT_SECURITY.md).

## TLS security — alpha-0.9.5

`adcs::Context` in `dc24h_adcs` applies the leaf policy and the AEAD cipher list when the TLS context is created, before listeners open. `--check-config` uses the same constructor. The Unix API socket is unchanged. See [TLS security](TLS_SECURITY.md).

## Traffic limits — alpha-0.9.4

`PresenceGuard` in `dc24h_adc` sits on each connection. `LoginHub` charges a NORMAL INF update before `InfUpdates::apply`. A denial skips apply and relay. The Unix API socket is unchanged. See [Traffic limits](TRAFFIC_LIMITS.md).

## Network security — alpha-0.9.3

`protect_tcp_socket` in `dc24h_network` sets `SO_RCVBUF`, `SO_SNDBUF` and `TCP_USER_TIMEOUT` on a kept accepted socket before TLS. The listen backlog is 128. The user timeout is the existing idle timeout. A failure releases the peer admission and closes the socket. The Unix API socket is unchanged. See [Network security](NETWORK_SECURITY.md).

## ADC security — alpha-0.9.2

`dc24h_adc` exposes `control_message`. `ConnectionStateMachine::observe` calls it after the command name matches the kind and before state, source and sequence checks. The function is the same direction, type and command gate. Argument syntax stays in the parser. Routed status outside NORMAL remains a state-machine check. See [ADC security](ADC_SECURITY.md).

## Threat model — alpha-0.9.1

The trust boundaries of the hub listener, the ADC session, the private Unix sockets, the loopback adapter and the local Apache examples are recorded in [Threat model](THREAT_MODEL.md). This increment does not move those boundaries.

## Security sessions — alpha-0.8.15

The maintenance access gate still holds four in-memory slots. A proof now returns a public session id and a CSRF secret with the grant. Writes check both secrets on that slot. A per-session counter limits that grant to 24 requests in 10 seconds. The serving hub's status and health routes are unchanged. See [Security sessions](SECURITY_SESSIONS.md).

## Apache2 reverse proxy — alpha-0.8.14

Another installed example keeps that TLS policy and proxies an allowlisted WebAdmin API to the loopback HTTP adapter. Client credentials and forwarded identity are removed first. The Unix API socket and the service token stay outside Apache. The hub's admission identity is unchanged. See [APACHE2_PROXY.md](APACHE2_PROXY.md).
