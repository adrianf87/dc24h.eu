# ADCS / TLS — alpha-0.1.4

**Managed renewal:** The Ubuntu deployment supports reloading the certificate and key on the running hub through its private Unix API. New connections use the validated replacement, and active connections retain their established TLS state. [Automatic TLS renewal](TLS_AUTO_RENEWAL.md)

The local WebAdmin shows the keyprint of the leaf certificate used for new ADCS connections. Set `[hublist.identity] address` to the public `adcs://` endpoint serving this certificate to show a matching pinned connection link. The published keyprint changes with a successful TLS reload. Update saved pinned links when the certificate changes. [ADC-EXT KEYP](https://adc.sourceforge.io/ADC-EXT.html#_keyp_certificate_substitution_protection_in_conjunction_with_adcs) · [API status](API_ENDPOINTS.md)

In a loopback rehearsal, ncdc logged in with the link returned by the API before certificate rotation and with the updated link afterward. A connection using the old link stopped at the keyprint change prompt. The original session stayed connected and sent a message after the TLS reload.

**alpha-0.9.5 TLS security:** The hub checks the leaf before listen and limits the listener to TLS 1.2 and 1.3 AEAD. Clients still check the name and the trust chain. [ADCS certificate and cipher policy](TLS_SECURITY.md)

**Public Stage I client-trust clarification:** CA/hostname verification and explicitly trusted ADC KEYP SHA-256 certificate pinning are distinct client authentication modes. In particular, ncdc with a trusted `?kp=SHA256/...` may accept a certificate without a SAN matching the connection URL; the hub cannot infer whether a client checked the name. See the [Debian 13/ncdc acceptance matrix](PUBLIC_STAGE_I_NCDC.md). Public use still requires a separately approved certificate identity and deployment policy.

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

**Integration delivered in alpha-0.2.8:** [Guest login](ADC_LOGIN.md) attaches the state/SUP/SID/INF/Tiger stack to the actual C++ TCP/TLS reactor with bounded ordered output, nickname/CID admission, public presence and complete ncdc NORMAL/reconnect tests. Historical stage descriptions below retain their original scope; statements that transport attachment/output/login were still planned describe those earlier versions. Registered-user authentication, chat, search and transfer dispatch remain planned.

ADCS wraps the ADC byte stream in TLS; it does not add a second ADC dialect or STARTTLS upgrade. References: [ADC extensions / ADCS](https://dc-protocols.github.io/ADC-EXT.html), [OpenSSL nonblocking I/O](https://docs.openssl.org/3.5/man3/SSL_get_error/) and [SSL_accept](https://docs.openssl.org/3.5/man3/SSL_accept/).

`adcs::Context` loads a current PEM certificate chain and matching unencrypted PEM private key before opening ports. Each path must resolve to a regular file of at most 1 MiB. Managed renewal can use symlinks to rotate files. Invalid or mismatched credentials prevent startup. Managed listeners also check the expected DNS SAN and system trust. Clients independently verify the server's identity.

The transport supports TLS 1.2 and TLS 1.3 with the configured AEAD suites. Compression, renegotiation, the server's in-memory session cache and TLS session tickets are disabled. The listener requires an end-entity certificate. An explicit key-usage extension must permit digitalSignature for the configured ECDHE suites. Clients independently verify the certificate chain, expected host and trust anchor. ADC accounts and permissions are checked by the hub.

```sh
# TLS only; no plaintext listener is implicitly retained.
./build/dc24h --adcs-listen 127.0.0.1:1512 \
  --tls-cert /etc/dc24h/tls/fullchain.pem \
  --tls-key /etc/dc24h/tls/privkey.pem
```

Add explicit `--listen` options for mixed ADC/ADCS service. All listeners share the connection limit. The `max_tls_handshakes` and `max_tls_handshakes_per_ip` settings limit how many slots incomplete handshakes can use. The reactor retries TLS operations on the readiness requested by OpenSSL. It schedules buffered plaintext independently of socket readiness and drains readable data across bounded batches after hangup. [Negotiation limits](NEGOTIATION_SECURITY.md)

Use the full `adcs://host:port` URL with the hostname covered by the ADCS certificate. Every advertised DNS address (`A` or `AAAA`) should reach an ADCS listener. The client sends a TLS ClientHello after opening TCP. The handshake timer starts at acceptance and defaults to 10 seconds. An earlier login or idle deadline can end the attempt. If the hub reads no TLS bytes by the deadline, private JSONL records `handshake_timeout` with stage `no_tls_bytes_read`. If the client closes TCP before sending TLS bytes, the hub records `peer_closed`. [DC++ connection help](https://dcplusplus.sourceforge.io/webhelp/get_started.html) · [AirDC++](https://github.com/airdcpp-web/airdcpp-webclient)

`received_bytes` counts decrypted ADC bytes. The `handshakes` and `incomplete` counters track completed and interrupted TLS negotiations. After ADC login, successful reads and writes renew the idle timer. When the hub initiates closure, it sends `close_notify` after its final ADC output and waits for the peer alert within the same close deadline. A client that sends the alert first receives `close_notify` in reply. Fatal transport or TLS errors end the session immediately. [OpenSSL shutdown](https://docs.openssl.org/3.5/man3/SSL_shutdown/)

For a disposable local test certificate (never use the generated key as a production credential):

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=digitalSignature,keyEncipherment' \
  -addext 'extendedKeyUsage=serverAuth' \
  -keyout /tmp/dc24h-test-key.pem -out /tmp/dc24h-test-cert.pem
```

Keep private keys outside Git. On Linux use mode `0600` or `0640` with a restricted service group. The hub checks the file size and modification time after reading each PEM file. Managed certificates can use symbolic links. Restart the service to apply a replacement on an unmanaged listener. During service shutdown, the reactor waits up to 250 ms for the peer alert after sending its own, within the overall drain deadline. The test suite includes real ncdc ADCS negotiation. [Tests](TESTING.md)

TLS paths can now be configured in INI; relative paths use the INI directory. `--check-config` loads credentials without opening ports or a log. See [configuration](CONFIGURATION.md).

Since alpha-0.1.7, shared per-IP quotas apply before TLS-session allocation. Absolute deadlines are checked before a handshake may complete. See [SECURITY.md](SECURITY.md).
