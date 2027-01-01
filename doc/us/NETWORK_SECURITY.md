# Network security — alpha-0.9.3

TCP connection protection, timeouts and buffer limits. This increment caps the kernel listen queue and, on each accepted socket the hub keeps, the kernel send and receive buffers and the TCP user timeout. The branch starts from main `95abd7e`. The branch name is `alpha-0.9.3`.

Application idle, handshake, partial-frame, login, output and close timeouts already exist. So do per-address admission, frame and login budgets, the 16384-byte parser frame cap, the 8192-byte application read and the output queues. This increment does not replace them. It is not a bandwidth cap, not DDoS protection, and it does not close residual threat T13.

## Listen backlog

`listen` uses `listen_backlog` (128) instead of `SOMAXCONN`. The kernel may still apply a smaller `somaxconn`. The existing process test opens 48 peers at once, and that burst fits in this queue. The listener socket itself does not receive the per-connection buffer cap. A small listener buffer would not reliably cap the accepted sockets and could shrink the accept queue.

## Accepted sockets

`protect_tcp_socket` runs only after a session id is acquired and before TLS, and only for a socket the hub will keep. Excess connections, bans and admission failures still close the socket before this call.

The call sets:

- `SO_RCVBUF` and `SO_SNDBUF` to `socket_buffer_bytes` (65536). Linux reports a value from the request up to twice the request, because it accounts for bookkeeping overhead. The unit test accepts that closed range.
- `TCP_USER_TIMEOUT` to a fixed `120000` milliseconds. The kernel deadline is independent of the application idle timeout, which currently defaults to 600 seconds.

`TCP_USER_TIMEOUT` bounds stalled TCP delivery. The application idle timer tracks reads before login and both reads and writes after login. With idle Off, a ready peer can occupy a connection and session slot indefinitely while there is no outstanding traffic toward that peer. [Idle timeout configuration](CONFIGURATION.md)

A bad descriptor, a timeout outside 1–86400000 ms, or a failed `setsockopt` returns false. An earlier option in the same call may already have been applied. The caller then releases the peer admission, counts one ordinary rejection, emits the rate-limited warning `TCP socket protection failed; peer rejected`, and closes the socket. The warning shares the existing five-second budget. The reactor continues and consumes the rejected connection's transport token.

The application read buffer `read_buffer_bytes` is 8192 bytes. The current accept and read batches are described in [Network](NETWORK.md). The private API uses a Unix socket.

After a successful Linux ADCS handshake, the hub requests a prompt ACK and enables
TCP_NODELAY for the connection. This reduces delays between small TLS records
during ADC negotiation. TCP_NODELAY can send more small segments.

## Unchanged

Schema v9 is unchanged. No status counter, WebAdmin page, language string, INI key or Apache setting is added. Check status stays on GitHub-hosted Ubuntu 24.04. HTTP/2, OCSP, automatic renewal and a public authenticated gateway remain unimplemented. A client that passes admission can still spend CPU on TLS and password hashing. Kernel buffer caps are not a byte-bandwidth cap.

`network.unit` checks the socket constants, rejects a bad descriptor and a zero kernel timeout, and checks both buffer options and `TCP_USER_TIMEOUT` on one loopback TCP socket.

The close-deadline process fixture forces a 1024-byte server send buffer, checks the production `TCP_USER_TIMEOUT` on accepted sockets and exercises the output and terminal drain deadlines with idle Off.
