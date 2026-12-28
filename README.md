# c-http-server

A small, readable HTTP/1.1 and HTTP/1.0 static-file server written in ISO C11 on Linux using POSIX sockets and pthreads. It is built as a systems-programming and security-learning project with **no third-party HTTP or networking libraries**.

> **Warning:** This server is an educational project. It is **not** production-ready and is **not** hardened for public Internet exposure. It binds to loopback (`127.0.0.1`) by default.

## Features

- **Protocol subset:** HTTP/1.0 and HTTP/1.1; `GET` and `HEAD`; `Connection: close` (one request per TCP connection).
- **Strict byte-oriented parsing:** Single-SP request line, strict CRLF validation, case-sensitive method matching, case-insensitive header lookup, RFC 9112 `Host` and `Content-Length` rules, and bounded header/line/count limits.
- **Request framing safety:** Bounded parsing and discard of `Content-Length` and `chunked` transfer coding (including chunk extensions and strict trailer validation) even though non-empty request bodies are rejected by this static server. Rejects `Transfer-Encoding` + `Content-Length` combinations and HTTP/1.0 `Transfer-Encoding`.
- **Rooted static-file security:** Retains a document-root directory descriptor (`root_fd`) opened at startup and resolves validated, once-decoded paths component by component with `openat()` and `O_NOFOLLOW`. Serves regular files only (`fstat()`), opens final targets with `O_NONBLOCK` so FIFOs cannot stall workers, denies dotfiles and traversal segments, and never generates directory listings.
- **Bounded concurrency:** Fixed-size pthread worker pool backed by a bounded FIFO ring buffer. Returns best-effort `503 Service Unavailable` when saturated.
- **Monotonic deadlines & shutdown:** `poll()` with `CLOCK_MONOTONIC` absolute deadlines and an async-signal-safe self-pipe for prompt, orderly `SIGINT`/`SIGTERM` shutdown.
- **Safe responses & logging:** IMF-fixdate `Date` header, exact `Content-Length`, explicit MIME table, `X-Content-Type-Options: nosniff`, `MSG_NOSIGNAL` send-all loop, streaming fixed-size file reads, and mutex-protected sanitized request logging.

## Deliberate Non-Goals

- TLS/HTTPS or OpenSSL integration.
- HTTP/2, HTTP/3, WebSockets, reverse proxying, or CGI.
- Dynamic routing, templating, authentication, cookies, or sessions.
- File uploads or write methods (`POST`, `PUT`, `PATCH`, `DELETE`).
- Directory listings, byte-range requests, conditional requests, ETags, compression, or cache negotiation.
- Persistent connections (`keep-alive`), pipelining, or upgrades.
- HTTP/0.9 or HTTP/2 preface handling.

## Request Lifecycle & Architecture

```text
socket accept (accept4 + SOCK_CLOEXEC | SOCK_NONBLOCK)
  -> bounded FIFO queue (or best-effort 503 if full)
  -> worker thread dequeues fd (releases queue mutex immediately)
  -> parse request line & headers (bounded, byte-oriented, 10s deadline)
  -> frame & discard request body (Content-Length or chunked, 1 MiB cap, 30s deadline)
  -> route method (GET/HEAD; unsupported -> 501; non-empty body on GET/HEAD -> 400)
  -> secure file open (one-time % decode -> openat() walk -> O_NOFOLLOW -> fstat S_ISREG)
  -> stream response (trusted headers, IMF-fixdate, fixed 16 KiB buffer, MSG_NOSIGNAL)
  -> close client fd & log sanitized summary line
```

### Why One `recv()` Is Not One HTTP Request

TCP is a byte stream, not a message-framed protocol. A single `recv()` call may return a single byte, half of a header line, or the entire request plus part of the body. Likewise, a single `send()` call may transmit fewer bytes than requested (partial write) or be interrupted by a signal (`EINTR`).

- `src/http_parser.c` wraps reads in a buffered byte reader (`http_reader_t`) with a pluggable `http_read_fn` callback so partial reads of any size work identically on sockets and in unit tests.
- `src/net.c` loops `send()` with `MSG_NOSIGNAL` and `poll()` until all bytes are transmitted, the deadline expires, shutdown is signaled, or the peer disconnects.

## Directory Layout

| Path | Responsibility |
|---|---|
| `include/config.h` | Runtime defaults, CLI bounds, protocol size limits, timeouts |
| `include/http.h` | HTTP types, parser/framing API, response writer API, static-file API |
| `include/server.h` | Server context, networking/deadline helpers, connection handler |
| `include/thread_pool.h` | Bounded FIFO ring buffer and fixed pthread worker pool interface |
| `src/main.c` | Strict CLI parsing, `root_fd` open, self-pipe signals, accept loop, shutdown |
| `src/net.c` | `getaddrinfo()`, `SO_REUSEADDR`, `accept4()`, `CLOCK_MONOTONIC` + `poll()` I/O |
| `src/server.c` | Per-connection lifecycle, method routing, sanitized mutex-protected logging |
| `src/http_parser.c` | Byte-oriented request-line/header parser and bounded body/chunked framing |
| `src/http_response.c` | Status phrases, IMF-fixdate, trusted headers, error responses, file streaming |
| `src/static_files.c` | One-time percent-decoding, `openat()` walk, `fstat()`, MIME lookup |
| `src/thread_pool.c` | Worker threads, ring-buffer queue, condition variable, clean shutdown |
| `tests/unit/test_http_parser.c` | C unit tests for parser, framing, limits, and path decoding |
| `tests/integration/test_server.py` | Black-box Python stdlib integration tests |
| `www/index.html` | Default sample static page |

## CLI Options and Defaults

```text
./build/httpd [--bind ADDRESS] [--port PORT] [--root DIRECTORY]
              [--workers COUNT] [--queue COUNT] [--help]
```

| Option | Default | Notes |
|---|---:|---|
| `--bind` | `127.0.0.1` | Loopback only by default; non-loopback prints a warning |
| `--port` | `8080` | `0` selects an ephemeral port and prints `LISTENING <addr>:<port>` |
| `--root` | `./www` | Opened once at startup as `root_fd` |
| `--workers` | `4` | Fixed pool size (`1..128`) |
| `--queue` | `32` | Bounded pending-connection queue (`1..4096`) |

## Build, Run, Stop, and Test

```bash
make clean all        # Release build (-O2) -> build/httpd
make debug            # Debug build (-Og -g) -> build/httpd-debug
make unit             # Build and run C unit tests
make integration      # Build and run Python integration tests
make test             # Run both unit and integration suites
make sanitize         # Build & run with ASan + UBSan (requires libasan/libubsan)
make tsan             # Build & run integration tests with TSan (requires libtsan)
make clean            # Remove build/
```

Run locally:

```bash
./build/httpd --bind 127.0.0.1 --port 8080 --root ./www
```

Stop cleanly with `Ctrl+C` (`SIGINT`) or `kill -TERM <pid>` (`SIGTERM`). The server prints `SHUTDOWN complete`, closes queued unstarted sockets, wakes workers via the self-pipe, joins all worker threads, and closes all descriptors.

## Manual Smoke Tests

With the server running in another terminal:

```bash
curl -i http://127.0.0.1:8080/
curl -I http://127.0.0.1:8080/
curl -i 'http://127.0.0.1:8080/?from=manual-test'
curl --path-as-is -i 'http://127.0.0.1:8080/../../etc/passwd'
```

Raw-socket malformed request check:

```bash
python3 -c '
import socket
with socket.create_connection(("127.0.0.1", 8080), timeout=3) as s:
    s.sendall(b"GET / HTTP/1.1\nHost: localhost\n\n")
    print(s.recv(4096))
'
```

## Protocol & Security Highlights

- **HTTP framing:** `Content-Length` accepts repeated or comma-separated values only if every item is a valid unsigned decimal and all values are identical. `Transfer-Encoding` and `Content-Length` together are rejected with `400`. HTTP/1.0 with `Transfer-Encoding` is rejected with `400`. Unsupported preceding codings (e.g., `gzip, chunked`) return `501`. `Expect: 100-continue` returns `417`.
- **Limits:** Request line `8 KiB` (`414`), header line `8 KiB` (`431`), header section `32 KiB` (`431`), header count `64` (`431`), decoded body `1 MiB` (`413`), chunk-size line `4 KiB` (`400`), trailer section `8 KiB` (`400`), header deadline `10s` (`408`), total request deadline `30s` (`408`), response write deadline `30s`.
- **Path containment:** `+` is treated literally. `%` escapes are decoded once; malformed escapes, `%00`, control bytes, DEL, `\`, and encoded slashes (`%2f`/`%2F`) return `400`. `.`, `..`, dot-prefixed segments (`.env`, `.git`), symlinks, non-regular files (FIFOs, devices, sockets), missing files, and directories without `index.html` return `404` without disclosing filesystem paths.
- **No reflection:** Error bodies are fixed generic strings (`404 Not Found\n`, etc.). Request bytes are never placed in response headers, and log fields replace non-printable bytes with `?`.

## Known Limitations

- Educational server only; no TLS, no reverse-proxy protections, no rate limiting per IP, and no production tuning.
- Every connection handles one request and closes (`Connection: close`).
- Non-empty request bodies are framed safely up to `1 MiB` and then rejected (`400` on `GET`/`HEAD`, `501` on unsupported methods).
- On shutdown, unstarted queued connections are closed immediately rather than drained, keeping shutdown latency bounded.
- MIME types are determined strictly by a small explicit filename extension table.
- Optional sanitizer targets (`make sanitize`, `make tsan`) require `libasan`, `libubsan`, and `libtsan` packages to be installed on the host.
