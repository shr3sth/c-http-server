# Security Model — c-http-server

`c-http-server` is a small educational HTTP static-file server designed to demonstrate defensive C systems programming. It is **not** intended for direct exposure to the public Internet.

## What the Server Protects Against

### 1. Path Traversal & Filesystem Escape
- Opens the document root once at startup as a directory descriptor (`root_fd`).
- Never concatenates the document-root path string with untrusted request targets.
- Percent-decodes URL paths **exactly once**, rejects malformed escapes, decoded NUL, control bytes, DEL, backslashes, and encoded slashes (`%2f`/`%2F`), and treats `+` literally.
- Rejects `.`, `..`, and dot-prefixed segments (such as `.env` and `.git`).
- Resolves components one at a time via `openat()` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` on intermediate directories and `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on final components.
- Calls `fstat()` and serves only regular files (`S_ISREG`); rejects symlinks (both internal and external), directories without `index.html`, FIFOs, sockets, and device nodes.
- Never generates directory listings.

### 2. HTTP Request Parsing & Smuggling Defenses
- Parses input strictly as bounded raw octets, rejecting bare CR, bare LF, NUL, DEL, prohibited control characters, obs-fold, and whitespace before header colons.
- Enforces single valid `Host` header for HTTP/1.1.
- Enforces RFC 9112 equality checks on repeated/comma-separated `Content-Length` values with overflow-safe parsing.
- Rejects `Transfer-Encoding` combined with `Content-Length` (`400`) and `Transfer-Encoding` on HTTP/1.0 (`400`).
- Parses `chunked` transfer coding with overflow-safe hex parsing, extension validation, decoded byte limits (`1 MiB`), trailing CRLF checks, bounded trailers (`8 KiB`), and forbidden trailer rejection (`Content-Length`, `Transfer-Encoding`, `Host`, `Authorization`, `Cookie`, etc.).
- Rejects `Expect: 100-continue` with `417` rather than stalling clients.
- Always sends `Connection: close` and closes the socket after one request, preventing connection reuse after parse or framing errors.

### 3. Resource Exhaustion & Slow Clients
- Bounds request line (`8 KiB`), header line (`8 KiB`), header section (`32 KiB`), header count (`64`), decoded request body (`1 MiB`), chunk-size line (`4 KiB`), and trailer section (`8 KiB`).
- Discards request bodies in a fixed `8 KiB` buffer without allocating memory proportional to claimed size.
- Uses a fixed-size pthread worker pool and bounded FIFO connection queue; returns best-effort `503` when saturated.
- Uses `poll()` with non-resetting absolute `CLOCK_MONOTONIC` deadlines for header reads, body consumption, and response writes.

### 4. Output & Logging Safety
- Builds response headers solely from trusted constants and validated integers; sets `X-Content-Type-Options: nosniff`.
- Sends short, generic, non-reflective error bodies that never leak filesystem paths, parser internals, or request data.
- Sanitizes logged strings to printable ASCII and never logs `Authorization`, `Cookie`, or arbitrary request headers.
- Default bind address is `127.0.0.1` (loopback only); binding externally emits an explicit warning.

### 5. Memory, Signal & Process Safety
- Compiled with strict C11 warnings (`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef`).
- Avoids `atoi`, `gets`, `strcpy`, `strcat`, `sprintf`, and VLAs.
- Uses `MSG_NOSIGNAL` and ignores `SIGPIPE` so disconnected clients cannot terminate the process.
- Uses `SOCK_CLOEXEC` / `O_CLOEXEC` / `FD_CLOEXEC` on sockets, pipes, and files.
- Uses an async-signal-safe `SIGINT`/`SIGTERM` handler writing one byte to a self-pipe.

## What the Server Does NOT Protect Against

- **Eavesdropping / tampering on the network:** No TLS/HTTPS support.
- **Distributed or high-volume DoS:** No per-IP rate limiting, SYN flood mitigation, or dynamic load shedding beyond the fixed worker pool and queue.
- **Application-level auth/access control:** Every readable regular, non-dotfile under the configured document root is publicly accessible to any client that can reach the listening socket.
- **Reverse-proxy / CDN deployment subtleties:** No `X-Forwarded-For`, trusted-proxy validation, or HTTP/2 frontend handling.
- **Untrusted local filesystem modification:** A local user with write access to the document root can modify served files while the server is running (if a file shrinks mid-response, the server aborts the transfer cleanly rather than spoofing `Content-Length`).
