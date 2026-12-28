"""Black-box integration tests for c-http-server (Python stdlib only)."""

import os
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest


SERVER_BIN = os.environ.get("HTTPD_BIN", os.path.join("build", "httpd"))


def start_server(doc_root, bind="127.0.0.1", port=0, workers=4, queue=32):
    proc = subprocess.Popen(
        [
            SERVER_BIN,
            "--bind", bind,
            "--port", str(port),
            "--root", doc_root,
            "--workers", str(workers),
            "--queue", str(queue),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    line = proc.stdout.readline()
    match = re.match(r"^LISTENING (?:\[?([^\]\s]+)\]?):(\d+)$", line.strip())
    if not match:
        err = proc.stderr.read()
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(f"Unexpected startup line: {line!r}, stderr={err!r}")
    host, actual_port = match.group(1), int(match.group(2))
    return proc, host, actual_port


def raw_exchange(host, port, payload, timeout=5.0):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if payload:
            sock.sendall(payload)
        chunks = []
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def parse_response(raw):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise AssertionError(f"Malformed HTTP response (no CRLFCRLF): {raw!r}")
    lines = head.decode("latin-1").split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    version = parts[0]
    status = int(parts[1])
    headers = {}
    for line in lines[1:]:
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return version, status, headers, body


class ServerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="chttpd_test_")
        self.root = os.path.join(self.tmpdir.name, "www")
        self.outside = os.path.join(self.tmpdir.name, "outside")
        os.makedirs(self.root)
        os.makedirs(self.outside)

        # Outside secret files for traversal/symlink tests
        self.secret_file = os.path.join(self.outside, "secret.txt")
        with open(self.secret_file, "wb") as f:
            f.write(b"TOP_SECRET_DO_NOT_SERVE\n")

        # Root files
        with open(os.path.join(self.root, "index.html"), "wb") as f:
            f.write(b"<h1>home</h1>\n")
        with open(os.path.join(self.root, "hello.txt"), "wb") as f:
            f.write(b"hello world\n")
        with open(os.path.join(self.root, "a+b.txt"), "wb") as f:
            f.write(b"literal plus\n")
        with open(os.path.join(self.root, "binary.bin"), "wb") as f:
            f.write(bytes(range(256)))

        # Large file (512 KiB > 16 KiB stream buffer)
        self.large_data = (b"0123456789ABCDEF" * 32768)
        with open(os.path.join(self.root, "large.bin"), "wb") as f:
            f.write(self.large_data)

        # Directory with index.html and directory without index.html
        os.makedirs(os.path.join(self.root, "sub"))
        with open(os.path.join(self.root, "sub", "index.html"), "wb") as f:
            f.write(b"<h1>sub</h1>\n")
        os.makedirs(os.path.join(self.root, "nolist"))
        with open(os.path.join(self.root, "nolist", "file.txt"), "wb") as f:
            f.write(b"inside nolist\n")

        # Dotfiles
        with open(os.path.join(self.root, ".env"), "wb") as f:
            f.write(b"SECRET=1\n")
        os.makedirs(os.path.join(self.root, ".git"))
        with open(os.path.join(self.root, ".git", "config"), "wb") as f:
            f.write(b"[core]\n")

        # MIME sample files
        for name, data in [
            ("style.css", b"body{}"),
            ("app.js", b"console.log(1)"),
            ("data.json", b'{"ok":true}'),
            ("pic.svg", b"<svg/>"),
            ("pic.png", b"\x89PNG\r\n\x1a\n"),
            ("pic.jpg", b"\xff\xd8\xff"),
            ("pic.gif", b"GIF89a"),
            ("pic.webp", b"RIFF"),
            ("fav.ico", b"\x00\x00\x01\x00"),
            ("doc.pdf", b"%PDF-1.7"),
            ("blob.unknownext", b"raw"),
        ]:
            with open(os.path.join(self.root, name), "wb") as f:
                f.write(data)

        # Symlinks escaping root (final component and intermediate directory)
        os.symlink(self.secret_file, os.path.join(self.root, "link_secret.txt"))
        os.symlink(self.outside, os.path.join(self.root, "link_dir"))
        os.symlink(
            os.path.join(self.root, "hello.txt"),
            os.path.join(self.root, "internal_link.txt"),
        )

        # FIFO inside document root (must never block a worker)
        os.mkfifo(os.path.join(self.root, "pipe.fifo"))

        self.proc, self.host, self.port = start_server(self.root)

    def tearDown(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc.stdout.close()
        self.proc.stderr.close()
        self.tmpdir.cleanup()

    def test_01_get_root_and_headers(self):
        raw = raw_exchange(self.host, self.port, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        ver, status, hdrs, body = parse_response(raw)
        self.assertEqual(ver, "HTTP/1.1")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"<h1>home</h1>\n")
        self.assertEqual(hdrs["content-length"], str(len(body)))
        self.assertEqual(hdrs["content-type"], "text/html; charset=utf-8")
        self.assertEqual(hdrs["connection"], "close")
        self.assertEqual(hdrs["x-content-type-options"], "nosniff")
        self.assertIn("date", hdrs)

    def test_02_binary_and_large_streaming(self):
        raw_bin = raw_exchange(
            self.host, self.port, b"GET /binary.bin HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, status, hdrs, body = parse_response(raw_bin)
        self.assertEqual(status, 200)
        self.assertEqual(body, bytes(range(256)))
        self.assertEqual(hdrs["content-type"], "application/octet-stream")

        raw_lg = raw_exchange(
            self.host, self.port, b"GET /large.bin HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, status, hdrs, body = parse_response(raw_lg)
        self.assertEqual(status, 200)
        self.assertEqual(hdrs["content-length"], str(len(self.large_data)))
        self.assertEqual(body, self.large_data)

    def test_03_head_behavior(self):
        raw_get = raw_exchange(
            self.host, self.port, b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, gs, gh, gb = parse_response(raw_get)
        raw_head = raw_exchange(
            self.host, self.port, b"HEAD /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, hs, hh, hb = parse_response(raw_head)
        self.assertEqual(gs, 200)
        self.assertEqual(hs, 200)
        self.assertEqual(hh["content-length"], gh["content-length"])
        self.assertEqual(hh["content-type"], gh["content-type"])
        self.assertEqual(hb, b"")
        self.assertGreater(len(gb), 0)

        # HEAD on 404 has empty body and matching Content-Length
        raw_404 = raw_exchange(
            self.host, self.port, b"HEAD /missing.txt HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, s404, h404, b404 = parse_response(raw_404)
        self.assertEqual(s404, 404)
        self.assertEqual(b404, b"")
        self.assertGreater(int(h404["content-length"]), 0)

    def test_04_query_string_and_literal_plus(self):
        raw = raw_exchange(
            self.host, self.port,
            b"GET /hello.txt?foo=bar&x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        _, status, _, body = parse_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"hello world\n")

        raw_plus = raw_exchange(
            self.host, self.port,
            b"GET /a+b.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        _, status, _, body = parse_response(raw_plus)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"literal plus\n")

    def test_05_http_10_and_host_requirement(self):
        raw10 = raw_exchange(self.host, self.port, b"GET /hello.txt HTTP/1.0\r\n\r\n")
        ver, status, _, body = parse_response(raw10)
        self.assertEqual(ver, "HTTP/1.0")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"hello world\n")

        raw11 = raw_exchange(self.host, self.port, b"GET /hello.txt HTTP/1.1\r\n\r\n")
        _, status, _, body = parse_response(raw11)
        self.assertEqual(status, 400)
        self.assertNotIn(b"hello.txt", body)

    def test_06_directories_and_mime_types(self):
        for target in [b"/sub", b"/sub/"]:
            raw = raw_exchange(
                self.host, self.port, b"GET " + target + b" HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            _, status, _, body = parse_response(raw)
            self.assertEqual(status, 200)
            self.assertEqual(body, b"<h1>sub</h1>\n")

        # No directory listing when index.html absent
        raw_nl = raw_exchange(
            self.host, self.port, b"GET /nolist/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, status, _, body = parse_response(raw_nl)
        self.assertEqual(status, 404)
        self.assertNotIn(b"file.txt", body)

        # File with trailing slash -> 404
        raw_fs = raw_exchange(
            self.host, self.port, b"GET /hello.txt/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        _, status, _, _ = parse_response(raw_fs)
        self.assertEqual(status, 404)

        expected = {
            "/style.css": "text/css; charset=utf-8",
            "/app.js": "text/javascript; charset=utf-8",
            "/data.json": "application/json; charset=utf-8",
            "/hello.txt": "text/plain; charset=utf-8",
            "/pic.svg": "image/svg+xml",
            "/pic.png": "image/png",
            "/pic.jpg": "image/jpeg",
            "/pic.gif": "image/gif",
            "/pic.webp": "image/webp",
            "/fav.ico": "image/x-icon",
            "/doc.pdf": "application/pdf",
            "/blob.unknownext": "application/octet-stream",
        }
        for path, mime in expected.items():
            raw = raw_exchange(
                self.host, self.port,
                f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("ascii"),
            )
            _, status, hdrs, _ = parse_response(raw)
            self.assertEqual(status, 200, path)
            self.assertEqual(hdrs["content-type"], mime, path)

    def test_07_security_traversal_symlinks_dotfiles_fifo(self):
        blocked = [
            (b"/../outside/secret.txt", 404),
            (b"/../../etc/passwd", 404),
            (b"/%2e%2e/outside/secret.txt", 404),
            (b"/%2e%2e%2foutside%2fsecret.txt", 400),
            (b"/%2e%2e%5csecret.txt", 400),
            (b"/%252e%252e/outside/secret.txt", 404),
            (b"/sub/../../outside/secret.txt", 404),
            (b"/hello.txt%00.html", 400),
            (b"/%zz", 400),
            (b"/link_secret.txt", 404),
            (b"/link_dir/secret.txt", 404),
            (b"/internal_link.txt", 404),
            (b"/.env", 404),
            (b"/.git/config", 404),
            (b"/pipe.fifo", 404),
        ]
        for path, expected_status in blocked:
            raw = raw_exchange(
                self.host, self.port,
                b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            _, status, _, body = parse_response(raw)
            self.assertEqual(status, expected_status, f"path={path!r}")
            self.assertNotIn(b"TOP_SECRET", body)
            self.assertNotIn(b"SECRET=1", body)
            self.assertNotIn(self.tmpdir.name.encode("utf-8"), body)

    def test_08_methods_absolute_form_and_framing(self):
        # absolute-form
        raw = raw_exchange(
            self.host, self.port,
            b"GET http://example.com/hello.txt?x=1 HTTP/1.1\r\nHost: other\r\n\r\n",
        )
        _, status, _, body = parse_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"hello world\n")

        # Unsupported methods return 501 (not 405)
        for req in [
            b"POST /hello.txt HTTP/1.1\r\nHost: a\r\n\r\n",
            b"PUT /hello.txt HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
            b"DELETE /hello.txt HTTP/1.1\r\nHost: a\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        ]:
            _, status, _, _ = parse_response(raw_exchange(self.host, self.port, req))
            self.assertEqual(status, 501, req)

        # Framing edge cases
        cases = [
            (b"GET /hello.txt HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", 200),
            (b"GET /hello.txt HTTP/1.1\r\nHost: a\r\nContent-Length: 0, 0\r\n\r\n", 200),
            (b"GET /hello.txt HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello", 501),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n", 413),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 6\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 400),
            (b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501),
            (b"GET /hello.txt HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 200),
            (b"GET /hello.txt HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n0\r\nX-Ok: 1\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nHost: bad\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n", 417),
            (b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", 505),
            (b"GET / HTTP/1.1\nHost: a\n\n", 400),
        ]
        for req, exp in cases:
            _, status, _, _ = parse_response(raw_exchange(self.host, self.port, req))
            self.assertEqual(status, exp, f"req={req!r}")

        # Oversized chunked body (> 1 MiB) -> 413
        big_chunk = (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{1024 * 1024 + 1:x}\r\n".encode("ascii")
        )
        _, status, _, _ = parse_response(raw_exchange(self.host, self.port, big_chunk))
        self.assertEqual(status, 413)

        # Oversized target -> 414; oversized header section -> 431
        huge_target = b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: a\r\n\r\n"
        _, status, _, _ = parse_response(raw_exchange(self.host, self.port, huge_target))
        self.assertEqual(status, 414)

        many_hdrs = b"GET / HTTP/1.1\r\nHost: a\r\n" + (b"X-H: v\r\n" * 70) + b"\r\n"
        _, status, _, _ = parse_response(raw_exchange(self.host, self.port, many_hdrs))
        self.assertEqual(status, 431)

    def test_09_concurrency_and_fd_stability(self):
        errors = []

        def worker():
            try:
                raw = raw_exchange(
                    self.host, self.port,
                    b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                _, status, _, body = parse_response(raw)
                if status != 200 or body != b"hello world\n":
                    errors.append((status, body))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])

        # Repeat 100 connections and ensure open fd count stays stable
        fd_dir = f"/proc/{self.proc.pid}/fd"
        before_fds = len(os.listdir(fd_dir))
        for _ in range(100):
            raw = raw_exchange(
                self.host, self.port,
                b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            _, status, _, _ = parse_response(raw)
            self.assertEqual(status, 200)
        time.sleep(0.1)
        after_fds = len(os.listdir(fd_dir))
        self.assertLessEqual(after_fds, before_fds + 2)

    def test_10_header_timeout_does_not_block_other_workers(self):
        result = {}

        def stall_client():
            with socket.create_connection((self.host, self.port), timeout=15) as s:
                s.settimeout(15)
                s.sendall(b"GET /hello.txt HTTP/1.1\r\n")
                data = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                result["raw"] = data

        t = threading.Thread(target=stall_client)
        t.start()
        time.sleep(0.2)

        # Another worker remains immediately responsive
        raw = raw_exchange(
            self.host, self.port,
            b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        _, status, _, _ = parse_response(raw)
        self.assertEqual(status, 200)

        t.join(timeout=14)
        self.assertIn("raw", result)
        _, tstatus, _, _ = parse_response(result["raw"])
        self.assertEqual(tstatus, 408)


class ServerLifecycleAndOverloadTests(unittest.TestCase):
    def test_queue_saturation_and_sigint_shutdown(self):
        with tempfile.TemporaryDirectory(prefix="chttpd_ovl_") as tmp:
            with open(os.path.join(tmp, "index.html"), "wb") as f:
                f.write(b"ok\n")

            proc, host, port = start_server(tmp, workers=1, queue=1)
            stalled = []
            try:
                # Occupy the single worker and single queue slot
                for _ in range(2):
                    s = socket.create_connection((host, port), timeout=5)
                    s.sendall(b"GET / HTTP/1.1\r\n")
                    stalled.append(s)
                time.sleep(0.15)

                # Burst additional connections; server must stay alive and reject or close cleanly
                statuses = []
                for _ in range(5):
                    try:
                        raw = raw_exchange(
                            host, port, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                            timeout=2.0,
                        )
                        if raw:
                            _, st, _, _ = parse_response(raw)
                            statuses.append(st)
                    except OSError:
                        pass
                self.assertTrue(any(st == 503 for st in statuses), f"statuses={statuses}")
                self.assertIsNone(proc.poll())

                # SIGINT must shut down cleanly even with stalled idle clients
                t0 = time.monotonic()
                proc.send_signal(signal.SIGINT)
                rc = proc.wait(timeout=5)
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 0)
                self.assertLess(elapsed, 3.0)
                remaining_out = proc.stdout.read()
                self.assertIn("SHUTDOWN complete", remaining_out)
            finally:
                for s in stalled:
                    s.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_cli_validation_rejects_bad_args(self):
        bad_invocations = [
            ["--port", "-1"],
            ["--port", "70000"],
            ["--port", "abc"],
            ["--workers", "0"],
            ["--queue", "0"],
            ["--unknown"],
            ["--root"],
        ]
        for args in bad_invocations:
            res = subprocess.run(
                [SERVER_BIN] + args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
            )
            self.assertNotEqual(res.returncode, 0, f"args={args}")


if __name__ == "__main__":
    unittest.main()
