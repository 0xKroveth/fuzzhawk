"""Tests for wordlists, templating, the Sieve filters, calibration, recursion,
proxying, and an end-to-end fuzz against real HTTP servers on localhost.
"""

import http.server
import re
import threading

import pytest

from fuzzhawk.wordlist import load, builtin, parse_extensions
from fuzzhawk.filters import Sieve, parse_int_set
from fuzzhawk.fuzzer import Fuzzer, MARKER
from fuzzhawk.report import to_json, to_csv, to_html


# --- wordlist ---------------------------------------------------------
def test_builtin_nonempty():
    assert "admin" in builtin()
    assert load("common") == builtin()


def test_load_file(tmp_path):
    f = tmp_path / "wl.txt"
    f.write_text("# comment\nadmin\nlogin\nadmin\n")
    assert load(str(f)) == ["admin", "login"]


def test_parse_extensions():
    assert parse_extensions("php,.html,bak") == [".php", ".html", ".bak"]
    assert parse_extensions("") == []


# --- target templating ------------------------------------------------
def test_build_url_marker():
    f = Fuzzer(f"http://h/a/{MARKER}/b", ["x"])
    assert f.build_url("ignored", "x") == "http://h/a/x/b"


def test_build_url_base_append():
    f = Fuzzer("http://h/app", ["admin"])
    assert f.build_url(f._root_base(), "admin") == "http://h/app/admin"


def test_payloads_apply_extensions():
    f = Fuzzer("http://h", ["index"], extensions=[".php", ".html"])
    assert f._payloads() == ["index", "index.php", "index.html"]


# --- filters ----------------------------------------------------------
def test_parse_int_set_range_and_list():
    assert parse_int_set("200,301") == {200, 301}
    assert parse_int_set("100-103") == {100, 101, 102, 103}
    assert parse_int_set(None) is None


def test_sieve_default_hides_404():
    s = Sieve()
    assert s.keep(200, 10, 1, 1) is True
    assert s.keep(404, 10, 1, 1) is False


def test_sieve_match_codes():
    s = Sieve(match_codes={200})
    assert s.keep(200, 10, 1, 1) is True
    assert s.keep(301, 10, 1, 1) is False


def test_sieve_filter_size_and_regex():
    s = Sieve(filter_sizes={10})
    assert s.keep(200, 10, 1, 1) is False
    assert s.keep(200, 11, 1, 1) is True
    s2 = Sieve(match_regex=re.compile("secret"))
    assert s2.keep(200, 10, 1, 1, "has secret here") is True
    assert s2.keep(200, 10, 1, 1, "nothing") is False


# --- live servers -----------------------------------------------------
class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", ctype)
        if code in (301, 302):
            self.send_header("Location", self.path.rstrip("/") + "/")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        routes = {
            "/admin": (200, b"admin area"),
            "/secret": (403, b"forbidden"),
            "/old": (301, b""),
        }
        if self.path in routes:
            self._send(*routes[self.path])
        else:
            self._send(404, b"not found")

    do_HEAD = do_GET


@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_fuzz_finds_expected(server):
    words = ["admin", "secret", "old", "doesnotexist"]
    result = Fuzzer(server, words, concurrency=10, timeout=3.0).run()
    found = {h.payload: h.status for h in result.hits}
    assert found.get("admin") == 200
    assert found.get("secret") == 403
    assert found.get("old") == 301
    assert "doesnotexist" not in found
    assert result.by_status[404] >= 1


def test_match_codes_filter(server):
    result = Fuzzer(server, ["admin", "secret"], sieve=Sieve(match_codes={200}),
                    concurrency=10, timeout=3.0).run()
    assert {h.status for h in result.hits} == {200}


def test_content_type_captured(server):
    result = Fuzzer(server, ["admin"], concurrency=5, timeout=3.0).run()
    hit = next(h for h in result.hits if h.payload == "admin")
    assert hit.content_type == "text/html"


def test_reports_render(server):
    result = Fuzzer(server, ["admin"], concurrency=5, timeout=3.0).run()
    assert '"hits"' in to_json(result)
    assert "status,length" in to_csv(result)
    assert "FuzzHawk" in to_html(result)


# --- recursion --------------------------------------------------------
class _RecurseHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", loc=None):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        if loc:
            self.send_header("Location", loc)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/app":
            self._send(301, loc="/app/")
        elif self.path in ("/app/", "/app/secret"):
            self._send(200, b"ok")
        else:
            self._send(404, b"nope")


@pytest.fixture
def recurse_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecurseHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_recursion_descends_into_dirs(recurse_server):
    result = Fuzzer(recurse_server, ["app", "secret", "nope"],
                    recursion_depth=1, concurrency=10, timeout=3.0).run()
    payloads = {h.payload: h for h in result.hits}
    assert "app" in payloads and payloads["app"].status == 301
    assert "app/secret" in payloads
    assert payloads["app/secret"].status == 200
    assert payloads["app/secret"].depth == 1


# --- robust calibration (dynamic / fixed catch-all) -------------------
class _CatchAllHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"X" * 50 if self.path == "/real" else b"NF" * 5  # real is bigger
        self.send_response(200)                                  # 200 for everything
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def catchall_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CatchAllHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_calibration_filters_catch_all(catchall_server):
    result = Fuzzer(catchall_server, ["real", "foo", "bar"],
                    concurrency=5, timeout=3.0).run()
    payloads = {h.payload for h in result.hits}
    assert payloads == {"real"}            # soft-404 catch-all auto-filtered
    assert result.filtered >= 2


# --- proxy routing ----------------------------------------------------
class _ProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        # When proxied, the request-line carries an absolute URI.
        body = b"via-proxy" if self.path.startswith("http://") else b"direct"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def proxy_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    yield (host, port)
    srv.shutdown()


def test_proxy_routes_through_upstream(proxy_server):
    # Target host is unresolvable; it only works if we go through the proxy.
    result = Fuzzer("http://target.invalid/", ["admin"],
                    proxy=proxy_server, autocalibrate=False,
                    sieve=Sieve(match_codes={200}), timeout=3.0).run()
    assert result.found == 1
    hit = result.hits[0]
    assert hit.status == 200
    assert hit.length == len(b"via-proxy")
