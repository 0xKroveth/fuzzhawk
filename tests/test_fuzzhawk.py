"""Tests for wordlist handling, target templating, filtering, and an end-to-end
fuzz against a real HTTP server on localhost.
"""

import http.server
import threading

import pytest

from fuzzhawk.wordlist import load, builtin, parse_extensions
from fuzzhawk.fuzzer import Fuzzer, MARKER
from fuzzhawk.report import to_json, to_html


# --- wordlist ---------------------------------------------------------
def test_builtin_nonempty():
    assert "admin" in builtin()
    assert load("common") == builtin()


def test_load_file(tmp_path):
    f = tmp_path / "wl.txt"
    f.write_text("# comment\nadmin\nlogin\nadmin\n")
    assert load(str(f)) == ["admin", "login"]      # deduped, comment skipped


def test_load_missing(tmp_path):
    with pytest.raises(ValueError):
        load(str(tmp_path / "nope.txt"))


def test_parse_extensions():
    assert parse_extensions("php,.html,bak") == [".php", ".html", ".bak"]
    assert parse_extensions("") == []


# --- target templating ------------------------------------------------
def test_build_url_marker():
    f = Fuzzer(f"http://h/a/{MARKER}/b", ["x"])
    assert f.build_url("x") == "http://h/a/x/b"


def test_build_url_base_append():
    f = Fuzzer("http://h/app", ["admin"])
    assert f.build_url("admin") == "http://h/app/admin"


def test_payloads_apply_extensions():
    f = Fuzzer("http://h", ["index"], extensions=[".php", ".html"])
    assert f._payloads() == ["index", "index.php", "index.html"]


# --- live fuzz --------------------------------------------------------
class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):            # silence
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        if code in (301, 302):
            self.send_header("Location", "/moved")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/admin":
            self._send(200, b"admin area")
        elif self.path == "/secret":
            self._send(403, b"forbidden")
        elif self.path == "/old":
            self._send(301)
        else:
            self._send(404, b"not found")        # honest 404, no catch-all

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
    assert "doesnotexist" not in found          # 404 hidden by default
    assert result.requests_sent >= len(words)


def test_match_codes_filter(server):
    result = Fuzzer(server, ["admin", "secret"], match_codes={200},
                    concurrency=10, timeout=3.0).run()
    statuses = {h.status for h in result.hits}
    assert statuses == {200}


def test_redirect_location_captured(server):
    result = Fuzzer(server, ["old"], concurrency=5, timeout=3.0).run()
    hit = next(h for h in result.hits if h.payload == "old")
    assert hit.location == "/moved"


def test_reports_render(server):
    result = Fuzzer(server, ["admin"], concurrency=5, timeout=3.0).run()
    assert '"hits"' in to_json(result)
    assert "FuzzHawk" in to_html(result)
