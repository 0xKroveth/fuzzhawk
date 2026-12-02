"""A tiny asyncio HTTP/HTTPS client built on raw stream sockets.

Keeps FuzzHawk's dependency footprint to just `rich`: no requests/httpx/aiohttp.
It speaks enough HTTP/1.1 to fuzz with — GET/HEAD, custom headers, status line,
`Location`, `Content-Type`, a body read (capped) for size/word/line/regex
metrics, transparent retries, and an optional upstream HTTP proxy (e.g. Burp)
for `http://` targets.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_UA = "FuzzHawk/0.2 (+https://github.com/0xKroveth)"

# Fuzzing talks to many hosts, often with self-signed/lab certs: don't verify.
_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

_TRANSIENT = {"timeout", "refused", "connectionreseterror", "connectionaborterror"}


@dataclass
class Response:
    status: int = 0
    length: int = 0          # body size (Content-Length, else bytes read)
    words: int = 0           # whitespace-delimited tokens in the read body
    lines: int = 0           # newline count in the read body
    location: str = ""       # Location header, for redirects
    content_type: str = ""   # Content-Type header (type only, no params)
    body: str = ""           # decoded body preview (capped at read_limit)
    elapsed_ms: int = 0
    error: str = ""          # transport-level failure (timeout, refused, ...)

    @property
    def ok_transport(self) -> bool:
        return not self.error and self.status > 0


def _build_request(method: str, host: str, path: str,
                   headers: dict[str, str] | None, *, absolute: str = "") -> bytes:
    base = {
        "Host": host,
        "User-Agent": DEFAULT_UA,
        "Accept": "*/*",
        "Connection": "close",
    }
    if headers:
        for k, v in headers.items():
            base[k] = v
    target = absolute or path
    lines = [f"{method} {target} HTTP/1.1"]
    lines += [f"{k}: {v}" for k, v in base.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", errors="replace")


def _parse_status(head: bytes) -> tuple[int, dict[str, str]]:
    text = head.decode("latin-1", errors="replace")
    raw_lines = text.split("\r\n")
    status = 0
    if raw_lines:
        parts = raw_lines[0].split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    headers: dict[str, str] = {}
    for line in raw_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers


async def _once(url: str, method: str, headers: dict[str, str] | None,
                timeout: float, read_limit: int,
                proxy: tuple[str, int] | None) -> Response:
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = parts.hostname
    if not host:
        return Response(error="bad-url")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    use_proxy = proxy is not None and scheme == "http"
    use_ssl = scheme == "https"
    conn_host, conn_port = (proxy if use_proxy else (host, port))  # type: ignore[misc]
    absolute = url if use_proxy else ""

    start = time.monotonic()
    try:
        open_coro = asyncio.open_connection(
            conn_host, conn_port,
            ssl=_SSL_CTX if use_ssl else None,
            server_hostname=host if use_ssl else None,
        )
        reader, writer = await asyncio.wait_for(open_coro, timeout=timeout)
    except asyncio.TimeoutError:
        return Response(error="timeout")
    except ssl.SSLError:
        return Response(error="ssl-error")
    except (ConnectionRefusedError, ConnectionResetError):
        return Response(error="refused")
    except OSError as e:
        return Response(error=type(e).__name__.lower())

    try:
        writer.write(_build_request(method, host, path, headers, absolute=absolute))
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        buf = bytearray()
        while len(buf) < read_limit:
            try:
                chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf.extend(chunk)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
        return Response(error=type(e).__name__.lower())
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            pass

    elapsed = int((time.monotonic() - start) * 1000)
    sep = buf.find(b"\r\n\r\n")
    if sep == -1:
        status, hdrs = _parse_status(bytes(buf))
        body = b""
    else:
        status, hdrs = _parse_status(buf[:sep])
        body = bytes(buf[sep + 4:])

    if "content-length" in hdrs and hdrs["content-length"].isdigit():
        length = int(hdrs["content-length"])
    else:
        length = len(body)
    text = body.decode("latin-1", errors="replace")
    return Response(
        status=status,
        length=length,
        words=len(text.split()),
        lines=text.count("\n"),
        location=hdrs.get("location", ""),
        content_type=hdrs.get("content-type", "").split(";")[0].strip(),
        body=text,
        elapsed_ms=elapsed,
    )


async def fetch(url: str, *, method: str = "GET",
                headers: dict[str, str] | None = None,
                timeout: float = 10.0, read_limit: int = 131072,
                proxy: tuple[str, int] | None = None, retries: int = 0) -> Response:
    """Fetch a URL, retrying transient transport errors up to `retries` times."""
    resp = Response(error="not-attempted")
    for attempt in range(retries + 1):
        resp = await _once(url, method, headers, timeout, read_limit, proxy)
        if resp.ok_transport or resp.error not in _TRANSIENT:
            return resp
        if attempt < retries:
            await asyncio.sleep(0.1 * (attempt + 1))
    return resp
