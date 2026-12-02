"""Wordlists for FuzzHawk: a built-in common list plus file/spec loading.

The built-in list is a trimmed, directory-brute-force staple (dirb/SecLists
`common.txt` flavour). Point `--wordlist PATH` at any newline-delimited file
for something bigger.
"""

from __future__ import annotations

from pathlib import Path

# A compact, high-signal common list for content discovery.
COMMON = [
    "", "admin", "administrator", "login", "logout", "signin", "signup",
    "register", "account", "accounts", "user", "users", "profile", "dashboard",
    "home", "index", "api", "api/v1", "api/v2", "v1", "v2", "graphql", "rest",
    "auth", "oauth", "token", "session", "sessions", "password", "passwd",
    "forgot", "reset", "config", "configuration", "settings", "setup", "install",
    "installer", "upload", "uploads", "download", "downloads", "files", "file",
    "images", "img", "css", "js", "static", "assets", "media", "public", "private",
    "backup", "backups", "bak", "old", "new", "tmp", "temp", "test", "tests",
    "dev", "development", "staging", "prod", "production", "debug", "status",
    "health", "healthz", "ping", "metrics", "stats", "info", "version",
    "robots.txt", "sitemap.xml", ".git", ".git/config", ".env", ".htaccess",
    ".htpasswd", "web.config", "wp-config.php", "wp-admin", "wp-login.php",
    "wp-content", "wp-includes", "phpinfo.php", "phpmyadmin", "pma", "adminer",
    "server-status", "server-info", "console", "shell", "cmd", "db", "database",
    "sql", "mysql", "data", "logs", "log", "error", "errors", "cgi-bin",
    "includes", "include", "lib", "libs", "src", "source", "vendor", "node_modules",
    "docs", "doc", "documentation", "swagger", "swagger-ui", "swagger.json",
    "openapi.json", "redoc", "help", "support", "contact", "about", "news",
    "blog", "posts", "post", "comments", "search", "cart", "checkout", "order",
    "orders", "payment", "payments", "invoice", "billing", "store", "shop",
    "products", "product", "category", "categories", "tag", "tags", "feed",
    "rss", "atom", "webhook", "webhooks", "callback", "redirect", "proxy",
    "internal", "secret", "secrets", "hidden", "portal", "panel", "cpanel",
    "manage", "management", "monitor", "monitoring", "jenkins", "gitlab",
    "actuator", "actuator/health", "actuator/env", "env", "crossdomain.xml",
    "security.txt", ".well-known/security.txt", "favicon.ico", "license",
    "license.txt", "readme", "readme.md", "changelog", "changelog.md",
]


def builtin() -> list[str]:
    return list(COMMON)


def load(spec: str | None) -> list[str]:
    """Load a wordlist from a spec.

    - None / "" / "common" / "builtin"  -> the built-in COMMON list.
    - any other value                    -> a path to a newline-delimited file.
    """
    key = (spec or "").strip()
    if key == "" or key.lower() in ("common", "builtin", "default"):
        return builtin()
    path = Path(key).expanduser()
    if not path.is_file():
        raise ValueError(f"wordlist not found: {path}")
    words: list[str] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        w = line.strip()
        if w.startswith("#"):
            continue
        if w not in seen:
            seen.add(w)
            words.append(w)
    if not words:
        raise ValueError(f"wordlist is empty: {path}")
    return words


def parse_extensions(spec: str | None) -> list[str]:
    """Normalise an extension spec like 'php,.html,bak' -> ['.php','.html','.bak']."""
    if not spec:
        return []
    exts: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.startswith("."):
            part = "." + part
        exts.append(part)
    return exts
