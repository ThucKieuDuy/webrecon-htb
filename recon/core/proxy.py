"""Proxy validation, TCP reachability healthcheck, and Python HTTP proxy helpers."""

import socket
import ssl
import urllib.request
from typing import Optional, Tuple
from urllib.parse import urlparse


class ProxyConnectionError(Exception):
    """Raised when the configured proxy URL is invalid or unreachable."""


def parse_proxy_url(proxy_url: str) -> Tuple[str, int]:
    """Validate proxy URL and extract (host, port)."""
    raw = (proxy_url or "").strip()
    if not raw:
        raise ProxyConnectionError("Proxy URL cannot be empty.")

    if "://" not in raw:
        raw = f"http://{raw}"

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https", "socks4", "socks4a", "socks5", "socks5h"):
        raise ProxyConnectionError(
            f"Unsupported proxy scheme '{scheme}' in '{proxy_url}'. Use http://, https://, or socks5://."
        )

    host = parsed.hostname
    if not host:
        raise ProxyConnectionError(f"Invalid proxy URL (missing host): '{proxy_url}'.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ProxyConnectionError(f"Invalid proxy port in '{proxy_url}': {exc}") from exc

    if port is None:
        if scheme == "https":
            port = 443
        elif scheme.startswith("socks"):
            port = 1080
        else:
            port = 80

    return host, port


def check_proxy_reachable(proxy_url: str, timeout: float = 3.0) -> Tuple[str, int]:
    """Perform a fast TCP connect check to the configured proxy host:port.

    Raises:
        ProxyConnectionError: If the URL is malformed or TCP connection fails.
    """
    host, port = parse_proxy_url(proxy_url)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return host, port
    except OSError as exc:
        raise ProxyConnectionError(
            f"Không thể kết nối tới proxy '{proxy_url}' ({host}:{port}): {exc}. "
            "Hãy đảm bảo Burp Suite / proxy listener đang chạy đúng host:port."
        ) from exc


def build_urllib_ssl_context(insecure: bool = True, proxy: Optional[str] = None) -> ssl.SSLContext:
    """Create an SSLContext, automatically disabling verification when proxy or insecure is enabled."""
    ctx = ssl.create_default_context()
    if insecure or bool(proxy):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_urllib_opener(
    proxy: Optional[str] = None,
    insecure: bool = True,
    extra_handlers: Optional[list] = None,
) -> urllib.request.OpenerDirector:
    """Build a urllib OpenerDirector configured with optional HTTP(S) proxy and SSL context."""
    handlers = list(extra_handlers or [])
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ctx = build_urllib_ssl_context(insecure=insecure, proxy=proxy)
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)
