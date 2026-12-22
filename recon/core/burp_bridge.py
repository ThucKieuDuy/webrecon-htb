"""Client helpers for fetching active authenticated sessions from the local Burp Cookie Bridge."""

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger(__name__)

DEFAULT_BURP_BRIDGE_URL = "http://127.0.0.1:8899"


class BurpSession(BaseModel):
    """Normalized session payload returned by the Burp Cookie Bridge extension."""

    model_config = ConfigDict(extra="ignore")

    host: str
    found: bool = False
    cookie: str = ""
    authorization: str = ""
    cookie_names: List[str] = Field(default_factory=list)
    source: str = ""


def extract_hostname(target_url: str) -> str:
    """Extract clean lowercase hostname from a URL, host:port, or bare hostname."""
    raw = (target_url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urllib.parse.urlparse(raw)
    if parsed.hostname:
        return parsed.hostname.strip().lower()
    netloc = parsed.netloc or parsed.path.split("/", 1)[0]
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]
    return netloc.split(":", 1)[0].strip().lower()


def has_explicit_auth(
    headers_dict: Optional[Dict[str, str]] = None,
    headers_list: Optional[List[str]] = None,
    cookie: Optional[str] = None,
    auth_header: Optional[str] = None,
) -> bool:
    """Return True if user already supplied explicit Cookie or Authorization credentials."""
    if (cookie and cookie.strip()) or (auth_header and auth_header.strip()):
        return True
    if headers_dict and any(k.strip().lower() in ("cookie", "authorization") for k in headers_dict.keys()):
        return True
    if headers_list:
        for h in headers_list:
            if ":" in h and h.split(":", 1)[0].strip().lower() in ("cookie", "authorization"):
                return True
    return False


def fetch_session_from_burp(
    target_url: str,
    bridge_url: str = DEFAULT_BURP_BRIDGE_URL,
    timeout: float = 1.0,
) -> Optional[BurpSession]:
    """Query the local Burp Cookie Bridge for the newest active session of target_url.

    Returns None safely on connection refused, timeout, invalid JSON, or when found=False.
    """
    hostname = extract_hostname(target_url)
    base = (bridge_url or DEFAULT_BURP_BRIDGE_URL).strip().rstrip("/")
    if not hostname or not base:
        return None

    endpoint = f"{base}/session?host={urllib.parse.quote(hostname)}"
    req = urllib.request.Request(
        endpoint,
        headers={"Accept": "application/json", "User-Agent": "WebRecon-BurpBridge/1.0"},
        method="GET",
    )

    try:
        # Bypass environment HTTP_PROXY/HTTPS_PROXY so localhost bridge calls go direct
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                logger.debug("Burp Cookie Bridge returned HTTP %s for %s", status, hostname)
                return None
            raw_body = resp.read(1024 * 1024).decode("utf-8", errors="replace")
        data = json.loads(raw_body)
        if not isinstance(data, dict):
            return None
        session = BurpSession.model_validate(data)
        if not session.found:
            logger.debug("Burp Cookie Bridge: no active session found for %s", hostname)
            return None
        if not session.cookie.strip() and not session.authorization.strip():
            return None
        return session
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
        logger.debug("Burp Cookie Bridge unavailable for %s (%s): %s", hostname, base, exc)
        return None


def fetch_session_for_target(
    target_url: str,
    domain: Optional[str] = None,
    bridge_url: str = DEFAULT_BURP_BRIDGE_URL,
    timeout: float = 1.0,
) -> Optional[BurpSession]:
    """Query Burp Cookie Bridge for target_url, falling back to --domain when provided."""
    session = fetch_session_from_burp(target_url, bridge_url=bridge_url, timeout=timeout)
    if session is not None:
        return session
    if domain:
        target_host = extract_hostname(target_url)
        domain_host = extract_hostname(domain)
        if domain_host and domain_host != target_host:
            return fetch_session_from_burp(domain_host, bridge_url=bridge_url, timeout=timeout)
    return None


def format_burp_session_message(session: BurpSession) -> str:
    """Format single-line console confirmation when a session is pulled from Burp Bridge."""
    details: List[str] = []
    if session.cookie.strip():
        if session.cookie_names:
            details.append(f"names: {', '.join(session.cookie_names)}")
        else:
            details.append("cookie")
    if session.authorization.strip():
        details.append("authorization")
    suffix = f" ({'; '.join(details)})" if details else ""
    kind = "cookie mới nhất" if session.cookie.strip() else "Authorization token"
    return f"[green]✓ Đã tự động lấy {kind} từ Burp cho {session.host}{suffix}.[/green]"
