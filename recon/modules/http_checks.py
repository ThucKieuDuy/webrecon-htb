"""Quick HTTP Checks module using pure Python standard library.

Performs:
1. HTTP Methods (OPTIONS/Allow) & CORS misconfiguration check.
2. Metadata & Sensitive paths probe with Anti Soft-404 detection.
3. Auth header merging & session verification helpers.
"""

import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.proxy import build_urllib_opener, build_urllib_ssl_context
from recon.core.target import TargetWorkspace
from recon.parsers.http_checks import (
    CORSCheck,
    HTTPChecksReport,
    HTTPMethodCheck,
    InterestingPathCheck,
)

console = Console()

RISKY_HTTP_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


def normalize_target_url(target: str) -> str:
    """Ensure target string has http:// or https:// scheme."""
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    return raw


def build_auth_headers(
    headers: Optional[List[str]] = None,
    cookie: Optional[str] = None,
    auth_header: Optional[str] = None,
) -> List[str]:
    """Merge --header, --cookie, and --auth-header into a unified list of 'Name: Value' strings."""
    merged: List[str] = list(headers or [])

    if cookie and cookie.strip():
        c_val = cookie.strip()
        if c_val.lower().startswith("cookie:"):
            c_val = c_val.split(":", 1)[1].strip()
        if c_val:
            merged.append(f"Cookie: {c_val}")

    if auth_header and auth_header.strip():
        ah = auth_header.strip()
        if ":" in ah and not ah.lower().startswith(("bearer ", "basic ", "token ", "digest ")):
            merged.append(ah)
        else:
            merged.append(f"Authorization: {ah}")

    return merged


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent automatic redirect following so 30x Location headers can be inspected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_auth_session(
    target_url: str,
    headers: Dict[str, str],
    timeout: int = 10,
    insecure: bool = True,
    proxy: Optional[str] = None,
) -> Dict[str, Optional[object]]:
    """Probe target with provided auth headers to warn if session/token appears expired (401 or /login redirect)."""
    has_auth = any(k.lower() in ("cookie", "authorization") for k in headers.keys())
    if not has_auth:
        return {
            "checked": False,
            "valid": True,
            "status_code": None,
            "redirect_location": None,
            "warning": None,
        }

    clean_url = normalize_target_url(target_url)
    ctx = build_urllib_ssl_context(insecure=insecure, proxy=proxy)

    handlers = [
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    ]
    if proxy:
        handlers.insert(1, urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(clean_url, headers=headers, method="GET")

    status_code: Optional[int] = None
    location: Optional[str] = None

    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = resp.status
            location = resp.headers.get("Location")
    except urllib.error.HTTPError as e:
        status_code = e.code
        location = e.headers.get("Location") if e.headers else None
    except Exception:
        return {
            "checked": True,
            "valid": True,
            "status_code": None,
            "redirect_location": None,
            "warning": None,
        }

    if status_code == 401:
        return {
            "checked": True,
            "valid": False,
            "status_code": status_code,
            "redirect_location": location,
            "warning": "HTTP 401 Unauthorized — Session/Token xác thực có thể đã hết hạn hoặc không hợp lệ!",
        }

    if status_code in (301, 302, 303, 307, 308) and location:
        loc_path = urllib.parse.urlparse(location).path.lower()
        if any(tok in loc_path for tok in ("/login", "/signin", "/sign-in", "/auth")):
            return {
                "checked": True,
                "valid": False,
                "status_code": status_code,
                "redirect_location": location,
                "warning": f"HTTP {status_code} chuyển hướng về '{location}' — Session/Cookie có thể đã hết hạn!",
            }

    return {
        "checked": True,
        "valid": True,
        "status_code": status_code,
        "redirect_location": location,
        "warning": None,
    }


class HTTPChecksModule:
    """Lightweight pure-Python HTTP and configuration assessor."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile
        self.config = profile.http_checks

    def _get_ssl_context(self, insecure: bool, proxy: Optional[str] = None) -> ssl.SSLContext:
        """Create SSL context with optional certificate verification bypass."""
        return build_urllib_ssl_context(insecure=insecure, proxy=proxy)

    @staticmethod
    def _open_request(
        req: urllib.request.Request,
        timeout: int,
        ssl_ctx: ssl.SSLContext,
        proxy: Optional[str] = None,
    ):
        """Open HTTP request using proxy opener when proxy is set, else standard urlopen."""
        if proxy:
            opener = build_urllib_opener(proxy=proxy, insecure=True)
            return opener.open(req, timeout=timeout)
        return urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx)

    def check_http_methods(
        self,
        target_url: str,
        headers: Dict[str, str],
        timeout: int,
        ssl_ctx: ssl.SSLContext,
        proxy: Optional[str] = None,
    ) -> HTTPMethodCheck:
        """Probe OPTIONS method and inspect Allow / Access-Control-Allow-Methods headers."""
        req = urllib.request.Request(target_url, headers=headers, method="OPTIONS")
        allow_header: Optional[str] = None
        allowed_methods: List[str] = []

        try:
            with self._open_request(req, timeout=timeout, ssl_ctx=ssl_ctx, proxy=proxy) as resp:
                allow_header = resp.headers.get("Allow") or resp.headers.get("Access-Control-Allow-Methods")
        except urllib.error.HTTPError as e:
            allow_header = e.headers.get("Allow") or e.headers.get("Access-Control-Allow-Methods")
        except Exception:
            pass

        if allow_header:
            parts = [m.strip().upper() for m in allow_header.split(",") if m.strip()]
            allowed_methods = sorted(list(set(parts)))

        risky = [m for m in allowed_methods if m in RISKY_HTTP_METHODS]

        return HTTPMethodCheck(
            allowed_methods=allowed_methods,
            risky_methods=risky,
            raw_allow_header=allow_header,
        )

    def check_cors(
        self,
        target_url: str,
        headers: Dict[str, str],
        timeout: int,
        ssl_ctx: ssl.SSLContext,
        proxy: Optional[str] = None,
    ) -> CORSCheck:
        """Test CORS reflection and credentials permissions using an external origin."""
        test_origin = "https://example.com"
        cors_headers = dict(headers)
        cors_headers["Origin"] = test_origin

        req = urllib.request.Request(target_url, headers=cors_headers, method="GET")

        acao: Optional[str] = None
        acac: Optional[str] = None
        is_risky = False
        details = ""

        try:
            with self._open_request(req, timeout=timeout, ssl_ctx=ssl_ctx, proxy=proxy) as resp:
                acao = resp.headers.get("Access-Control-Allow-Origin")
                acac = resp.headers.get("Access-Control-Allow-Credentials")
        except urllib.error.HTTPError as e:
            acao = e.headers.get("Access-Control-Allow-Origin")
            acac = e.headers.get("Access-Control-Allow-Credentials")
        except Exception:
            pass

        if acao:
            if acao == test_origin and acac and acac.lower() == "true":
                is_risky = True
                details = "Critical: Arbitrary Origin reflected with Credentials enabled!"
            elif acao == "*":
                if acac and acac.lower() == "true":
                    is_risky = True
                    details = "High: Wildcard Origin with Credentials enabled!"
                else:
                    details = "Info: Public wildcard CORS configured."
            elif acao == test_origin:
                is_risky = True
                details = "Medium: Arbitrary Origin reflected without credentials."

        return CORSCheck(
            origin_tested=test_origin,
            allow_origin=acao,
            allow_credentials=acac,
            is_risky=is_risky,
            details=details,
        )

    def check_interesting_paths(
        self,
        target_url: str,
        headers: Dict[str, str],
        timeout: int,
        ssl_ctx: ssl.SSLContext,
        proxy: Optional[str] = None,
    ) -> List[InterestingPathCheck]:
        """Probe standard sensitive metadata files with anti soft-404 verification."""
        results: List[InterestingPathCheck] = []
        base_clean = target_url.rstrip("/")

        # 1. Establish 404 Baseline (random non-existent path)
        rand_token = secrets.token_hex(6)
        baseline_url = f"{base_clean}/baseline_404_test_{rand_token}"
        baseline_status = 404
        baseline_length = 0

        try:
            req_base = urllib.request.Request(baseline_url, headers=headers, method="GET")
            with self._open_request(req_base, timeout=timeout, ssl_ctx=ssl_ctx, proxy=proxy) as resp:
                baseline_status = resp.status
                body = resp.read()
                baseline_length = len(body)
        except urllib.error.HTTPError as e:
            baseline_status = e.code
            try:
                baseline_length = len(e.read())
            except Exception:
                pass
        except Exception:
            pass

        paths_to_test = (
            self.config.interesting_paths
            if self.config and self.config.interesting_paths
            else [
                "/robots.txt",
                "/sitemap.xml",
                "/.well-known/security.txt",
                "/.git/HEAD",
                "/.env",
                "/swagger.json",
                "/openapi.json",
                "/api-docs",
                "/graphql",
            ]
        )

        for p in paths_to_test:
            p_clean = "/" + p.lstrip("/")
            test_url = f"{base_clean}{p_clean}"
            status_code = 0
            body_bytes = b""

            try:
                req = urllib.request.Request(test_url, headers=headers, method="GET")
                with self._open_request(req, timeout=timeout, ssl_ctx=ssl_ctx, proxy=proxy) as resp:
                    status_code = resp.status
                    body_bytes = resp.read(2048)  # Read initial chunk for snippet
            except urllib.error.HTTPError as e:
                status_code = e.code
                try:
                    body_bytes = e.read(1024)
                except Exception:
                    pass
            except Exception:
                continue

            content_length = len(body_bytes)
            is_present = False
            snippet = ""

            # Check if valid response code
            if status_code in (200, 204, 301, 302, 401, 403):
                # Check against Soft-404 baseline
                if status_code == baseline_status and abs(content_length - baseline_length) < 60:
                    # Soft-404 match: ignore false positive
                    is_present = False
                else:
                    is_present = True
                    text = body_bytes.decode("utf-8", errors="replace").strip()
                    # Extract snippet / title
                    snippet = text.replace("\n", " ")[:60] if text else f"HTTP {status_code}"

            results.append(
                InterestingPathCheck(
                    path=p_clean,
                    status_code=status_code,
                    content_length=content_length,
                    is_present=is_present,
                    title_or_snippet=snippet,
                )
            )

        return results

    def run(
        self,
        workspace: TargetWorkspace,
        target_url: str,
        custom_headers: Optional[Dict[str, str]] = None,
        verbose: bool = False,
        proxy: Optional[str] = None,
    ) -> Tuple[Path, HTTPChecksReport]:
        """Execute full suite of Quick HTTP & Configuration Checks."""
        clean_url = normalize_target_url(target_url)

        effective_proxy = proxy if proxy is not None else (self.profile.general.proxy if self.profile.general else None)
        timeout = self.config.timeout if self.config else 10
        insecure = (self.config.insecure if self.config else True) or bool(effective_proxy)
        ssl_ctx = self._get_ssl_context(insecure=insecure, proxy=effective_proxy)

        headers: Dict[str, str] = {
            "User-Agent": "WebRecon/1.1 (Security Assessment)",
            "Accept": "*/*",
        }
        if self.profile.general and self.profile.general.custom_headers:
            headers.update(self.profile.general.custom_headers)
        if custom_headers:
            headers.update(custom_headers)

        if verbose:
            console.print(f"[dim]Running HTTP Methods & CORS check for {clean_url}...[/dim]")
        method_check = self.check_http_methods(clean_url, headers, timeout, ssl_ctx, proxy=effective_proxy)
        cors_check = self.check_cors(clean_url, headers, timeout, ssl_ctx, proxy=effective_proxy)

        if verbose:
            console.print(f"[dim]Probing common metadata paths with Anti Soft-404...[/dim]")
        path_checks = self.check_interesting_paths(clean_url, headers, timeout, ssl_ctx, proxy=effective_proxy)

        report = HTTPChecksReport(
            target=clean_url,
            methods=method_check,
            cors=cors_check,
            interesting_paths=path_checks,
        )

        out_file = workspace.target_dir / "http_checks.json"
        out_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

        return out_file, report
