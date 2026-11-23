"""Quick HTTP & Configuration Checks module using pure Python standard library.

Performs:
1. Security Headers Audit (CSP, HSTS, X-Frame-Options, etc.).
2. HTTP Methods (OPTIONS/Allow) & CORS misconfiguration check.
3. Metadata & Sensitive paths probe with Anti Soft-404 detection.
"""

import json
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from rich.console import Console

from recon.config import ProfileConfig
from recon.core.target import TargetWorkspace
from recon.parsers.http_checks import (
    CORSCheck,
    HTTPChecksReport,
    HTTPMethodCheck,
    InterestingPathCheck,
    SecurityHeaderCheck,
)

console = Console()

SECURITY_HEADERS_SPECS = [
    ("Content-Security-Policy", "Restricts resource loading to mitigate XSS and data injection."),
    ("Strict-Transport-Security", "Enforces encrypted HTTPS connections (HSTS)."),
    ("X-Frame-Options", "Mitigates Clickjacking attacks by controlling frame rendering."),
    ("X-Content-Type-Options", "Prevents MIME-type sniffing (should be 'nosniff')."),
    ("Referrer-Policy", "Controls referrer information sent in HTTP requests."),
    ("Permissions-Policy", "Controls access to browser features and APIs (camera, geolocation, etc.)."),
]

RISKY_HTTP_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


def normalize_target_url(target: str) -> str:
    """Ensure target string has http:// or https:// scheme."""
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    return raw


class HTTPChecksModule:
    """Lightweight pure-Python HTTP and configuration assessor."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile
        self.config = profile.http_checks

    def _get_ssl_context(self, insecure: bool) -> ssl.SSLContext:
        """Create SSL context with optional certificate verification bypass."""
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def audit_security_headers(
        self,
        target_url: str,
        headers: Dict[str, str],
        timeout: int,
        ssl_ctx: ssl.SSLContext,
    ) -> List[SecurityHeaderCheck]:
        """Audit the presence and strength of standard security headers."""
        results: List[SecurityHeaderCheck] = []
        req = urllib.request.Request(target_url, headers=headers, method="GET")

        resp_headers: Dict[str, str] = {}
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            resp_headers = {k.lower(): v for k, v in e.headers.items()}
        except Exception:
            pass

        is_https = target_url.lower().startswith("https://")

        for h_name, h_desc in SECURITY_HEADERS_SPECS:
            lower_name = h_name.lower()
            val = resp_headers.get(lower_name)

            if val is not None:
                status = "PRESENT"
                # Check for weak configuration
                if h_name == "Content-Security-Policy" and ("unsafe-inline" in val or "unsafe-eval" in val):
                    status = "WEAK"
                elif h_name == "Strict-Transport-Security" and "max-age=0" in val:
                    status = "WEAK"
                elif h_name == "X-Content-Type-Options" and "nosniff" not in val.lower():
                    status = "WEAK"

                results.append(
                    SecurityHeaderCheck(
                        name=h_name,
                        status=status,
                        value=val,
                        description=h_desc,
                    )
                )
            else:
                # If target is HTTP, missing HSTS is expected/noted
                if h_name == "Strict-Transport-Security" and not is_https:
                    continue

                results.append(
                    SecurityHeaderCheck(
                        name=h_name,
                        status="MISSING",
                        value=None,
                        description=h_desc,
                    )
                )

        return results

    def check_http_methods(
        self,
        target_url: str,
        headers: Dict[str, str],
        timeout: int,
        ssl_ctx: ssl.SSLContext,
    ) -> HTTPMethodCheck:
        """Probe OPTIONS method and inspect Allow / Access-Control-Allow-Methods headers."""
        req = urllib.request.Request(target_url, headers=headers, method="OPTIONS")
        allow_header: Optional[str] = None
        allowed_methods: List[str] = []

        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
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
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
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
            with urllib.request.urlopen(req_base, timeout=timeout, context=ssl_ctx) as resp:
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
                with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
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
    ) -> Tuple[Path, HTTPChecksReport]:
        """Execute full suite of Quick HTTP & Configuration Checks."""
        clean_url = normalize_target_url(target_url)

        timeout = self.config.timeout if self.config else 10
        insecure = self.config.insecure if self.config else True
        ssl_ctx = self._get_ssl_context(insecure=insecure)

        headers: Dict[str, str] = {
            "User-Agent": "WebRecon/1.1 (Security Assessment)",
            "Accept": "*/*",
        }
        if self.profile.general and self.profile.general.custom_headers:
            headers.update(self.profile.general.custom_headers)
        if custom_headers:
            headers.update(custom_headers)

        if verbose:
            console.print(f"[dim]Running Security Headers Audit for {clean_url}...[/dim]")
        sec_headers = self.audit_security_headers(clean_url, headers, timeout, ssl_ctx)

        if verbose:
            console.print(f"[dim]Running HTTP Methods & CORS check for {clean_url}...[/dim]")
        method_check = self.check_http_methods(clean_url, headers, timeout, ssl_ctx)
        cors_check = self.check_cors(clean_url, headers, timeout, ssl_ctx)

        if verbose:
            console.print(f"[dim]Probing common metadata paths with Anti Soft-404...[/dim]")
        path_checks = self.check_interesting_paths(clean_url, headers, timeout, ssl_ctx)

        report = HTTPChecksReport(
            target=clean_url,
            security_headers=sec_headers,
            methods=method_check,
            cors=cors_check,
            interesting_paths=path_checks,
        )

        out_file = workspace.target_dir / "http_checks.json"
        out_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

        return out_file, report
