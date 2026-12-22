"""Web Crawling and JS Analysis module using ProjectDiscovery katana."""

from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from recon.config import ProfileConfig
from recon.core.runner import CommandRunner, RunnerResult

STATIC_FILTER_EXTENSIONS = (
    "png,jpg,jpeg,gif,svg,ico,webp,bmp,css,woff,woff2,ttf,eot,otf,"
    "mp4,avi,mov,wmv,mp3,wav,ogg,pdf,zip,tar,gz,7z,rar"
)

AUTH_LOGOUT_EXCLUDE_REGEX = "logout|sign-out|signout|logoff"


def normalize_target_url(target: str) -> str:
    """Ensure target string has http:// or https:// scheme."""
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    return raw


class CrawlModule:
    """Wrapper for ProjectDiscovery katana crawler."""

    def __init__(self, profile: ProfileConfig):
        self.profile = profile

    def build_command(
        self,
        target_url: str,
        raw_output_file: Path,
        headless: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> List[str]:
        """Construct katana command line arguments."""
        cmd: List[str] = [
            "katana",
            "-u", target_url,
            "-o", str(raw_output_file),
            "-j",
            "-silent",
            "-duc",
            "-nc",
            "-ef", STATIC_FILTER_EXTENSIONS,
        ]

        crawl_cfg = self.profile.crawl
        gen_cfg = self.profile.general

        # Scope restriction (domain name)
        if crawl_cfg and crawl_cfg.crawl_scope:
            cmd.extend(["-fs", "dn"])

        # Headless SPA mode & XHR extraction
        use_headless = headless if headless is not None else bool(crawl_cfg and getattr(crawl_cfg, "headless", False))
        base_depth = (crawl_cfg.depth if crawl_cfg else 0) or 2
        base_threads = (crawl_cfg.threads if crawl_cfg else 0) or gen_cfg.threads

        if use_headless:
            hd_depth = getattr(crawl_cfg, "headless_depth", 2) if crawl_cfg else 2
            depth = min(base_depth, hd_depth) if hd_depth else base_depth
            hd_threads = getattr(crawl_cfg, "headless_threads", 4) if crawl_cfg else 4
            threads = min(base_threads, hd_threads) if (base_threads > 0 and hd_threads > 0) else (hd_threads or base_threads)
            crawl_duration = (getattr(crawl_cfg, "headless_crawl_duration", None) if crawl_cfg else None) or "60s"
        else:
            depth = base_depth
            threads = base_threads
            crawl_duration = getattr(crawl_cfg, "crawl_duration", None) if crawl_cfg else None

        # Depth
        cmd.extend(["-d", str(depth)])

        # JS Crawl
        if crawl_cfg and crawl_cfg.js_crawl:
            cmd.append("-jc")

        if use_headless:
            cmd.extend(["-hl", "-nos", "-xhr"])
        elif crawl_cfg and getattr(crawl_cfg, "xhr_extraction", False):
            cmd.append("-xhr")

        # Concurrency
        if threads > 0:
            cmd.extend(["-c", str(threads)])

        # Soft crawl duration cap (-ct) to avoid hanging on dynamic/infinite pages
        if crawl_duration:
            cmd.extend(["-ct", str(crawl_duration)])

        # Timeout
        timeout = gen_cfg.timeout
        if timeout > 0:
            cmd.extend(["-timeout", str(timeout)])

        # Rate limit when configured
        if gen_cfg.rate_limit > 0:
            cmd.extend(["-rl", str(gen_cfg.rate_limit)])

        # Automatic form fill
        if crawl_cfg and crawl_cfg.automatic_form_fill:
            cmd.append("-aff")

        # Proxy (katana accepts -proxy; TLS cert verification is skipped by default)
        effective_proxy = proxy if proxy is not None else gen_cfg.proxy
        if effective_proxy:
            cmd.extend(["-proxy", effective_proxy])

        # Exclude logout endpoints when authenticated to avoid destroying active sessions
        has_auth = any(
            k.strip().lower() in ("cookie", "authorization") and str(v or "").strip()
            for k, v in gen_cfg.custom_headers.items()
        )
        if has_auth:
            cmd.extend(["-cos", AUTH_LOGOUT_EXCLUDE_REGEX])

        # Custom headers
        for h_name, h_val in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    def run(
        self,
        target: str,
        raw_output_file: Path,
        verbose: bool = False,
        headless: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> Path:
        """Execute katana crawler and return the raw output file path."""
        target_url = normalize_target_url(target)
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = self.build_command(target_url, raw_output_file, headless=headless, proxy=proxy)

        # Allow configured timeout for crawling
        crawl_cfg = self.profile.crawl
        timeout = crawl_cfg.timeout if (crawl_cfg and crawl_cfg.timeout) else ((self.profile.general.timeout * 15 * (crawl_cfg.depth if crawl_cfg else 2)) + 120)

        CommandRunner.run(
            cmd=cmd,
            timeout=timeout,
            verbose=verbose,
        )

        if not raw_output_file.is_file():
            raw_output_file.touch()

        return raw_output_file
