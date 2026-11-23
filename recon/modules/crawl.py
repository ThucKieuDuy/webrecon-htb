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

    def build_command(self, target_url: str, raw_output_file: Path) -> List[str]:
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

        # Depth
        depth = (crawl_cfg.depth if crawl_cfg else 0) or 2
        cmd.extend(["-d", str(depth)])

        # JS Crawl
        if crawl_cfg and crawl_cfg.js_crawl:
            cmd.append("-jc")

        # Concurrency
        threads = (crawl_cfg.threads if crawl_cfg else 0) or gen_cfg.threads
        if threads > 0:
            cmd.extend(["-c", str(threads)])

        # Timeout
        timeout = gen_cfg.timeout
        if timeout > 0:
            cmd.extend(["-timeout", str(timeout)])

        # Rate limit (e.g. realworld profile)
        if gen_cfg.rate_limit > 0:
            cmd.extend(["-rl", str(gen_cfg.rate_limit)])

        # Automatic form fill
        if crawl_cfg and crawl_cfg.automatic_form_fill:
            cmd.append("-aff")

        # Custom headers
        for h_name, h_val in gen_cfg.custom_headers.items():
            cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    def run(
        self,
        target: str,
        raw_output_file: Path,
        verbose: bool = False,
    ) -> Path:
        """Execute katana crawler and return the raw output file path."""
        target_url = normalize_target_url(target)
        raw_output_file.parent.mkdir(parents=True, exist_ok=True)

        cmd = self.build_command(target_url, raw_output_file)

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
