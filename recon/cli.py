"""Command-line interface entry point for Web Recon & Security Assessment."""

import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse
import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from recon import __version__
from recon.config import ProfileConfig, load_config
from recon.core.burp_bridge import (
    DEFAULT_BURP_BRIDGE_URL,
    fetch_session_for_target,
    format_burp_session_message,
    has_explicit_auth,
)
from recon.core.checker import check_environment
from recon.core.hosts import add_host_entry, check_host_entry, format_add_hosts_command
from recon.core.proxy import ProxyConnectionError, check_proxy_reachable
from recon.core.runner import BinaryNotFoundError, RunnerError, WordlistNotFoundError
from recon.core.target import setup_target_workspace
from recon.modules.portscan import PortscanModule
from recon.modules.fingerprint import FingerprintModule
from recon.modules.vhost import VhostModule, VhostTargetIsIPError, is_ip_address
from recon.modules.directory import DirectoryModule
from recon.modules.crawl import CrawlModule
from recon.modules.http_checks import HTTPChecksModule, build_auth_headers
from recon.modules.js_analysis import JSAnalysisModule
from recon.modules.vuln import VulnModule
from recon.modules.cve_lookup import CVELookupModule
from recon.parsers.portscan import parse_nmap_xml
from recon.parsers.dedup import DedupReport, parse_and_deduplicate
from recon.parsers.http_checks import HTTPChecksReport
from recon.parsers.vhost import parse_vhost_output
from recon.parsers.directory import parse_directory_output
from recon.parsers.crawl import parse_crawl_output
from recon.parsers.js_analysis import JSAnalysisReport
from recon.parsers.vuln import parse_vuln_output
from recon.parsers.cve import CVEReport
from recon.reporting.generator import ReportGenerator


def _build_full_url(target: str, path_or_url: str) -> str:
    """Resolve a relative path against target into a full clickable http(s):// URL."""
    val = (path_or_url or "").strip()
    if not val:
        return target.strip()
    if val.startswith(("http://", "https://")):
        return val
    base = target.strip()
    if not base.startswith(("http://", "https://")):
        base = f"http://{base}"
    if val.startswith("//"):
        scheme = urlparse(base).scheme or "http"
        return f"{scheme}:{val}"
    return urljoin(base.rstrip("/") + "/", val.lstrip("/"))


def _build_vhost_display_url(target: str, vhost: str) -> str:
    """Build full URL for a discovered vhost preserving target scheme and non-default port."""
    base = target.strip()
    if not base.startswith(("http://", "https://")):
        base = f"http://{base}"
    parsed = urlparse(base)
    scheme = parsed.scheme or "http"
    port_part = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    return f"{scheme}://{vhost.strip()}{port_part}"


def _format_clickable_url(url: str, style: str = "cyan") -> Text:
    """Return a Rich Text object with an OSC-8 hyperlink (safe for any URL characters)."""
    clean = (url or "").strip()
    if not clean:
        return Text("-", style="dim")
    if clean.startswith(("http://", "https://")):
        return Text(clean, style=f"{style} link {clean}")
    return Text(clean, style=style)


def parse_custom_headers(header_args: Optional[List[str]]) -> Dict[str, str]:
    """Parse a list of CLI header arguments ('Name: Value') into a dictionary."""
    headers: Dict[str, str] = {}
    if not header_args or not isinstance(header_args, (list, tuple)):
        return headers
    for h in header_args:
        if ":" in h:
            key, val = h.split(":", 1)
            headers[key.strip()] = val.strip()
    return headers


def merge_headers(profile_headers: Dict[str, str], cli_headers: Dict[str, str]) -> Dict[str, str]:
    """Merge profile custom headers with CLI-passed headers (CLI takes precedence)."""
    merged = dict(profile_headers)
    merged.update(cli_headers)
    return merged

def _parse_cli_auth_headers(
    headers: Optional[List[str]] = None,
    cookie: Optional[str] = None,
    auth_header: Optional[str] = None,
) -> Dict[str, str]:
    """Merge --header, --cookie, and --auth-header safely (handling Typer OptionInfo defaults)."""
    safe_headers = list(headers) if isinstance(headers, (list, tuple)) else None
    safe_cookie = cookie if isinstance(cookie, str) else None
    safe_auth = auth_header if isinstance(auth_header, str) else None
    merged_list = build_auth_headers(
        headers=safe_headers,
        cookie=safe_cookie,
        auth_header=safe_auth,
    )
    return parse_custom_headers(merged_list)


_HELP_EPILOG = (
    "Tính năng nổi bật của pipeline (xem chi tiết tại `webrecon scan --help`):\n"
    "  • Toàn bộ Pipeline (scan): Bước 0 Nmap + HTTP Fallback -> Fingerprint -> HTTP Checks -> "
    "VHost (auto-queue --scan-vhosts/--max-vhosts) -> Dir Fuzzing (Smart Ext) -> Katana Crawl -> "
    "JS/HTML/Encoded Analysis -> Nuclei -> SearchSploit offline -> report.md.\n"
    "  • Xác thực & Quét nhanh: --cookie, --auth-header, -H/--header, --auth-fast (fail-fast verify -> crawl -> js-analyze -> params.json), tự lấy session qua Burp Cookie Bridge.\n"
    "  • Proxy & Burp Suite: --proxy (httpx/katana/JS đi trực tiếp, ffuf/feroxbuster dùng Replay Hits, Nuclei chạy thẳng), --burp-bridge, --no-burp-cookie.\n"
    "  • SPA, DAST, Resume & Hosts: --headless (SPA), --dast (Nuclei Tầng 2 query params), --passive-only / --no-cve, --resume / --force (checkpoint + native feroxbuster/nuclei resume), --update-hosts, --no-dedup-scheme.\n"
    "  • Hiệu năng (Global / scan): --threads/-T, --timeout, --rate-limit.\n\n"
    "Ví dụ nhanh:\n"
    "  webrecon check-tools\n"
    "  webrecon scan -u 10.129.250.248 -d takeoff.htb --update-hosts\n"
    "  webrecon --proxy http://127.0.0.1:8080 --threads 40 scan -u http://takeoff.htb --dast --resume\n"
    "  webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --auth-fast\n\n"
    "Chạy `webrecon <COMMAND> --help` để xem toàn bộ tùy chọn của từng lệnh con."
)

app = typer.Typer(
    name="webrecon",
    help="Web Reconnaissance & Security Assessment CLI tối ưu cho Hack The Box (HTB) & Private Labs.",
    epilog=_HELP_EPILOG,
    add_completion=False,
)
console = Console()
_GLOBAL_PROXY_OPTIONS: Dict[str, object] = {
    "proxy": None,
    "burp_bridge": None,
    "no_burp_cookie": False,
}
_GLOBAL_RUNTIME_OPTIONS: Dict[str, Optional[int]] = {
    "threads": None,
    "timeout": None,
    "rate_limit": None,
}


def apply_global_runtime_overrides(
    profile: ProfileConfig,
    threads: Optional[int] = None,
    timeout: Optional[int] = None,
    rate_limit: Optional[int] = None,
) -> ProfileConfig:
    """Apply CLI --threads, --timeout, --rate-limit overrides (subcommand > global > config.yaml)."""
    eff_threads = threads if isinstance(threads, int) and threads > 0 else _GLOBAL_RUNTIME_OPTIONS.get("threads")
    eff_timeout = timeout if isinstance(timeout, int) and timeout > 0 else _GLOBAL_RUNTIME_OPTIONS.get("timeout")
    eff_rate = (
        rate_limit
        if isinstance(rate_limit, int) and rate_limit >= 0
        else _GLOBAL_RUNTIME_OPTIONS.get("rate_limit")
    )

    if isinstance(eff_threads, int) and eff_threads > 0:
        profile.general.threads = eff_threads
        if profile.fingerprint:
            profile.fingerprint.threads = eff_threads
        if profile.vhost:
            profile.vhost.threads = eff_threads
        if profile.directory:
            profile.directory.threads = eff_threads
        if profile.crawl:
            profile.crawl.threads = eff_threads
            if profile.crawl.headless_threads > eff_threads:
                profile.crawl.headless_threads = eff_threads

    if isinstance(eff_timeout, int) and eff_timeout > 0:
        profile.general.timeout = eff_timeout
        if profile.fingerprint:
            profile.fingerprint.timeout = eff_timeout
        if profile.vhost:
            profile.vhost.timeout = eff_timeout
        if profile.http_checks:
            profile.http_checks.timeout = eff_timeout
        if profile.js_analysis:
            profile.js_analysis.timeout = eff_timeout
        if profile.cve:
            profile.cve.timeout = eff_timeout

    if isinstance(eff_rate, int) and eff_rate >= 0:
        profile.general.rate_limit = eff_rate
        if profile.vuln and eff_rate > 0:
            profile.vuln.rate_limit = eff_rate

    return profile


@contextmanager
def override_runtime_options(
    threads: Optional[int] = None,
    timeout: Optional[int] = None,
    rate_limit: Optional[int] = None,
):
    """Temporarily apply subcommand runtime overrides so child steps inherit them cleanly."""
    prev = dict(_GLOBAL_RUNTIME_OPTIONS)
    if isinstance(threads, int) and threads > 0:
        _GLOBAL_RUNTIME_OPTIONS["threads"] = threads
    if isinstance(timeout, int) and timeout > 0:
        _GLOBAL_RUNTIME_OPTIONS["timeout"] = timeout
    if isinstance(rate_limit, int) and rate_limit >= 0:
        _GLOBAL_RUNTIME_OPTIONS["rate_limit"] = rate_limit
    try:
        yield
    finally:
        _GLOBAL_RUNTIME_OPTIONS.clear()
        _GLOBAL_RUNTIME_OPTIONS.update(prev)


def _load_profile(config_file: Path) -> ProfileConfig:
    """Load config.yaml and apply active global CLI runtime overrides."""
    profile = load_config(config_file)
    return apply_global_runtime_overrides(profile)


def _resolve_cli_proxy(
    profile: Optional[ProfileConfig],
    cli_proxy: Optional[str] = None,
) -> Optional[str]:
    """Resolve effective proxy URL (subcommand > global > config.yaml)."""
    sub_proxy = cli_proxy.strip() if isinstance(cli_proxy, str) and cli_proxy.strip() else None
    glob_proxy_raw = _GLOBAL_PROXY_OPTIONS.get("proxy")
    glob_proxy = glob_proxy_raw.strip() if isinstance(glob_proxy_raw, str) and glob_proxy_raw.strip() else None
    prof_proxy = profile.general.proxy if (profile and profile.general) else None
    return sub_proxy or glob_proxy or prof_proxy


def _fail_fast_proxy_check(proxy_url: Optional[str]) -> None:
    """Verify proxy TCP reachability before launching modules; exit code 1 on failure."""
    if not proxy_url:
        return
    try:
        check_proxy_reachable(proxy_url)
    except ProxyConnectionError as e:
        console.print(f"[bold red]✗ Lỗi kết nối Proxy:[/bold red] {e}")
        raise typer.Exit(code=1)


_SUPPRESS_PROXY_COOKIE_WARNING = False


@contextmanager
def suppress_proxy_cookie_warnings():
    """Temporarily suppress per-subcommand proxy warnings and redundant bridge queries inside PipelineOrchestrator."""
    global _SUPPRESS_PROXY_COOKIE_WARNING
    prev = _SUPPRESS_PROXY_COOKIE_WARNING
    _SUPPRESS_PROXY_COOKIE_WARNING = True
    try:
        yield
    finally:
        _SUPPRESS_PROXY_COOKIE_WARNING = prev


def _resolve_cli_burp_bridge(
    profile: Optional[ProfileConfig],
    cli_burp_bridge: Optional[str] = None,
    cli_no_burp_cookie: Optional[bool] = None,
) -> tuple[str, bool]:
    """Resolve effective Burp Cookie Bridge URL and auto-fetch flag (subcommand > global > profile config)."""
    sub_bridge = cli_burp_bridge.strip() if isinstance(cli_burp_bridge, str) and cli_burp_bridge.strip() else None
    glob_bridge_raw = _GLOBAL_PROXY_OPTIONS.get("burp_bridge")
    glob_bridge = glob_bridge_raw.strip() if isinstance(glob_bridge_raw, str) and glob_bridge_raw.strip() else None
    prof_bridge = (
        getattr(profile.general, "burp_bridge_url", None) if (profile and profile.general) else None
    ) or DEFAULT_BURP_BRIDGE_URL
    effective_bridge = sub_bridge or glob_bridge or prof_bridge

    sub_no = cli_no_burp_cookie if isinstance(cli_no_burp_cookie, bool) else False
    glob_no = bool(_GLOBAL_PROXY_OPTIONS.get("no_burp_cookie", False))
    prof_auto = bool(getattr(profile.general, "auto_burp_cookie", True)) if (profile and profile.general) else True
    effective_auto = False if (sub_no or glob_no) else prof_auto
    return effective_bridge, effective_auto


def _apply_burp_cookie_bridge(
    target: str,
    profile: ProfileConfig,
    cli_headers: Dict[str, str],
    cli_burp_bridge: Optional[str] = None,
    cli_no_burp_cookie: Optional[bool] = None,
) -> Dict[str, str]:
    """Auto-fetch cookie/auth from Burp Cookie Bridge when no explicit auth headers exist."""
    if _SUPPRESS_PROXY_COOKIE_WARNING:
        return cli_headers
    combined = merge_headers(profile.general.custom_headers, cli_headers)
    if has_explicit_auth(headers_dict=combined):
        return cli_headers
    bridge_url, auto_enabled = _resolve_cli_burp_bridge(
        profile,
        cli_burp_bridge=cli_burp_bridge,
        cli_no_burp_cookie=cli_no_burp_cookie,
    )
    if not auto_enabled:
        return cli_headers
    session = fetch_session_for_target(target, bridge_url=bridge_url)
    if session is None:
        return cli_headers
    updated = dict(cli_headers)
    if session.cookie.strip():
        updated["Cookie"] = session.cookie.strip()
    if session.authorization.strip():
        updated["Authorization"] = session.authorization.strip()
    console.print(format_burp_session_message(session))
    return updated


def _warn_proxy_cookie_if_needed(proxy_url: Optional[str], headers_dict: Optional[Dict[str, str]]) -> None:
    """Warn if --proxy is enabled without explicit Cookie/Authorization credentials."""
    if _SUPPRESS_PROXY_COOKIE_WARNING or not proxy_url:
        return
    has_auth = any(k.lower() in ("cookie", "authorization") for k in (headers_dict or {}).keys())
    if not has_auth:
        console.print(
            "[yellow]⚠️ Lưu ý Burp Proxy: Burp mặc định không tự chèn cookie từ Cookie Jar cho tool ngoài trừ khi bật Scope 'Proxy' trong Burp Session Handling Rules (hoặc truyền --cookie / --auth-header).[/yellow]"
        )


def version_callback(value: bool):
    if value:
        console.print(f"[bold cyan]Web Recon CLI[/bold cyan] version [bold green]{__version__}[/bold green]")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        help="Hiển thị phiên bản hiện tại.",
        callback=version_callback,
        is_eager=True,
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="HTTP/SOCKS5 Proxy URL (ví dụ: http://127.0.0.1:8080 để đẩy kết quả sang Burp Suite).",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge để lấy cookie phiên mới nhất.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    threads: Optional[int] = typer.Option(
        None,
        "--threads",
        "-T",
        min=1,
        help="Ghi đè số luồng đồng thời cho các module (mặc định lấy từ config.yaml).",
    ),
    timeout: Optional[int] = typer.Option(
        None,
        "--timeout",
        min=1,
        help="Ghi đè timeout mạng (giây) cho các module (mặc định lấy từ config.yaml).",
    ),
    rate_limit: Optional[int] = typer.Option(
        None,
        "--rate-limit",
        min=0,
        help="Ghi đè giới hạn request/giây cho httpx & Nuclei (0 = không giới hạn).",
    ),
):
    """Web Reconnaissance & Security Assessment CLI tối ưu cho Hack The Box (HTB) & Private Labs."""
    _GLOBAL_PROXY_OPTIONS["proxy"] = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
    _GLOBAL_PROXY_OPTIONS["no_burp_cookie"] = no_burp_cookie if isinstance(no_burp_cookie, bool) else False
    _GLOBAL_PROXY_OPTIONS["burp_bridge"] = (
        burp_bridge.strip() if isinstance(burp_bridge, str) and burp_bridge.strip() else None
    )
    _GLOBAL_RUNTIME_OPTIONS["threads"] = threads if isinstance(threads, int) and threads > 0 else None
    _GLOBAL_RUNTIME_OPTIONS["timeout"] = timeout if isinstance(timeout, int) and timeout > 0 else None
    _GLOBAL_RUNTIME_OPTIONS["rate_limit"] = rate_limit if isinstance(rate_limit, int) and rate_limit >= 0 else None


@app.command("check-tools")
def cmd_check_tools(
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình YAML.",
    ),
):
    """Kiểm tra sự hiện diện của các binary bảo mật trong $PATH và xác thực file config.yaml."""
    console.print(
        Panel(
            "[bold cyan]Kiểm tra môi trường & công cụ bảo mật[/bold cyan]\n"
            "Đang quét các binary: [bold]nmap, httpx, ffuf, feroxbuster, katana, nuclei, searchsploit[/bold]...",
            border_style="cyan",
        )
    )

    # 1. Validate config loading
    try:
        cfg = load_config(config_file)
        console.print(f"[green]✓[/green] Đã tải và kiểm tra hợp lệ file cấu hình: [bold]{config_file}[/bold]")
        console.print(f"  - Chế độ: [cyan]HTB Lab (threads={cfg.general.threads}, output={cfg.output.base_dir})[/cyan]\n")
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi đọc file cấu hình {config_file}:[/bold red] {e}\n")

    # 2. Check tools for phase 3
    check_environment(target_phase=3)


@app.command("nmap")
def cmd_nmap(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu IP hoặc Hostname (ví dụ: 10.10.11.23 hoặc target.htb).",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Chạy module Nmap Port Scanning (Bước 0 trong pipeline), trích xuất cổng mở và web services."""
    try:
        profile = _load_profile(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    raw_nmap = workspace.raw_dir / "nmap.xml"

    nmap_module = PortscanModule(profile)

    console.print(
        Panel(
            f"[bold cyan]Bước 0: Port Scanning & Service Discovery (nmap)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    try:
        with console.status(f"[bold cyan]Đang quét cổng nmap cho {target}...[/bold cyan]"):
            raw_file, host_scanned = nmap_module.run(
                target=target,
                raw_xml_file=raw_nmap,
                verbose=verbose,
            )
    except BinaryNotFoundError as e:
        console.print(f"[bold red]✗ Thiếu binary:[/bold red] {e}")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except RunnerError as e:
        console.print(f"[bold red]✗ Lỗi thực thi:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Parse nmap XML
    nmap_report = parse_nmap_xml(xml_file=raw_file, target=target)

    # Save to nmap.json and cumulative update report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(nmap_report=nmap_report)

    if nmap_report.total_open_ports == 0:
        console.print("[bold yellow]ℹ️ Không phát hiện cổng mở nào (hoặc host bị chặn/filter).[/bold yellow]")
        return nmap_report

    table = Table(title=f"Discovered Ports & Services ({target})", title_style="bold green", box=box.SIMPLE)
    table.add_column("Port", justify="center", style="bold cyan")
    table.add_column("Protocol", justify="center", style="dim")
    table.add_column("State", justify="center", style="bold green")
    table.add_column("Service", style="yellow")
    table.add_column("Version Banner", style="white", overflow="fold")
    table.add_column("Web Service", justify="center", style="magenta")

    for p in nmap_report.ports:
        web_cell = "[bold green]YES[/bold green]" if p.is_web else "-"
        table.add_row(
            str(p.port),
            p.protocol,
            p.state,
            p.service,
            p.full_version,
            web_cell,
        )

    console.print(table)

    if nmap_report.web_urls:
        line = Text("• Web URLs ứng viên: ", style="bold")
        for idx, u in enumerate(nmap_report.web_urls):
            if idx > 0:
                line.append(", ")
            line.append_text(_format_clickable_url(u))
        console.print(line)
    return nmap_report


@app.command("fingerprint")
def cmd_fingerprint(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL hoặc Hostname (ví dụ: http://10.10.11.23 hoặc example.com).",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers (ví dụ: -H 'Cookie: session=...' -H 'Authorization: Basic ...').",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    update_hosts: bool = typer.Option(
        False,
        "--update-hosts",
        help="Tự động cập nhật /etc/hosts khi phát hiện redirect sang tên miền mới.",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="Proxy URL (ví dụ: http://127.0.0.1:8080).",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Chạy module HTTP Fingerprinting (httpx), lọc trùng lặp và cập nhật báo cáo Markdown."""
    try:
        profile = _load_profile(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    effective_proxy = _resolve_cli_proxy(profile, cli_proxy=proxy)
    _fail_fast_proxy_check(effective_proxy)

    # Merge CLI headers (plus auto Burp Cookie Bridge fallback when no explicit auth exists)
    cli_hdr = _parse_cli_auth_headers(headers=headers, cookie=cookie, auth_header=auth_header)
    cli_hdr = _apply_burp_cookie_bridge(
        target,
        profile,
        cli_hdr,
        cli_burp_bridge=burp_bridge,
        cli_no_burp_cookie=no_burp_cookie,
    )
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    _warn_proxy_cookie_if_needed(effective_proxy, profile.general.custom_headers)

    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    raw_httpx = workspace.raw_dir / "httpx_output.jsonl"

    console.print(
        Panel(
            f"[bold cyan]Bước 1: HTTP Fingerprinting (httpx)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    fp_module = FingerprintModule(profile)
    try:
        with console.status(f"[bold cyan]Đang quét fingerprint cho {target}...[/bold cyan]"):
            fp_module.run(target=target, raw_output_file=raw_httpx, verbose=verbose, proxy=effective_proxy)
    except BinaryNotFoundError as e:
        console.print(f"[bold red]✗ Thiếu binary:[/bold red] {e}")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except RunnerError as e:
        console.print(f"[bold red]✗ Lỗi thực thi:[/bold red] {e}")
        raise typer.Exit(code=1)

    dedup_report = parse_and_deduplicate(raw_httpx)

    # Multi-layer Tech Stack enrichment via TechDetector
    try:
        from recon.core.tech_detector import get_default_detector
        detector = get_default_detector()
        verify_ssl = False if effective_proxy else not (profile.http_checks.insecure if profile.http_checks else True)
        target_probe = detector.probe_target(
            target,
            timeout=4.0,
            verify_ssl=verify_ssl,
            headers=profile.general.custom_headers or None,
            proxy=effective_proxy,
        )
        if target_probe and target_probe.names:
            for group in dedup_report.groups:
                for t in target_probe.names:
                    if t not in group.canonical.tech:
                        group.canonical.tech.append(t)
            for t in target_probe.names:
                if t not in dedup_report.all_technologies:
                    dedup_report.all_technologies.append(t)
            dedup_report.all_technologies.sort()
    except Exception:
        pass

    # Save to fingerprint.json and cumulative update report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(dedup_report=dedup_report)

    if not dedup_report.groups:
        console.print("[bold yellow]⚠️ Không nhận được phản hồi HTTP nào từ mục tiêu.[/bold yellow]")
        return

    table = Table(title=f"Discovered Endpoints ({target})", title_style="bold green", box=box.SIMPLE)
    table.add_column("Status", justify="center", style="bold")
    table.add_column("URL", style="cyan", overflow="fold")
    table.add_column("Title", style="white", overflow="fold")
    table.add_column("Server", style="magenta", overflow="fold")
    table.add_column("Length", justify="right", style="dim")
    table.add_column("Tech Stack", style="yellow", overflow="fold")
    table.add_column("Dups", justify="center", style="bold red")

    for group in dedup_report.groups:
        c = group.canonical
        sc_text = str(c.status_code) if c.status_code else "?"
        sc_style = "green" if c.status_code and c.status_code < 400 else "red"
        sc_cell = f"[{sc_style}]{sc_text}[/{sc_style}]"

        tech_text = ", ".join(c.tech) if c.tech else "-"
        dup_text = f"+{len(group.duplicate_urls)}" if group.duplicate_urls else "-"

        table.add_row(
            sc_cell,
            _format_clickable_url(_build_full_url(target, c.url)),
            Text(c.display_title or "-"),
            c.webserver or "-",
            f"{c.content_length} B" if c.content_length is not None else "-",
            tech_text,
            dup_text,
        )

    console.print(table)

    if dedup_report.unresolved_redirects:
        warning_lines = [
            "[bold red]⚠️ Phát hiện Redirect sang tên miền chưa phân giải được (chưa có trong /etc/hosts):[/bold red]"
        ]
        for unres in dedup_report.unresolved_redirects:
            ip_hint = unres.suggested_ip or "<target_ip>"
            warning_lines.append(f"• [cyan]{unres.source_url}[/cyan] -> [bold yellow]{unres.target_location}[/bold yellow]")

            if update_hosts and unres.suggested_ip:
                success = add_host_entry(domain=unres.target_domain, ip=unres.suggested_ip)
                if success:
                    warning_lines.append(f"  [bold green]✓ Đã tự động thêm vào /etc/hosts:[/bold green] {unres.suggested_ip} {unres.target_domain}")
                else:
                    warning_lines.append(f"  👉 Cần quyền sudo: [bold green]{format_add_hosts_command(unres.suggested_ip, unres.target_domain)}[/bold green]")
            else:
                warning_lines.append(f"  👉 Gợi ý thêm vào /etc/hosts: [bold green]{format_add_hosts_command(ip_hint, unres.target_domain)}[/bold green]")

        console.print(
            Panel(
                "\n".join(warning_lines),
                title="Cảnh báo DNS / /etc/hosts",
                border_style="yellow",
            )
        )

    if dedup_report.all_technologies:
        console.print(
            f"• [bold]Tech stacks:[/bold] [bold yellow]{', '.join(dedup_report.all_technologies)}[/bold yellow]"
        )


@app.command("http-checks")
def cmd_http_checks(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL (ví dụ: http://10.10.11.23 hoặc http://target.htb).",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers.",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="Proxy URL (ví dụ: http://127.0.0.1:8080).",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết quá trình kiểm tra.",
    ),
):
    """Kiểm tra nhanh HTTP (OPTIONS, CORS, Anti Soft-404 Metadata/Sensitive files)."""
    profile = _load_profile(config_file)
    effective_proxy = _resolve_cli_proxy(profile, cli_proxy=proxy)
    _fail_fast_proxy_check(effective_proxy)

    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    cli_headers = _parse_cli_auth_headers(headers=headers, cookie=cookie, auth_header=auth_header)
    cli_headers = _apply_burp_cookie_bridge(
        target,
        profile,
        cli_headers,
        cli_burp_bridge=burp_bridge,
        cli_no_burp_cookie=no_burp_cookie,
    )
    _warn_proxy_cookie_if_needed(effective_proxy, merge_headers(profile.general.custom_headers, cli_headers))

    console.print(
        Panel(
            f"[bold cyan]Bước 2: Quick HTTP Checks[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    module = HTTPChecksModule(profile)
    try:
        with console.status("[bold cyan]Đang kiểm tra CORS, OPTIONS và đường dẫn nhạy cảm...[/bold cyan]"):
            out_file, report = module.run(
                workspace=workspace,
                target_url=target,
                custom_headers=cli_headers,
                verbose=verbose,
                proxy=effective_proxy,
            )
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi kiểm tra HTTP:[/bold red] {e}")
        raise typer.Exit(code=1)

    reporter = ReportGenerator(workspace)
    reporter.generate(http_checks_report=report)

    methods_str = ", ".join(report.methods.allowed_methods) or "None detected"
    cors_info = f"ACAO: {report.cors.allow_origin or 'None'}"
    if report.cors.allow_credentials:
        cors_info += f" | Credentials: {report.cors.allow_credentials}"

    console.print(f"• [bold]Allowed HTTP Methods:[/bold] {methods_str}")
    if report.methods.risky_methods:
        console.print(f"• [bold red]⚠️ Risky Methods Enabled:[/bold red] {', '.join(report.methods.risky_methods)}")
    console.print(f"• [bold]CORS Status:[/bold] {cors_info} ({'[red]RISKY[/red]' if report.cors.is_risky else '[green]OK[/green]'})")

    if report.discovered_paths:
        p_table = Table(title=f"Discovered Metadata & Sensitive Paths ({target})", title_style="bold yellow", box=box.SIMPLE)
        p_table.add_column("Status", justify="center", style="bold green")
        p_table.add_column("URL", style="cyan", overflow="fold")
        p_table.add_column("Length", justify="right", style="dim")
        p_table.add_column("Snippet", style="white", overflow="fold")

        for p in report.discovered_paths:
            full_url = _build_full_url(target, p.path)
            p_table.add_row(
                str(p.status_code),
                _format_clickable_url(full_url),
                f"{p.content_length} B",
                Text(p.title_or_snippet or "-"),
            )

        console.print(p_table)


@app.command("vhost")
def cmd_vhost(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL hoặc IP (ví dụ: http://10.10.11.23 hoặc target.htb).",
    ),
    domain: Optional[str] = typer.Option(
        None,
        "--domain",
        "-d",
        help="Base domain để fuzz Host: FUZZ.<domain> (ví dụ: target.htb). Nếu không truyền sẽ tự suy luận từ target.",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers.",
    ),
    update_hosts: bool = typer.Option(
        False,
        "--update-hosts",
        help="Tự động cập nhật /etc/hosts cho các Virtual Host mới phát hiện được.",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="Proxy URL (ví dụ: http://127.0.0.1:8080 — luôn dùng chế độ Replay Hits).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Chạy module VHost Fuzzing (ffuf), trích xuất Virtual Hosts và gợi ý /etc/hosts."""
    try:
        profile = _load_profile(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    effective_proxy = _resolve_cli_proxy(profile, cli_proxy=proxy)
    _fail_fast_proxy_check(effective_proxy)

    cli_hdr = parse_custom_headers(headers)
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    _warn_proxy_cookie_if_needed(effective_proxy, profile.general.custom_headers)
    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    raw_vhost = workspace.raw_dir / "ffuf_vhost.json"

    vhost_module = VhostModule(profile)

    console.print(
        Panel(
            f"[bold cyan]Bước 3: Virtual Host Fuzzing (ffuf)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    try:
        with console.status(f"[bold cyan]Đang fuzz virtual hosts cho {target}...[/bold cyan]"):
            raw_file, base_domain, ip_or_host = vhost_module.run(
                target=target,
                raw_output_file=raw_vhost,
                domain=domain,
                verbose=verbose,
                proxy=effective_proxy,
            )
    except VhostTargetIsIPError as e:
        console.print(
            Panel(
                f"[bold yellow]⚠️ {e}[/bold yellow]\n"
                f"Đang bỏ qua (skip) bước VHost fuzzing do mục tiêu là địa chỉ IP thuần và chưa cấu hình --domain.",
                title="Bỏ qua VHost Fuzzing",
                border_style="yellow",
            )
        )
        return
    except WordlistNotFoundError as e:
        console.print(
            Panel(
                f"[bold red]✗ Thiếu file Wordlist:[/bold red]\n{e}\n\n"
                f"[yellow]Khắc phục:[/yellow] Cài đặt seclists (`sudo apt install -y seclists`) hoặc cập nhật đường dẫn chính xác trong `{config_file}`.",
                title="Wordlist Error",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)
    except BinaryNotFoundError as e:
        console.print(f"[bold red]✗ Thiếu binary:[/bold red] {e}")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except RunnerError as e:
        console.print(f"[bold red]✗ Lỗi thực thi:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Parse ffuf results
    vhost_report = parse_vhost_output(
        raw_file=raw_file,
        target=target,
        domain=base_domain,
        ip_or_host=ip_or_host,
    )

    # Re-verify discovered VHosts against live baseline to filter transient VPN/server false positives
    verify_enabled = profile.vhost.verify_discovered if profile.vhost else True
    if vhost_report.items and verify_enabled:
        with console.status(
            f"[bold cyan]Đang xác minh lại {len(vhost_report.items)} VHost với baseline...[/bold cyan]"
        ):
            vhost_report, dropped_fp = vhost_module.verify_vhosts(vhost_report)
        if dropped_fp > 0:
            console.print(
                f"[dim]ℹ️ Đã lọc bỏ {dropped_fp} VHost false positive (khớp baseline hoặc body rỗng).[/dim]"
            )

    # Save to vhost.json and cumulative update report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(vhost_report=vhost_report)

    if not vhost_report.items:
        console.print("[bold yellow]ℹ️ Không phát hiện Virtual Host mới nào với bộ lọc hiện tại.[/bold yellow]")
        return

    table = Table(title=f"Discovered Virtual Hosts ({vhost_report.domain})", title_style="bold green", box=box.SIMPLE)
    table.add_column("Status", justify="center", style="bold green")
    table.add_column("Virtual Host URL", style="bold cyan", overflow="fold")
    table.add_column("Words", justify="right", style="dim")
    table.add_column("Length", justify="right", style="white")
    table.add_column("Redirect Location", style="magenta", overflow="fold")

    for item in vhost_report.items:
        vh_url = _build_vhost_display_url(target, item.vhost)
        redir_cell = (
            _format_clickable_url(_build_full_url(vh_url, item.redirect_location), style="magenta")
            if item.redirect_location
            else Text("-", style="dim")
        )
        table.add_row(
            str(item.status),
            _format_clickable_url(vh_url, style="bold cyan"),
            str(item.words),
            f"{item.content_length} B",
            redir_cell,
        )
    console.print(table)

    # /etc/hosts snippet box
    hosts_snippet = vhost_report.get_etc_hosts_entry()
    if update_hosts:
        updated_any = False
        for vh in vhost_report.items:
            if add_host_entry(domain=vh.vhost, ip=vhost_report.ip_or_host):
                updated_any = True
        if updated_any:
            console.print(
                Panel(
                    f"[bold green]✓ Đã tự động cập nhật /etc/hosts với các Virtual Hosts mới![/bold green]\n"
                    f"[dim]{hosts_snippet}[/dim]",
                    title="Hosts Updated",
                    border_style="green",
                )
            )
        else:
            console.print(
                Panel(
                    f"[bold yellow]⚠️ Không thể tự động ghi /etc/hosts (cần quyền sudo):[/bold yellow]\n[green]{hosts_snippet}[/green]",
                    title="💡 Actionable Next Steps",
                    border_style="yellow",
                )
            )
    else:
        console.print(
            Panel(
                f"[bold cyan]Cấu hình /etc/hosts gợi ý:[/bold cyan]\n[green]{hosts_snippet}[/green]",
                title="💡 Actionable Next Steps",
                border_style="yellow",
            )
        )

    return vhost_report


@app.command("dir")
def cmd_dir(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL (ví dụ: http://10.10.11.23 hoặc http://target.htb).",
    ),
    tool: Optional[str] = typer.Option(
        None,
        "--tool",
        "-t",
        help="Công cụ fuzzing muốn dùng ('feroxbuster' hoặc 'ffuf'). Mặc định lấy theo config.yaml.",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers (ví dụ: -H 'Authorization: Basic ...' -H 'Cookie: session=...').",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="Proxy URL (ví dụ: http://127.0.0.1:8080 — luôn dùng chế độ Replay Hits).",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    resume: bool = typer.Option(
        False,
        "--resume",
        help="Tiếp tục phiên feroxbuster bị ngắt từ file .state trong raw/.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Xóa file .state cũ và chạy lại từ đầu.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Chạy module Directory & File Fuzzing (feroxbuster / ffuf), lọc wildcard và phát hiện file nhạy cảm."""
    try:
        profile = _load_profile(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    effective_proxy = _resolve_cli_proxy(profile, cli_proxy=proxy)
    _fail_fast_proxy_check(effective_proxy)
    use_resume = resume if isinstance(resume, bool) else False
    use_force = force if isinstance(force, bool) else False

    cli_hdr = _parse_cli_auth_headers(headers=headers, cookie=cookie, auth_header=auth_header)
    cli_hdr = _apply_burp_cookie_bridge(
        target,
        profile,
        cli_hdr,
        cli_burp_bridge=burp_bridge,
        cli_no_burp_cookie=no_burp_cookie,
    )
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    _warn_proxy_cookie_if_needed(effective_proxy, profile.general.custom_headers)

    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    raw_dir = workspace.raw_dir / "dir_search.json"

    # Smart 401 detection and technology inference from fingerprint.json
    reporter = ReportGenerator(workspace)
    saved_fp = reporter.load_module_data("fingerprint", DedupReport)

    techs: List[str] = saved_fp.all_technologies if saved_fp else []
    status_codes_to_match = list(profile.directory.status_codes) if (profile.directory and profile.directory.status_codes) else [200, 204, 301, 302, 307, 401, 403]

    # Check if target originally returned 401
    has_auth_header = any(k.lower() in ("authorization", "cookie") for k in profile.general.custom_headers.keys())
    target_is_401 = False
    if saved_fp:
        for g in saved_fp.groups:
            if g.canonical.status_code == 401:
                target_is_401 = True
                break

    if target_is_401 and not has_auth_header:
        console.print(
            Panel(
                "[bold yellow]⚠️ Mục tiêu yêu cầu xác thực (HTTP 401 Unauthorized) nhưng chưa truyền header xác thực (-H 'Authorization: ...')![/bold yellow]\n"
                "• Tự động loại bỏ mã `401` khỏi bộ lọc để tránh tràn ngập kết quả rác do mọi request đều trả về 401.\n"
                "• Gợi ý: Hãy thêm header xác thực bằng: [cyan]recon dir -u ... -H 'Authorization: Basic YWRtaW46cGFzc3dvcmQ='[/cyan]",
                title="Cảnh báo 401 Unauthorized",
                border_style="yellow",
            )
        )
        if 401 in status_codes_to_match:
            status_codes_to_match.remove(401)

    dir_module = DirectoryModule(profile)
    chosen_tool = tool or (profile.directory.tool if profile.directory else "feroxbuster")

    console.print(
        Panel(
            f"[bold cyan]Bước 4: Directory & File Fuzzing ({chosen_tool})[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Smart Techs: [yellow]{', '.join(techs) or 'None'}[/yellow] | Match Status: [cyan]{status_codes_to_match}[/cyan]",
            border_style="cyan",
        )
    )

    try:
        with console.status(f"[bold cyan]Đang dò quét thư mục & file ({chosen_tool}) cho {target}...[/bold cyan]"):
            raw_file, tool_used = dir_module.run(
                target=target,
                raw_output_file=raw_dir,
                tool=chosen_tool,
                technologies=techs,
                status_codes=status_codes_to_match,
                verbose=verbose,
                proxy=effective_proxy,
                resume=use_resume,
                force=use_force,
            )
    except WordlistNotFoundError as e:
        console.print(
            Panel(
                f"[bold red]✗ Thiếu file Wordlist:[/bold red]\n{e}\n\n"
                f"[yellow]Khắc phục:[/yellow] Cài đặt seclists (`sudo apt install -y seclists`) hoặc cập nhật đường dẫn chính xác trong `{config_file}`.",
                title="Wordlist Error",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)
    except BinaryNotFoundError as e:
        console.print(f"[bold red]✗ Thiếu binary:[/bold red] {e}")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except RunnerError as e:
        console.print(f"[bold red]✗ Lỗi thực thi:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Parse directory output
    dir_report = parse_directory_output(raw_file=raw_file, target=target, tool=tool_used)

    # Save to directory.json and cumulative update report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(directory_report=dir_report)

    logic_items = dir_report.logic_items

    if not dir_report.items:
        console.print("[bold yellow]ℹ️ Không tìm thấy đường dẫn hoặc file khả dụng.[/bold yellow]")
        return

    if not logic_items:
        console.print("[bold yellow]ℹ️ Chỉ phát hiện file tĩnh/media, không có logic endpoint nào.[/bold yellow]")
        return

    table = Table(title=f"Logic Endpoints — Discovered Directories & Files ({tool_used})", title_style="bold green", box=box.SIMPLE)
    table.add_column("Status", justify="center", style="bold")
    table.add_column("URL", style="cyan", overflow="fold")
    table.add_column("Category", style="yellow")
    table.add_column("Length", justify="right", style="white")
    table.add_column("Details", style="magenta", overflow="fold")

    for item in logic_items:
        sc_style = "green" if item.status_code == 200 else ("yellow" if 300 <= item.status_code < 400 else "red")
        sc_cell = f"[{sc_style}]{item.status_code}[/{sc_style}]"

        cat_style = "bold red" if item.is_sensitive else "white"
        cat_cell = f"[{cat_style}]{item.category}[/{cat_style}]"

        full_url = _build_full_url(target, item.url or item.path)
        if item.redirect_location:
            details_cell = _format_clickable_url(_build_full_url(target, item.redirect_location), style="magenta")
        else:
            details_cell = Text(f"w:{item.word_count}" if item.word_count else "-", style="dim")

        table.add_row(
            sc_cell,
            _format_clickable_url(full_url),
            cat_cell,
            f"{item.content_length} B",
            details_cell,
        )
    console.print(table)


@app.command("crawl")
def cmd_crawl(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL (ví dụ: http://10.10.11.23 hoặc http://target.htb).",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers.",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    headless: bool = typer.Option(
        False,
        "--headless",
        help="Bật chế độ Headless Browser (-hl -nos -xhr) cho ứng dụng SPA (React/Vue/Angular).",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="Proxy URL (ví dụ: http://127.0.0.1:8080).",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Chạy module Web Crawler (katana), trích xuất file JS và các API/Interesting Endpoints."""
    try:
        profile = _load_profile(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    effective_proxy = _resolve_cli_proxy(profile, cli_proxy=proxy)
    _fail_fast_proxy_check(effective_proxy)

    cli_hdr = _parse_cli_auth_headers(headers=headers, cookie=cookie, auth_header=auth_header)
    cli_hdr = _apply_burp_cookie_bridge(
        target,
        profile,
        cli_hdr,
        cli_burp_bridge=burp_bridge,
        cli_no_burp_cookie=no_burp_cookie,
    )
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    _warn_proxy_cookie_if_needed(effective_proxy, profile.general.custom_headers)
    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    raw_crawl = workspace.raw_dir / "katana_output.jsonl"

    crawl_module = CrawlModule(profile)

    console.print(
        Panel(
            f"[bold cyan]Bước 5: Web Crawl & JS Endpoint Extraction (katana)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    use_headless = headless if isinstance(headless, bool) else False
    try:
        with console.status(f"[bold cyan]Đang crawl và phân tích JavaScript cho {target}...[/bold cyan]"):
            raw_file = crawl_module.run(
                target=target,
                raw_output_file=raw_crawl,
                verbose=verbose,
                headless=use_headless if use_headless else None,
                proxy=effective_proxy,
            )
    except BinaryNotFoundError as e:
        console.print(f"[bold red]✗ Thiếu binary:[/bold red] {e}")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except RunnerError as e:
        console.print(f"[bold red]✗ Lỗi thực thi:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Parse crawl output
    crawl_report = parse_crawl_output(raw_file=raw_file, target=target)

    # Save to crawl.json and cumulative update report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(crawl_report=crawl_report)

    if crawl_report.total_found == 0:
        console.print("[bold yellow]ℹ️ Không tìm thấy endpoint hoặc file JS nào.[/bold yellow]")
        return

    # Table for APIs
    if crawl_report.api_endpoints:
        api_table = Table(title=f"Discovered API & High-Interest Endpoints ({len(crawl_report.api_endpoints)})", title_style="bold green", box=box.SIMPLE)
        api_table.add_column("Method", justify="center", style="bold yellow")
        api_table.add_column("URL", style="cyan", overflow="fold")
        api_table.add_column("Context", style="magenta")
        api_table.add_column("Params / Inputs", style="green", overflow="fold")
        api_table.add_column("Status", justify="center", style="white")

        for item in crawl_report.api_endpoints[:35]:
            sc_text = str(item.status_code) if item.status_code else "-"
            ctx_text = item.context or item.tag or "-"
            param_parts = []
            if getattr(item, "params", None):
                param_parts.append(", ".join(item.params))
            if getattr(item, "hidden_params", None):
                param_parts.append(", ".join(f"hidden:{hp}" for hp in item.hidden_params))
            p_text = "; ".join(param_parts) if param_parts else "-"
            full_url = _build_full_url(target, item.url or item.path)
            api_table.add_row(
                item.method,
                _format_clickable_url(full_url),
                ctx_text,
                Text(p_text, style="green"),
                sc_text,
            )
        console.print(api_table)

    # Table for JS Files
    if crawl_report.javascript_files:
        js_table = Table(title=f"Discovered JavaScript Files ({len(crawl_report.javascript_files)})", title_style="bold cyan", box=box.SIMPLE)
        js_table.add_column("Script URL", style="cyan", overflow="fold")
        js_table.add_column("Source Page", style="dim", overflow="fold")
        js_table.add_column("Status", justify="center", style="white")

        for item in crawl_report.javascript_files[:25]:
            sc_text = str(item.status_code) if item.status_code else "-"
            full_js_url = _build_full_url(target, item.url or item.path)
            src_cell = (
                _format_clickable_url(_build_full_url(target, item.source), style="dim")
                if item.source
                else Text("-", style="dim")
            )
            js_table.add_row(
                _format_clickable_url(full_js_url),
                src_cell,
                sc_text,
            )
        console.print(js_table)


@app.command("js-analyze")
def cmd_js_analyze(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL (ví dụ: http://10.10.11.23 hoặc http://target.htb).",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers.",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="Proxy URL (ví dụ: http://127.0.0.1:8080).",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết quá trình phân tích JS.",
    ),
):
    """Phân tích tĩnh JS bundles & HTML inline để tìm API routes ẩn, form, secrets, chuỗi mã hóa (Base64/Hex/JWT/Gob) và source maps."""
    profile = _load_profile(config_file)
    effective_proxy = _resolve_cli_proxy(profile, cli_proxy=proxy)
    _fail_fast_proxy_check(effective_proxy)

    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    cli_headers = _parse_cli_auth_headers(headers=headers, cookie=cookie, auth_header=auth_header)
    cli_headers = _apply_burp_cookie_bridge(
        target,
        profile,
        cli_headers,
        cli_burp_bridge=burp_bridge,
        cli_no_burp_cookie=no_burp_cookie,
    )
    _warn_proxy_cookie_if_needed(effective_proxy, merge_headers(profile.general.custom_headers, cli_headers))

    console.print(
        Panel(
            f"[bold cyan]Bước 6: JavaScript Static Analysis & Secret Detection[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    module = JSAnalysisModule(profile)
    try:
        with console.status("[bold cyan]Đang tải và phân tích tĩnh các file JavaScript...[/bold cyan]"):
            out_file, report = module.run(
                workspace=workspace,
                custom_headers=cli_headers,
                verbose=verbose,
                proxy=effective_proxy,
            )
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi phân tích JS:[/bold red] {e}")
        raise typer.Exit(code=1)

    reporter = ReportGenerator(workspace)
    reporter.generate(js_analysis_report=report)

    if report.secrets:
        console.print(f"\n[bold red]Potential Hardcoded Secrets in JS ({target})[/bold red]")
        for idx, sec in enumerate(report.secrets, 1):
            header_line = Text(f"  [{idx}] ", style="dim")
            header_line.append(sec.pattern_type, style="bold red")
            header_line.append(" | Source: ", style="dim")
            header_line.append_text(_format_clickable_url(_build_full_url(target, sec.source_file)))
            console.print(header_line)

            val_line = Text("      Value: ", style="dim")
            val_line.append(sec.raw_value or sec.masked_value, style="bold yellow")
            console.print(val_line, soft_wrap=True)

    if getattr(report, "actionable_findings", None):
        console.print(f"\n[bold yellow]Encoded Strings, Payloads & Secrets ({target})[/bold yellow]")
        for idx, f in enumerate(report.actionable_findings[:25], 1):
            cls_style = "bold red" if "Secret" in f.classification else "bold cyan"
            header_line = Text(f"  [{idx}] ", style="dim")
            header_line.append(f"[{f.encoding_type.upper()}] ", style="cyan")
            header_line.append(f.classification, style=cls_style)
            header_line.append(f" (entropy: {f.entropy}) | Source: ", style="dim")
            header_line.append_text(_format_clickable_url(_build_full_url(target, f.source_file)))
            console.print(header_line)

            raw_line = Text("      Value:   ", style="dim")
            raw_line.append(f.raw_value or f.masked_value, style="yellow")
            console.print(raw_line, soft_wrap=True)

            if f.decoded_preview:
                dec_line = Text("      Decoded: ", style="dim")
                dec_line.append(f.decoded_preview, style="green")
                console.print(dec_line, soft_wrap=True)

    if report.endpoints:
        ep_table = Table(title=f"Discovered Routes & APIs in JS ({target})", title_style="bold cyan", box=box.SIMPLE)
        ep_table.add_column("Method", justify="center", style="bold yellow")
        ep_table.add_column("Endpoint URL", style="green", overflow="fold")
        ep_table.add_column("Context", style="magenta")
        ep_table.add_column("Params", style="yellow", overflow="fold")
        ep_table.add_column("Source JS File", style="dim", overflow="fold")

        for ep in report.endpoints[:30]:
            param_parts = []
            if getattr(ep, "params", None):
                param_parts.append(", ".join(ep.params))
            if getattr(ep, "hidden_params", None):
                param_parts.append(", ".join(f"hidden:{hp}" for hp in ep.hidden_params))
            p_str = "; ".join(param_parts) if param_parts else "-"
            ep_url = _build_full_url(target, ep.path)
            src_url = _build_full_url(target, ep.source_file)
            ep_table.add_row(
                getattr(ep, "method", "GET"),
                _format_clickable_url(ep_url, style="green"),
                getattr(ep, "context", "js_string"),
                Text(p_str, style="yellow"),
                _format_clickable_url(src_url, style="dim"),
            )
        console.print(ep_table)

    if report.source_maps:
        sm_line = Text("• Source Maps: ", style="bold")
        for idx, sm in enumerate(report.source_maps):
            if idx > 0:
                sm_line.append(", ")
            sm_line.append_text(_format_clickable_url(_build_full_url(target, sm)))
        console.print(sm_line)

    if (
        not report.secrets
        and not getattr(report, "actionable_findings", None)
        and not report.endpoints
        and not report.source_maps
    ):
        console.print("[dim]ℹ️ Không phát hiện secrets, chuỗi mã hóa hay routes ẩn nào trong JS.[/dim]")


@app.command("vuln")
def cmd_vuln(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL (ví dụ: http://10.10.11.23 hoặc http://target.htb).",
    ),
    tags: Optional[str] = typer.Option(
        None,
        "--tags",
        "-t",
        help="Danh sách tags Nuclei (phân cách bằng dấu phẩy). Mặc định tự động ánh xạ từ tech stack trong fingerprint.json kết hợp base tags.",
    ),
    severity: Optional[str] = typer.Option(
        None,
        "--severity",
        "-s",
        help="Bộ lọc mức độ nghiêm trọng (ví dụ: 'critical,high,medium' hoặc 'critical').",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers.",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    no_cve: bool = typer.Option(
        False,
        "--no-cve",
        help="Chỉ chạy Nuclei scan, bỏ qua tra cứu SearchSploit cục bộ.",
    ),
    passive_only: bool = typer.Option(
        False,
        "--passive-only",
        help="Chỉ chạy tra cứu SearchSploit cục bộ (không gửi gói tin Nuclei tới target).",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    dast: bool = typer.Option(
        False,
        "--dast",
        help="Bật thêm Nuclei Tầng 2 (DAST trên endpoints có query params; mặc định tắt).",
    ),
    resume: bool = typer.Option(
        False,
        "--resume",
        help="Tiếp tục phiên Nuclei bị ngắt từ file resume trong raw/.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Xóa file resume cũ của Nuclei và chạy lại từ đầu.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Pha 7: Đánh giá lỗ hổng (Nuclei chạy trực tiếp -> SearchSploit cục bộ)."""
    try:
        profile = _load_profile(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    use_dast = dast if isinstance(dast, bool) else False
    use_resume = resume if isinstance(resume, bool) else False
    use_force = force if isinstance(force, bool) else False

    cli_hdr = _parse_cli_auth_headers(headers=headers, cookie=cookie, auth_header=auth_header)
    if not passive_only:
        cli_hdr = _apply_burp_cookie_bridge(
            target,
            profile,
            cli_hdr,
            cli_burp_bridge=burp_bridge,
            cli_no_burp_cookie=no_burp_cookie,
        )
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    workspace = setup_target_workspace(Path(profile.output.base_dir), target)
    raw_vuln = workspace.raw_dir / "nuclei_output.jsonl"

    vuln_module = VulnModule(profile)
    tags_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else None
    sev_list = [s.strip().lower() for s in severity.split(",") if s.strip()] if severity else None

    vuln_report: Optional[VulnReport] = None
    cve_report: Optional[CVEReport] = None

    # 1. Active Vulnerability Scan (Nuclei, always direct) - skipped if --passive-only
    if not passive_only:
        resolved_tags = vuln_module.resolve_scan_tags(workspace=workspace, manual_tags=tags_list)
        dast_line = "\n• Tier 2 DAST: [yellow]ON[/yellow]" if use_dast else ""
        console.print(
            Panel(
                f"[bold cyan]Bước 7a: Active Vulnerability Scan (Nuclei)[/bold cyan]\n"
                f"• Target: [bold green]{target}[/bold green]\n"
                f"• Smart Tags: [bold magenta]{', '.join(resolved_tags)}[/bold magenta]{dast_line}",
                border_style="cyan",
            )
        )

        try:
            with console.status(f"[bold cyan]Đang quét lỗ hổng theo tags [{', '.join(resolved_tags)}]...[/bold cyan]"):
                raw_file, tags_used = vuln_module.run(
                    target=target,
                    workspace=workspace,
                    raw_output_file=raw_vuln,
                    tags=tags_list,
                    severity=sev_list,
                    verbose=verbose,
                    scan_endpoints=use_dast,
                    resume=use_resume,
                    force=use_force,
                )
            vuln_report = parse_vuln_output(raw_file=raw_file, target=target, scanned_tags=tags_used)
        except BinaryNotFoundError as e:
            console.print(f"[bold red]✗ Thiếu binary:[/bold red] {e}")
            raise typer.Exit(code=1)
        except KeyboardInterrupt:
            console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
            raise typer.Exit(code=130)
        except RunnerError as e:
            console.print(f"[bold red]✗ Lỗi thực thi:[/bold red] {e}")
            raise typer.Exit(code=1)

        if vuln_report and vuln_report.total_findings > 0:
            table = Table(title=f"Security Findings ({target})", title_style="bold red", box=box.SIMPLE)
            table.add_column("Severity", justify="center", style="bold")
            table.add_column("Vulnerability Name", style="white", overflow="fold")
            table.add_column("Matched URL", style="cyan", overflow="fold")
            table.add_column("CVE / CVSS", justify="center", style="yellow")
            table.add_column("Template ID", style="dim", overflow="fold")

            sev_styles = {
                "critical": "bold white on red",
                "high": "bold red",
                "medium": "bold yellow",
                "low": "cyan",
                "info": "dim blue",
            }

            for item in vuln_report.items:
                style = sev_styles.get(item.severity.lower(), "white")
                badge = f"[{style}] {item.severity.upper()} [/{style}]"
                cve_score = item.cve_id or (f"CVSS {item.cvss_score}" if item.cvss_score else "-")
                matched_url = _build_full_url(target, item.matched_at)
                table.add_row(
                    badge,
                    Text(item.name),
                    _format_clickable_url(matched_url),
                    cve_score,
                    item.template_id,
                )

            console.print(table)
        else:
            console.print("[bold green]✓ Không phát hiện lỗ hổng Nuclei nào với bộ tags hiện tại.[/bold green]")

    # 2. Local SearchSploit Lookup - skipped if --no-cve
    if not no_cve:
        console.print(
            Panel(
                f"[bold cyan]Bước 7b: Local SearchSploit Lookup[/bold cyan]\n"
                f"• Target: [bold green]{target}[/bold green]",
                border_style="cyan",
            )
        )
        cve_module = CVELookupModule(profile)
        try:
            with console.status("[bold cyan]Đang tra cứu SearchSploit cục bộ theo phiên bản phần mềm...[/bold cyan]"):
                _, cve_report = cve_module.run(
                    workspace=workspace,
                    verbose=verbose,
                )
        except KeyboardInterrupt:
            console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
            raise typer.Exit(code=130)
        except Exception as e:
            console.print(f"[dim]Local SearchSploit lookup skipped/error: {e}[/dim]")

        if cve_report and cve_report.total_cves > 0:
            c_table = Table(title=f"Local SearchSploit Matches ({target})", title_style="bold red", box=box.SIMPLE)
            c_table.add_column("ID / CVE", style="bold white")
            c_table.add_column("Component", style="cyan")
            c_table.add_column("Version", justify="center", style="yellow")
            c_table.add_column("PoC Path", style="magenta", overflow="fold")
            c_table.add_column("Title", style="white", overflow="fold")

            for item in cve_report.items:
                poc_path = item.exploits[0].path if item.exploits else "-"
                c_table.add_row(item.cve_id, item.component, item.version or "-", poc_path, Text(item.summary))

            console.print(c_table)
        else:
            console.print("[bold green]✓ Không phát hiện exploit cục bộ nào từ SearchSploit.[/bold green]")

    # Save to report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(vuln_report=vuln_report, cve_report=cve_report)


@app.command("cve")
def cmd_cve(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL hoặc Hostname/IP để tra cứu SearchSploit.",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn file cấu hình YAML.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết quá trình tra cứu SearchSploit.",
    ),
):
    """Bước 7b: Tra cứu offline Exploit-DB bằng SearchSploit theo các phiên bản phần mềm đã phát hiện."""
    profile = _load_profile(config_file)
    workspace = setup_target_workspace(Path(profile.output.base_dir), target)

    console.print(
        Panel(
            f"[bold cyan]Bước 7b: Local SearchSploit Lookup[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]",
            border_style="cyan",
        )
    )

    cve_module = CVELookupModule(profile)

    try:
        with console.status("[bold cyan]Đang trích xuất phiên bản và tra cứu SearchSploit cục bộ...[/bold cyan]"):
            cve_file, cve_report = cve_module.run(
                workspace=workspace,
                verbose=verbose,
            )
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi tra cứu SearchSploit:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Save to cve.json and update cumulative report.md
    reporter = ReportGenerator(workspace)
    reporter.generate(cve_report=cve_report)

    if cve_report.total_cves == 0:
        console.print(
            "[bold green]✓ Không tìm thấy exploit cục bộ nào từ SearchSploit.[/bold green]"
        )
        return

    table = Table(title=f"Local SearchSploit Matches ({target})", title_style="bold red", box=box.SIMPLE)
    table.add_column("ID / CVE", style="bold white")
    table.add_column("Component", style="cyan")
    table.add_column("Version", justify="center", style="yellow")
    table.add_column("PoC Path", style="magenta", overflow="fold")
    table.add_column("Title", style="white", overflow="fold")

    for item in cve_report.items:
        poc_path = item.exploits[0].path if item.exploits else "-"
        table.add_row(
            item.cve_id,
            item.component,
            item.version or "-",
            poc_path,
            Text(item.summary),
        )

    console.print(table)


@app.command("scan")
def cmd_scan(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL hoặc Hostname/IP (ví dụ: http://10.129.71.113 hoặc board.htb).",
    ),
    domain: Optional[str] = typer.Option(
        None,
        "--domain",
        "-d",
        help="Base domain cho VHost fuzzing và ánh xạ /etc/hosts (ví dụ: board.htb).",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers (ví dụ: -H 'Authorization: ...' -H 'Cookie: ...').",
    ),
    cookie: Optional[str] = typer.Option(
        None,
        "--cookie",
        help="Chuỗi Cookie xác thực (ví dụ: 'session=abc; role=admin').",
    ),
    auth_header: Optional[str] = typer.Option(
        None,
        "--auth-header",
        help="Header xác thực (ví dụ: 'Bearer <token>' hoặc 'X-API-Key: <key>').",
    ),
    headless: bool = typer.Option(
        False,
        "--headless",
        help="Bật chế độ Headless Browser cho Katana khi crawl ứng dụng SPA.",
    ),
    update_hosts: bool = typer.Option(
        False,
        "--update-hosts",
        help="Tự động kiểm tra và thêm tên miền vào /etc/hosts nếu chưa tồn tại.",
    ),
    no_cve: bool = typer.Option(
        False,
        "--no-cve",
        help="Bỏ qua tra cứu SearchSploit cục bộ trong giai đoạn đánh giá lỗ hổng.",
    ),
    passive_only: bool = typer.Option(
        False,
        "--passive-only",
        help="Chỉ chạy tra cứu SearchSploit cục bộ (bỏ qua Nuclei scan).",
    ),
    resume: bool = typer.Option(
        False,
        "--resume",
        help="Bỏ qua các bước đã có <module>.json hợp lệ và tiếp tục phiên feroxbuster/nuclei bị ngắt.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Bắt buộc chạy lại toàn bộ các bước kể cả khi bật --resume.",
    ),
    scan_vhosts: bool = typer.Option(
        True,
        "--scan-vhosts/--no-scan-vhosts",
        help="Tự động đưa VHost mới phát hiện vào hàng đợi quét (mặc định bật).",
    ),
    max_vhosts: int = typer.Option(
        10,
        "--max-vhosts",
        help="Số lượng VHost tự động quét tối đa để tránh vòng lặp vô hạn.",
    ),
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình config.yaml.",
    ),
    proxy: Optional[str] = typer.Option(
        None,
        "--proxy",
        help="HTTP/SOCKS5 Proxy URL (ví dụ: http://127.0.0.1:8080 — httpx/katana/JS qua proxy, fuzzing dùng Replay Hits, Nuclei chạy trực tiếp).",
    ),
    dast: bool = typer.Option(
        False,
        "--dast",
        help="Bật thêm Nuclei Tầng 2 (DAST endpoints có query params; mặc định tắt).",
    ),
    auth_fast: bool = typer.Option(
        False,
        "--auth-fast",
        help="Chế độ quét nhanh sau đăng nhập: verify session (fail-fast) -> crawl -> phân tích HTML/JS/Base64/params -> report.md.",
    ),
    no_dedup_scheme: bool = typer.Option(
        False,
        "--no-dedup-scheme",
        help="Tắt tự động bỏ qua khi http:// và https:// cùng host phục vụ cùng một ứng dụng.",
    ),
    no_burp_cookie: bool = typer.Option(
        False,
        "--no-burp-cookie",
        help="Tắt tự động hỏi Burp Cookie Bridge để lấy cookie phiên mới nhất.",
    ),
    burp_bridge: Optional[str] = typer.Option(
        None,
        "--burp-bridge",
        help="URL của Burp Cookie Bridge (mặc định: http://127.0.0.1:8899).",
    ),
    threads: Optional[int] = typer.Option(
        None,
        "--threads",
        "-T",
        min=1,
        help="Ghi đè số luồng đồng thời cho các module (mặc định lấy từ config.yaml).",
    ),
    timeout: Optional[int] = typer.Option(
        None,
        "--timeout",
        min=1,
        help="Ghi đè timeout mạng (giây) cho các module (mặc định lấy từ config.yaml).",
    ),
    rate_limit: Optional[int] = typer.Option(
        None,
        "--rate-limit",
        min=0,
        help="Ghi đè giới hạn request/giây cho httpx & Nuclei (0 = không giới hạn).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Hiển thị chi tiết câu lệnh và log thực thi.",
    ),
):
    """Chạy toàn bộ pipeline trinh sát HTB liên hoàn qua PipelineOrchestrator (Bước 0 - 7)."""
    from recon.core.orchestrator import PipelineOrchestrator

    sub_proxy = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
    glob_proxy_raw = _GLOBAL_PROXY_OPTIONS.get("proxy")
    glob_proxy = glob_proxy_raw.strip() if isinstance(glob_proxy_raw, str) and glob_proxy_raw.strip() else None
    effective_cli_proxy = sub_proxy or glob_proxy

    sub_bridge = burp_bridge.strip() if isinstance(burp_bridge, str) and burp_bridge.strip() else None
    glob_bridge_raw = _GLOBAL_PROXY_OPTIONS.get("burp_bridge")
    glob_bridge = glob_bridge_raw.strip() if isinstance(glob_bridge_raw, str) and glob_bridge_raw.strip() else None
    effective_cli_bridge = sub_bridge or glob_bridge

    sub_no_burp = no_burp_cookie if isinstance(no_burp_cookie, bool) else False
    glob_no_burp = bool(_GLOBAL_PROXY_OPTIONS.get("no_burp_cookie", False))
    effective_auto_burp = False if (sub_no_burp or glob_no_burp) else None

    eff_threads = threads if isinstance(threads, int) and threads > 0 else None
    eff_timeout = timeout if isinstance(timeout, int) and timeout > 0 else None
    eff_rate = rate_limit if isinstance(rate_limit, int) and rate_limit >= 0 else None

    orchestrator = PipelineOrchestrator(
        target=target,
        domain=domain,
        headers=headers,
        update_hosts=update_hosts if isinstance(update_hosts, bool) else False,
        no_cve=no_cve if isinstance(no_cve, bool) else False,
        passive_only=passive_only if isinstance(passive_only, bool) else False,
        config_file=config_file,
        verbose=verbose if isinstance(verbose, bool) else False,
        resume=resume if isinstance(resume, bool) else False,
        force=force if isinstance(force, bool) else False,
        scan_vhosts=scan_vhosts if isinstance(scan_vhosts, bool) else True,
        max_vhosts=max_vhosts if isinstance(max_vhosts, int) else 10,
        cookie=cookie if isinstance(cookie, str) else None,
        auth_header=auth_header if isinstance(auth_header, str) else None,
        headless=headless if isinstance(headless, bool) else False,
        proxy=effective_cli_proxy,
        dast=dast if isinstance(dast, bool) else False,
        auth_fast=auth_fast if isinstance(auth_fast, bool) else False,
        no_dedup_scheme=no_dedup_scheme if isinstance(no_dedup_scheme, bool) else False,
        burp_bridge_url=effective_cli_bridge,
        auto_burp_cookie=effective_auto_burp,
    )
    try:
        with override_runtime_options(threads=eff_threads, timeout=eff_timeout, rate_limit=eff_rate):
            res = orchestrator.run()
        if isinstance(res, dict) and res.get("auth_failed"):
            raise typer.Exit(code=1)
        return res
    except KeyboardInterrupt:
        console.print("\n[yellow]Đã hủy toàn bộ pipeline bởi người dùng (Ctrl+C).[/yellow]")
        raise typer.Exit(code=130)
    except ProxyConnectionError as e:
        console.print(f"[bold red]✗ Lỗi kết nối Proxy:[/bold red] {e}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
