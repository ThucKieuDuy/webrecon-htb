"""Command-line interface entry point for Web Recon & Security Assessment."""

import sys
from pathlib import Path
from typing import Dict, List, Optional
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from recon import __version__
from recon.config import load_config
from recon.core.checker import check_environment
from recon.core.hosts import add_host_entry, check_host_entry, format_add_hosts_command
from recon.core.runner import BinaryNotFoundError, RunnerError, WordlistNotFoundError
from recon.core.target import setup_target_workspace
from recon.modules.portscan import PortscanModule
from recon.modules.fingerprint import FingerprintModule
from recon.modules.vhost import VhostModule, VhostTargetIsIPError, is_ip_address
from recon.modules.directory import DirectoryModule
from recon.modules.crawl import CrawlModule
from recon.modules.http_checks import HTTPChecksModule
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


def parse_custom_headers(header_args: Optional[List[str]]) -> Dict[str, str]:
    """Parse a list of CLI header arguments ('Name: Value') into a dictionary."""
    headers: Dict[str, str] = {}
    if not header_args:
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

app = typer.Typer(
    name="recon",
    help="Web Reconnaissance & Security Assessment Tool for HTB and Real-world Engagements.",
    add_completion=False,
)
console = Console()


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
):
    """Web Recon & Security Assessment CLI."""
    pass


@app.command("check-tools")
def cmd_check_tools(
    config_file: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Đường dẫn tới file cấu hình YAML.",
    ),
):
    """Kiểm tra sự hiện diện của các binary công cụ trong PATH ($PATH)."""
    console.print(
        Panel(
            "[bold cyan]Kiểm tra môi trường & công cụ bảo mật[/bold cyan]\n"
            "Đang quét các binary: [bold]httpx, ffuf, feroxbuster, katana, nuclei[/bold]...",
            border_style="cyan",
        )
    )

    # 1. Validate config loading
    try:
        cfg = load_config(config_file)
        console.print(f"[green]✓[/green] Đã tải và kiểm tra hợp lệ file cấu hình: [bold]{config_file}[/bold]")
        console.print(f"  - Các profiles khả dụng: [cyan]{', '.join(cfg.profiles.keys())}[/cyan]\n")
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
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
        cfg = load_config(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Profile '{profile_name}' không tồn tại.[/bold red]")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    raw_nmap = workspace.raw_dir / "nmap.xml"

    nmap_module = PortscanModule(profile)

    console.print(
        Panel(
            f"[bold cyan]Bước 0: Port Scanning & Service Discovery (nmap)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow] | Top Ports: [cyan]{profile.nmap.top_ports if profile.nmap else '1000'}[/cyan]\n"
            f"• Workspace: [dim]{workspace.target_dir}[/dim]",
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
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(nmap_report=nmap_report)

    if nmap_report.total_open_ports == 0:
        console.print("[bold yellow]ℹ️ Không phát hiện cổng mở nào (hoặc host bị chặn/filter).[/bold yellow]")
        console.print(f"File raw: [dim]{raw_nmap}[/dim]")
        return nmap_report

    table = Table(title=f"Discovered Ports & Services ({target})", title_style="bold green")
    table.add_column("Port", justify="center", style="bold cyan")
    table.add_column("Protocol", justify="center", style="dim")
    table.add_column("State", justify="center", style="bold green")
    table.add_column("Service", style="yellow")
    table.add_column("Version Banner", style="white")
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

    web_urls_str = "\n".join(f"  • [cyan]{u}[/cyan]" for u in nmap_report.web_urls) if nmap_report.web_urls else "  • Không phát hiện web URLs rõ ràng"

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành Nmap Port Scanning![/bold green]\n"
            f"• Tổng cổng mở: [bold]{nmap_report.total_open_ports}[/bold] | Cổng Web: [bold yellow]{len(nmap_report.web_ports)}[/bold yellow]\n"
            f"• Danh sách Web URLs ứng viên:\n{web_urls_str}\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{workspace.target_dir / 'nmap.json'}[/dim]",
            border_style="green",
        )
    )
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
    update_hosts: bool = typer.Option(
        False,
        "--update-hosts",
        help="Tự động cập nhật /etc/hosts khi phát hiện redirect sang tên miền mới.",
    ),
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
    """Chạy module HTTP Fingerprinting (httpx), lọc trùng lặp và cập nhật báo cáo Markdown."""
    try:
        cfg = load_config(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    if profile_name not in cfg.profiles:
        console.print(
            f"[bold red]✗ Profile '{profile_name}' không tồn tại trong {config_file}.[/bold red] "
            f"Các profiles khả dụng: {list(cfg.profiles.keys())}"
        )
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    # Merge CLI headers
    cli_hdr = parse_custom_headers(headers)
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)

    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    raw_httpx = workspace.raw_dir / "httpx_output.jsonl"

    console.print(
        Panel(
            f"[bold cyan]Giai đoạn 2: HTTP Fingerprinting[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow] (Rate-limit: {profile.general.rate_limit} req/s, Threads: {profile.general.threads})\n"
            f"• Workspace: [dim]{workspace.target_dir}[/dim]",
            border_style="cyan",
        )
    )

    fp_module = FingerprintModule(profile)
    try:
        with console.status(f"[bold cyan]Đang quét fingerprint cho {target}...[/bold cyan]"):
            fp_module.run(target=target, raw_output_file=raw_httpx, verbose=verbose)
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
        target_probe = detector.probe_target(target, timeout=4.0, verify_ssl=False)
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
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(dedup_report=dedup_report)

    if not dedup_report.groups:
        console.print("[bold yellow]⚠️ Không nhận được phản hồi HTTP nào từ mục tiêu.[/bold yellow]")
        console.print(f"File raw: [dim]{raw_httpx}[/dim]")
        return

    table = Table(title=f"Discovered Endpoints ({target})", title_style="bold green")
    table.add_column("Status", justify="center", style="bold")
    table.add_column("URL", style="cyan")
    table.add_column("Title", style="white")
    table.add_column("Server", style="magenta")
    table.add_column("Length", justify="right", style="dim")
    table.add_column("Tech Stack", style="yellow")
    table.add_column("Dups", justify="center", style="bold red")

    for group in dedup_report.groups:
        c = group.canonical
        sc_text = str(c.status_code) if c.status_code else "?"
        sc_style = "green" if c.status_code and c.status_code < 400 else "red"
        sc_cell = f"[{sc_style}]{sc_text}[/{sc_style}]"

        if c.tech:
            tech_text = ", ".join(c.tech[:4])
            if len(c.tech) > 4:
                tech_text += f" (+{len(c.tech)-4})"
        else:
            tech_text = "-"
        dup_text = f"+{len(group.duplicate_urls)}" if group.duplicate_urls else "-"

        table.add_row(
            sc_cell,
            c.url,
            c.display_title[:35],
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

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành Fingerprinting![/bold green]\n"
            f"• Tổng phản hồi: [bold]{dedup_report.total_scanned}[/bold] | "
            f"Unique: [bold]{dedup_report.unique_count}[/bold] | "
            f"Đã lọc trùng lặp: [bold yellow]{dedup_report.duplicate_count}[/bold yellow]\n"
            f"• Tech stacks: [bold yellow]{', '.join(dedup_report.all_technologies) or 'None'}[/bold yellow]\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{workspace.target_dir / 'fingerprint.json'}[/dim]",
            border_style="green",
        )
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
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
        help="Hiển thị chi tiết quá trình kiểm tra.",
    ),
):
    """Kiểm tra nhanh cấu hình HTTP (Security Headers, HTTP Methods, CORS, Metadata/Sensitive files)."""
    cfg = load_config(config_file)
    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Không tìm thấy profile:[/bold red] {profile_name}")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    cli_headers = parse_custom_headers(headers)

    console.print(
        Panel(
            f"[bold cyan]QUICK HTTP & CONFIGURATION CHECKS[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow]\n"
            f"• Checks: [magenta]Security Headers, CORS, OPTIONS, Anti Soft-404 Paths[/magenta]",
            border_style="cyan",
        )
    )

    module = HTTPChecksModule(profile)
    try:
        with console.status("[bold cyan]Đang kiểm tra Security Headers, CORS và đường dẫn nhạy cảm...[/bold cyan]"):
            out_file, report = module.run(
                workspace=workspace,
                target_url=target,
                custom_headers=cli_headers,
                verbose=verbose,
            )
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi kiểm tra HTTP:[/bold red] {e}")
        raise typer.Exit(code=1)

    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(http_checks_report=report)

    # Display Security Headers Table
    table = Table(title=f"Security Headers Audit ({target})", title_style="bold cyan")
    table.add_column("Header", style="white")
    table.add_column("Status", justify="center", style="bold")
    table.add_column("Value / Details", style="dim")

    for h in report.security_headers:
        if h.status == "PRESENT":
            badge = "[green]PRESENT[/green]"
        elif h.status == "MISSING":
            badge = "[red]MISSING[/red]"
        else:
            badge = "[yellow]WEAK[/yellow]"
        val_str = h.value[:50] + "..." if h.value and len(h.value) > 50 else (h.value or "-")
        table.add_row(h.name, badge, val_str)

    console.print(table)

    methods_str = ", ".join(report.methods.allowed_methods) or "None detected"
    cors_info = f"ACAO: {report.cors.allow_origin or 'None'}"
    if report.cors.allow_credentials:
        cors_info += f" | Credentials: {report.cors.allow_credentials}"

    console.print(f"• [bold]Allowed HTTP Methods:[/bold] {methods_str}")
    if report.methods.risky_methods:
        console.print(f"• [bold red]⚠️ Risky Methods Enabled:[/bold red] {', '.join(report.methods.risky_methods)}")
    console.print(f"• [bold]CORS Status:[/bold] {cors_info} ({'[red]RISKY[/red]' if report.cors.is_risky else '[green]OK[/green]'})")

    if report.discovered_paths:
        p_table = Table(title=f"Discovered Metadata & Sensitive Paths ({target})", title_style="bold yellow")
        p_table.add_column("Status", justify="center", style="bold green")
        p_table.add_column("Path", style="cyan")
        p_table.add_column("Length", justify="right", style="dim")
        p_table.add_column("Snippet", style="white")

        for p in report.discovered_paths:
            p_table.add_row(str(p.status_code), p.path, f"{p.content_length} B", p.title_or_snippet[:40])

        console.print(p_table)

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành kiểm tra cấu hình HTTP cho {target}![/bold green]\n"
            f"• Security Headers: {len(report.present_headers)} present, {len(report.missing_headers)} missing\n"
            f"• Discovered Paths: {len(report.discovered_paths)} paths\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{out_file}[/dim]",
            border_style="green",
        )
    )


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
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
    """Chạy module VHost Fuzzing (ffuf), trích xuất Virtual Hosts và gợi ý /etc/hosts."""
    try:
        cfg = load_config(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Profile '{profile_name}' không tồn tại.[/bold red]")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    cli_hdr = parse_custom_headers(headers)
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    raw_vhost = workspace.raw_dir / "ffuf_vhost.json"

    vhost_module = VhostModule(profile)

    console.print(
        Panel(
            f"[bold cyan]Giai đoạn 3: Virtual Host Fuzzing (ffuf)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow] | Wordlist: [dim]{profile.vhost.wordlist if profile.vhost else 'N/A'}[/dim]\n"
            f"• Workspace: [dim]{workspace.target_dir}[/dim]",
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

    # Save to vhost.json and cumulative update report.md
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(vhost_report=vhost_report)

    if not vhost_report.items:
        console.print("[bold yellow]ℹ️ Không phát hiện Virtual Host mới nào với bộ lọc hiện tại.[/bold yellow]")
        console.print(f"File raw: [dim]{raw_vhost}[/dim]")
        return

    table = Table(title=f"Discovered Virtual Hosts ({vhost_report.domain})", title_style="bold green")
    table.add_column("Status", justify="center", style="bold green")
    table.add_column("Virtual Host", style="bold cyan")
    table.add_column("Words", justify="right", style="dim")
    table.add_column("Length", justify="right", style="white")
    table.add_column("Redirect Location", style="magenta")

    for item in vhost_report.items:
        table.add_row(
            str(item.status),
            item.vhost,
            str(item.words),
            f"{item.content_length} B",
            item.redirect_location or "-",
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

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành VHost Fuzzing![/bold green]\n"
            f"• Số VHost tìm thấy: [bold]{vhost_report.total_found}[/bold]\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{workspace.target_dir / 'vhost.json'}[/dim]",
            border_style="green",
        )
    )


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
        help="Công cụ fuzzing muốn dùng ('feroxbuster' hoặc 'ffuf'). Mặc định lấy theo profile.",
    ),
    headers: Optional[List[str]] = typer.Option(
        None,
        "--header",
        "-H",
        help="Custom HTTP headers (ví dụ: -H 'Authorization: Basic ...' -H 'Cookie: session=...').",
    ),
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
    """Chạy module Directory & File Fuzzing (feroxbuster / ffuf), lọc wildcard và phát hiện file nhạy cảm."""
    try:
        cfg = load_config(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Profile '{profile_name}' không tồn tại.[/bold red]")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    cli_hdr = parse_custom_headers(headers)
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)

    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    raw_dir = workspace.raw_dir / "dir_search.json"

    # Smart 401 detection and technology inference from fingerprint.json
    reporter = ReportGenerator(workspace, profile_name)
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
            f"[bold cyan]Giai đoạn 3: Directory & File Fuzzing ({chosen_tool})[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow] | Wordlist: [dim]{profile.directory.wordlist if profile.directory else 'N/A'}[/dim]\n"
            f"• Smart Techs: [yellow]{', '.join(techs) or 'None'}[/yellow] | Match Status: [cyan]{status_codes_to_match}[/cyan]\n"
            f"• Workspace: [dim]{workspace.target_dir}[/dim]",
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
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(directory_report=dir_report)

    logic_items = dir_report.logic_items
    media_items = dir_report.media_items

    if not dir_report.items:
        console.print("[bold yellow]ℹ️ Không tìm thấy đường dẫn hoặc file khả dụng.[/bold yellow]")
        console.print(f"File raw: [dim]{raw_dir}[/dim]")
        return

    if media_items:
        console.print(
            f"[dim]ℹ️ Đã ẩn {len(media_items)} file tĩnh/media (.jpg, .png, .svg, .css, .woff...). Hiển thị {len(logic_items)} logic endpoint.[/dim]"
        )

    table = Table(title=f"Logic Endpoints — Discovered Directories & Files ({tool_used})", title_style="bold green")
    table.add_column("Status", justify="center", style="bold")
    table.add_column("Path", style="cyan")
    table.add_column("Category", style="yellow")
    table.add_column("Length", justify="right", style="white")
    table.add_column("Details", style="magenta")

    for item in logic_items:
        sc_style = "green" if item.status_code == 200 else ("yellow" if 300 <= item.status_code < 400 else "red")
        sc_cell = f"[{sc_style}]{item.status_code}[/{sc_style}]"

        cat_style = "bold red" if item.is_sensitive else "white"
        cat_cell = f"[{cat_style}]{item.category}[/{cat_style}]"

        details = item.redirect_location or (f"w:{item.word_count}" if item.word_count else "-")

        table.add_row(
            sc_cell,
            item.path,
            cat_cell,
            f"{item.content_length} B",
            details,
        )
    console.print(table)

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành Directory Fuzzing![/bold green]\n"
            f"• Tổng: [bold]{dir_report.total_found}[/bold] "
            f"| Logic endpoints: [bold cyan]{len(logic_items)}[/bold cyan] "
            f"| Media/tĩnh ẩn: [dim]{len(media_items)}[/dim]\n"
            f"• Phân loại: {len(dir_report.sensitive_items)} nhạy cảm, {len(dir_report.ok_items)} 200 OK, {len(dir_report.redirect_items)} redirects, {len(dir_report.forbidden_items)} 403\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{workspace.target_dir / 'directory.json'}[/dim]",
            border_style="green",
        )
    )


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
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
    """Chạy module Web Crawler (katana), trích xuất file JS và các API/Interesting Endpoints."""
    try:
        cfg = load_config(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Profile '{profile_name}' không tồn tại.[/bold red]")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    cli_hdr = parse_custom_headers(headers)
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    raw_crawl = workspace.raw_dir / "katana_output.jsonl"

    crawl_module = CrawlModule(profile)

    depth_val = profile.crawl.depth if profile.crawl else 2
    console.print(
        Panel(
            f"[bold cyan]Giai đoạn 4: Web Crawl & JS Endpoint Extraction (katana)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow] | Depth: {depth_val} | JS Crawl: True\n"
            f"• Workspace: [dim]{workspace.target_dir}[/dim]",
            border_style="cyan",
        )
    )

    try:
        with console.status(f"[bold cyan]Đang crawl và phân tích JavaScript cho {target}...[/bold cyan]"):
            raw_file = crawl_module.run(
                target=target,
                raw_output_file=raw_crawl,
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

    # Parse crawl output
    crawl_report = parse_crawl_output(raw_file=raw_file, target=target)

    # Save to crawl.json and cumulative update report.md
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(crawl_report=crawl_report)

    if crawl_report.total_found == 0:
        console.print("[bold yellow]ℹ️ Không tìm thấy endpoint hoặc file JS nào.[/bold yellow]")
        console.print(f"File raw: [dim]{raw_crawl}[/dim]")
        return

    # Table for APIs
    if crawl_report.api_endpoints:
        api_table = Table(title=f"Discovered API & High-Interest Endpoints ({len(crawl_report.api_endpoints)})", title_style="bold green")
        api_table.add_column("Method", justify="center", style="bold yellow")
        api_table.add_column("Path", style="cyan")
        api_table.add_column("Context", style="magenta")
        api_table.add_column("Params / Inputs", style="green")
        api_table.add_column("Status", justify="center", style="white")

        for item in crawl_report.api_endpoints[:35]:
            sc_text = str(item.status_code) if item.status_code else "-"
            ctx_text = item.context or item.tag or "-"
            param_parts = []
            if getattr(item, "params", None):
                param_parts.append(", ".join(item.params[:3]))
            if getattr(item, "hidden_params", None):
                param_parts.append(", ".join(f"[hidden: {hp}]" for hp in item.hidden_params[:2]))
            p_text = "; ".join(param_parts) if param_parts else "-"
            api_table.add_row(
                item.method,
                item.path[:50],
                ctx_text,
                p_text[:40],
                sc_text,
            )
        console.print(api_table)

    # Table for JS Files
    if crawl_report.javascript_files:
        js_table = Table(title=f"Discovered JavaScript Files ({len(crawl_report.javascript_files)})", title_style="bold cyan")
        js_table.add_column("Script URL / Path", style="cyan")
        js_table.add_column("Source Page", style="dim")
        js_table.add_column("Status", justify="center", style="white")

        for item in crawl_report.javascript_files[:25]:
            sc_text = str(item.status_code) if item.status_code else "-"
            js_table.add_row(
                item.path,
                item.source or "-",
                sc_text,
            )
        console.print(js_table)

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành Web Crawling![/bold green]\n"
            f"• Tổng tài nguyên tìm thấy: [bold]{crawl_report.total_found}[/bold] "
            f"({len(crawl_report.api_endpoints)} APIs/Endpoints, {len(crawl_report.javascript_files)} JS Files, {len(crawl_report.standard_urls)} trang thường)\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{workspace.target_dir / 'crawl.json'}[/dim]",
            border_style="green",
        )
    )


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
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
        help="Hiển thị chi tiết quá trình phân tích JS.",
    ),
):
    """Phân tích tĩnh các file JavaScript để tìm API routes ẩn, secrets và source maps."""
    cfg = load_config(config_file)
    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Không tìm thấy profile:[/bold red] {profile_name}")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    cli_headers = parse_custom_headers(headers)

    console.print(
        Panel(
            f"[bold cyan]JAVASCRIPT STATIC ANALYSIS & SECRET DETECTION[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow]\n"
            f"• Scope: [magenta]Phân tích các file JS từ crawl.json (loại trừ thư viện vendor)[/magenta]",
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
            )
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi phân tích JS:[/bold red] {e}")
        raise typer.Exit(code=1)

    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(js_analysis_report=report)

    if report.secrets:
        s_table = Table(title=f"Potential Hardcoded Secrets in JS ({target})", title_style="bold red")
        s_table.add_column("Type", style="bold red")
        s_table.add_column("Masked Value", style="bold yellow")
        s_table.add_column("Source JS File", style="cyan")

        for sec in report.secrets:
            s_table.add_row(sec.pattern_type, sec.masked_value, sec.source_file[:45])
        console.print(s_table)

    if getattr(report, "actionable_findings", None):
        enc_table = Table(
            title=f"Encoded Strings, Payloads & Secrets ({len(report.actionable_findings)})",
            title_style="bold yellow",
        )
        enc_table.add_column("Type", justify="center", style="cyan")
        enc_table.add_column("Classification", style="bold")
        enc_table.add_column("Masked Value", style="yellow")
        enc_table.add_column("Entropy", justify="right", style="white")
        enc_table.add_column("Decoded Insight / Payload", style="green")
        enc_table.add_column("Source", style="dim")

        for f in report.actionable_findings[:25]:
            cls_style = "bold red" if "Secret" in f.classification else "bold cyan"
            cls_cell = f"[{cls_style}]{f.classification}[/{cls_style}]"
            preview = f.decoded_preview[:40] if f.decoded_preview else "-"
            src = f.source_file.split("/")[-1] if "/" in f.source_file else f.source_file
            enc_table.add_row(
                f.encoding_type.upper(),
                cls_cell,
                f.masked_value,
                str(f.entropy),
                preview,
                src[:30],
            )
        console.print(enc_table)

    if report.endpoints:
        ep_table = Table(title=f"Discovered Routes & APIs in JS ({target})", title_style="bold cyan")
        ep_table.add_column("Method", justify="center", style="bold yellow")
        ep_table.add_column("Hidden Route", style="green")
        ep_table.add_column("Context", style="magenta")
        ep_table.add_column("Params", style="yellow")
        ep_table.add_column("Source JS File", style="dim")

        for ep in report.endpoints[:30]:
            p_str = ", ".join(getattr(ep, "params", [])[:3]) if getattr(ep, "params", None) else "-"
            ep_table.add_row(
                getattr(ep, "method", "GET"),
                ep.path[:45],
                getattr(ep, "context", "js_string"),
                p_str[:30],
                ep.source_file[:40],
            )
        console.print(ep_table)

    total_secs = len(report.secrets) + len(report.confirmed_secrets)
    pot_secs = len(report.potential_secrets)
    enc_data = len(report.encoded_data)

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành phân tích JS & Encoded Data ({report.total_files_analyzed} files/responses analyzed)![/bold green]\n"
            f"• Confirmed Secrets: [bold {'red' if total_secs else 'green'}]{total_secs}[/bold {'red' if total_secs else 'green'}] "
            f"| Potential Secrets: [bold {'yellow' if pot_secs else 'dim'}]{pot_secs}[/bold {'yellow' if pot_secs else 'dim'}] "
            f"| Encoded Payloads: [bold cyan]{enc_data}[/bold cyan]\n"
            f"• Endpoints/APIs ẩn: {len(report.endpoints)} | Source maps: {len(report.source_maps)}\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{out_file}[/dim]",
            border_style="red" if total_secs else "green",
        )
    )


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
    no_cve: bool = typer.Option(
        False,
        "--no-cve",
        help="Chỉ chạy Nuclei scan, bỏ qua tra cứu thụ động CVE.",
    ),
    passive_only: bool = typer.Option(
        False,
        "--passive-only",
        help="Chỉ chạy tra cứu thụ động CVE (không gửi gói tin Nuclei tới target).",
    ),
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình để sử dụng ('htb' hoặc 'realworld').",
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
    """Pha 7: Đánh giá lỗ hổng toàn diện (Nuclei Active Scan -> NVD/OSV Passive CVE Lookup)."""
    try:
        cfg = load_config(config_file)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi nạp cấu hình:[/bold red] {e}")
        raise typer.Exit(code=1)

    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Profile '{profile_name}' không tồn tại.[/bold red]")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    cli_hdr = parse_custom_headers(headers)
    if cli_hdr:
        profile.general.custom_headers = merge_headers(profile.general.custom_headers, cli_hdr)
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)
    raw_vuln = workspace.raw_dir / "nuclei_output.jsonl"

    vuln_module = VulnModule(profile)
    tags_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else None
    sev_list = [s.strip().lower() for s in severity.split(",") if s.strip()] if severity else None

    vuln_report: Optional[VulnReport] = None
    cve_report: Optional[CVEReport] = None

    # 1. Active Vulnerability Scan (Nuclei) - skipped if --passive-only
    if not passive_only:
        resolved_tags = vuln_module.resolve_scan_tags(workspace=workspace, manual_tags=tags_list)
        console.print(
            Panel(
                f"[bold cyan]Vulnerability Assessment: Active Nuclei Scan[/bold cyan]\n"
                f"• Target: [bold green]{target}[/bold green]\n"
                f"• Profile: [bold yellow]{profile_name}[/bold yellow] | Rate-limit: {profile.vuln.rate_limit if profile.vuln else 50} req/s\n"
                f"• Smart Tags: [bold magenta]{', '.join(resolved_tags)}[/bold magenta]\n"
                f"• Workspace: [dim]{workspace.target_dir}[/dim]",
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
            table = Table(title=f"Security Findings ({target})", title_style="bold red")
            table.add_column("Severity", justify="center", style="bold")
            table.add_column("Vulnerability Name", style="white")
            table.add_column("Matched URL", style="cyan")
            table.add_column("CVE / CVSS", justify="center", style="yellow")
            table.add_column("Template ID", style="dim")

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
                table.add_row(badge, item.name, item.matched_at[:45], cve_score, item.template_id)

            console.print(table)
        else:
            console.print("[bold green]✓ Không phát hiện lỗ hổng Nuclei nào với bộ tags hiện tại.[/bold green]")

    # 2. Passive CVE Lookup - skipped if --no-cve
    if not no_cve:
        console.print(
            Panel(
                f"[bold cyan]Vulnerability Assessment: Passive CVE Lookup (NVD API v2 & OSV.dev)[/bold cyan]\n"
                f"• Target: [bold green]{target}[/bold green]\n"
                f"• Profile: [bold yellow]{profile_name}[/bold yellow]\n"
                f"• Phương thức: [magenta]Thụ động hoàn toàn — Không gửi gói tin nào tới target[/magenta]",
                border_style="cyan",
            )
        )
        cve_module = CVELookupModule(profile)
        try:
            with console.status("[bold cyan]Đang đối chiếu CVE từ phiên bản phần mềm...[/bold cyan]"):
                _, cve_report = cve_module.run(
                    workspace=workspace,
                    severity_filter=sev_list,
                    verbose=verbose,
                )
        except KeyboardInterrupt:
            console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
            raise typer.Exit(code=130)
        except Exception as e:
            console.print(f"[dim]Passive CVE Lookup skipped/error: {e}[/dim]")

        if cve_report and cve_report.total_cves > 0:
            c_table = Table(title=f"Potential CVEs ({target})", title_style="bold red")
            c_table.add_column("Severity", justify="center", style="bold")
            c_table.add_column("CVE ID", style="bold white")
            c_table.add_column("Component", style="cyan")
            c_table.add_column("Version", justify="center", style="yellow")
            c_table.add_column("CVSS", justify="center", style="magenta")
            c_table.add_column("Summary", style="white")

            sev_styles = {
                "critical": "bold white on red",
                "high": "bold red",
                "medium": "bold yellow",
                "low": "cyan",
                "unknown": "dim white",
            }

            for item in cve_report.items:
                style = sev_styles.get(item.severity.lower(), "white")
                badge = f"[{style}] {item.severity.upper()} [/{style}]"
                cvss_str = str(item.cvss_score) if item.cvss_score is not None else "-"
                summary_short = item.summary[:55] + "..." if len(item.summary) > 55 else item.summary
                c_table.add_row(badge, item.cve_id, item.component, item.version or "-", cvss_str, summary_short)

            console.print(c_table)
        else:
            console.print("[bold green]✓ Không phát hiện CVE tiềm năng nào theo phiên bản phần mềm.[/bold green]")

    # Save to report.md
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(vuln_report=vuln_report, cve_report=cve_report)

    v_cnt = vuln_report.total_findings if vuln_report else 0
    c_cnt = cve_report.total_cves if cve_report else 0

    console.print(
        Panel(
            f"[bold red]⚠️ Tổng kết Đánh giá Lỗ hổng (Vulnerability Assessment): {v_cnt + c_cnt} phát hiện![/bold red]\n"
            f"• Active Nuclei Findings: [bold {'red' if v_cnt else 'green'}]{v_cnt}[/bold {'red' if v_cnt else 'green'}]\n"
            f"• Potential Version-based CVEs: [bold {'yellow' if c_cnt else 'green'}]{c_cnt}[/bold {'yellow' if c_cnt else 'green'}]\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]",
            border_style="red" if (v_cnt or c_cnt) else "green",
        )
    )



@app.command("cve")
def cmd_cve(
    target: str = typer.Option(
        ...,
        "--target",
        "-u",
        help="Mục tiêu URL hoặc Hostname/IP để tra cứu CVE.",
    ),
    severity: Optional[str] = typer.Option(
        None,
        "--severity",
        "-s",
        help="Lọc mức độ nghiêm trọng (phân cách bằng dấu phẩy: critical,high,medium).",
    ),
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Cấu hình quét: htb hoặc realworld.",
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
        help="Hiển thị chi tiết quá trình tra cứu CVE.",
    ),
):
    """Bước 6: Tra cứu thụ động CVE dựa trên các phiên bản phần mềm/thư viện đã phát hiện (NVD API v2 & OSV.dev)."""
    cfg = load_config(config_file)
    if profile_name not in cfg.profiles:
        console.print(f"[bold red]✗ Không tìm thấy profile:[/bold red] {profile_name}")
        raise typer.Exit(code=1)

    profile = cfg.profiles[profile_name]
    workspace = setup_target_workspace(Path(cfg.output.base_dir), target)

    sev_list = [s.strip().lower() for s in severity.split(",")] if severity else None

    console.print(
        Panel(
            f"[bold cyan]BƯỚC 6: PASSIVE CVE LOOKUP (NVD API v2 & OSV.dev)[/bold cyan]\n"
            f"• Target: [bold green]{target}[/bold green]\n"
            f"• Profile: [bold yellow]{profile_name}[/bold yellow]\n"
            f"• Phương thức: [magenta]Thụ động hoàn toàn — Không gửi gói tin nào tới target[/magenta]\n"
            f"• Dữ liệu nguồn: [dim]nmap.json, fingerprint.json, crawl.json[/dim]",
            border_style="cyan",
        )
    )

    cve_module = CVELookupModule(profile)

    try:
        with console.status("[bold cyan]Đang trích xuất phiên bản và đối chiếu CVE...[/bold cyan]"):
            cve_file, cve_report = cve_module.run(
                workspace=workspace,
                severity_filter=sev_list,
                verbose=verbose,
            )
    except KeyboardInterrupt:
        console.print("[yellow]Đã hủy bởi người dùng.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        console.print(f"[bold red]✗ Lỗi khi tra cứu CVE:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Save to cve.json and update cumulative report.md
    reporter = ReportGenerator(workspace, profile_name)
    report_path = reporter.generate(cve_report=cve_report)

    if cve_report.total_cves == 0:
        console.print(
            f"[bold green]✓ Đã kiểm tra {cve_report.total_components_checked} thành phần phần mềm. Không phát hiện CVE thỏa điều kiện lọc.[/bold green]"
        )
        return

    # Rich table output
    table = Table(title=f"Potential CVEs ({target})", title_style="bold red")
    table.add_column("Severity", justify="center", style="bold")
    table.add_column("CVE ID", style="bold white")
    table.add_column("Component", style="cyan")
    table.add_column("Version", justify="center", style="yellow")
    table.add_column("CVSS", justify="center", style="magenta")
    table.add_column("Source", justify="center", style="dim")
    table.add_column("Summary", style="white")

    sev_styles = {
        "critical": "bold white on red",
        "high": "bold red",
        "medium": "bold yellow",
        "low": "cyan",
        "unknown": "dim white",
    }

    for item in cve_report.items:
        style = sev_styles.get(item.severity.lower(), "white")
        badge = f"[{style}] {item.severity.upper()} [/{style}]"
        cvss_str = str(item.cvss_score) if item.cvss_score is not None else "-"
        summary_short = item.summary[:60] + "..." if len(item.summary) > 60 else item.summary

        table.add_row(
            badge,
            item.cve_id,
            item.component,
            item.version or "-",
            cvss_str,
            item.source_api,
            summary_short,
        )

    console.print(table)

    crit_count = len(cve_report.critical_items)
    high_count = len(cve_report.high_items)
    med_count = len(cve_report.medium_items)
    low_count = len(cve_report.low_items)

    console.print(
        Panel(
            f"[bold red]⚠️ Phát hiện {cve_report.total_cves} CVE tiềm năng cho {target}![/bold red]\n"
            f"• Phân loại: [bold red]{crit_count} Critical[/bold red] | [red]{high_count} High[/red] | "
            f"[yellow]{med_count} Medium[/yellow] | [cyan]{low_count} Low[/cyan]\n"
            f"• [bold yellow]LƯU Ý QUAN TRỌNG:[/bold yellow] Kết quả đối chiếu theo phiên bản gốc (Passive Correlation).\n"
            f"  Hệ điều hành Linux (Debian/Ubuntu/RHEL) có thể đã backport bản vá mà không đổi phiên bản.\n"
            f"• Báo cáo Markdown: [bold cyan]{report_path}[/bold cyan]\n"
            f"• Parsed JSON: [dim]{cve_file}[/dim]",
            border_style="red" if (crit_count or high_count) else "yellow",
        )
    )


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
    update_hosts: bool = typer.Option(
        False,
        "--update-hosts",
        help="Tự động kiểm tra và thêm tên miền vào /etc/hosts nếu chưa tồn tại.",
    ),
    no_cve: bool = typer.Option(
        False,
        "--no-cve",
        help="Bỏ qua tra cứu Passive CVE trong giai đoạn đánh giá lỗ hổng.",
    ),
    passive_only: bool = typer.Option(
        False,
        "--passive-only",
        help="Chỉ chạy tra cứu Passive CVE (bỏ qua Nuclei scan).",
    ),
    profile_name: str = typer.Option(
        "htb",
        "--profile",
        "-p",
        help="Profile cấu hình ('htb' hoặc 'realworld').",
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
    """Chạy toàn bộ pipeline trinh sát liên hoàn (Nmap -> Fingerprint -> HTTP Checks -> VHost -> Directory -> Crawl -> JS Analysis -> Vuln Assessment)."""
    console.print(
        Panel(
            f"[bold magenta]Bắt đầu Web Recon Pipeline Toàn Diện (Bước 0 - 7)[/bold magenta]\n"
            f"Mục tiêu: [bold green]{target}[/bold green] | Domain: [cyan]{domain or 'None'}[/cyan] | Profile: [bold yellow]{profile_name}[/bold yellow]",
            border_style="magenta",
        )
    )

    # Clean target extraction
    raw_target = target.strip()
    target_clean = raw_target
    if target_clean.startswith(("http://", "https://")):
        target_clean = target_clean.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]

    # Requirement 3: If target is raw IP and domain is specified, ensure /etc/hosts mapping
    if is_ip_address(target_clean) and domain:
        mapped = check_host_entry(domain=domain, ip=target_clean)
        if not mapped:
            if update_hosts:
                success = add_host_entry(domain=domain, ip=target_clean)
                if success:
                    console.print(f"[bold green]✓ Đã tự động thêm vào /etc/hosts:[/bold green] {target_clean} {domain}")
                else:
                    console.print(
                        Panel(
                            f"[bold yellow]⚠️ Cần quyền sudo để cập nhật /etc/hosts:[/bold yellow]\n"
                            f"[green]{format_add_hosts_command(target_clean, domain)}[/green]",
                            title="Hosts Mapping Required",
                            border_style="yellow",
                        )
                    )
            else:
                console.print(
                    Panel(
                        f"[bold yellow]ℹ️ Chưa phát hiện ánh xạ '{target_clean} {domain}' trong /etc/hosts.[/bold yellow]\n"
                        f"👉 Bạn có thể chạy: [bold green]{format_add_hosts_command(target_clean, domain)}[/bold green]\n"
                        f"👉 Hoặc chạy lại với cờ: [cyan]--update-hosts[/cyan]",
                        title="Hosts Advice",
                        border_style="yellow",
                    )
                )

    # 0. Port Scanning & Service Enumeration (Nmap)
    web_targets = [target]
    try:
        nmap_res = cmd_nmap(
            target=target,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
        if nmap_res and nmap_res.web_urls:
            web_targets = nmap_res.web_urls
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Nmap Port Scanning: {e}[/yellow]")

    # If domain was provided and target is an IP, switch primary web target to domain name!
    primary_target = web_targets[0] if web_targets else target
    if domain:
        if is_ip_address(target_clean):
            # Transform e.g. http://10.129.71.113:8080 -> http://board.htb:8080
            if "://" in primary_target:
                scheme, rest = primary_target.split("://", 1)
                port_part = ""
                if ":" in rest:
                    host_part, port_and_path = rest.split(":", 1)
                    port_part = f":{port_and_path}"
                primary_target = f"{scheme}://{domain}{port_part}"
            else:
                primary_target = f"http://{domain}"
            console.print(f"[bold green]➜ Đã chuyển đổi mục tiêu Web sang tên miền:[/bold green] [bold cyan]{primary_target}[/bold cyan]")

    # 1. Fingerprint
    try:
        cmd_fingerprint(
            target=primary_target,
            headers=headers,
            update_hosts=update_hosts,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Fingerprint: {e}[/yellow]")

    # 2. Quick HTTP & Configuration Checks
    try:
        cmd_http_checks(
            target=primary_target,
            headers=headers,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Quick HTTP Checks: {e}[/yellow]")

    # 3. VHost Fuzzing
    try:
        cmd_vhost(
            target=primary_target,
            domain=domain,
            headers=headers,
            update_hosts=update_hosts,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước VHost Fuzzing: {e}[/yellow]")

    # 4. Directory Fuzzing
    try:
        cmd_dir(
            target=primary_target,
            tool=None,
            headers=headers,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Directory Fuzzing: {e}[/yellow]")

    # 5. Web Crawling
    try:
        cmd_crawl(
            target=primary_target,
            headers=headers,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Web Crawling: {e}[/yellow]")

    # 6. JavaScript Static Analysis
    try:
        cmd_js_analyze(
            target=primary_target,
            headers=headers,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước JavaScript Static Analysis: {e}[/yellow]")

    # 7. Targeted Vulnerability Assessment (Nuclei + Passive CVE)
    try:
        cmd_vuln(
            target=primary_target,
            tags=None,
            headers=headers,
            severity=None,
            no_cve=no_cve,
            passive_only=passive_only,
            profile_name=profile_name,
            config_file=config_file,
            verbose=verbose,
        )
    except Exception as e:
        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Vulnerability Assessment: {e}[/yellow]")

    console.print(
        Panel(
            f"[bold green]✓ Hoàn thành chuỗi trinh sát toàn diện cho {target}![/bold green]\n"
            f"Xem báo cáo tổng hợp đầy đủ tại: [bold cyan]output/.../report.md[/bold cyan]",
            border_style="green",
        )
    )


if __name__ == "__main__":
    app()
