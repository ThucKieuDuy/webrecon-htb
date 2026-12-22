"""Modular pipeline orchestrator with dynamic TargetQueue, HTTP fallback probe, and Checkpoint/Resume."""

from collections import deque
from dataclasses import dataclass
from pathlib import Path
import socket
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple, Type
from urllib.parse import urlparse

from pydantic import BaseModel
from rich.console import Console
from rich.panel import Panel
import typer

from recon.config import AppConfig, ProfileConfig, load_config
from recon.core.burp_bridge import (
    DEFAULT_BURP_BRIDGE_URL,
    fetch_session_for_target,
    format_burp_session_message,
    has_explicit_auth,
)
from recon.core.hosts import (
    add_host_entry,
    check_host_entry,
    discover_domain_from_ip,
    format_add_hosts_command,
)
from recon.core.proxy import check_proxy_reachable
from recon.core.target import TargetWorkspace, setup_target_workspace, workspace_scheme_port_scope
from recon.modules.fingerprint import FingerprintModule
from recon.modules.http_checks import build_auth_headers, verify_auth_session
from recon.modules.vhost import is_ip_address
from recon.parsers.crawl import CrawlReport
from recon.parsers.cve import CVEReport
from recon.parsers.dedup import DedupReport, parse_and_deduplicate
from recon.parsers.directory import DirectoryReport, merge_discovered_paths_into_directory
from recon.parsers.http_checks import HTTPChecksReport
from recon.parsers.js_analysis import JSAnalysisReport
from recon.parsers.params import DiscoveredParam, EndpointParams, ParamsReport
from recon.parsers.portscan import NmapReport
from recon.parsers.vhost import VhostReport
from recon.parsers.vuln import VulnReport
from recon.reporting.generator import ReportGenerator

console = Console()

# Well-known non-HTTP ports/services to skip during HTTP fallback probing
NON_HTTP_PORTS: Set[int] = {
    21, 22, 23, 25, 53, 67, 68, 110, 111, 123, 135, 139, 143, 161,
    389, 445, 465, 514, 587, 636, 993, 995, 1433, 1521, 2049,
    3306, 3389, 5432, 5900, 6379, 11211, 27017,
}

NON_HTTP_SERVICES: Set[str] = {
    "ssh", "ftp", "smtp", "dns", "domain", "smb", "microsoft-ds", "netbios-ssn",
    "mysql", "postgresql", "redis", "mongodb", "ldap", "ldaps", "rdp",
    "ms-wbt-server", "vnc", "telnet", "pop3", "imap", "rpcbind", "nfs",
}

SPA_INDICATORS = ("react", "vue", "angular", "next.js", "nextjs", "nuxt", "svelte", "vite")


def has_spa_indicators(workspace: TargetWorkspace) -> bool:
    """Return True if fingerprint.json or crawl.json indicates a client-side SPA framework."""
    reporter = ReportGenerator(workspace)
    techs: List[str] = []
    fp = reporter.load_module_data("fingerprint", DedupReport)
    if fp and fp.all_technologies:
        techs.extend(fp.all_technologies)
    cr = reporter.load_module_data("crawl", CrawlReport)
    if cr and cr.technologies:
        techs.extend(cr.technologies)
    lower_joined = " ".join(techs).lower()
    return any(ind in lower_joined for ind in SPA_INDICATORS)


@dataclass
class TargetItem:
    """Single target queued for the web reconnaissance pipeline."""

    url: str
    is_vhost: bool = False
    parent_target: Optional[str] = None


class TargetQueue:
    """Deduplicated FIFO queue of web targets with a safety cap on auto-discovered VHosts."""

    def __init__(self, max_vhosts: int = 10):
        self.max_vhosts = max(0, max_vhosts)
        self._queue: Deque[TargetItem] = deque()
        self._seen: Set[str] = set()
        self.vhosts_enqueued: int = 0

    @staticmethod
    def _normalize(url: str) -> str:
        return url.strip().rstrip("/").lower()

    def enqueue(
        self,
        url: str,
        is_vhost: bool = False,
        parent_target: Optional[str] = None,
    ) -> bool:
        """Add target to queue if unseen and within max_vhosts limit. Returns True if enqueued."""
        clean = url.strip()
        if not clean:
            return False
        key = self._normalize(clean)
        if key in self._seen:
            return False
        if is_vhost and self.vhosts_enqueued >= self.max_vhosts:
            return False

        self._seen.add(key)
        self._queue.append(TargetItem(url=clean, is_vhost=is_vhost, parent_target=parent_target))
        if is_vhost:
            self.vhosts_enqueued += 1
        return True

    def pop(self) -> Optional[TargetItem]:
        """Pop the next queued target, or None if empty."""
        return self._queue.popleft() if self._queue else None

    def has_next(self) -> bool:
        return bool(self._queue)

    def __len__(self) -> int:
        return len(self._queue)


def should_skip_step(
    workspace: TargetWorkspace,
    module_name: str,
    model_cls: Type[BaseModel],
    resume: bool = False,
    force: bool = False,
) -> bool:
    """Return True if resume is enabled (and not forced) and a valid module JSON already exists."""
    if force or not resume:
        return False
    reporter = ReportGenerator(workspace)
    return reporter.load_module_data(module_name, model_cls) is not None


def collect_fallback_http_candidates(
    nmap_report: Optional[NmapReport],
    host_override: Optional[str] = None,
) -> List[str]:
    """Return host:port candidates for open Nmap ports not flagged as is_web and not known non-HTTP."""
    if not nmap_report or not nmap_report.ports:
        return []

    host = host_override or nmap_report.hostname or nmap_report.ip or nmap_report.target
    candidates: List[str] = []
    for p in nmap_report.ports:
        if p.state != "open" or p.is_web:
            continue
        if p.port in NON_HTTP_PORTS:
            continue
        if (p.service or "").lower() in NON_HTTP_SERVICES:
            continue
        candidate = f"{host}:{p.port}"
        if candidate not in candidates:
            candidates.append(candidate)
    return candidates


def _apply_domain_to_url(url: str, target_clean: str, domain: Optional[str]) -> str:
    """Replace raw IP host with domain name while preserving scheme and port."""
    if not domain or not is_ip_address(target_clean):
        return url
    if "://" in url:
        scheme, rest = url.split("://", 1)
        port_part = ""
        if ":" in rest:
            _, port_and_path = rest.split(":", 1)
            port_part = f":{port_and_path}"
        return f"{scheme}://{domain}{port_part}"
    return f"http://{domain}"


def _detect_multi_scheme_hosts(urls: List[str]) -> Set[str]:
    """Return hostnames whose URLs collide on default workspace dir name (e.g. http:80 vs https:443)."""
    from recon.core.target import sanitize_target

    by_default_dir: Dict[str, Set[tuple[str, int]]] = {}
    dir_to_host: Dict[str, str] = {}
    for u in urls:
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            continue
        scheme = (parsed.scheme or "http").lower()
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        default_dir = sanitize_target(u, include_scheme_port=False)
        by_default_dir.setdefault(default_dir, set()).add((scheme, port))
        dir_to_host[default_dir] = host
    return {dir_to_host[d] for d, variants in by_default_dir.items() if len(variants) > 1}


def _rethrow_if_interrupt(exc: BaseException) -> None:
    """Re-raise KeyboardInterrupt or typer.Exit(130) so Ctrl+C stops the whole pipeline immediately."""
    if isinstance(exc, KeyboardInterrupt):
        raise exc
    if isinstance(exc, typer.Exit) and getattr(exc, "exit_code", None) == 130:
        raise KeyboardInterrupt()


def _build_vhost_url(base_url: str, vhost: str) -> str:
    """Build full URL for a discovered vhost preserving scheme and non-default port."""
    parsed = urlparse(base_url if "://" in base_url else f"http://{base_url}")
    scheme = parsed.scheme or "http"
    port_part = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    return f"{scheme}://{vhost}{port_part}"


class PipelineOrchestrator:
    """Coordinates the full Web Recon pipeline outside cli.py for clean modularity."""

    def __init__(
        self,
        target: str,
        domain: Optional[str] = None,
        headers: Optional[List[str]] = None,
        update_hosts: bool = False,
        no_cve: bool = False,
        passive_only: bool = False,
        config_file: Path = Path("config.yaml"),
        verbose: bool = False,
        resume: bool = False,
        force: bool = False,
        scan_vhosts: bool = True,
        max_vhosts: int = 10,
        cookie: Optional[str] = None,
        auth_header: Optional[str] = None,
        headless: bool = False,
        proxy: Optional[str] = None,
        dast: bool = False,
        auth_fast: bool = False,
        no_dedup_scheme: bool = False,
        burp_bridge_url: Optional[str] = None,
        auto_burp_cookie: Optional[bool] = None,
        steps: Optional[Dict[str, Callable[..., Any]]] = None,
    ):
        self.target = target.strip()
        self.domain = domain.strip() if domain else None
        merged_hdrs = build_auth_headers(
            headers=headers,
            cookie=cookie,
            auth_header=auth_header,
        )
        self.headers = merged_hdrs or None
        self._has_auth_credentials = has_explicit_auth(
            headers_list=self.headers,
            cookie=cookie,
            auth_header=auth_header,
        )
        self.burp_bridge_url = burp_bridge_url.strip() if isinstance(burp_bridge_url, str) and burp_bridge_url.strip() else None
        self.auto_burp_cookie = auto_burp_cookie
        self.update_hosts = update_hosts
        self.no_cve = no_cve
        self.passive_only = passive_only
        self.config_file = config_file
        self.verbose = verbose
        self.resume = resume
        self.force = force
        self.scan_vhosts = scan_vhosts
        self.max_vhosts = max_vhosts
        self.headless = headless
        self.proxy = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
        self.dast = dast
        self.auth_fast = auth_fast
        self.no_dedup_scheme = no_dedup_scheme
        self.steps = steps or {}

    def _resolve_proxy(self, profile: Optional[ProfileConfig]) -> Optional[str]:
        """Resolve effective proxy URL (CLI override > config.yaml)."""
        effective_proxy = self.proxy if self.proxy is not None else (profile.general.proxy if profile else None)
        if isinstance(effective_proxy, str):
            effective_proxy = effective_proxy.strip() or None
        return effective_proxy

    def _get_step(self, name: str) -> Callable[..., Any]:
        if name in self.steps:
            return self.steps[name]
        from recon import cli
        mapping = {
            "nmap": cli.cmd_nmap,
            "fingerprint": cli.cmd_fingerprint,
            "http_checks": cli.cmd_http_checks,
            "vhost": cli.cmd_vhost,
            "dir": cli.cmd_dir,
            "crawl": cli.cmd_crawl,
            "js_analyze": cli.cmd_js_analyze,
            "vuln": cli.cmd_vuln,
        }
        return mapping[name]

    def _load_app_config(self) -> tuple[Optional[AppConfig], Optional[ProfileConfig], Path]:
        try:
            from recon import cli as recon_cli

            cfg = load_config(self.config_file)
            recon_cli.apply_global_runtime_overrides(cfg)
            return cfg, cfg, Path(cfg.output.base_dir)
        except Exception:
            return None, None, Path("output")

    def _probe_fallback_http_ports(
        self,
        nmap_report: NmapReport,
        profile: Optional[ProfileConfig],
        workspace: TargetWorkspace,
        proxy: Optional[str] = None,
    ) -> List[str]:
        """Run httpx (-l) against non-web open ports to detect hidden HTTP services."""
        if profile is None:
            return []
        candidates = collect_fallback_http_candidates(nmap_report)
        if not candidates:
            return []

        fallback_list = workspace.raw_dir / "fallback_http_ports.txt"
        fallback_raw = workspace.raw_dir / "httpx_fallback_ports.jsonl"
        fallback_list.write_text("\n".join(candidates) + "\n", encoding="utf-8")

        try:
            fp_mod = FingerprintModule(profile)
            fp_mod.run(
                target=self.target,
                raw_output_file=fallback_raw,
                verbose=self.verbose,
                targets_file=fallback_list,
                proxy=proxy,
            )
            dedup = parse_and_deduplicate(fallback_raw)
            return [g.canonical.url for g in dedup.groups if g.canonical.url]
        except Exception:
            return []

    def _sync_discovered_to_directory(
        self,
        workspace: TargetWorkspace,
        target_url: str,
        source: str,
        candidates: List[Dict[str, Any]],
    ) -> int:
        """Merge newly discovered crawl/JS paths into directory.json and update report.md."""
        if not candidates:
            return 0
        reporter = ReportGenerator(workspace)
        existing_dir = reporter.load_module_data("directory", DirectoryReport)
        merged, added = merge_discovered_paths_into_directory(
            report=existing_dir,
            candidates=candidates,
            target=target_url,
            source=source,
        )
        if added > 0:
            reporter.generate(directory_report=merged)
        return added

    def _sync_params_from_crawl_and_js(
        self,
        workspace: TargetWorkspace,
        target_url: str,
    ) -> Optional[ParamsReport]:
        """Aggregate form, hidden, query, and JS parameters from crawl.json & js_analysis.json into params.json."""
        reporter = ReportGenerator(workspace)
        crawl_data = reporter.load_module_data("crawl", CrawlReport)
        js_data = reporter.load_module_data("js_analysis", JSAnalysisReport)

        endpoint_map: Dict[tuple[str, str], EndpointParams] = {}
        seen_param_keys: Dict[tuple[str, str], Set[tuple[str, str]]] = {}
        tested_urls: Set[str] = set()

        def add_ep_param(url_val: str, method_val: str, p_name: str, location: str, reason: str) -> None:
            clean_name = p_name.split("=", 1)[0].strip()
            if not clean_name:
                return
            m_up = (method_val or "GET").upper()
            key = (m_up, url_val)
            if key not in endpoint_map:
                endpoint_map[key] = EndpointParams(url=url_val, method=m_up, params=[])
                seen_param_keys[key] = set()
            pk = (clean_name, location)
            if pk not in seen_param_keys[key]:
                seen_param_keys[key].add(pk)
                endpoint_map[key].params.append(
                    DiscoveredParam(name=clean_name, method=m_up, location=location, reason=reason)
                )

        if crawl_data:
            for item in crawl_data.api_endpoints + crawl_data.standard_urls:
                tested_urls.add(item.url)
                loc = "query" if item.method.upper() == "GET" else "body"
                for p in item.params:
                    add_ep_param(item.url, item.method, p, loc, f"crawl_{item.context or 'form'}")
                for hp in item.hidden_params:
                    add_ep_param(item.url, item.method, hp, "hidden_input", "html_hidden_input")

        if js_data:
            base_clean = target_url.rstrip("/")
            for ep in js_data.endpoints:
                full_u = ep.path if ep.path.startswith(("http://", "https://")) else f"{base_clean}/{ep.path.lstrip('/')}"
                tested_urls.add(full_u)
                loc = "query" if ep.method.upper() == "GET" else "body"
                for p in ep.params:
                    add_ep_param(full_u, ep.method, p, loc, f"js_{ep.context}")
                for hp in ep.hidden_params:
                    add_ep_param(full_u, ep.method, hp, "hidden_input", "js_hidden_input")

        items = list(endpoint_map.values())
        total_params = sum(len(ep.params) for ep in items)
        report = ParamsReport(
            target=target_url,
            tool_used="auth_html_js_extractor",
            total_endpoints_tested=len(tested_urls),
            total_params_found=total_params,
            items=items,
        )
        reporter.generate(params_report=report)
        return report

    def run(self) -> Dict[str, Any]:
        """Execute the full dynamic reconnaissance pipeline."""
        _, profile, base_dir = self._load_app_config()
        effective_proxy = self._resolve_proxy(profile)

        # Auto-fetch session cookie/token from Burp Cookie Bridge when no explicit auth was passed
        effective_bridge_url = self.burp_bridge_url or (
            profile.general.burp_bridge_url if (profile and profile.general) else DEFAULT_BURP_BRIDGE_URL
        )
        effective_auto_burp = (
            self.auto_burp_cookie
            if self.auto_burp_cookie is not None
            else (bool(getattr(profile.general, "auto_burp_cookie", True)) if (profile and profile.general) else True)
        )
        profile_has_auth = bool(
            profile and profile.general and has_explicit_auth(headers_dict=profile.general.custom_headers)
        )
        if not self._has_auth_credentials and not profile_has_auth and effective_auto_burp:
            burp_session = fetch_session_for_target(
                self.target,
                domain=self.domain,
                bridge_url=effective_bridge_url,
            )
            if burp_session is not None:
                injected: List[str] = list(self.headers or [])
                if burp_session.cookie.strip():
                    injected.append(f"Cookie: {burp_session.cookie.strip()}")
                if burp_session.authorization.strip():
                    injected.append(f"Authorization: {burp_session.authorization.strip()}")
                self.headers = injected or None
                self._has_auth_credentials = True
                console.print(format_burp_session_message(burp_session))

        # Fail-fast TCP proxy reachability check before running any pipeline stage
        if effective_proxy:
            check_proxy_reachable(effective_proxy)
            if not self._has_auth_credentials and not profile_has_auth:
                console.print(
                    "[yellow]⚠️ Lưu ý Burp Proxy: Burp mặc định không tự chèn cookie từ Cookie Jar cho tool ngoài trừ khi bật Scope 'Proxy' trong Burp Session Handling Rules (hoặc truyền --cookie / --auth-header).[/yellow]"
                )

        from recon import cli as recon_cli
        with recon_cli.suppress_proxy_cookie_warnings():
            return self._run_pipeline_stages(
                profile=profile,
                base_dir=base_dir,
                effective_proxy=effective_proxy,
            )

    def _ensure_hosts_mapping(self, ip: str, domain: str) -> None:
        """Check /etc/hosts for (ip, domain); auto-add if --update-hosts, else print advice."""
        if not check_host_entry(domain=domain, ip=ip):
            if self.update_hosts:
                if add_host_entry(domain=domain, ip=ip):
                    console.print(f"[bold green]✓ Đã tự động thêm vào /etc/hosts:[/bold green] {ip} {domain}")
                else:
                    console.print(
                        Panel(
                            f"[bold yellow]⚠️ Chưa có quyền sudo không cần mật khẩu (chạy `sudo -v` trước) để cập nhật /etc/hosts:[/bold yellow]\n"
                            f"[green]{format_add_hosts_command(ip, domain)}[/green]",
                            title="Hosts Mapping Required",
                            border_style="yellow",
                        )
                    )
            else:
                console.print(
                    Panel(
                        f"[bold yellow]ℹ️ Chưa phát hiện ánh xạ '{ip} {domain}' trong /etc/hosts.[/bold yellow]\n"
                        f"👉 Bạn có thể chạy: [bold green]{format_add_hosts_command(ip, domain)}[/bold green]\n"
                        f"👉 Hoặc chạy lại với cờ: [cyan]--update-hosts[/cyan]",
                        title="Hosts Advice",
                        border_style="yellow",
                    )
                )

    def _run_pipeline_stages(
        self,
        profile: Optional[ProfileConfig],
        base_dir: Path,
        effective_proxy: Optional[str],
    ) -> Dict[str, Any]:
        """Internal helper running all pipeline steps under suppressed duplicate warnings."""

        proxy_badge = f" | [magenta]Proxy: {effective_proxy} (Replay Hits)[/magenta]" if effective_proxy else ""

        mode_title = (
            "Web Recon: Authenticated Fast Mode (--auth-fast)"
            if self.auth_fast
            else "Bắt đầu Web Recon Pipeline Toàn Diện (HTB Mode: Bước 0 - 7)"
        )
        console.print(
            Panel(
                f"[bold magenta]{mode_title}[/bold magenta]\n"
                f"Mục tiêu: [bold green]{self.target}[/bold green] | Domain: [cyan]{self.domain or 'None'}[/cyan]"
                f"{' | [cyan]Resume Mode[/cyan]' if self.resume and not self.force and not self.auth_fast else ''}"
                f"{proxy_badge}",
                border_style="magenta",
            )
        )

        target_clean = self.target
        if target_clean.startswith(("http://", "https://")):
            target_clean = target_clean.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]

        # Ensure /etc/hosts mapping when target is raw IP + --domain
        if is_ip_address(target_clean) and self.domain:
            self._ensure_hosts_mapping(target_clean, self.domain)

        nmap_ws = setup_target_workspace(base_dir, self.target)

        skipped_steps: List[str] = []
        skipped_dead_targets: List[str] = []
        skipped_duplicate_schemes: List[str] = []
        scanned_targets: List[str] = []
        discovered_vhosts: List[str] = []
        auth_warnings: List[str] = []
        auth_failed: bool = False
        headless_triggered: List[str] = []
        scanned_host_signatures: Dict[str, Tuple[int, str, int, str]] = {}

        # 0. Port Scanning (Nmap) with Checkpoint/Resume (skipped in --auth-fast)
        web_targets: List[str] = [self.target]
        nmap_res: Optional[NmapReport] = None
        if not self.auth_fast:
            if should_skip_step(nmap_ws, "nmap", NmapReport, self.resume, self.force):
                nmap_res = ReportGenerator(nmap_ws).load_module_data("nmap", NmapReport)
                skipped_steps.append(f"{self.target}:nmap")
                console.print("[dim]⏭️  Resume: Đã có nmap.json hợp lệ, bỏ qua bước Nmap.[/dim]")
            else:
                try:
                    nmap_res = self._get_step("nmap")(
                        target=self.target,
                        config_file=self.config_file,
                        verbose=self.verbose,
                    )
                except BaseException as e:
                    _rethrow_if_interrupt(e)
                    console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Nmap Port Scanning: {e}[/yellow]")

            if nmap_res and nmap_res.web_urls:
                web_targets = list(nmap_res.web_urls)

            # HTTP Fallback Probe on open non-web ports (e.g. unknown/tcpwrapped on unusual ports)
            if nmap_res is not None:
                extra_web_urls = self._probe_fallback_http_ports(nmap_res, profile, nmap_ws, proxy=effective_proxy)
                for u in extra_web_urls:
                    if u not in web_targets:
                        web_targets.append(u)

            # Auto-discover domain from HTTP Location redirect or HTTPS TLS certificate when scanning raw IP
            domain_for_queue = self.domain
            if is_ip_address(target_clean) and not self.domain:
                discovered_domain = discover_domain_from_ip(target_clean, web_targets)
                if discovered_domain:
                    self.domain = discovered_domain
                    console.print(
                        f"[bold green]🔍 Tự động phát hiện tên miền từ redirect/TLS cert:[/bold green] "
                        f"[cyan]{discovered_domain}[/cyan] (IP: {target_clean})"
                    )
                    self._ensure_hosts_mapping(target_clean, self.domain)
                    try:
                        socket.gethostbyname(self.domain)
                        domain_for_queue = self.domain
                    except OSError:
                        domain_for_queue = None
                        console.print(
                            f"[yellow]⚠️ Tên miền '{self.domain}' chưa phân giải được DNS — giữ nguyên IP {target_clean} trong TargetQueue để tránh lỗi DNS ở Bước 1.[/yellow]"
                        )
        else:
            domain_for_queue = self.domain

        # Populate TargetQueue
        resolved_web_targets = [_apply_domain_to_url(wt, target_clean, domain_for_queue) for wt in web_targets]
        multi_scheme_hosts = _detect_multi_scheme_hosts(resolved_web_targets)

        queue = TargetQueue(max_vhosts=self.max_vhosts)
        for resolved in resolved_web_targets:
            queue.enqueue(resolved, is_vhost=False)

        # Process TargetQueue dynamically
        while queue.has_next():
            item = queue.pop()
            if item is None:
                break

            primary_target = item.url
            scanned_targets.append(primary_target)
            primary_host = (urlparse(primary_target if "://" in primary_target else f"http://{primary_target}").hostname or "").lower()
            use_scheme_port = primary_host in multi_scheme_hosts

            with workspace_scheme_port_scope(use_scheme_port):
                web_ws = setup_target_workspace(base_dir, primary_target, include_scheme_port=use_scheme_port)

                if len(scanned_targets) > 1 or item.is_vhost:
                    badge = "Virtual Host" if item.is_vhost else "Web Target"
                    console.print(
                        Panel(
                            f"[bold cyan]Đang quét {badge}:[/bold cyan] [bold green]{primary_target}[/bold green]",
                            border_style="cyan",
                        )
                    )

                # Sync nmap.json into each web target workspace (prevents Split-Workspace bug)
                if nmap_res is not None and not (web_ws.target_dir / "nmap.json").is_file():
                    try:
                        ReportGenerator(web_ws).save_module_data("nmap", nmap_res)
                    except Exception:
                        pass

                # Verify authenticated session if Cookie/Authorization headers were provided
                if self.headers:
                    hdr_dict: Dict[str, str] = {}
                    for h in self.headers:
                        if ":" in h:
                            k, v = h.split(":", 1)
                            hdr_dict[k.strip()] = v.strip()
                    insecure_flag = profile.http_checks.insecure if (profile and profile.http_checks) else True
                    timeout_val = profile.general.timeout if (profile and profile.general) else 10
                    auth_status = verify_auth_session(
                        target_url=primary_target,
                        headers=hdr_dict,
                        timeout=timeout_val,
                        insecure=insecure_flag,
                        proxy=effective_proxy,
                    )
                    if auth_status.get("checked") and not auth_status.get("valid"):
                        warn_msg = str(auth_status.get("warning") or "Session có thể đã hết hạn.")
                        auth_warnings.append(f"{primary_target}: {warn_msg}")
                        if self.auth_fast:
                            auth_failed = True
                            console.print(
                                Panel(
                                    f"[bold red]⛔ Phiên xác thực không hợp lệ ({primary_target}):[/bold red]\n{warn_msg}\n"
                                    "Dừng ngay chế độ [cyan]--auth-fast[/cyan] để tránh crawl/bóc JS rác từ trang đăng nhập.",
                                    title="Auth Fast Fail-Fast",
                                    border_style="red",
                                )
                            )
                            continue
                        console.print(
                            Panel(
                                f"[bold yellow]⚠️ Cảnh báo phiên xác thực ({primary_target}):[/bold yellow]\n{warn_msg}",
                                title="Auth Session Warning",
                                border_style="yellow",
                            )
                        )

                # 1-4. Heavy / Unauthenticated Recon (skipped in --auth-fast mode)
                if not self.auth_fast:
                    # 1. Fingerprint
                    if should_skip_step(web_ws, "fingerprint", DedupReport, self.resume, self.force):
                        skipped_steps.append(f"{primary_target}:fingerprint")
                        console.print(f"[dim]⏭️  Resume: Bỏ qua Fingerprint cho {primary_target}[/dim]")
                    else:
                        try:
                            self._get_step("fingerprint")(
                                target=primary_target,
                                headers=self.headers,
                                update_hosts=self.update_hosts,
                                config_file=self.config_file,
                                verbose=self.verbose,
                                proxy=effective_proxy,
                            )
                        except BaseException as e:
                            _rethrow_if_interrupt(e)
                            console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Fingerprint: {e}[/yellow]")

                    # Dead-target short-circuit: if Fingerprint recorded 0 live endpoints, skip Steps 2-7a
                    fp_report = ReportGenerator(web_ws).load_module_data("fingerprint", DedupReport)
                    if fp_report is not None and fp_report.unique_count == 0 and len(fp_report.groups) == 0:
                        skipped_dead_targets.append(primary_target)
                        console.print(
                            f"[yellow]⚠️ Mục tiêu {primary_target} không có phản hồi HTTP sống ở Bước 1 (0 endpoints) — bỏ qua Bước 2–7a.[/yellow]"
                        )
                        continue

                    # Same-host HTTP/HTTPS duplicate app detection (skip Steps 2-7 unless --no-dedup-scheme)
                    if not self.no_dedup_scheme and fp_report is not None and fp_report.groups:
                        canon = fp_report.groups[0].canonical
                        cur_status = canon.status_code
                        cur_title = (canon.title or "").strip()
                        cur_len = canon.content_length
                        if cur_status is not None and cur_title and cur_len is not None:
                            prev_sig = scanned_host_signatures.get(primary_host)
                            if prev_sig is not None:
                                prev_status, prev_title, prev_len, prev_url = prev_sig
                                rel_diff = abs(cur_len - prev_len) / max(cur_len, prev_len, 1)
                                if (
                                    cur_status == prev_status
                                    and cur_title.lower() == prev_title.lower()
                                    and rel_diff < 0.05
                                ):
                                    skipped_duplicate_schemes.append(primary_target)
                                    console.print(
                                        f"[cyan]ℹ️ {primary_target} phục vụ cùng ứng dụng với {prev_url} "
                                        f"({cur_title}, {cur_len} B) — bỏ qua Bước 2–7 trùng lặp.[/cyan]"
                                    )
                                    continue
                            else:
                                scanned_host_signatures[primary_host] = (
                                    cur_status,
                                    cur_title,
                                    cur_len,
                                    primary_target,
                                )

                    # 2. Quick HTTP Checks
                    if should_skip_step(web_ws, "http_checks", HTTPChecksReport, self.resume, self.force):
                        skipped_steps.append(f"{primary_target}:http_checks")
                        console.print(f"[dim]⏭️  Resume: Bỏ qua HTTP Checks cho {primary_target}[/dim]")
                    else:
                        try:
                            self._get_step("http_checks")(
                                target=primary_target,
                                headers=self.headers,
                                config_file=self.config_file,
                                verbose=self.verbose,
                                proxy=effective_proxy,
                            )
                        except BaseException as e:
                            _rethrow_if_interrupt(e)
                            console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Quick HTTP Checks: {e}[/yellow]")

                    # 3. VHost Fuzzing (only for primary targets; newly discovered VHosts are enqueued)
                    if not item.is_vhost:
                        vhost_res: Optional[VhostReport] = None
                        if should_skip_step(web_ws, "vhost", VhostReport, self.resume, self.force):
                            vhost_res = ReportGenerator(web_ws).load_module_data("vhost", VhostReport)
                            skipped_steps.append(f"{primary_target}:vhost")
                            console.print(f"[dim]⏭️  Resume: Bỏ qua VHost Fuzzing cho {primary_target}[/dim]")
                        else:
                            try:
                                vhost_res = self._get_step("vhost")(
                                    target=primary_target,
                                    domain=self.domain,
                                    headers=self.headers,
                                    update_hosts=self.update_hosts,
                                    config_file=self.config_file,
                                    verbose=self.verbose,
                                    proxy=effective_proxy,
                                )
                            except BaseException as e:
                                _rethrow_if_interrupt(e)
                                console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước VHost Fuzzing: {e}[/yellow]")

                        if self.scan_vhosts and vhost_res and vhost_res.items:
                            for vh in vhost_res.items:
                                vh_url = _build_vhost_url(primary_target, vh.vhost)
                                if queue.enqueue(vh_url, is_vhost=True, parent_target=primary_target):
                                    discovered_vhosts.append(vh_url)
                                    console.print(
                                        f"[bold green]➜ Tự động đưa VHost mới vào hàng đợi quét:[/bold green] [cyan]{vh_url}[/cyan]"
                                    )

                    # 4. Directory Fuzzing
                    if should_skip_step(web_ws, "directory", DirectoryReport, self.resume, self.force):
                        skipped_steps.append(f"{primary_target}:directory")
                        console.print(f"[dim]⏭️  Resume: Bỏ qua Directory Fuzzing cho {primary_target}[/dim]")
                    else:
                        try:
                            self._get_step("dir")(
                                target=primary_target,
                                tool=None,
                                headers=self.headers,
                                config_file=self.config_file,
                                verbose=self.verbose,
                                proxy=effective_proxy,
                                resume=self.resume,
                                force=self.force,
                            )
                        except BaseException as e:
                            _rethrow_if_interrupt(e)
                            console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Directory Fuzzing: {e}[/yellow]")

                # 5. Web Crawling (with Smart Headless SPA fallback; always runs fresh in --auth-fast)
                if not self.auth_fast and should_skip_step(web_ws, "crawl", CrawlReport, self.resume, self.force):
                    skipped_steps.append(f"{primary_target}:crawl")
                    console.print(f"[dim]⏭️  Resume: Bỏ qua Web Crawling cho {primary_target}[/dim]")
                else:
                    try:
                        crawl_kwargs: Dict[str, Any] = {
                            "target": primary_target,
                            "headers": self.headers,
                            "config_file": self.config_file,
                            "verbose": self.verbose,
                            "proxy": effective_proxy,
                        }
                        if self.headless:
                            crawl_kwargs["headless"] = True
                            headless_triggered.append(primary_target)
                        self._get_step("crawl")(**crawl_kwargs)

                        # Smart Headless SPA trigger: if normal HTTP crawl found < 3 URLs on an SPA target
                        if not self.headless:
                            c_check = ReportGenerator(web_ws).load_module_data("crawl", CrawlReport)
                            if (c_check is None or c_check.total_found < 3) and has_spa_indicators(web_ws):
                                console.print(
                                    f"[bold cyan]🧠 Phát hiện dấu hiệu SPA với ít URL (< 3) — Tự động kích hoạt Katana Headless (-hl -nos -xhr) cho {primary_target}...[/bold cyan]"
                                )
                                headless_triggered.append(primary_target)
                                self._get_step("crawl")(
                                    target=primary_target,
                                    headers=self.headers,
                                    headless=True,
                                    config_file=self.config_file,
                                    verbose=self.verbose,
                                    proxy=effective_proxy,
                                )
                    except BaseException as e:
                        _rethrow_if_interrupt(e)
                        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Web Crawling: {e}[/yellow]")

                # Sync newly discovered Crawl paths into directory.json
                crawl_data = ReportGenerator(web_ws).load_module_data("crawl", CrawlReport)
                if crawl_data:
                    crawl_candidates = [
                        {"url": i.url, "path": i.path, "status_code": i.status_code or 200}
                        for i in (crawl_data.api_endpoints + crawl_data.standard_urls)
                    ]
                    self._sync_discovered_to_directory(web_ws, primary_target, "crawl", crawl_candidates)

                # 6. JavaScript Static Analysis & HTML Encoded String Detection (always runs fresh in --auth-fast)
                if not self.auth_fast and should_skip_step(web_ws, "js_analysis", JSAnalysisReport, self.resume, self.force):
                    skipped_steps.append(f"{primary_target}:js_analysis")
                    console.print(f"[dim]⏭️  Resume: Bỏ qua JS Analysis cho {primary_target}[/dim]")
                else:
                    try:
                        self._get_step("js_analyze")(
                            target=primary_target,
                            headers=self.headers,
                            config_file=self.config_file,
                            verbose=self.verbose,
                            proxy=effective_proxy,
                        )
                    except BaseException as e:
                        _rethrow_if_interrupt(e)
                        console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước JavaScript Static Analysis: {e}[/yellow]")

                # Sync newly discovered JS endpoints into directory.json
                js_data = ReportGenerator(web_ws).load_module_data("js_analysis", JSAnalysisReport)
                if js_data and js_data.endpoints:
                    js_candidates = [{"path": ep.path, "status_code": 200} for ep in js_data.endpoints]
                    self._sync_discovered_to_directory(web_ws, primary_target, "js_analysis", js_candidates)

                # Aggregate form/hidden/query params from crawl & JS analysis and update report.md
                if self.auth_fast:
                    self._sync_params_from_crawl_and_js(web_ws, primary_target)

                # 7. Targeted Vulnerability Assessment (Nuclei + local SearchSploit; skipped in --auth-fast)
                if not self.auth_fast:
                    vuln_done = should_skip_step(web_ws, "vuln", VulnReport, self.resume, self.force)
                    cve_done = self.no_cve or should_skip_step(web_ws, "cve", CVEReport, self.resume, self.force)
                    if vuln_done and cve_done:
                        skipped_steps.append(f"{primary_target}:vuln")
                        console.print(f"[dim]⏭️  Resume: Bỏ qua Vulnerability Assessment cho {primary_target}[/dim]")
                    else:
                        try:
                            self._get_step("vuln")(
                                target=primary_target,
                                tags=None,
                                headers=self.headers,
                                severity=None,
                                no_cve=self.no_cve,
                                passive_only=self.passive_only,
                                config_file=self.config_file,
                                verbose=self.verbose,
                                dast=self.dast,
                                resume=self.resume,
                                force=self.force,
                            )
                        except BaseException as e:
                            _rethrow_if_interrupt(e)
                            console.print(f"[yellow]⚠️ Bỏ qua hoặc gặp lỗi ở bước Vulnerability Assessment: {e}[/yellow]")

        if not auth_failed:
            console.print(f"[bold green]✓ Hoàn thành chuỗi trinh sát cho {self.target}.[/bold green]")

        return {
            "scanned_targets": scanned_targets,
            "discovered_vhosts": discovered_vhosts,
            "skipped_steps": skipped_steps,
            "skipped_dead_targets": skipped_dead_targets,
            "skipped_duplicate_schemes": skipped_duplicate_schemes,
            "auth_warnings": auth_warnings,
            "auth_failed": auth_failed,
            "headless_triggered": headless_triggered,
        }
