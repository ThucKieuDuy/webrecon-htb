"""Environment and binary dependency checker."""

import shutil
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()


@dataclass
class ToolRequirement:
    name: str
    role: str
    version_flag: str
    required_phase: int
    install_hint: str


REQUIRED_TOOLS: List[ToolRequirement] = [
    ToolRequirement(
        name="nmap",
        role="Port Scanning & Service Enumeration",
        version_flag="-V",
        required_phase=1,
        install_hint="sudo apt install -y nmap / brew install nmap",
    ),
    ToolRequirement(
        name="httpx",
        role="HTTP Fingerprint & Tech Detection",
        version_flag="-version",
        required_phase=2,
        install_hint="brew install httpx / go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    ),
    ToolRequirement(
        name="ffuf",
        role="Vhost & Directory Fuzzing",
        version_flag="-V",
        required_phase=3,
        install_hint="brew install ffuf / go install -v github.com/ffuf/ffuf/v2@latest",
    ),
    ToolRequirement(
        name="feroxbuster",
        role="Fast Directory & File Discovery",
        version_flag="--version",
        required_phase=3,
        install_hint="brew install feroxbuster / cargo install feroxbuster",
    ),
    ToolRequirement(
        name="katana",
        role="Web Crawler & JS Endpoint Extraction",
        version_flag="-version",
        required_phase=3,
        install_hint="brew install katana / go install -v github.com/projectdiscovery/katana/cmd/katana@latest",
    ),
    ToolRequirement(
        name="nuclei",
        role="Targeted Vulnerability Scanner",
        version_flag="-version",
        required_phase=3,
        install_hint="brew install nuclei / go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    ),
]


def check_tool_version(binary_path: str, version_flag: str) -> Optional[str]:
    """Execute binary with version flag safely with a short timeout."""
    try:
        proc = subprocess.run(
            [binary_path, version_flag],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=3,
        )
        output = proc.stdout.strip()
        # Detect if httpx is Python's HTTP library rather than ProjectDiscovery's httpx
        if "The httpx command line client" in output:
            return "[red]Conflict: Python httpx library detected, not ProjectDiscovery httpx binary![/red]"
        first_line = output.split("\n")[0]
        if len(first_line) > 40:
            first_line = first_line[:37] + "..."
        return first_line
    except Exception:
        return "Unknown version"


def check_environment(target_phase: int = 1) -> Dict[str, bool]:
    """Inspect system environment for required security tool binaries."""
    table = Table(title="Security Tools Environment Audit", title_style="bold magenta")
    table.add_column("Tool", style="bold cyan")
    table.add_column("Role", style="white")
    table.add_column("Phase", justify="center")
    table.add_column("Status", justify="center")
    table.add_column("Version", style="dim")
    table.add_column("Path / Install Hint", style="yellow")

    results: Dict[str, bool] = {}
    all_ready = True

    for tool in REQUIRED_TOOLS:
        path = shutil.which(tool.name)
        is_installed = path is not None
        results[tool.name] = is_installed

        if is_installed:
            version = check_tool_version(path, tool.version_flag)
            status_text = "[bold green]✓ Ready[/bold green]"
            path_display = f"[dim green]{path}[/dim green]"
        else:
            version = "-"
            status_text = "[bold red]✗ Missing[/bold red]"
            path_display = f"[dim red]{tool.install_hint}[/dim red]"
            if tool.required_phase <= target_phase:
                all_ready = False

        phase_display = f"Giai đoạn {tool.required_phase}"
        table.add_row(tool.name, tool.role, phase_display, status_text, version, path_display)

    console.print(table)

    if not results.get("httpx"):
        console.print(
            Panel(
                "[bold yellow]Lưu ý:[/bold yellow] 'httpx' là công cụ bắt buộc cho Giai đoạn 2 (Fingerprinting).\n"
                "Hãy cài đặt trước khi tiếp tục: [cyan]brew install httpx[/cyan] hoặc xem gợi ý cài đặt ở trên.",
                title="Khuyến nghị môi trường",
                border_style="yellow",
            )
        )

    return results
