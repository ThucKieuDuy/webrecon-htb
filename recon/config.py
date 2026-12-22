"""Configuration loader and Pydantic validation models (HTB Lab focused)."""

from pathlib import Path
from typing import Dict, List, Optional
import yaml
from pydantic import BaseModel, ConfigDict, Field


class GeneralConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    threads: int = Field(default=40, ge=1)
    timeout: int = Field(default=10, ge=1)
    rate_limit: int = Field(default=0, ge=0)
    retries: int = Field(default=2, ge=0)
    proxy: Optional[str] = None
    burp_bridge_url: str = "http://127.0.0.1:8899"
    auto_burp_cookie: bool = True
    custom_headers: Dict[str, str] = Field(default_factory=dict)


class FingerprintConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    threads: int = 40
    timeout: int = 10
    follow_redirects: bool = True
    tech_detect: bool = True
    status_code: bool = True
    title: bool = True
    web_server: bool = True
    cdn: bool = False
    extract_cname: bool = False


class NmapConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ports: Optional[str] = None
    top_ports: Optional[int] = 1000
    service_detection: bool = True
    timing: int = 4
    timeout: int = 300
    extra_flags: List[str] = Field(default_factory=list)


class VhostConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    wordlist: str
    threads: int = 20
    timeout: int = 10
    auto_calibrate: bool = True
    verify_discovered: bool = True
    match_status: List[int] = Field(default_factory=lambda: [200, 204, 301, 302, 307, 401, 403, 500])


class DirectoryConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    tool: str = "feroxbuster"
    wordlist: str
    threads: int = 30
    depth: int = 1
    no_recursion: bool = True
    timeout: int = 600
    auto_calibrate: bool = True
    insecure: bool = True
    extensions: List[str] = Field(default_factory=list)
    status_codes: List[int] = Field(default_factory=lambda: [200, 204, 301, 302, 307, 401, 403, 500])
    stop_on_error: bool = False
    time_limit: Optional[str] = None


class CrawlConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    depth: int = 3
    threads: int = 20
    timeout: int = 300
    crawl_duration: Optional[str] = None
    headless_crawl_duration: Optional[str] = "60s"
    headless_threads: int = 4
    headless_depth: int = 2
    crawl_scope: bool = True
    automatic_form_fill: bool = False
    js_crawl: bool = True
    extract_endpoints: bool = True
    headless: bool = False
    xhr_extraction: bool = False


class VulnConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    rate_limit: int = 35
    concurrency: int = 10
    timeout: int = 600
    request_timeout: Optional[int] = None
    retries: Optional[int] = None
    max_host_error: Optional[int] = None
    max_dast_urls: int = 30
    severity: List[str] = Field(default_factory=lambda: ["info", "low", "medium", "high", "critical"])
    tags_only: bool = True
    base_tags: List[str] = Field(default_factory=lambda: ["misconfig", "exposure", "default-login"])
    fallback_tags: List[str] = Field(default_factory=lambda: ["misconfig", "exposure", "default-login"])
    extra_flags: List[str] = Field(default_factory=list)


class CVELookupConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    enabled: bool = True
    timeout: int = 15


class HTTPChecksConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    enabled: bool = True
    timeout: int = 10
    insecure: bool = True
    interesting_paths: List[str] = Field(
        default_factory=lambda: [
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


class JSAnalysisConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    enabled: bool = True
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2MB
    timeout: int = 15
    insecure: bool = True


class ProfileConfig(BaseModel):
    """Flat HTB reconnaissance configuration."""

    model_config = ConfigDict(extra="ignore")

    general: GeneralConfig = Field(default_factory=GeneralConfig)
    nmap: Optional[NmapConfig] = Field(default_factory=NmapConfig)
    fingerprint: FingerprintConfig = Field(default_factory=FingerprintConfig)
    vhost: Optional[VhostConfig] = None
    directory: Optional[DirectoryConfig] = None
    crawl: Optional[CrawlConfig] = None
    http_checks: Optional[HTTPChecksConfig] = Field(default_factory=HTTPChecksConfig)
    js_analysis: Optional[JSAnalysisConfig] = Field(default_factory=JSAnalysisConfig)
    vuln: Optional[VulnConfig] = None
    cve: Optional[CVELookupConfig] = Field(default_factory=CVELookupConfig)


class OutputConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    base_dir: str = "output"
    dedup_fields: List[str] = Field(default_factory=lambda: ["content_length", "title"])


class AppConfig(ProfileConfig):
    """Top-level application configuration (HTB-only flat schema)."""

    output: OutputConfig = Field(default_factory=OutputConfig)


def load_config(config_path: Path = Path("config.yaml")) -> AppConfig:
    """Load and validate the flat HTB YAML configuration."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path.resolve()}")

    with open(config_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    return AppConfig.model_validate(data)
