"""Core HTML & JavaScript Endpoint Extractor.

Pure Python implementation using html.parser, urllib.parse, and regex.
Extracts forms (with hidden inputs), HTMX attributes, inline scripts,
JS template literals, string concatenation, and call-site API parameters.
"""

import json
import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

# MIME types and non-route string tokens to filter out
MIME_NOISE = {
    "application/json",
    "application/xml",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "application/octet-stream",
    "application/javascript",
    "application/pdf",
    "text/html",
    "text/plain",
    "text/css",
    "text/javascript",
    "text/xml",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/svg+xml",
    "image/webp",
    "image/x-icon",
    "audio/mpeg",
    "video/mp4",
}

# Static file extensions to filter out from endpoints
STATIC_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "tiff",
    "css", "woff", "woff2", "ttf", "eot", "otf",
    "mp4", "avi", "mov", "wmv", "mp3", "wav", "ogg", "flac",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "zip", "tar", "gz", "7z", "rar", "map",
}

# Regex to detect date patterns like 2026/11/21 or 2026-11-21
DATE_REGEX = re.compile(r"^\d{4}[/-]\d{2}[/-]\d{2}$")

# Template literals with ${...}
TEMPLATE_LITERAL_REGEX = re.compile(r"""`(/[^`\n\r]+)`""")
TEMPLATE_VAR_REGEX = re.compile(r"""\$\{([a-zA-Z0-9_\.\s]+)\}""")

# String concatenation e.g. "/tickets/" + pnr + "/download" or '/api/v1/' + id
STRING_CONCAT_REGEX = re.compile(
    r"""(?i)(?:["'])(/[a-zA-Z0-9_\-\./]+/?)(?:["'])\s*\+\s*([a-zA-Z0-9_\.\(\)]+)\s*(?:\+\s*(?:["'])(/[a-zA-Z0-9_\-\./]*)(?:["']))?"""
)

# General API/Route string matching regex (excluding strings immediately followed by +)
ROUTE_STRING_REGEX = re.compile(
    r"""(?i)(?:["'])(/(?:api|v[0-9]+|admin|auth|rest|login|logout|register|signup|signin|oauth|graphql|user|users|internal|partials|cities|airports|tickets|trips|search|newsletter|check-in|profile|billing|payment|boards|dashboard|notifications)[a-zA-Z0-9_\-/\.]*|(?:[a-zA-Z0-9_\-]+/)+[a-zA-Z0-9_\-]+\.(?:json|php|aspx?|xml))["'](?!\s*\+)"""
)

# XHR regex: xhr.open("METHOD", "/url")
XHR_REGEX = re.compile(
    r"""(?i)\.open\s*\(\s*["']([A-Z]+)["']\s*,\s*([`"']/[^`"'\)]+[`"'])\s*"""
)


class ExtractedEndpoint:
    """Normalized endpoint extracted from HTML or JavaScript."""

    def __init__(
        self,
        path: str,
        method: str = "GET",
        params: Optional[List[str]] = None,
        hidden_params: Optional[List[str]] = None,
        context: str = "js_string",
        source_url: str = "",
        tag: Optional[str] = None,
    ):
        self.path = path.strip()
        self.method = method.upper().strip() if method else "GET"
        self.params = params or []
        self.hidden_params = hidden_params or []
        self.context = context  # form, htmx, fetch, axios, xhr, inline_js, js_string
        self.source_url = source_url
        self.tag = tag

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "method": self.method,
            "params": self.params,
            "hidden_params": self.hidden_params,
            "context": self.context,
            "source_url": self.source_url,
            "tag": self.tag,
        }

    def __repr__(self) -> str:
        return f"<ExtractedEndpoint {self.method} {self.path} ({self.context})>"


_JS_GARBAGE_TOKENS = (
    "+",
    "%22",
    "%5c",
    "window.location",
    "document.location",
    "this.",
    '""',
    '\\"',
    "\\",
)
_SIMPLE_PLACEHOLDER_RE = re.compile(r"<([a-zA-Z_][a-zA-Z0-9_]*)>")


def is_garbage_js_url(path_or_url: str, allow_simple_placeholders: bool = False) -> bool:
    """Return True if a URL/path contains JS expression artifacts or invalid placeholders."""
    raw = (path_or_url or "").strip()
    if not raw:
        return True

    low = raw.lower()
    if any(tok in low for tok in _JS_GARBAGE_TOKENS):
        return True

    if "<" in raw or ">" in raw:
        if not allow_simple_placeholders:
            return True
        # Reject root-level placeholder like /<window.location.host> or /<var>
        path_only = urlparse(raw).path if "://" in raw else raw.split("?", 1)[0]
        if path_only.startswith("/<"):
            return True
        # Every angle-bracket token must be a simple identifier <varName>
        stripped = _SIMPLE_PLACEHOLDER_RE.sub("", raw)
        if "<" in stripped or ">" in stripped:
            return True

    return False


def is_noise(path: str) -> bool:
    """Check if a matched string is noise (MIME type, date, static asset, invalid path)."""
    p = path.strip()
    if not p:
        return True

    if is_garbage_js_url(p, allow_simple_placeholders=True):
        return True

    # Check MIME types
    if p.lower() in MIME_NOISE:
        return True

    # Check dates
    clean_p = p.lstrip("/")
    if DATE_REGEX.match(clean_p):
        return True

    # Check static extensions
    clean_no_query = clean_p.split("?")[0].split("#")[0]
    parts = clean_no_query.rsplit(".", 1)
    if len(parts) > 1 and parts[1].lower() in STATIC_EXTENSIONS:
        return True

    # Ignore comments or single/double slashes
    if p.startswith(("//", "/*", "*/")) or p in ("/", "./", "../"):
        return True

    # Ignore strings with spaces or raw unparsed braces
    if any(c in p for c in (" ", "\t", "\n", "\r", '"', "'", "{", "}")):
        return True

    return False


def normalize_template_literal(route: str) -> str:
    """Convert `/tickets/${pnr}/notes` to `/tickets/<pnr>/notes`."""
    return TEMPLATE_VAR_REGEX.sub(r"<\1>", route).replace(" ", "")


def extract_keys_from_js_object(obj_str: str) -> List[str]:
    """Extract property keys from a JavaScript object literal or JSON string."""
    keys: List[str] = []
    # Try parsing as JSON first
    try:
        clean_json = obj_str.strip()
        if clean_json.startswith("{") and clean_json.endswith("}"):
            parsed = json.loads(clean_json)
            if isinstance(parsed, dict):
                return list(parsed.keys())
    except Exception:
        pass

    # Match key: or "key":
    key_regex = re.compile(r"""(?:["']?([a-zA-Z0-9_\-]+)["']?\s*:)""")
    for match in key_regex.finditer(obj_str):
        k = match.group(1)
        if k and k not in keys and k.lower() not in ("method", "headers", "body", "mode", "credentials", "cache"):
            keys.append(k)

    # Fallback to shorthand object notation { key1, key2 }
    if not keys:
        clean = obj_str.strip().strip("{}")
        for item in clean.split(","):
            token = item.strip()
            if re.match(r"^[a-zA-Z0-9_\-]+$", token) and token.lower() not in ("method", "headers", "body"):
                keys.append(token)

    return keys


def extract_calls_with_balanced_parens(func_name: str, code: str) -> List[str]:
    """Extract argument strings for a function call handling arbitrary nesting."""
    results: List[str] = []
    pattern = rf"(?i)\b{re.escape(func_name)}\s*\("
    for m in re.finditer(pattern, code):
        start_idx = m.end()
        depth = 1
        i = start_idx
        while i < len(code) and depth > 0:
            c = code[i]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            i += 1
        if depth == 0:
            args_str = code[start_idx:i-1].strip()
            results.append(args_str)
    return results


class ClientHTMLParser(HTMLParser):
    """HTML Parser for extracting forms, inputs, HTMX attributes, and inline scripts."""

    def __init__(self, source_url: str = ""):
        super().__init__()
        self.source_url = source_url
        self.endpoints: List[ExtractedEndpoint] = []
        self.inline_scripts: List[str] = []

        # Current form tracking state
        self._in_form: bool = False
        self._current_form_action: str = ""
        self._current_form_method: str = "GET"
        self._current_form_params: List[str] = []
        self._current_form_hidden: List[str] = []

        # Current script tag state
        self._in_script: bool = False
        self._current_script_has_src: bool = False
        self._current_script_buffer: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        # 1. Handle Form start
        if tag == "form":
            self._in_form = True
            action = attr_dict.get("action", "") or ""
            method = attr_dict.get("method", "GET").upper()
            self._current_form_action = action
            self._current_form_method = method
            self._current_form_params = []
            self._current_form_hidden = []

        # 2. Handle Inputs inside Form
        if self._in_form and tag in ("input", "select", "textarea"):
            name = attr_dict.get("name")
            if name:
                input_type = attr_dict.get("type", "").lower()
                val = attr_dict.get("value", "")
                if input_type == "hidden":
                    hidden_desc = f"{name}={val}" if val else name
                    if hidden_desc not in self._current_form_hidden:
                        self._current_form_hidden.append(hidden_desc)
                else:
                    if name not in self._current_form_params:
                        self._current_form_params.append(name)

        # 3. Handle HTMX & Data attributes on ANY tag
        htmx_methods = {
            "hx-get": "GET",
            "hx-post": "POST",
            "hx-put": "PUT",
            "hx-delete": "DELETE",
            "hx-patch": "PATCH",
        }
        for attr_name, http_method in htmx_methods.items():
            if attr_name in attr_dict:
                hx_url = attr_dict[attr_name].strip()
                if hx_url and not is_noise(hx_url):
                    params: List[str] = []
                    hx_vals = attr_dict.get("hx-vals", "")
                    if hx_vals:
                        params.extend(extract_keys_from_js_object(hx_vals))

                    self.endpoints.append(
                        ExtractedEndpoint(
                            path=hx_url,
                            method=http_method,
                            params=params,
                            context="htmx",
                            source_url=self.source_url,
                            tag=tag,
                        )
                    )

        # 4. Handle data-url / data-endpoint
        for d_attr in ("data-url", "data-endpoint"):
            if d_attr in attr_dict:
                d_url = attr_dict[d_attr].strip()
                if d_url and not is_noise(d_url):
                    self.endpoints.append(
                        ExtractedEndpoint(
                            path=d_url,
                            method="GET",
                            context="data_attr",
                            source_url=self.source_url,
                            tag=tag,
                        )
                    )

        # 5. Handle Script tag
        if tag == "script":
            self._in_script = True
            self._current_script_has_src = "src" in attr_dict
            self._current_script_buffer = []

    def handle_endtag(self, tag: str):
        if tag == "form" and self._in_form:
            if self._current_form_action and not is_noise(self._current_form_action):
                self.endpoints.append(
                    ExtractedEndpoint(
                        path=self._current_form_action,
                        method=self._current_form_method,
                        params=list(self._current_form_params),
                        hidden_params=list(self._current_form_hidden),
                        context="form",
                        source_url=self.source_url,
                        tag="form",
                    )
                )
            self._in_form = False
            self._current_form_action = ""
            self._current_form_params = []
            self._current_form_hidden = []

        if tag == "script" and self._in_script:
            if not self._current_script_has_src:
                inline_content = "".join(self._current_script_buffer).strip()
                if inline_content:
                    self.inline_scripts.append(inline_content)
            self._in_script = False
            self._current_script_has_src = False
            self._current_script_buffer = []

    def handle_data(self, data: str):
        if self._in_script and not self._current_script_has_src:
            self._current_script_buffer.append(data)


class JSEndpointExtractor:
    """Analyzes JavaScript source code (files and inline scripts) for dynamic routes, methods, and parameters."""

    @staticmethod
    def extract(js_code: str, source_url: str = "", context_override: Optional[str] = None) -> List[ExtractedEndpoint]:
        endpoints: List[ExtractedEndpoint] = []
        seen: Set[Tuple[str, str]] = set()

        def add_ep(ep: ExtractedEndpoint):
            key = (ep.method.upper(), ep.path)
            if key not in seen and not is_noise(ep.path):
                seen.add(key)
                endpoints.append(ep)

        # 1. ES6 Template Literals with dynamic variables: `/tickets/${pnr}/notes`
        for match in TEMPLATE_LITERAL_REGEX.finditer(js_code):
            raw_tmpl = match.group(1).strip()
            normalized = normalize_template_literal(raw_tmpl) if "${" in raw_tmpl else raw_tmpl
            add_ep(
                ExtractedEndpoint(
                    path=normalized,
                    method="GET",
                    context=context_override or "template_literal",
                    source_url=source_url,
                )
            )

        # 2. String Concatenation: "/tickets/" + pnr + "/download"
        for match in STRING_CONCAT_REGEX.finditer(js_code):
            part1 = match.group(1).rstrip("/")
            var_name = match.group(2).strip()
            part2 = match.group(3) or ""
            clean_var = f"<{var_name}>"
            combined = f"{part1}/{clean_var}{part2}"
            add_ep(
                ExtractedEndpoint(
                    path=combined,
                    method="GET",
                    context=context_override or "string_concat",
                    source_url=source_url,
                )
            )

        # 3. Call-site: fetch(...)
        for args_str in extract_calls_with_balanced_parens("fetch", js_code):
            # Extract first argument (URL) and options
            m = re.match(r"""^\s*([`"'][^`"']+[`"']|[a-zA-Z0-9_\.]+)(?:\s*,\s*(.*))?$""", args_str, re.DOTALL)
            if not m:
                continue
            url_part = m.group(1).strip("`\"' ")
            opts_part = (m.group(2) or "").strip()

            method = "GET"
            params: List[str] = []

            if opts_part:
                m_match = re.search(r"""(?i)method\s*:\s*["']([A-Z]+)["']""", opts_part)
                if m_match:
                    method = m_match.group(1).upper()
                body_match = re.search(r"""(?is)body\s*:\s*(?:JSON\.stringify\s*\(\s*\{([^}]+)\}\s*\)|\{([^}]+)\})""", opts_part)
                if body_match:
                    body_content = body_match.group(1) or body_match.group(2) or ""
                    params = extract_keys_from_js_object(body_content)

            clean_url = normalize_template_literal(url_part) if "${" in url_part else url_part
            add_ep(
                ExtractedEndpoint(
                    path=clean_url,
                    method=method,
                    params=params,
                    context=context_override or "fetch",
                    source_url=source_url,
                )
            )

        # 4. Call-site: axios.<method>(url, data)
        for axios_m in ("get", "post", "put", "delete", "patch"):
            for args_str in extract_calls_with_balanced_parens(f"axios.{axios_m}", js_code):
                m = re.match(r"""^\s*([`"'][^`"']+[`"']|[a-zA-Z0-9_\.]+)(?:\s*,\s*(.*))?$""", args_str, re.DOTALL)
                if not m:
                    continue
                url_part = m.group(1).strip("`\"' ")
                data_part = (m.group(2) or "").strip()
                params = extract_keys_from_js_object(data_part) if data_part else []
                clean_url = normalize_template_literal(url_part) if "${" in url_part else url_part
                add_ep(
                    ExtractedEndpoint(
                        path=clean_url,
                        method=axios_m.upper(),
                        params=params,
                        context=context_override or "axios",
                        source_url=source_url,
                    )
                )

        # 5. Call-site: xhr.open('METHOD', '/url')
        for match in XHR_REGEX.finditer(js_code):
            method = match.group(1).upper()
            url_part = match.group(2).strip("`\"' ")
            clean_url = normalize_template_literal(url_part) if "${" in url_part else url_part
            add_ep(
                ExtractedEndpoint(
                    path=clean_url,
                    method=method,
                    context=context_override or "xhr",
                    source_url=source_url,
                )
            )

        # 6. Call-site: $.ajax(...)
        for args_str in extract_calls_with_balanced_parens("$.ajax", js_code):
            url_m = re.search(r"""(?i)url\s*:\s*[`"'](/[^`"'\)]+)[`"']""", args_str)
            if url_m:
                url_val = url_m.group(1)
                type_m = re.search(r"""(?i)(?:type|method)\s*:\s*["']([A-Z]+)["']""", args_str)
                method = type_m.group(1).upper() if type_m else "GET"
                data_m = re.search(r"""(?is)data\s*:\s*(?:JSON\.stringify\s*\(\s*\{([^}]+)\}\s*\)|\{([^}]+)\})""", args_str)
                params: List[str] = []
                if data_m:
                    params = extract_keys_from_js_object(data_m.group(1) or data_m.group(2) or "")
                add_ep(
                    ExtractedEndpoint(
                        path=url_val,
                        method=method,
                        params=params,
                        context=context_override or "ajax",
                        source_url=source_url,
                    )
                )

        # 7. General API Route String literals
        for match in ROUTE_STRING_REGEX.finditer(js_code):
            path_val = match.group(1).strip()
            # If path_val was already captured by a call-site (fetch, axios, xhr, etc.), do not duplicate with generic GET
            if any(ep.path == path_val for ep in endpoints):
                continue
            add_ep(
                ExtractedEndpoint(
                    path=path_val,
                    method="GET",
                    context=context_override or "js_string",
                    source_url=source_url,
                )
            )

        return endpoints


def extract_from_html(html_text: str, source_url: str = "") -> Tuple[List[ExtractedEndpoint], List[str]]:
    """Parse HTML text and extract forms, HTMX endpoints, and inline scripts."""
    parser = ClientHTMLParser(source_url=source_url)
    try:
        parser.feed(html_text)
    except Exception:
        pass

    all_endpoints = list(parser.endpoints)

    # Process all collected inline scripts through the JS analyzer
    for script_code in parser.inline_scripts:
        js_eps = JSEndpointExtractor.extract(script_code, source_url=source_url, context_override="inline_js")
        all_endpoints.extend(js_eps)

    return all_endpoints, parser.inline_scripts


def extract_from_js(js_text: str, source_url: str = "") -> List[ExtractedEndpoint]:
    """Parse JavaScript text and extract API calls and endpoints."""
    return JSEndpointExtractor.extract(js_text, source_url=source_url)
