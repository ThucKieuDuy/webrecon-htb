"""Unit tests for Phase 10: Deep HTML and JS Endpoint Extraction engine."""

import json
import tempfile
import unittest
from pathlib import Path

from recon.core.extractor import (
    ClientHTMLParser,
    JSEndpointExtractor,
    extract_from_html,
    extract_from_js,
    is_noise,
    normalize_template_literal,
)
from recon.parsers.crawl import parse_crawl_output


class TestHTMLExtractor(unittest.TestCase):
    """Test HTML parsing for forms, hidden inputs, HTMX, and inline scripts."""

    def test_html_form_extraction(self):
        html = """
        <!DOCTYPE html>
        <html>
        <body>
            <form action="/login/submit" method="post">
                <input type="text" name="username">
                <input type="password" name="password">
                <input type="hidden" name="csrf_token" value="secret123">
                <select name="role">
                    <option value="user">User</option>
                </select>
                <textarea name="comment"></textarea>
                <button type="submit">Submit</button>
            </form>
        </body>
        </html>
        """
        endpoints, inline_scripts = extract_from_html(html, source_url="http://target.htb/login")
        self.assertEqual(len(endpoints), 1)
        form_ep = endpoints[0]
        self.assertEqual(form_ep.path, "/login/submit")
        self.assertEqual(form_ep.method, "POST")
        self.assertEqual(form_ep.context, "form")
        self.assertIn("username", form_ep.params)
        self.assertIn("password", form_ep.params)
        self.assertIn("role", form_ep.params)
        self.assertIn("comment", form_ep.params)
        self.assertIn("csrf_token=secret123", form_ep.hidden_params)

    def test_htmx_attributes_extraction(self):
        html = """
        <div class="card">
            <button hx-post="/api/check-in" hx-vals='{"gate": "A1", "seat": 14}'>Check In</button>
            <a href="#" hx-get="/partials/profile" data-url="/data/backup">Profile</a>
            <div hx-delete="/tickets/cancel">Cancel</div>
        </div>
        """
        endpoints, _ = extract_from_html(html, source_url="http://target.htb/dashboard")
        paths = {e.path: e for e in endpoints}

        self.assertIn("/api/check-in", paths)
        checkin_ep = paths["api/check-in" if "api/check-in" in paths else "/api/check-in"]
        self.assertEqual(checkin_ep.method, "POST")
        self.assertEqual(checkin_ep.context, "htmx")
        self.assertIn("gate", checkin_ep.params)
        self.assertIn("seat", checkin_ep.params)

        self.assertIn("/partials/profile", paths)
        profile_ep = paths["/partials/profile"]
        self.assertEqual(profile_ep.method, "GET")
        self.assertEqual(profile_ep.context, "htmx")

        self.assertIn("/tickets/cancel", paths)
        cancel_ep = paths["/tickets/cancel"]
        self.assertEqual(cancel_ep.method, "DELETE")

        self.assertIn("/data/backup", paths)
        backup_ep = paths["/data/backup"]
        self.assertEqual(backup_ep.context, "data_attr")

    def test_inline_script_extraction(self):
        html = """
        <html>
        <head>
            <script src="/static/vendor.js"></script>
        </head>
        <body>
            <script>
                const apiBase = "/api/v2/config";
                fetch("/api/notifications/mark-read", { method: "POST" });
            </script>
        </body>
        </html>
        """
        endpoints, inline_scripts = extract_from_html(html, source_url="http://target.htb/")
        self.assertEqual(len(inline_scripts), 1)
        paths = [e.path for e in endpoints]
        self.assertIn("/api/v2/config", paths)
        self.assertIn("/api/notifications/mark-read", paths)


class TestJSExtractor(unittest.TestCase):
    """Test JavaScript static parsing for dynamic routes, callsites, and parameters."""

    def test_template_literal_and_concat(self):
        js = """
        const notesUrl = `/tickets/${pnr}/notes`;
        const downloadUrl = "/tickets/" + pnr + "/download";
        const simpleRoute = "/api/v1/users";
        """
        endpoints = extract_from_js(js, source_url="http://target.htb/app.js")
        paths = [e.path for e in endpoints]
        self.assertIn("/tickets/<pnr>/notes", paths)
        self.assertIn("/tickets/<pnr>/download", paths)
        self.assertIn("/api/v1/users", paths)

    def test_callsite_parsing_fetch_and_axios(self):
        js = """
        fetch(`/tickets/${ticketId}/update`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ notes: userNotes, priority: 2 })
        });

        axios.put("/api/v1/profile", {
            email: newEmail,
            bio: userBio
        });

        xhr.open("DELETE", "/api/v1/session");
        """
        endpoints = extract_from_js(js, source_url="http://target.htb/main.js")
        paths = {e.path: e for e in endpoints}

        self.assertIn("/tickets/<ticketId>/update", paths)
        fetch_ep = paths["/tickets/<ticketId>/update"]
        self.assertEqual(fetch_ep.method, "POST")
        self.assertEqual(fetch_ep.context, "fetch")
        self.assertIn("notes", fetch_ep.params)
        self.assertIn("priority", fetch_ep.params)

        self.assertIn("/api/v1/profile", paths)
        axios_ep = paths["/api/v1/profile"]
        self.assertEqual(axios_ep.method, "PUT")
        self.assertEqual(axios_ep.context, "axios")
        self.assertIn("email", axios_ep.params)
        self.assertIn("bio", axios_ep.params)

        self.assertIn("/api/v1/session", paths)
        xhr_ep = paths["/api/v1/session"]
        self.assertEqual(xhr_ep.method, "DELETE")
        self.assertEqual(xhr_ep.context, "xhr")

    def test_noise_filtering(self):
        # Should be filtered out
        self.assertTrue(is_noise("application/json"))
        self.assertTrue(is_noise("text/html"))
        self.assertTrue(is_noise("/2026/11/21"))
        self.assertTrue(is_noise("2026-11-21"))
        self.assertTrue(is_noise("/images/banner.png"))
        self.assertTrue(is_noise("/styles/app.css"))
        self.assertTrue(is_noise("//"))
        self.assertTrue(is_noise("/"))

        # Legitimate routes should NOT be noise
        self.assertFalse(is_noise("/api/v1/checkout"))
        self.assertFalse(is_noise("/tickets/<id>/notes"))
        self.assertFalse(is_noise("/partials/check-in"))


class TestCrawlParserDeepIntegration(unittest.TestCase):
    """Test katana JSONL parser deep response body extraction."""

    def test_parse_crawl_output_extracts_html_and_js_bodies(self):
        html_body = """
        <!DOCTYPE html>
        <html>
        <body>
            <form action="/auth/verify" method="post">
                <input type="text" name="code">
                <input type="hidden" name="session_id" value="xyz987">
            </form>
            <div hx-post="/newsletter/subscribe" hx-vals='{"source": "footer"}'>Subscribe</div>
            <script>
                fetch(`/trips/${tripId}/details`);
            </script>
        </body>
        </html>
        """

        entries = [
            {
                "request": {
                    "method": "GET",
                    "endpoint": "http://target.htb/dashboard",
                    "source": "http://target.htb/",
                },
                "response": {
                    "status_code": 200,
                    "headers": {"content-type": "text/html; charset=utf-8"},
                    "body": html_body,
                },
            }
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            for e in entries:
                tmp.write(json.dumps(e) + "\n")
            tmp_path = Path(tmp.name)

        try:
            report = parse_crawl_output(tmp_path, target="http://target.htb")
            api_paths = {ep.path: ep for ep in report.api_endpoints}

            # 1. /dashboard from request
            self.assertIn("/dashboard", api_paths)

            # 2. Form endpoint /auth/verify with hidden input session_id
            self.assertIn("/auth/verify", api_paths)
            form_ep = api_paths["/auth/verify"]
            self.assertEqual(form_ep.method, "POST")
            self.assertEqual(form_ep.context, "form")
            self.assertIn("code", form_ep.params)
            self.assertIn("session_id=xyz987", form_ep.hidden_params)

            # 3. HTMX endpoint /newsletter/subscribe with params
            self.assertIn("/newsletter/subscribe", api_paths)
            htmx_ep = api_paths["/newsletter/subscribe"]
            self.assertEqual(htmx_ep.method, "POST")
            self.assertEqual(htmx_ep.context, "htmx")
            self.assertIn("source", htmx_ep.params)

            # 4. Inline script endpoint /trips/<tripId>/details
            self.assertIn("/trips/<tripId>/details", api_paths)
            inline_ep = api_paths["/trips/<tripId>/details"]
            self.assertEqual(inline_ep.method, "GET")
            self.assertIn(inline_ep.context, ("fetch", "inline_js"))
        finally:
            if tmp_path.is_file():
                tmp_path.unlink()


class TestBasepathDeduplicationAndTechDetection(unittest.TestCase):
    """Test base_path deduplication, query param aggregation, and tech detection in parse_crawl_output."""

    def test_query_string_variants_collapsed_to_base_path(self):
        """Multiple URLs with same base path and different query strings should collapse to one entry."""
        entries = [
            {"request": {"method": "GET", "endpoint": "http://t.htb/search/results?origin=ATR&destination=GLW&date=2026-12-01"},
             "response": {"status_code": 200, "headers": {"content-type": "text/html"}, "body": ""}},
            {"request": {"method": "GET", "endpoint": "http://t.htb/search/results?origin=PCH&destination=NHV&date=2027-01-15"},
             "response": {"status_code": 200, "headers": {"content-type": "text/html"}, "body": ""}},
            {"request": {"method": "GET", "endpoint": "http://t.htb/search/results?origin=MRS&class=first"},
             "response": {"status_code": 200, "headers": {"content-type": "text/html"}, "body": ""}},
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            for e in entries:
                tmp.write(json.dumps(e) + "\n")
            tmp_path = Path(tmp.name)

        try:
            report = parse_crawl_output(tmp_path, target="http://t.htb")
            # All three should collapse to one /search/results entry
            search_items = [i for i in report.api_endpoints if i.path == "/search/results"]
            self.assertEqual(len(search_items), 1, "Should collapse to 1 deduplicated entry")
            ep = search_items[0]
            # All unique params must be merged
            for param in ("origin", "destination", "date", "class"):
                self.assertIn(param, ep.params, f"Param '{param}' should be aggregated")
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_tech_detection_from_response_headers(self):
        """Technologies found in response headers should appear in CrawlReport.technologies."""
        entries = [
            {"request": {"method": "GET", "endpoint": "http://t.htb/dashboard"},
             "response": {
                 "status_code": 200,
                 "headers": {"x-powered-by": "Echo", "server": "nginx"},
                 "body": '<html><script src="/static/js/htmx.min.js"></script></html>'
             }},
        ]

        with tempfile.NamedTemporaryFile("w+", suffix=".jsonl", delete=False) as tmp:
            for e in entries:
                tmp.write(json.dumps(e) + "\n")
            tmp_path = Path(tmp.name)

        try:
            report = parse_crawl_output(tmp_path, target="http://t.htb")
            self.assertIn("Echo (Go)", report.technologies)
            self.assertIn("HTMX", report.technologies)
            self.assertIn("Nginx", report.technologies)
        finally:
            tmp_path.unlink(missing_ok=True)


class TestDirectoryMediaFiltering(unittest.TestCase):
    """Test is_static_media, logic_items, and media_items on DirectoryReport."""

    def _make_report(self, paths):
        from recon.parsers.directory import DirectoryItem, DirectoryReport
        items = [
            DirectoryItem(url=f"http://t.htb{p}", path=p, status_code=200, content_length=100)
            for p in paths
        ]
        return DirectoryReport(target="http://t.htb", tool_used="feroxbuster", items=items, total_found=len(items))

    def test_is_static_media_function(self):
        from recon.parsers.directory import is_static_media
        # Static media - should be True
        self.assertTrue(is_static_media("/static/images/logo.png"))
        self.assertTrue(is_static_media("/assets/hero.jpg"))
        self.assertTrue(is_static_media("/css/main.css"))
        self.assertTrue(is_static_media("/fonts/inter.woff2"))
        self.assertTrue(is_static_media("/img/icon.svg"))
        # Logic endpoints - should be False
        self.assertFalse(is_static_media("/dashboard"))
        self.assertFalse(is_static_media("/api/v1/users"))
        self.assertFalse(is_static_media("/static/js/app.js"))
        self.assertFalse(is_static_media("/partials/trips"))

    def test_logic_items_excludes_media(self):
        paths = ["/dashboard", "/static/img/logo.png", "/api/v1/auth", "/static/css/main.css", "/trips"]
        report = self._make_report(paths)
        logic_paths = [i.path for i in report.logic_items]
        self.assertIn("/dashboard", logic_paths)
        self.assertIn("/api/v1/auth", logic_paths)
        self.assertIn("/trips", logic_paths)
        self.assertNotIn("/static/img/logo.png", logic_paths)
        self.assertNotIn("/static/css/main.css", logic_paths)

    def test_media_items_contains_only_media(self):
        paths = ["/dashboard", "/static/img/logo.png", "/api/v1/auth", "/static/css/main.css"]
        report = self._make_report(paths)
        media_paths = [i.path for i in report.media_items]
        self.assertIn("/static/img/logo.png", media_paths)
        self.assertIn("/static/css/main.css", media_paths)
        self.assertNotIn("/dashboard", media_paths)
        self.assertNotIn("/api/v1/auth", media_paths)


if __name__ == "__main__":
    unittest.main()
