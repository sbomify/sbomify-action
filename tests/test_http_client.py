"""Tests for http_client module."""

import os
import re
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from sbomify_action.http_client import KEPT_CONNECTIONS, USER_AGENT, get_default_headers
from sbomify_action.sbomify_api import SbomifyApiClient


class TestUserAgent(unittest.TestCase):
    """Tests for USER_AGENT constant."""

    def test_user_agent_format(self):
        """Test USER_AGENT has expected format."""
        self.assertIn("sbomify-action/", USER_AGENT)
        self.assertIn("(hello@sbomify.com)", USER_AGENT)

    def test_user_agent_has_version(self):
        """Test USER_AGENT includes a version."""
        # Format: sbomify-action/X.Y (hello@sbomify.com)
        parts = USER_AGENT.split("/")
        self.assertEqual(len(parts), 2)
        self.assertEqual(parts[0], "sbomify-action")
        # Version part should exist and be a valid version string
        version_part = parts[1].split(" ")[0]
        self.assertTrue(len(version_part) > 0)
        # Verify it's either a valid semver-like version or "unknown"
        # Valid versions match patterns like "1.0", "1.0.0", "1.0.0-beta", etc.
        version_pattern = r"^\d+\.\d+(\.\d+)?(-[\w.]+)?$"
        is_valid_version = re.match(version_pattern, version_part) is not None
        is_unknown = version_part == "unknown"
        self.assertTrue(
            is_valid_version or is_unknown,
            f"Version '{version_part}' is neither a valid version pattern nor 'unknown'",
        )


class TestGetDefaultHeaders(unittest.TestCase):
    """Tests for get_default_headers function."""

    def test_default_headers_minimal(self):
        """Test get_default_headers with no arguments."""
        headers = get_default_headers()
        self.assertIn("User-Agent", headers)
        self.assertEqual(headers["User-Agent"], USER_AGENT)
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Content-Type", headers)

    def test_default_headers_with_token(self):
        """Test get_default_headers with token."""
        headers = get_default_headers(token="test-token-123")
        self.assertIn("User-Agent", headers)
        self.assertIn("Authorization", headers)
        self.assertEqual(headers["Authorization"], "Bearer test-token-123")

    def test_default_headers_with_content_type(self):
        """Test get_default_headers with content_type."""
        headers = get_default_headers(content_type="application/json")
        self.assertIn("User-Agent", headers)
        self.assertIn("Content-Type", headers)
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_default_headers_with_all_options(self):
        """Test get_default_headers with all options."""
        headers = get_default_headers(token="my-secret-token", content_type="application/xml")
        self.assertEqual(headers["User-Agent"], USER_AGENT)
        self.assertEqual(headers["Authorization"], "Bearer my-secret-token")
        self.assertEqual(headers["Content-Type"], "application/xml")

    def test_default_headers_empty_token_not_included(self):
        """Test get_default_headers with empty string token."""
        headers = get_default_headers(token="")
        self.assertNotIn("Authorization", headers)

    def test_default_headers_none_values_not_included(self):
        """Test get_default_headers with explicit None values."""
        headers = get_default_headers(token=None, content_type=None)
        self.assertIn("User-Agent", headers)
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Content-Type", headers)


class _Handler(BaseHTTPRequestHandler):
    """Sets a cookie, and counts the connections and the cookies that come back."""

    protocol_version = "HTTP/1.1"
    connections = 0
    cookies: list[str] = []

    def setup(self):
        type(self).connections += 1
        super().setup()

    def do_GET(self):
        if cookie := self.headers.get("Cookie"):
            self.cookies.append(cookie)
        self.send_response(200)
        self.send_header("Set-Cookie", "sessionid=1")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


class TestKeptConnections(unittest.TestCase):
    """The Yocto pipeline builds a client for each of its thousands of calls."""

    def setUp(self):
        self.handler = type("Handler", (_Handler,), {"cookies": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        server.daemon_threads = True
        self.url = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(KEPT_CONNECTIONS.close)
        no_proxy = patch.dict(os.environ, {"NO_PROXY": "127.0.0.1"})
        no_proxy.start()
        self.addCleanup(no_proxy.stop)

    def test_clients_share_a_connection_and_nothing_else(self):
        for number in range(20):
            SbomifyApiClient(self.url, f"token-{number}")._request("GET", "/")
        self.assertEqual(self.handler.connections, 1)
        self.assertEqual(self.handler.cookies, [])

    def test_a_connection_that_was_idle_is_not_used_again(self):
        SbomifyApiClient(self.url, "token")._request("GET", "/")
        with patch.object(KEPT_CONNECTIONS, "_last_used", time.monotonic() - KEPT_CONNECTIONS.MAX_IDLE - 1):
            SbomifyApiClient(self.url, "token")._request("GET", "/")
        self.assertEqual(self.handler.connections, 2)


if __name__ == "__main__":
    unittest.main()
