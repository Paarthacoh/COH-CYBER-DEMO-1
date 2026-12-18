import unittest
from unittest.mock import patch

from server import inspect_url_surface, normalize_indicator


class PassiveToolTests(unittest.TestCase):
    def test_inspector_requires_explicit_authorization_without_dns(self):
        with patch("server.socket.getaddrinfo") as resolve:
            result = inspect_url_surface.fn("https://example.com")
        self.assertEqual(result["status"], "authorization_required")
        resolve.assert_not_called()

    def test_inspector_blocks_private_dns_results(self):
        private_result = [(2, 1, 6, "", ("192.168.1.10", 443))]
        with patch("server.socket.getaddrinfo", return_value=private_result):
            result = inspect_url_surface.fn("https://example.test", authorized=True)
        self.assertEqual(result["status"], "blocked")

    def test_inspector_blocks_nonstandard_ports_before_dns(self):
        with patch("server.socket.getaddrinfo") as resolve:
            result = inspect_url_surface.fn("https://example.com:8443", authorized=True)
        self.assertEqual(result["status"], "blocked")
        resolve.assert_not_called()

    def test_normalizer_accepts_domain_and_rejects_url(self):
        self.assertEqual(normalize_indicator.fn("Example.COM.")["value"], "example.com")
        self.assertEqual(normalize_indicator.fn("https://example.com")["status"], "unsupported")


if __name__ == "__main__":
    unittest.main()
