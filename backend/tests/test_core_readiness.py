import unittest
import json
from uuid import uuid4
from urllib.request import Request as UrlRequest
from unittest.mock import patch

from fastapi.testclient import TestClient
from fastapi import HTTPException
from pydantic import ValidationError

from app.main import AuthContext, Settings, app, fetch_cisa_kev_records, hash_password, hostname_relation, normalized_hostname, require_analyst, verify_password


class CoreReadinessTests(unittest.TestCase):
    def test_health_is_public_and_data_routes_require_a_session(self):
        with TestClient(app) as client:
            self.assertEqual(client.get("/api/v1/health").status_code, 200)
            self.assertEqual(client.get("/api/v1/indicators").status_code, 401)
            self.assertEqual(client.post("/api/v1/indicators", json={}).status_code, 401)

    def test_viewer_role_is_read_only(self):
        viewer = AuthContext(
            user_id=uuid4(), email="viewer@example.test", workspace_id=uuid4(),
            workspace_name="Test", role="viewer",
        )
        with self.assertRaises(HTTPException) as raised:
            require_analyst(viewer)
        self.assertEqual(getattr(raised.exception, "status_code", None), 403)

    def test_password_hashing_uses_unique_salts_and_verifies(self):
        first = hash_password("a-long-test-password")
        second = hash_password("a-long-test-password")
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password("a-long-test-password", first))
        self.assertFalse(verify_password("incorrect-password", first))

    def test_production_requires_secure_session_cookies(self):
        with self.assertRaises(ValidationError):
            Settings(app_env="production", session_cookie_secure=False)
        self.assertEqual(Settings(app_env="production", session_cookie_secure=True).app_env, "production")

    def test_hostname_relationships_are_boundary_aware(self):
        self.assertEqual(normalized_hostname("HTTPS://Sub.Example.com/path"), "sub.example.com")
        self.assertEqual(hostname_relation("example.com", "example.com"), "exact")
        self.assertEqual(hostname_relation("example.com", "login.example.com"), "indicator_subdomain")
        self.assertEqual(hostname_relation("login.example.com", "example.com"), "indicator_parent_domain")
        self.assertIsNone(hostname_relation("notexample.com", "example.com"))

    @patch("app.main.urlopen")
    def test_cisa_sync_builds_a_urllib_request_and_validates_records(self, mock_urlopen):
        payload = {
            "catalogVersion": "2026.12",
            "dateReleased": "2026-12-10T00:00:00.000Z",
            "count": 1,
            "vulnerabilities": [{"cveID": "CVE-2026-1234", "vendorProject": "Example", "product": "Server", "cwes": ["CWE-79"]}],
        }
        mock_urlopen.return_value.__enter__.return_value.read.return_value = json.dumps(payload).encode()
        version, released, records = fetch_cisa_kev_records()
        self.assertEqual(version, "2026.12")
        self.assertEqual(released, "2026-12-10T00:00:00.000Z")
        self.assertEqual(records[0]["cve_id"], "CVE-2026-1234")
        self.assertIsInstance(mock_urlopen.call_args.args[0], UrlRequest)


if __name__ == "__main__":
    unittest.main()
