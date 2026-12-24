"""Unit tests for public_response.py redaction, validation, and output shaping."""
import hashlib
import json
import socket
import unittest
from unittest import mock

from open_security_agent import public_response


class PublicResponseReviewTest(unittest.TestCase):
    def test_cookie_values_and_headers_are_redacted_and_shaped(self):
        secret_cookie = "session_id=SUPER_SECRET_TOKEN_987654321"
        report = public_response.review(
            200,
            [
                ["Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"],
                ["Strict-Transport-Security", "max-age=63072000; includeSubDomains"],
                ["Access-Control-Allow-Origin", "https://app.example.invalid"],
                ["Set-Cookie", f"{secret_cookie}; Secure; HttpOnly; SameSite=Lax"],
                ["Set-Cookie", "prefs=dark; Path=/"],
            ],
        )
        self.assertEqual(report["schema"], "open-security-agent/public-response@1")
        self.assertEqual(report["phase"], "black-box")
        self.assertEqual(report["status"], 200)
        self.assertEqual(report["framing"], "restricted")
        self.assertTrue(report["hsts_header_observed"])
        self.assertTrue(report["cors_header_observed"])
        self.assertEqual(
            report["cookie_attributes"],
            [
                {"secure": True, "http_only": True, "same_site_declared": True},
                {"secure": False, "http_only": False, "same_site_declared": False},
            ],
        )
        serialized = json.dumps(report)
        self.assertNotIn("SUPER_SECRET_TOKEN_987654321", serialized)
        self.assertNotIn("session_id", serialized)
        self.assertNotIn("app.example.invalid", serialized)

    def test_framing_classification_branches(self):
        cases = [
            ([["Content-Security-Policy", "frame-ancestors 'self'"]], "restricted"),
            ([["Content-Security-Policy", "frame-ancestors https://partner.invalid"]], "review-policy"),
            (
                [
                    ["Content-Security-Policy", "frame-ancestors 'none'"],
                    ["Content-Security-Policy", "default-src 'self'"],
                ],
                "review-policy",
            ),
            ([["X-Frame-Options", "deny"]], "restricted"),
            ([["X-Frame-Options", "SAMEORIGIN"]], "restricted"),
            ([["X-Frame-Options", "ALLOW-FROM https://partner.invalid"]], "review-policy"),
            ([], "not-observed"),
        ]
        for headers, expected in cases:
            with self.subTest(headers=headers):
                self.assertEqual(public_response.review(200, headers)["framing"], expected)

    def test_invalid_status_or_headers_rejected(self):
        for bad_status in (True, 99, 600, "200"):
            with self.subTest(bad_status=bad_status):
                with self.assertRaises(ValueError):
                    public_response.review(bad_status, [])
        with self.assertRaises(ValueError):
            public_response.review(200, [["X-A", "1"]] * 101)
        for bad_headers in ("not-a-list", [["only-one"]], [["X-Num", 123]]):
            with self.subTest(bad_headers=bad_headers):
                with self.assertRaises(ValueError):
                    public_response.review(200, bad_headers)


class PublicResponseOfflineTest(unittest.TestCase):
    def test_offline_shapes_output_and_records_sha256(self):
        raw = json.dumps({"status": 204, "headers": [["X-Frame-Options", "DENY"]]}).encode()
        report = public_response.offline(raw)
        self.assertEqual(report["status"], 204)
        self.assertEqual(report["framing"], "restricted")
        self.assertEqual(report["requests"], 0)
        self.assertEqual(report["artifact_sha256"], hashlib.sha256(raw).hexdigest())

    def test_offline_rejects_extra_or_missing_keys(self):
        for payload in ({"status": 200}, {"status": 200, "headers": [], "extra": 1}):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    public_response.offline(json.dumps(payload).encode())


class PublicResponseObserveValidationTest(unittest.TestCase):
    def test_observe_rejects_invalid_hostnames(self):
        for host in ("https://example.com", "EXAMPLE.COM", "localhost", "127.0.0.1", "bad host"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    public_response.observe(host)

    def test_observe_blocks_private_or_loopback_dns_resolution(self):
        fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch("open_security_agent.public_response.socket.getaddrinfo", return_value=fake_addr):
            with mock.patch("open_security_agent.public_response.socket.socket") as sock_cls:
                with self.assertRaises(ValueError):
                    public_response.observe("internal.example.invalid")
                sock_cls.assert_not_called()


if __name__ == "__main__":
    unittest.main()
