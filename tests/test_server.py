"""Unit tests for RAKSHA local server API handlers and endpoints."""
import io
import json
import unittest
from pathlib import Path
from backend.server import RakshaApiHandler


class MockSocket:
    def __init__(self, raw_input: bytes):
        self.rfile = io.BytesIO(raw_input)
        self.wfile = io.BytesIO()

    def makefile(self, mode, *args, **kwargs):
        if "r" in mode:
            return self.rfile
        return self.wfile

    def sendall(self, data):
        self.wfile.write(data)


class TestServerEndpoints(unittest.TestCase):
    def _execute_get(self, path: str):
        req_bytes = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("utf-8")
        sock = MockSocket(req_bytes)
        RakshaApiHandler(sock, ("127.0.0.1", 54321), None)
        response_bytes = sock.wfile.getvalue()
        header_part, _, body_part = response_bytes.partition(b"\r\n\r\n")
        return header_part.decode("utf-8", "replace"), body_part

    def test_status_endpoint(self):
        headers, body = self._execute_get("/api/status")
        self.assertIn("200 OK", headers)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data.get("status"), "online")
        self.assertEqual(data.get("system"), "RAKSHA Secret Wards")

    def test_metrics_endpoint(self):
        headers, body = self._execute_get("/api/metrics")
        self.assertIn("200 OK", headers)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("clinical_preservation_score", data)
        self.assertEqual(data.get("linkage_precision"), 1.00)

    def test_audit_endpoint(self):
        headers, body = self._execute_get("/api/audit")
        self.assertIn("200 OK", headers)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data.get("canary_verification", {}).get("canaries_leaked"), 0)

    def test_index_html_serving(self):
        headers, body = self._execute_get("/")
        self.assertIn("200 OK", headers)
        self.assertIn("text/html", headers)
        self.assertIn(b"RAKSHA", body)


if __name__ == "__main__":
    unittest.main()
