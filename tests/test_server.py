"""Unit tests for RAKSHA local server API handlers and security controls."""
import io
import json
import unittest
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

    def _execute_post(self, path: str, payload: dict):
        body_bytes = json.dumps(payload).encode("utf-8")
        req_bytes = (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body_bytes)}\r\n\r\n"
        ).encode("utf-8") + body_bytes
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

    def test_metrics_endpoint_returns_truthful_fields(self):
        headers, body = self._execute_get("/api/metrics")
        self.assertIn("200 OK", headers)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("files_total", data)
        self.assertIn("entities", data)
        self.assertIn("has_results", data)

    def test_audit_endpoint(self):
        headers, body = self._execute_get("/api/audit")
        self.assertIn("200 OK", headers)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data.get("secret_protection", {}).get("secret_leaked_in_report"), False)

    def test_live_detect_endpoint(self):
        headers, body = self._execute_post(
            "/api/detect",
            {"text": "Patient: Ramesh Sharma, Mob: 9876543210, Dr. Anil Verma, Dolo 650 BD"},
        )
        self.assertIn("200 OK", headers)
        data = json.loads(body.decode("utf-8"))
        self.assertNotIn("Ramesh Sharma", data["sanitized"])
        self.assertNotIn("9876543210", data["sanitized"])
        self.assertIn("Dr. Anil Verma", data["sanitized"])
        self.assertIn("Dolo 650 BD", data["sanitized"])

    def test_file_preview_blocks_path_traversal(self):
        headers, _ = self._execute_get("/api/file-preview?file=../../main.py")
        self.assertIn("404", headers)

    def test_export_endpoints(self):
        headers_rep, body_rep = self._execute_get("/api/export/report.json")
        self.assertIn("200 OK", headers_rep)
        self.assertIn("application/json", headers_rep)
        rep = json.loads(body_rep.decode("utf-8"))
        self.assertEqual(rep.get("schema"), "raksha-report/1")

        headers_rec, body_rec = self._execute_get("/api/export/records.jsonl")
        self.assertIn("200 OK", headers_rec)
        self.assertIn("application/x-ndjson", headers_rec)
        first_line = json.loads(body_rec.decode("utf-8").splitlines()[0])
        self.assertIn("file", first_line)
        self.assertIn("loc", first_line)

    def test_index_html_serving(self):
        headers, body = self._execute_get("/")
        self.assertIn("200 OK", headers)
        self.assertIn("text/html", headers)
        self.assertIn(b"RAKSHA", body)


if __name__ == "__main__":
    unittest.main()
