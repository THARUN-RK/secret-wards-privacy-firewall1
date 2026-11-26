"""End-to-end FastAPI tests: health, multipart upload, quarantine, session isolation, and ZIP download."""
from __future__ import annotations

import io
import json
import os
import unittest
import zipfile

from fastapi.testclient import TestClient

from backend.api.app import app


class TestFastApiDeployment(unittest.TestCase):
    def setUp(self):
        self._prev_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "fastapi-test-secret-key-99"
        self.client = TestClient(app)

    def tearDown(self):
        if self._prev_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._prev_secret

    def test_health_endpoints(self):
        for path in ("/health", "/api/health"):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["mode"], "offline-cpu")
            self.assertFalse(data["llm_dependencies"])
            self.assertTrue(data["has_secret"])

    def test_full_upload_to_download_workflow_and_isolation(self):
        fhir_bundle = {
            "resourceType": "Bundle",
            "type": "collection",
            "entry": [
                {
                    "resource": {
                        "resourceType": "Patient",
                        "id": "pt-1",
                        "name": [{"text": "Priya Nair"}],
                        "telecom": [{"system": "phone", "value": "9876543210"}],
                    }
                }
            ],
        }
        files = [
            (
                "files",
                (
                    "opd_note.txt",
                    b"Patient Priya Nair has Parkinson's disease.\nHer father Ramesh Kumar accompanied her.\nDr. Ramesh Rao prescribed Levodopa 100 mg, 1-0-1.\n",
                    "text/plain",
                ),
            ),
            (
                "files",
                (
                    "reg.csv",
                    b"patient_name,phone,diagnosis,medication\nPriya Nair,9876543210,Parkinson's disease,Levodopa 100 mg\n",
                    "text/csv",
                ),
            ),
            (
                "files",
                (
                    "lab.tsv",
                    b"patient_name\tphone\tvital\nPriya Nair\t9876543210\tBP 120/80\n",
                    "text/tab-separated-values",
                ),
            ),
            (
                "files",
                (
                    "fhir_bundle.json",
                    json.dumps(fhir_bundle).encode("utf-8"),
                    "application/json",
                ),
            ),
            (
                "files",
                (
                    "corrupt.json",
                    b"{not valid json",
                    "application/json",
                ),
            ),
        ]

        up = self.client.post("/api/upload", files=files)
        self.assertEqual(up.status_code, 200)
        up_data = up.json()
        sid = up_data["session_id"]
        job_id = up_data["job_id"]
        self.assertEqual(up_data["status"], "completed")
        self.assertEqual(up_data["report"]["counts"]["files_total"], 5)
        self.assertEqual(up_data["report"]["counts"]["files_sanitized"], 4)
        self.assertEqual(up_data["report"]["counts"]["files_quarantined"], 1)

        # Job status
        job_res = self.client.get(f"/api/jobs/{job_id}?session_id={sid}")
        self.assertEqual(job_res.status_code, 200)
        self.assertEqual(job_res.json()["status"], "completed")

        # Metrics & quarantine
        m_res = self.client.get(f"/api/metrics?session_id={sid}")
        self.assertEqual(m_res.status_code, 200)
        self.assertTrue(m_res.json()["has_results"])
        self.assertEqual(m_res.json()["files_quarantined"], 1)

        q_res = self.client.get(f"/api/quarantine?session_id={sid}")
        self.assertEqual(q_res.status_code, 200)
        self.assertEqual(q_res.json()["files_quarantined"], 1)
        self.assertEqual(q_res.json()["reasons"].get("malformed_json"), 1)

        # Preview & download single file
        prev_res = self.client.get(f"/api/file-preview?file=sanitized/opd_note.txt&session_id={sid}")
        self.assertEqual(prev_res.status_code, 200)
        prev_txt = prev_res.json()["sanitized_preview"]
        self.assertNotIn("Priya Nair", prev_txt)
        self.assertNotIn("Ramesh Kumar", prev_txt)
        self.assertIn("Dr. Ramesh Rao", prev_txt)
        self.assertIn("Levodopa 100 mg", prev_txt)

        dl_file = self.client.get(f"/api/download/file?file=sanitized/opd_note.txt&session_id={sid}")
        self.assertEqual(dl_file.status_code, 200)
        self.assertIn("Levodopa 100 mg", dl_file.text)

        # Download ZIP bundle
        zip_res = self.client.get(f"/api/download/bundle?session_id={sid}")
        self.assertEqual(zip_res.status_code, 200)
        self.assertEqual(zip_res.headers["content-type"], "application/zip")
        with zipfile.ZipFile(io.BytesIO(zip_res.content), "r") as zf:
            names = set(zf.namelist())
            self.assertIn("report.json", names)
            self.assertIn("records.jsonl", names)
            self.assertIn("sanitized/opd_note.txt", names)
            self.assertIn("sanitized/reg.csv", names)
            self.assertIn("sanitized/lab.tsv", names)
            self.assertIn("sanitized/fhir_bundle.json", names)
            self.assertNotIn("fastapi-test-secret-key-99", zf.read("report.json").decode("utf-8"))

        # User isolation: another session cannot access User A's outputs
        other_sid = "0" * 32
        other_metrics = self.client.get(f"/api/metrics?session_id={other_sid}")
        self.assertEqual(other_metrics.status_code, 200)
        self.assertFalse(other_metrics.json()["has_results"])
        other_dl = self.client.get(f"/api/download/file?file=sanitized/opd_note.txt&session_id={other_sid}")
        self.assertEqual(other_dl.status_code, 404)

    def test_upload_rejects_disallowed_extension(self):
        bad = [("files", ("malware.exe", b"MZ\x90\x00", "application/octet-stream"))]
        res = self.client.post("/api/upload", files=bad)
        self.assertEqual(res.status_code, 400)

    def test_live_detect_endpoint(self):
        res = self.client.post(
            "/api/detect",
            json={"text": "मरीज राहुल शर्मा को बुखार है। डॉक्टर अमित वर्मा ने Paracetamol 650 mg दिया।"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("[PATIENT_NAME]", data["sanitized"])
        self.assertIn("डॉक्टर अमित वर्मा", data["sanitized"])
        self.assertEqual(data["detections"].get("PATIENT_NAME"), 1)

    def test_jsonl_upload_sanitization_and_malformed_jsonl_quarantine(self):
        good_jsonl = (
            json.dumps({"patient_name": "Priya Nair", "phone": "9876543210", "diagnosis": "Parkinson's disease"}) + "\n"
            + json.dumps({"patient_name": "Rahul Sharma", "phone": "9811223344", "medication": "Paracetamol 650 mg"}) + "\n"
        ).encode("utf-8")
        bad_jsonl = b'{"patient_name": "Test"}\n{broken line\n'
        res = self.client.post(
            "/api/upload",
            files=[
                ("files", ("records.jsonl", good_jsonl, "application/x-ndjson")),
                ("files", ("bad.jsonl", bad_jsonl, "application/x-ndjson")),
            ],
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        sid = data["session_id"]
        self.assertEqual(data["report"]["counts"]["files_sanitized"], 1)
        self.assertEqual(data["report"]["counts"]["files_quarantined"], 1)

        dl = self.client.get(f"/api/download/file?file=sanitized/records.jsonl&session_id={sid}")
        self.assertEqual(dl.status_code, 200)
        self.assertNotIn("Priya Nair", dl.text)
        self.assertNotIn("9876543210", dl.text)
        self.assertIn("Parkinson's disease", dl.text)
        self.assertIn("Paracetamol 650 mg", dl.text)

        q = self.client.get(f"/api/quarantine?session_id={sid}")
        self.assertEqual(q.status_code, 200)
        self.assertEqual(q.json()["reasons"].get("malformed_jsonl"), 1)

    def test_malicious_filename_status_isolation_linkage_audit_and_policy_validation(self):
        # Malicious traversal + PII filename must stay confined and get sanitized
        res = self.client.post(
            "/api/upload",
            files=[
                (
                    "files",
                    (
                        "../../etc/Discharge_Summary_Ananya_Deshmukh_JJH-99881.txt",
                        b"Patient Ananya Deshmukh has fever. Phone: 9876543210.",
                        "text/plain",
                    ),
                ),
            ],
        )
        self.assertEqual(res.status_code, 200)
        sid = res.json()["session_id"]
        files = res.json()["report"]["files"]
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["status"], "sanitized")
        self.assertNotIn("Ananya", files[0]["output"])
        self.assertNotIn("JJH-99881", files[0]["output"])

        # /api/status without session_id must not leak another session's job_id
        st_anon = self.client.get("/api/status")
        self.assertEqual(st_anon.status_code, 200)
        self.assertIsNone(st_anon.json()["current_job"])

        # /api/linkage-graph and /api/audit return real session data
        lg = self.client.get(f"/api/linkage-graph?session_id={sid}")
        self.assertEqual(lg.status_code, 200)
        self.assertGreaterEqual(lg.json()["total_clusters"], 1)

        au = self.client.get(f"/api/audit?session_id={sid}")
        self.assertEqual(au.status_code, 200)
        self.assertEqual(au.json()["secret_protection"]["status"], "SECURE")
        self.assertEqual(au.json()["contract_compliance"]["status"], "CONTRACT OK")

        # Invalid policy input returns 400 cleanly
        bad_pol = self.client.post("/api/policy", json={"age_band_years": "invalid"})
        self.assertEqual(bad_pol.status_code, 400)


if __name__ == "__main__":
    unittest.main()
