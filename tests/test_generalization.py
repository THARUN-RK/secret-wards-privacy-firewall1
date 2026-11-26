"""Automated generalization, multi-encoding, linkage, and security regression tests."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from backend.core.pipeline import RakshaPipeline, sanitize_relative_path
from backend.linkage.resolver import IdentityResolver


class TestGeneralizationAndSecurity(unittest.TestCase):
    def setUp(self):
        self._prev_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "test-generalization-secret-01"

    def tearDown(self):
        if self._prev_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._prev_secret

    def test_lab_panel_name_does_not_overwrite_patient_name_for_linkage(self):
        resolver = IdentityResolver()
        reg_json = {
            "patient": {
                "name": "Meenakshi Sundaram",
                "phone": "9812345670",
                "hospital_uhid": "HOSP-X/26/001",
                "age": 42,
            }
        }
        lab_json = {
            "lab": "Unseen Diagnostics",
            "patient": {
                "name": "Meenakshi Sundaram",
                "phone": "9812345670",
                "age": 42,
            },
            "panels": [
                {"name": "Routine Biochemistry", "code": "LFT-01"},
            ],
        }
        resolver.register_record("reg.json#doc", json.dumps(reg_json), structured_fields=reg_json)
        resolver.register_record("lab.json#doc", json.dumps(lab_json), structured_fields=lab_json)
        resolver.resolve_clusters()

        k_reg = resolver.get_canonical_patient_key("reg.json#doc")
        k_lab = resolver.get_canonical_patient_key("lab.json#doc")
        self.assertIsNotNone(k_reg)
        self.assertEqual(k_reg, k_lab)

    def test_hosp_id_slash_and_dash_normalize_consistently(self):
        resolver = IdentityResolver()
        r1 = {"patient": {"name": "Karthik Hegde", "mrn": "KMC/26/88412", "dob": "1985-06-14"}}
        r2 = {"patient": {"name": "Karthik Hegde", "mrn": "KMC-26-88412", "dob": "14/06/1985"}}
        resolver.register_record("a.json#doc", json.dumps(r1), structured_fields=r1)
        resolver.register_record("b.json#doc", json.dumps(r2), structured_fields=r2)
        resolver.resolve_clusters()
        self.assertEqual(
            resolver.get_canonical_patient_key("a.json#doc"),
            resolver.get_canonical_patient_key("b.json#doc"),
        )

    def test_generalized_filename_sanitization_without_fixed_prefixes(self):
        safe1, ren1 = sanitize_relative_path("misc/lab_report_UHID-99881.json", "abcdef1234567890")
        self.assertTrue(ren1)
        self.assertNotIn("UHID-99881", safe1)

        safe2, ren2 = sanitize_relative_path(
            "notes/karthik_hegde_visit.txt",
            "1234567890abcdef",
            known_names=["Karthik Hegde"],
        )
        self.assertTrue(ren2)
        self.assertNotIn("karthik", safe2.lower())

        safe3, ren3 = sanitize_relative_path("clean/protocol.txt", "1234567890abcdef")
        self.assertFalse(ren3)
        self.assertEqual(safe3, "clean/protocol.txt")

    def test_multi_encoding_unknown_columns_determinism_and_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            inp = tmp_path / "input"
            out1 = tmp_path / "out1"
            out2 = tmp_path / "out2"
            out3 = tmp_path / "out3"
            inp.mkdir()

            # UTF-16 LE TSV with unseen patient names, unknown column names, and clinical values
            tsv_content = (
                "custom_pt_col\tcontact_num\tvisit_dt\tclinical_note\n"
                "Ananya Deshmukh\t9876501234\t2026-03-10\tDiagnosis: Diabetes mellitus; Metformin 500 mg 1-0-1\n"
            )
            (inp / "unseen_export.tsv").write_bytes(b"\xff\xfe" + tsv_content.encode("utf-16-le"))

            # CP1252 CSV with UTF-8/Windows characters & different date format
            csv_content = "patient_name,mobile,dob,notes\nVikramaditya Rao,9822334455,15/08/1980,BP 120/80; Levodopa 100 mg\n"
            (inp / "legacy.csv").write_bytes(csv_content.encode("cp1252"))

            # Malformed JSON & deeply nested JSON (must be quarantined safely)
            (inp / "broken.json").write_text("{bad json", encoding="utf-8")
            deep: dict = {"x": 1}
            for _ in range(55):
                deep = {"nested": deep}
            (inp / "deep.json").write_text(json.dumps(deep), encoding="utf-8")

            # Run twice with same secret -> identical outputs & input untouched
            before_bytes = {p.name: p.read_bytes() for p in inp.iterdir()}
            rep1 = RakshaPipeline(policy={"max_json_depth": 30}).run(inp, out1)
            rep2 = RakshaPipeline(policy={"max_json_depth": 30}).run(inp, out2)
            after_bytes = {p.name: p.read_bytes() for p in inp.iterdir()}
            self.assertEqual(before_bytes, after_bytes)

            self.assertEqual(rep1["counts"]["files_sanitized"], 2)
            self.assertEqual(rep1["counts"]["files_quarantined"], 2)
            self.assertEqual(
                (out1 / "records.jsonl").read_text(encoding="utf-8"),
                (out2 / "records.jsonl").read_text(encoding="utf-8"),
            )
            self.assertNotIn("Ananya Deshmukh", (out1 / "sanitized" / "unseen_export.tsv").read_text(encoding="utf-8"))
            self.assertNotIn("9876501234", (out1 / "sanitized" / "unseen_export.tsv").read_text(encoding="utf-8"))
            self.assertIn("Metformin 500 mg", (out1 / "sanitized" / "unseen_export.tsv").read_text(encoding="utf-8"))
            self.assertIn("Levodopa 100 mg", (out1 / "sanitized" / "legacy.csv").read_text(encoding="utf-8"))

            # Different secret -> different pseudonyms
            os.environ["RAKSHA_SECRET"] = "different-secret-02"
            RakshaPipeline(policy={"max_json_depth": 30}).run(inp, out3)
            self.assertNotEqual(
                (out1 / "records.jsonl").read_text(encoding="utf-8"),
                (out3 / "records.jsonl").read_text(encoding="utf-8"),
            )
            self.assertNotIn("different-secret-02", (out3 / "report.json").read_text(encoding="utf-8"))

    def test_large_file_quarantined_without_raw_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            inp = tmp_path / "input"
            out = tmp_path / "output"
            inp.mkdir()

            # 1.5 MB text file with max_file_size_mb=1 -> quarantined safely
            big_payload = ("Patient Priya Nair has fever.\n" * 60000).encode("utf-8")
            (inp / "oversized_note.txt").write_bytes(big_payload)
            (inp / "normal.txt").write_text("Patient Rahul Sharma has cough.\n", encoding="utf-8")

            rep = RakshaPipeline(policy={"max_file_size_mb": 1}).run(inp, out)
            self.assertEqual(rep["counts"]["files_sanitized"], 1)
            self.assertEqual(rep["counts"]["files_quarantined"], 1)
            reasons = [f.get("reason") for f in rep["files"] if f.get("status") == "quarantined"]
            self.assertIn("file_too_large", reasons)
            self.assertFalse((out / "sanitized" / "oversized_note.txt").exists())

    def test_keyed_hmac_filename_sanitization_secret_sensitivity_and_records_alignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            inp = tmp_path / "input"
            (inp / "lab").mkdir(parents=True)
            (inp / "clean").mkdir(parents=True)

            (inp / "lab" / "7585697553_report_0010.json").write_text(
                json.dumps({"patient": {"name": "Asha Rajput", "phone": "7585697553"}}),
                encoding="utf-8",
            )
            (inp / "clean" / "protocol.txt").write_text("Paracetamol 650 mg.\n", encoding="utf-8")

            os.environ["RAKSHA_SECRET"] = "fname-secret-alpha"
            rep1 = RakshaPipeline().run(inp, tmp_path / "out1")
            rep1_dup = RakshaPipeline().run(inp, tmp_path / "out1_dup")

            os.environ["RAKSHA_SECRET"] = "fname-secret-beta"
            rep2 = RakshaPipeline().run(inp, tmp_path / "out2")

            out1_files = {f["output"] for f in rep1["files"]}
            out1_dup_files = {f["output"] for f in rep1_dup["files"]}
            out2_files = {f["output"] for f in rep2["files"]}

            # Deterministic under same secret, different under different secret
            self.assertEqual(out1_files, out1_dup_files)
            self.assertNotEqual(out1_files, out2_files)
            # Safe filename preserved unchanged
            self.assertIn("sanitized/clean/protocol.txt", out1_files)
            # Sensitive phone/MRN filenames never appear in report.json or records.jsonl
            rep1_str = (tmp_path / "out1" / "report.json").read_text(encoding="utf-8")
            rec1_str = (tmp_path / "out1" / "records.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("7585697553", rep1_str)
            self.assertNotIn("7585697553", rec1_str)
            # records.jsonl file paths match existing sanitized/ files on disk
            for line in rec1_str.splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self.assertTrue((tmp_path / "out1" / rec["file"]).is_file())


if __name__ == "__main__":
    unittest.main()
