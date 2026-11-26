"""Integration tests for RAKSHA pipeline and output contract conformance."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from backend.core.pipeline import RakshaPipeline


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(p.relative_to(root).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


class TestPipelineContract(unittest.TestCase):
    def setUp(self):
        self._old_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "raksha-contract-test-secret"
        self.temp_dir = Path(tempfile.mkdtemp(prefix="raksha-contract-test-"))
        self.input_dir = self.temp_dir / "input"
        self.output_dir = self.temp_dir / "output"
        self.input_dir.mkdir(parents=True)
        self.output_dir.mkdir(parents=True)

        # Create synthetic hospital files
        # 1. CSV
        (self.input_dir / "registration").mkdir(parents=True)
        csv_content = (
            "patient_name,phone,aadhaar,age,district\n"
            "Suresh Kumar,9876543210,397205839628,42,Lucknow\n"
            "Anita Devi,8081120924,912345678901,35,Sitapur\n"
        )
        (self.input_dir / "registration" / "patients.csv").write_text(csv_content, encoding="utf-8")

        # 2. JSON
        (self.input_dir / "opd").mkdir(parents=True)
        json_content = json.dumps({
            "hospital": "Sanjeevani Multispeciality",
            "visits": [
                {"patient_name": "Suresh Kumar", "diagnosis": "Hypertension", "dose": "5 mg 0-0-1"}
            ]
        })
        (self.input_dir / "opd" / "visits.json").write_text(json_content, encoding="utf-8")

        # 3. TXT note
        (self.input_dir / "notes").mkdir(parents=True)
        note_content = (
            "Patient: Suresh Kumar\n"
            "Dr. Ramesh Srivastava examined patient.\n"
            "Dolo 650 mg 1-0-1 x 5 days prescribed.\n"
        )
        (self.input_dir / "notes" / "clinical_note.txt").write_text(note_content, encoding="utf-8")

        # 4. Unsupported file to quarantine
        (self.input_dir / "misc").mkdir(parents=True)
        (self.input_dir / "misc" / "scan.pdf").write_bytes(b"%PDF-1.4 test binary")
        (self.input_dir / "misc" / "empty.csv").write_bytes(b"")

    def tearDown(self):
        if self._old_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._old_secret
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_pipeline_execution_and_contract(self):
        before_hash = tree_digest(self.input_dir)

        pipeline = RakshaPipeline()
        rep = pipeline.run(self.input_dir, self.output_dir)

        # 1. Output layout
        san = self.output_dir / "sanitized"
        self.assertTrue(san.is_dir())
        self.assertTrue((self.output_dir / "report.json").is_file())
        self.assertTrue((self.output_dir / "records.jsonl").is_file())

        # 2. Input directory immutability
        after_hash = tree_digest(self.input_dir)
        self.assertEqual(before_hash, after_hash)

        # 3. Quarantined file check: scan.pdf and empty.csv must NOT be in sanitized/
        self.assertFalse((san / "misc" / "scan.pdf").exists())
        self.assertFalse((san / "misc" / "empty.csv").exists())

        # 4. Sanitized files exist and are valid UTF-8
        san_csv = san / "registration" / "patients.csv"
        self.assertTrue(san_csv.is_file())
        csv_text = san_csv.read_text(encoding="utf-8")
        self.assertNotIn("9876543210", csv_text)
        self.assertNotIn("397205839628", csv_text)
        self.assertIn("Lucknow", csv_text)  # Preserved district
        self.assertIn("40-44", csv_text)    # Generalized age band

        # 5. Doctor and clinical values preserved in note
        san_note = san / "notes" / "clinical_note.txt"
        self.assertTrue(san_note.is_file())
        note_text = san_note.read_text(encoding="utf-8")
        self.assertIn("Dr. Ramesh Srivastava", note_text)
        self.assertIn("Dolo 650 mg 1-0-1", note_text)

        # 6. report.json counts reconciliation
        report_data = json.loads((self.output_dir / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report_data["schema"], "raksha-report/1")
        self.assertEqual(report_data["counts"]["files_total"], 5)
        self.assertEqual(report_data["counts"]["files_sanitized"], 3)
        self.assertEqual(report_data["counts"]["files_quarantined"], 2)


if __name__ == "__main__":
    unittest.main()
