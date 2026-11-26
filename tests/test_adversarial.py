"""Adversarial privacy, clinical preservation, linkage, and security tests for RAKSHA."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from backend.core.pipeline import RakshaPipeline
from backend.detection.multilingual import DetectionEngine
from backend.linkage.resolver import IdentityResolver
from backend.privacy.dateshift import shift_date_by_days, shift_date_string
from backend.privacy.generalization import generalize_age, suppress_rare_quasi_identifiers
from backend.security.crypto import derive_date_shift_days, derive_pseudonym


class TestAdversarialPrivacyFirewall(unittest.TestCase):
    def setUp(self):
        self._old_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "raksha-adversarial-test-secret"
        self.eng = DetectionEngine({"age_band_years": 5})

    def tearDown(self):
        if self._old_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._old_secret

    def test_doctor_and_clinical_preservation_vs_patient_redaction(self):
        text = (
            "Patient: Ramesh Sharma   Age: 48/F\n"
            "S/o Naresh Kumar\n"
            "Consultant: Dr. Ramesh Sharma (MD Medicine)\n"
            "Diagnosis: Parkinson's disease\n"
            "C/O fever x 3 days\n"
            "K/C/O: I10\n"
            "Rx: Ramipril 5 mg, Dolo 650 BD x 5 days 1-0-1\n"
            "Blood Pressure: 140/90 mmHg\n"
        )
        out = self.eng.clean_text_content(text, patient_pseudonym="PSN-TEST01")
        self.assertNotIn("Patient: Ramesh Sharma", out)
        self.assertNotIn("Naresh Kumar", out)
        self.assertIn("PSN-TEST01", out)
        self.assertIn("Dr. Ramesh Sharma", out)
        self.assertIn("Parkinson's disease", out)
        self.assertIn("Ramipril 5 mg", out)
        self.assertIn("Dolo 650 BD x 5 days 1-0-1", out)
        self.assertIn("C/O fever x 3 days", out)
        self.assertIn("K/C/O: I10", out)
        self.assertIn("140/90 mmHg", out)
        self.assertIn("45-49", out)

    def test_no_partial_name_mohd_leak(self):
        text = "14:00 - Mohd. Shahid sahab ka BP 120/80.\n"
        out = self.eng.clean_text_content(text, patient_pseudonym="PSN-MOHD01")
        self.assertNotIn("Mohd.", out)
        self.assertNotIn("Shahid", out)
        self.assertIn("PSN-MOHD01", out)

    def test_devanagari_hindi_phone_aadhaar_and_village(self):
        text = "मरीज का नाम: सीता देवी\nमोबाइल: ९८७६५४३२१०\nआधार: २३४५ ६७८९ ०१२३\nग्राम: रामपुर\n"
        out = self.eng.clean_text_content(text)
        self.assertNotIn("सीता देवी", out)
        self.assertNotIn("9876543210", out)
        self.assertNotIn("2345 6789 0123", out)
        self.assertNotIn("रामपुर", out)
        self.assertIn("[PHONE]", out)
        self.assertIn("[AADHAAR]", out)
        self.assertIn("[VILLAGE]", out)

    def test_same_name_patients_not_merged(self):
        res = IdentityResolver()
        res.register_record("h1#r1", "Patient: Anita Devi, Phone: 9811111111")
        res.register_record("h2#r1", "Patient: Anita Devi, Phone: 9822222222")
        res.resolve_clusters()
        k1 = res.get_canonical_patient_key("h1#r1")
        k2 = res.get_canonical_patient_key("h2#r1")
        self.assertIsNotNone(k1)
        self.assertIsNotNone(k2)
        self.assertNotEqual(k1, k2)

    def test_cross_hospital_linkage_by_phone_and_uhid(self):
        res = IdentityResolver()
        res.register_record("hosp_a#doc", "Patient: Aarav Verma, UHID: SNJ/26/001122, Mob: 9876500001")
        res.register_record("hosp_b#doc", "Patient: Aarav Verma, Mob: 9876500001")
        res.resolve_clusters()
        k1 = res.get_canonical_patient_key("hosp_a#doc")
        k2 = res.get_canonical_patient_key("hosp_b#doc")
        self.assertEqual(k1, k2)
        self.assertEqual(derive_pseudonym(k1), derive_pseudonym(k2))

    def test_date_shift_and_secret_sensitivity(self):
        d1 = shift_date_string("2026-05-10", "patient-x", max_days=180)
        d2 = shift_date_string("2026-05-15", "patient-x", max_days=180)
        self.assertNotEqual(d1, "2026-05-10")
        # 5-day interval preserved
        import datetime as dt
        delta = (dt.date.fromisoformat(d2) - dt.date.fromisoformat(d1)).days
        self.assertEqual(delta, 5)
        # Format-preserving shift
        self.assertEqual(len(shift_date_by_days("10/05/2026", 12)), 10)
        # Different secrets -> different shifts
        s1 = derive_date_shift_days("patient-x", secret=b"secret-alpha")
        s2 = derive_date_shift_days("patient-x", secret=b"secret-beta")
        self.assertNotEqual(s1, s2)

    def test_age_band_top_coding_and_rare_suppression(self):
        self.assertEqual(generalize_age(42, 5), "40-44")
        self.assertEqual(generalize_age(89, 5), "85-89")
        self.assertEqual(generalize_age(93, 5), "90+")
        recs = [
            {"age_band": "90+", "district": "Unnao"},
            {"age_band": "40-44", "district": "Lucknow"},
            {"age_band": "40-44", "district": "Lucknow"},
        ]
        out, sup_count = suppress_rare_quasi_identifiers(recs, min_k=2)
        self.assertEqual(sup_count, 1)
        self.assertEqual(out[0]["age_band"], "[SUPPRESSED]")
        self.assertEqual(out[1]["age_band"], "40-44")

    def test_quarantine_and_secret_non_leakage(self):
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "inp"
            out1 = Path(tmp) / "out1"
            out2 = Path(tmp) / "out2"
            inp.mkdir()
            (inp / "bad.json").write_text("{broken json", encoding="utf-8")
            (inp / "scan.pdf").write_bytes(b"%PDF-1.4 fake")
            (inp / "ok.txt").write_text("Patient: Kavita Rao\nMob: 9812345678\nDate: 10-05-2026\nDiagnosis: I10\n", encoding="utf-8")

            old_secret = os.environ.get("RAKSHA_SECRET")
            try:
                os.environ["RAKSHA_SECRET"] = "adversarial-secret-xyz"
                RakshaPipeline().run(inp, out1)
                RakshaPipeline().run(inp, out2)
                rep = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(rep["counts"]["files_quarantined"], 2)
                self.assertEqual(rep["counts"]["files_sanitized"], 1)
                self.assertNotIn("adversarial-secret-xyz", (out1 / "report.json").read_text(encoding="utf-8"))
                # Repeat-run determinism
                self.assertEqual(
                    (out1 / "sanitized" / "ok.txt").read_text(encoding="utf-8"),
                    (out2 / "sanitized" / "ok.txt").read_text(encoding="utf-8"),
                )
            finally:
                if old_secret is None:
                    os.environ.pop("RAKSHA_SECRET", None)
                else:
                    os.environ["RAKSHA_SECRET"] = old_secret


if __name__ == "__main__":
    unittest.main()
