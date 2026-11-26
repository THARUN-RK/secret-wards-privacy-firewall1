"""Unit tests for cryptographic pseudonyms, date shifting, and generalization."""
from __future__ import annotations

import datetime as dt
import os
import unittest
from backend.privacy.dateshift import shift_date_string
from backend.privacy.generalization import generalize_age, mask_pin_code
from backend.security.crypto import derive_date_shift_days, derive_pseudonym


class TestPrivacy(unittest.TestCase):
    def setUp(self):
        self._old_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "raksha-test-suite-secret"

    def tearDown(self):
        if self._old_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._old_secret

    def test_pseudonym_stability_and_determinism(self):
        secret = b"raksha-test-secret-2026"
        key = "aadhaar:123456789012"

        # Deterministic: same key + same secret -> identical pseudonym
        psn1 = derive_pseudonym(key, secret=secret)
        psn2 = derive_pseudonym(key, secret=secret)
        self.assertEqual(psn1, psn2)
        self.assertTrue(psn1.startswith("PSN-"))
        self.assertEqual(len(psn1), 10)  # "PSN-" + 6 chars

    def test_secret_separation_unlinkability(self):
        secret_a = b"secret-release-alpha"
        secret_b = b"secret-release-beta"
        key = "aadhaar:123456789012"

        psn_a = derive_pseudonym(key, secret=secret_a)
        psn_b = derive_pseudonym(key, secret=secret_b)
        # Different secret -> completely different pseudonym
        self.assertNotEqual(psn_a, psn_b)

    def test_date_shift_preserves_stay_length(self):
        secret = b"raksha-shift-secret"
        patient = "patient:42"

        offset = derive_date_shift_days(patient, max_days=180, secret=secret)
        self.assertNotEqual(offset, 0)
        self.assertTrue(-180 <= offset <= 180)

        # 9-day stay: Admission 2026-01-10, Discharge 2026-01-19
        adm_shifted = shift_date_string("2026-01-10", patient)
        dis_shifted = shift_date_string("2026-01-19", patient)

        d_adm = dt.date.fromisoformat(adm_shifted)
        d_dis = dt.date.fromisoformat(dis_shifted)
        stay_length = (d_dis - d_adm).days
        self.assertEqual(stay_length, 9)

    def test_age_banding(self):
        # 5-year truthful bands + 90+ topcode
        self.assertEqual(generalize_age(0), "0-4")
        self.assertEqual(generalize_age(42), "40-44")
        self.assertEqual(generalize_age(20), "20-24")
        self.assertEqual(generalize_age(79), "75-79")
        self.assertEqual(generalize_age(89), "85-89")
        self.assertEqual(generalize_age(90), "90+")
        self.assertEqual(generalize_age(93), "90+")
        self.assertEqual(generalize_age(105), "90+")

    def test_pin_masking(self):
        self.assertEqual(mask_pin_code("226001"), "226XXX")
        self.assertEqual(mask_pin_code("241606"), "241XXX")
        self.assertEqual(mask_pin_code("560001", prefix_len=2), "56XXXX")

    def test_configurable_k_threshold_rare_suppression(self):
        import json
        import tempfile
        from pathlib import Path
        from backend.core.pipeline import RakshaPipeline

        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "inp"
            out = Path(tmp) / "out"
            inp.mkdir()
            (inp / "cohort.csv").write_text(
                "patient_name,age,district,diagnosis,drug,dosage\n"
                "Aarav Kulkarni,93,Unnao,Parkinson's disease,Levodopa,100 mg\n"
                "Priya Nair,42,Lucknow,Anaemia,Iron,50 mg\n"
                "Sunita Devi,43,Lucknow,Anaemia,Iron,50 mg\n",
                encoding="utf-8",
            )
            rep2 = RakshaPipeline(policy={"k_anonymity_threshold": 2}).run(inp, out)
            self.assertEqual(rep2["counts"]["records_suppressed"], 1)
            san_csv = (out / "sanitized" / "cohort.csv").read_text(encoding="utf-8")
            self.assertIn("[SUPPRESSED]", san_csv)
            self.assertIn("Parkinson's disease", san_csv)
            self.assertIn("Levodopa", san_csv)
            self.assertIn("100 mg", san_csv)

            out3 = Path(tmp) / "out3"
            rep3 = RakshaPipeline(policy={"k_anonymity_threshold": 3}).run(inp, out3)
            self.assertEqual(rep3["counts"]["records_suppressed"], 3)


if __name__ == "__main__":
    unittest.main()
