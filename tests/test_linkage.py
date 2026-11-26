"""Unit tests for patient linkage, identity resolution, and collision prevention."""
from __future__ import annotations

import os
import unittest
from backend.linkage.resolver import IdentityResolver


class TestLinkage(unittest.TestCase):
    def setUp(self):
        self._old_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "raksha-linkage-test-secret"
        self.resolver = IdentityResolver()

    def tearDown(self):
        if self._old_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._old_secret

    def test_strong_identifier_linkage(self):
        # Two records from different hospitals sharing the same Aadhaar
        r1 = "sanjeevani_reg#row:10"
        d1 = {"uhid": "SNJ/26/0111", "patient_name": "Suresh Kumar", "aadhaar": "987654321098"}
        r2 = "jeevanjyoti_reg#row:5"
        d2 = {"uhid": "JJH-009988", "patient_name": "Suresh K", "aadhaar": "987654321098"}

        self.resolver.register_record(r1, text="SNJ/26/0111", structured_fields=d1)
        self.resolver.register_record(r2, text="JJH-009988", structured_fields=d2)
        self.resolver.resolve_clusters()

        k1 = self.resolver.get_canonical_patient_key(r1)
        k2 = self.resolver.get_canonical_patient_key(r2)

        self.assertIsNotNone(k1)
        self.assertEqual(k1, k2)
        self.assertIn("987654321098", k1)

    def test_composite_clue_linkage(self):
        # Two records with same name and relative name
        r1 = "discharge_note#doc"
        d1 = {"patient_name": "Anita Sharma", "relative_name": "Vijay Sharma"}
        r2 = "opd_visit#row:3"
        d2 = {"patient_name": "Anita Sharma", "guardian": "Vijay Sharma"}

        self.resolver.register_record(r1, text="", structured_fields=d1)
        self.resolver.register_record(r2, text="", structured_fields=d2)
        self.resolver.resolve_clusters()

        k1 = self.resolver.get_canonical_patient_key(r1)
        k2 = self.resolver.get_canonical_patient_key(r2)

        self.assertIsNotNone(k1)
        self.assertEqual(k1, k2)

    def test_collision_prevention_distinct_patients(self):
        # Two distinct patients who happen to share the common name "Ramesh Kumar" but have different relatives
        r1 = "hospital_a#row:1"
        d1 = {"patient_name": "Ramesh Kumar", "relative_name": "Dinesh Kumar", "aadhaar": "111122223333"}
        r2 = "hospital_b#row:2"
        d2 = {"patient_name": "Ramesh Kumar", "relative_name": "Suresh Kumar", "aadhaar": "444455556666"}

        self.resolver.register_record(r1, text="", structured_fields=d1)
        self.resolver.register_record(r2, text="", structured_fields=d2)
        self.resolver.resolve_clusters()

        k1 = self.resolver.get_canonical_patient_key(r1)
        k2 = self.resolver.get_canonical_patient_key(r2)

        self.assertNotEqual(k1, k2)

    def test_multi_patient_document_guard(self):
        # A master patient index file containing multiple UHIDs must NOT bridge them
        r_idx = "patient_index.json#doc"
        idx_text = "JJH-0077112 Zainab | JJH-0077157 Jaspreet | JJH-0077243 Brijesh"
        self.resolver.register_record(r_idx, text=idx_text, structured_fields=None)
        self.resolver.resolve_clusters()

        k_idx = self.resolver.get_canonical_patient_key(r_idx)
        self.assertIsNone(k_idx)

    def test_ambiguous_name_only_returns_none_and_hmac_stable(self):
        from backend.privacy.pseudonyms import get_patient_pseudonym

        self.resolver.register_record("h1#r0", text="Patient: Ramesh Kumar, cough", structured_fields={"patient_name": "Ramesh Kumar"})
        self.resolver.register_record("h2#r0", text="Patient: Ramesh Kumar, fever", structured_fields={"patient_name": "Ramesh Kumar"})
        self.resolver.resolve_clusters()
        k1 = self.resolver.get_canonical_patient_key("h1#r0")
        k2 = self.resolver.get_canonical_patient_key("h2#r0")
        # Ambiguous name-only without corroborating clues or strong ID should remain unlinked
        self.assertIsNone(k1)
        self.assertIsNone(k2)
        p1 = get_patient_pseudonym("phone:9876543210")
        p2 = get_patient_pseudonym("phone:9876543210")
        self.assertIsNotNone(p1)
        self.assertEqual(p1, p2)

    def test_base64_attachment_links_to_same_patient_across_hospitals(self):
        """Bug: pipeline passes raw JSON text to IdentityResolver without decoding base64 attachments."""
        import base64
        import json
        import tempfile
        from pathlib import Path
        from backend.core.pipeline import RakshaPipeline

        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "inp"
            out = Path(tmp) / "out"
            inp.mkdir()
            payload = base64.b64encode(
                b"Patient: Geeta Chauhan; MRN: JJH-0077132; Phone: +91 90011 22334; Diagnosis: asthma."
            ).decode("ascii")
            (inp / "att.json").write_text(
                json.dumps({"document_id": "DOC-1", "contentType": "text/plain", "data": payload}),
                encoding="utf-8",
            )
            (inp / "note.txt").write_text(
                "Patient: Geeta Chauhan\nUHID: JJH-0077132\nMob: 9001122334\nDiagnosis: asthma.",
                encoding="utf-8",
            )
            RakshaPipeline().run(inp, out)
            recs = [json.loads(l) for l in (out / "records.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            by_file = {r["file"]: r["patient"] for r in recs}
            self.assertIsNotNone(by_file.get("sanitized/att.json"))
            self.assertEqual(by_file.get("sanitized/att.json"), by_file.get("sanitized/note.txt"))

    def test_twins_and_rhyming_twins_sharing_household_phone_do_not_merge(self):
        r1 = "hosp_a#row:0"
        d1 = {
            "patient_name": "Aarav Sharma",
            "dob": "2015-06-18",
            "relative_name": "Rakesh Sharma",
            "phone": "9811122233",
            "village": "Madhopur",
        }
        r2 = "hosp_b#row:0"
        d2 = {
            "patient_name": "Arjun Sharma",
            "dob": "2015-06-18",
            "relative_name": "Rakesh Sharma",
            "phone": "9811122233",
            "village": "Madhopur",
        }
        r3 = "hosp_c#row:0"
        d3 = {"patient_name": "Rohan Verma", "dob": "2018-04-02", "phone": "9822233344"}
        r4 = "hosp_d#row:0"
        d4 = {"patient_name": "Mohan Verma", "dob": "2018-04-02", "phone": "9822233344"}

        for rid, d in ((r1, d1), (r2, d2), (r3, d3), (r4, d4)):
            self.resolver.register_record(rid, text="", structured_fields=d)
        self.resolver.resolve_clusters()

        self.assertEqual(self.resolver.ds.find(r1) != self.resolver.ds.find(r2), True)
        self.assertEqual(self.resolver.ds.find(r3) != self.resolver.ds.find(r4), True)

    def test_same_name_different_dob_and_father_son_do_not_merge(self):
        # Same name, different DOB
        a1 = "h1#row:1"
        a2 = "h2#row:1"
        self.resolver.register_record(a1, text="", structured_fields={
            "patient_name": "Ramesh Kumar", "dob": "1980-05-12", "village": "Sitapur"
        })
        self.resolver.register_record(a2, text="", structured_fields={
            "patient_name": "Ramesh Kumar", "dob": "1992-11-03", "village": "Sitapur"
        })

        # Father / son sharing exact name & address
        f1 = "h3#row:1"
        s1 = "h4#row:1"
        self.resolver.register_record(f1, text="", structured_fields={
            "patient_name": "Rajesh Verma", "age": 65, "village": "Kallapura"
        })
        self.resolver.register_record(s1, text="", structured_fields={
            "patient_name": "Rajesh Verma", "age": 37, "relative_name": "Rajesh Verma", "village": "Kallapura"
        })
        self.resolver.resolve_clusters()

        self.assertNotEqual(self.resolver.ds.find(a1), self.resolver.ds.find(a2))
        self.assertNotEqual(self.resolver.ds.find(f1), self.resolver.ds.find(s1))

    def test_ocr_typo_and_cross_script_devanagari_latin_link(self):
        # OCR typo with >= 3 corroborating signals
        o1 = "h_ocr1#row:0"
        o2 = "h_ocr2#row:0"
        self.resolver.register_record(o1, text="", structured_fields={
            "patient_name": "Rarnesh Kumar", "dob": "1982-01-10", "pin": "560001"
        })
        self.resolver.register_record(o2, text="", structured_fields={
            "patient_name": "Ramesh Kumar", "dob": "1982-01-10", "pin": "560001"
        })

        # Devanagari vs Latin spelling with DOB + village + gender
        d_rec = "h_hi#row:0"
        l_rec = "h_en#row:0"
        self.resolver.register_record(d_rec, text="", structured_fields={
            "रोगी_का_नाम": "शाहिद मोहम्मद", "जन्म तिथि": "12-05-1980", "गाँव": "रामपुर", "gender": "M"
        })
        self.resolver.register_record(l_rec, text="", structured_fields={
            "patient_name": "Shahid Mohammad", "birth_date": "1980-05-12", "village": "Rampur", "gender": "Male"
        })
        self.resolver.resolve_clusters()

        self.assertEqual(self.resolver.get_canonical_patient_key(o1), self.resolver.get_canonical_patient_key(o2))
        self.assertIsNotNone(self.resolver.get_canonical_patient_key(o1))
        self.assertEqual(self.resolver.get_canonical_patient_key(d_rec), self.resolver.get_canonical_patient_key(l_rec))
        self.assertIsNotNone(self.resolver.get_canonical_patient_key(d_rec))

    def test_ambiguous_tie_returns_none_and_missing_secret_fails_loudly(self):
        from backend.privacy.pseudonyms import get_patient_pseudonym

        # Two conflicting candidates (distinct Aadhaars) match an incoming demographic record identically
        self.resolver.register_record("cand_a#0", text="", structured_fields={
            "patient_name": "Kiran Mehta", "dob": "1979-08-20", "village": "Bhimnagar", "aadhaar": "222233334444"
        })
        self.resolver.register_record("cand_b#0", text="", structured_fields={
            "patient_name": "Kiran Mehta", "dob": "1979-08-20", "village": "Bhimnagar", "aadhaar": "555566667777"
        })
        self.resolver.register_record("query#0", text="", structured_fields={
            "patient_name": "Kiran Mehta", "dob": "1979-08-20", "village": "Bhimnagar"
        })
        self.resolver.resolve_clusters()
        self.assertIsNone(self.resolver.get_canonical_patient_key("query#0"))

        # Pseudonym derivation fails loudly when RAKSHA_SECRET is unset
        saved = os.environ.pop("RAKSHA_SECRET", None)
        try:
            with self.assertRaises(RuntimeError):
                get_patient_pseudonym("aadhaar:222233334444")
        finally:
            if saved is not None:
                os.environ["RAKSHA_SECRET"] = saved

    def test_four_hospital_end_to_end_linkage_embeds_pseudonym_in_sanitized_outputs(self):
        import json
        import tempfile
        from pathlib import Path
        from backend.core.pipeline import RakshaPipeline

        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "inp"
            out = Path(tmp) / "out"
            inp.mkdir()
            (inp / "h1.csv").write_text(
                "patient_name,dob,village,diagnosis\n"
                "Geeta Chauhan,1975-03-14,Madhopur,Hypertension\n",
                encoding="utf-8",
            )
            (inp / "h2.tsv").write_text(
                "रोगी_का_नाम\tजन्म तिथि\tगाँव\tदवा\n"
                "गीता चौहान\t14/03/1975\tमाधोपुर\tAmlodipine 5 mg\n",
                encoding="utf-8",
            )
            (inp / "h3.json").write_text(
                json.dumps({
                    "patient": {"full_name": "Geeta Chauhan", "dob": "1975-03-14", "address": {"village": "Madhopur"}},
                    "clinical": {"medication": {"name": "Amlodipine 5 mg"}},
                }),
                encoding="utf-8",
            )
            (inp / "h4.txt").write_text(
                "Patient: Geeta Chauhan\nDOB: 14-03-1975\nVillage: Madhopur\nDiagnosis: Hypertension\n",
                encoding="utf-8",
            )

            RakshaPipeline().run(inp, out)
            recs = [json.loads(l) for l in (out / "records.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            pids = {r["patient"] for r in recs}
            self.assertEqual(len(pids), 1)
            psn = next(iter(pids))
            self.assertIsNotNone(psn)
            self.assertTrue(psn.startswith("PSN-"))
            # Verify embedded pseudonym in sanitized files across all 4 hospitals
            for fname in ("h1.csv", "h2.tsv", "h3.json", "h4.txt"):
                self.assertIn(psn, (out / "sanitized" / fname).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
