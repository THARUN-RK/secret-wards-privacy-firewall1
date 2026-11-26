"""Unit tests for patient linkage, identity resolution, and collision prevention."""
from __future__ import annotations

import unittest
from backend.linkage.resolver import IdentityResolver


class TestLinkage(unittest.TestCase):
    def setUp(self):
        self.resolver = IdentityResolver()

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


if __name__ == "__main__":
    unittest.main()
