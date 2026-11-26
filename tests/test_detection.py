"""Unit tests for multilingual entity detection and clinical preservation."""
from __future__ import annotations

import unittest
from backend.detection.multilingual import DetectionEngine, is_clinical_complaint, is_doctor_name


class TestDetection(unittest.TestCase):
    def setUp(self):
        self.engine = DetectionEngine()

    def test_direct_identifiers(self):
        # Phone numbers
        text = "Call patient at +91 98765 43210 or 8081120924 immediately."
        cleaned = self.engine.clean_text_content(text)
        self.assertNotIn("98765 43210", cleaned)
        self.assertNotIn("8081120924", cleaned)
        self.assertIn("[PHONE]", cleaned)

        # Aadhaar
        text = "Aadhaar number is 3972 0583 9628 and masked is XXXX-XXXX-1234."
        cleaned = self.engine.clean_text_content(text)
        self.assertNotIn("3972 0583 9628", cleaned)
        self.assertNotIn("XXXX-XXXX-1234", cleaned)
        self.assertIn("[AADHAAR]", cleaned)

        # ABHA
        text = "ABHA ID: 91-7938-3729-8403 and user@abdm."
        cleaned = self.engine.clean_text_content(text)
        self.assertNotIn("91-7938-3729-8403", cleaned)
        self.assertNotIn("user@abdm", cleaned)

        # PAN
        text = "PAN card: ABCDE1234F submitted."
        cleaned = self.engine.clean_text_content(text)
        self.assertNotIn("ABCDE1234F", cleaned)
        self.assertIn("[PAN]", cleaned)

    def test_devanagari_numerals(self):
        # Devanagari phone: ७५६००१००३४
        text = "मरीज का फोन ७५६००१००३४ पर उपलब्ध है।"
        cleaned = self.engine.clean_text_content(text)
        self.assertNotIn("७५६००१००३४", cleaned)
        self.assertIn("[PHONE]", cleaned)

    def test_hinglish_nursing_notes(self):
        text = "Shahid sahab ka BP 117/82, pulse 106. Paracetamol 650 mg 1-0-1 diya. Attendant (S/o Zubair) informed."
        cleaned = self.engine.clean_text_content(text, patient_pseudonym="PSN-TEST01")
        # Patient name and relative name redacted/pseudonymized
        self.assertNotIn("Shahid", cleaned)
        self.assertNotIn("Zubair", cleaned)
        self.assertIn("PSN-TEST01", cleaned)
        # Clinical values strictly preserved
        self.assertIn("117/82", cleaned)
        self.assertIn("pulse 106", cleaned)
        self.assertIn("Paracetamol 650 mg 1-0-1", cleaned)

    def test_hindi_opd_prescriptions(self):
        text = "नाम: मोहम्मद शाहिद\nमोहम्मद शाहिद को 9 दिन से बुखार है।\nTab Paracetamol 650mg 1-1-1 x 5 days."
        cleaned = self.engine.clean_text_content(text, patient_pseudonym="PSN-HINDI1")
        self.assertNotIn("मोहम्मद शाहिद", cleaned)
        self.assertIn("PSN-HINDI1", cleaned)
        self.assertIn("9 दिन से बुखार", cleaned)
        self.assertIn("Tab Paracetamol 650mg 1-1-1 x 5 days", cleaned)

    def test_doctor_preservation_guard(self):
        text = "Patient examined by Dr. Ramesh Srivastava and Dr. Sameer Rizvi at 10:00."
        self.assertTrue(is_doctor_name("Dr. Ramesh Srivastava"))
        self.assertTrue(is_doctor_name("Dr. Sameer Rizvi"))
        cleaned = self.engine.clean_text_content(text)
        self.assertIn("Dr. Ramesh Srivastava", cleaned)
        self.assertIn("Dr. Sameer Rizvi", cleaned)

    def test_clinical_complaint_guard(self):
        self.assertTrue(is_clinical_complaint("C/O fever x 3 days"))
        self.assertTrue(is_clinical_complaint("pain abdomen"))
        self.assertFalse(is_clinical_complaint("Ramesh Chauhan"))

        text = "Patient presented with C/O fever and severe headache x 4 days."
        cleaned = self.engine.clean_text_content(text)
        self.assertIn("fever", cleaned)
        self.assertIn("headache", cleaned)


if __name__ == "__main__":
    unittest.main()
