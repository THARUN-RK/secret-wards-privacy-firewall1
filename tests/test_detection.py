"""Unit tests for multilingual entity detection and clinical preservation."""
from __future__ import annotations

import unittest
from backend.detection.multilingual import (
    DetectionEngine,
    detect_entities,
    is_clinical_complaint,
    is_doctor_name,
)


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

    def test_exact_multisentence_patient_relative_doctor_regression(self):
        text = (
            "Patient Priya Nair has Parkinson's disease.\n"
            "Her father Ramesh Kumar accompanied her.\n"
            "Dr. Ramesh Rao prescribed Levodopa 100 mg, 1-0-1.\n"
            "BP 120/80. Follow-up after 14 days."
        )
        expected = (
            "Patient [PATIENT_NAME] has Parkinson's disease.\n"
            "Her father [RELATIVE_NAME] accompanied her.\n"
            "Dr. Ramesh Rao prescribed Levodopa 100 mg, 1-0-1.\n"
            "BP 120/80. Follow-up after 14 days."
        )
        cleaned = self.engine.clean_text_content(text)
        self.assertEqual(cleaned, expected)
        self.assertEqual(self.engine.entity_counts.get("PATIENT_NAME"), 1)
        self.assertEqual(self.engine.entity_counts.get("RELATIVE_NAME"), 1)

    def test_english_relationship_expressions(self):
        cases = [
            ("Her father Ramesh Kumar accompanied her.", "Her father [RELATIVE_NAME] accompanied her."),
            ("His mother Priya Sharma arrived.", "His mother [RELATIVE_NAME] arrived."),
            ("The patient's brother Amit Kumar gave consent.", "The patient's brother [RELATIVE_NAME] gave consent."),
            ("The patient's wife Sunita Rao waited outside.", "The patient's wife [RELATIVE_NAME] waited outside."),
            ("Her husband Mohan Kumar signed.", "Her husband [RELATIVE_NAME] signed."),
            ("Her son Suresh Kumar visited.", "Her son [RELATIVE_NAME] visited."),
            ("His daughter Pooja Sharma called.", "His daughter [RELATIVE_NAME] called."),
            ("His sister Kavita Rao came.", "His sister [RELATIVE_NAME] came."),
            ("Guardian Sanjay Verma arrived.", "Guardian [RELATIVE_NAME] arrived."),
            ("Attendant Rajeev Menon reported.", "Attendant [RELATIVE_NAME] reported."),
            ("Caregiver Meena Devi stayed.", "Caregiver [RELATIVE_NAME] stayed."),
            ("Father: Ramesh Kumar", "Father: [RELATIVE_NAME]"),
            ("Mother: Priya Sharma", "Mother: [RELATIVE_NAME]"),
            ("S/o Ramesh Kumar", "S/o [RELATIVE_NAME]"),
            ("D/o Priya Sharma", "D/o [RELATIVE_NAME]"),
            ("C/o Naresh Kumar", "C/o [RELATIVE_NAME]"),
        ]
        for raw, expected in cases:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(raw)
            self.assertEqual(cleaned, expected, msg=f"Failed on English case: {raw!r}")
            self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 1, msg=f"Count mismatch on: {raw!r}")
            self.assertNotIn("PATIENT_NAME", eng.entity_counts, msg=f"Unexpected PATIENT_NAME on: {raw!r}")

    def test_hinglish_relationship_expressions(self):
        cases = [
            ("Uske pita Ramesh Kumar aaye.", "Uske pita [RELATIVE_NAME] aaye."),
            ("Unki mummy Priya Sharma hospital aayi.", "Unki mummy [RELATIVE_NAME] hospital aayi."),
            ("Shahid ke bhai Zubair Ahmed aaye.", "Shahid ke bhai [RELATIVE_NAME] aaye."),
            ("Patient ke papa Mohan Kumar saath aaye.", "Patient ke papa [RELATIVE_NAME] saath aaye."),
            ("Pita ka naam Ramesh Kumar.", "Pita ka naam [RELATIVE_NAME]."),
            ("Unke pitaji Harish Verma saath the.", "Unke pitaji [RELATIVE_NAME] saath the."),
            ("Unki mata Kamla Devi aayi.", "Unki mata [RELATIVE_NAME] aayi."),
            ("Patient ki behen Neha Gupta hospital aayi.", "Patient ki behen [RELATIVE_NAME] hospital aayi."),
            ("Uske beta Vivek Sharma ne sign kiya.", "Uske beta [RELATIVE_NAME] ne sign kiya."),
            ("Patient ki beti Pooja Sharma saath hai.", "Patient ki beti [RELATIVE_NAME] saath hai."),
            ("Unke pati Mohan Kumar clinic aaye.", "Unke pati [RELATIVE_NAME] clinic aaye."),
            ("Pati ka naam Mohan Kumar.", "Pati ka naam [RELATIVE_NAME]."),
            ("Unki patni Sunita Rao saath hain.", "Unki patni [RELATIVE_NAME] saath hain."),
            ("Patient ki maa Sita Devi aayi.", "Patient ki maa [RELATIVE_NAME] aayi."),
            ("Uske baap Suresh Lal aaye.", "Uske baap [RELATIVE_NAME] aaye."),
            ("Patient ke bhaiya Rohit Menon aaye.", "Patient ke bhaiya [RELATIVE_NAME] aaye."),
            ("Patient ki bahan Anjali Nair aayi.", "Patient ki bahan [RELATIVE_NAME] aayi."),
        ]
        for raw, expected in cases:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(raw)
            self.assertEqual(cleaned, expected, msg=f"Failed on Hinglish case: {raw!r}")
            self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 1, msg=f"Count mismatch on: {raw!r}")

    def test_hindi_relationship_expressions(self):
        cases = [
            ("पिता रमेश कुमार अस्पताल आए।", "पिता [RELATIVE_NAME] अस्पताल आए।"),
            ("माता सुनीता देवी साथ आईं।", "माता [RELATIVE_NAME] साथ आईं।"),
            ("मरीज के भाई अमित कुमार आए।", "मरीज के भाई [RELATIVE_NAME] आए।"),
            ("पति का नाम मोहन कुमार है।", "पति का नाम [RELATIVE_NAME] है।"),
            ("बेटी पूजा शर्मा साथ आई।", "बेटी [RELATIVE_NAME] साथ आई।"),
            ("पिताजी सुरेश वर्मा बाहर हैं।", "पिताजी [RELATIVE_NAME] बाहर हैं।"),
            ("माताजी कमला देवी साथ आईं।", "माताजी [RELATIVE_NAME] साथ आईं।"),
            ("माँ सीता देवी ने बताया।", "माँ [RELATIVE_NAME] ने बताया।"),
            ("पिता का नाम हरीश गुप्ता है।", "पिता का नाम [RELATIVE_NAME] है।"),
            ("माता का नाम सरिता देवी है।", "माता का नाम [RELATIVE_NAME] है।"),
            ("बेटा विवेक शर्मा साथ आया।", "बेटा [RELATIVE_NAME] साथ आया।"),
            ("पत्नी कविता राव अस्पताल में हैं।", "पत्नी [RELATIVE_NAME] अस्पताल में हैं।"),
            ("बहन नेहा शर्मा साथ आई।", "बहन [RELATIVE_NAME] साथ आई।"),
            ("अभिभावक संजय मेहता ने सहमति दी।", "अभिभावक [RELATIVE_NAME] ने सहमति दी।"),
            ("रिश्तेदार अशोक यादव बाहर हैं।", "रिश्तेदार [RELATIVE_NAME] बाहर हैं।"),
            ("देखभालकर्ता राजीव शर्मा साथ हैं।", "देखभालकर्ता [RELATIVE_NAME] साथ हैं।"),
        ]
        for raw, expected in cases:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(raw)
            self.assertEqual(cleaned, expected, msg=f"Failed on Hindi case: {raw!r}")
            self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 1, msg=f"Count mismatch on: {raw!r}")

    def test_kannada_relationship_expressions(self):
        cases = [
            ("ತಂದೆ ರಮೇಶ್ ಕುಮಾರ್ ಅವರೊಂದಿಗೆ ಬಂದರು.", "ತಂದೆ [RELATIVE_NAME] ಅವರೊಂದಿಗೆ ಬಂದರು."),
            ("ರೋಗಿಯ ತಾಯಿ ಸುನಿತಾ ದೇವಿ ಜೊತೆ ಬಂದರು.", "ರೋಗಿಯ ತಾಯಿ [RELATIVE_NAME] ಜೊತೆ ಬಂದರು."),
            ("ಅಪ್ಪನ ಹೆಸರು ಮೋಹನ್ ಕುಮಾರ್.", "ಅಪ್ಪನ ಹೆಸರು [RELATIVE_NAME]."),
            ("ತಾಯಿಯ ಹೆಸರು ಪ್ರಿಯಾ ಶರ್ಮಾ.", "ತಾಯಿಯ ಹೆಸರು [RELATIVE_NAME]."),
            ("ರೋಗಿಯ ಅಣ್ಣ ಅಮಿತ್ ಕುಮಾರ್ ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು.", "ರೋಗಿಯ ಅಣ್ಣ [RELATIVE_NAME] ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು."),
            ("ಅವರ ಪತ್ನಿ ಕವಿತಾ ಜೊತೆ ಬಂದಿದ್ದಾರೆ.", "ಅವರ ಪತ್ನಿ [RELATIVE_NAME] ಜೊತೆ ಬಂದಿದ್ದಾರೆ."),
            ("ರೋಗಿಯ ಮಗ ಸುರೇಶ್ ಕುಮಾರ್ ಅವರನ್ನು ಭೇಟಿಯಾದರು.", "ರೋಗಿಯ ಮಗ [RELATIVE_NAME] ಅವರನ್ನು ಭೇಟಿಯಾದರು."),
            ("ಅಪ್ಪ ಶಿವಕುಮಾರ್ ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು.", "ಅಪ್ಪ [RELATIVE_NAME] ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು."),
            ("ತಂದೆಯ ಹೆಸರು ರಾಜೇಶ್ ಗೌಡ.", "ತಂದೆಯ ಹೆಸರು [RELATIVE_NAME]."),
            ("ಅಮ್ಮ ಲಕ್ಷ್ಮಿ ದೇವಿ ಜೊತೆ ಬಂದರು.", "ಅಮ್ಮ [RELATIVE_NAME] ಜೊತೆ ಬಂದರು."),
            ("ಮಗಳು ಪೂಜಾ ಶರ್ಮಾ ಜೊತೆ ಬಂದಿದ್ದಾರೆ.", "ಮಗಳು [RELATIVE_NAME] ಜೊತೆ ಬಂದಿದ್ದಾರೆ."),
            ("ಗಂಡ ಮಂಜುನಾಥ್ ರಾವ್ ಸಹಿ ಹಾಕಿದರು.", "ಗಂಡ [RELATIVE_NAME] ಸಹಿ ಹಾಕಿದರು."),
            ("ಹೆಂಡತಿ ಅನಿತಾ ಕುಮಾರಿ ಜೊತೆ ಬಂದರು.", "ಹೆಂಡತಿ [RELATIVE_NAME] ಜೊತೆ ಬಂದರು."),
            ("ತಮ್ಮ ಕಿರಣ್ ಕುಮಾರ್ ಹೊರಗೆ ಇದ್ದಾರೆ.", "ತಮ್ಮ [RELATIVE_NAME] ಹೊರಗೆ ಇದ್ದಾರೆ."),
            ("ಅಕ್ಕ ದೀಪಾ ರಾವ್ ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು.", "ಅಕ್ಕ [RELATIVE_NAME] ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು."),
            ("ತಂಗಿ ಸ್ನೇಹಾ ಶರ್ಮಾ ಜೊತೆ ಬಂದಿದ್ದಾರೆ.", "ತಂಗಿ [RELATIVE_NAME] ಜೊತೆ ಬಂದಿದ್ದಾರೆ."),
            ("ಸಹೋದರ ವಿನಯ್ ಗೌಡ ಬಂದರು.", "ಸಹೋದರ [RELATIVE_NAME] ಬಂದರು."),
            ("ಸಹೋದರಿ ಮೀರಾ ದೇವಿ ಬಂದರು.", "ಸಹೋದರಿ [RELATIVE_NAME] ಬಂದರು."),
            ("ಪೋಷಕರು ಶ್ರೀಧರ್ ರಾವ್ ಒಪ್ಪಿಗೆ ನೀಡಿದರು.", "ಪೋಷಕರು [RELATIVE_NAME] ಒಪ್ಪಿಗೆ ನೀಡಿದರು."),
            ("ಪಾಲಕರು ರಾಘವೇಂದ್ರ ಭಟ್ ಬಂದರು.", "ಪಾಲಕರು [RELATIVE_NAME] ಬಂದರು."),
            ("ಸಂಬಂಧಿಕರು ಪ್ರಕಾಶ್ ಹೆಗ್ಡೆ ಬಂದರು.", "ಸಂಬಂಧಿಕರು [RELATIVE_NAME] ಬಂದರು."),
            ("ಆರೈಕೆದಾರರು ಗೀತಾ ನಾಯರ್ ಜೊತೆ ಇದ್ದಾರೆ.", "ಆರೈಕೆದಾರರು [RELATIVE_NAME] ಜೊತೆ ಇದ್ದಾರೆ."),
            ("ಜೊತೆಯಾಗಿ ಬಂದವರು ನಾಗರಾಜ್ ಶೆಟ್ಟಿ.", "ಜೊತೆಯಾಗಿ ಬಂದವರು [RELATIVE_NAME]."),
        ]
        for raw, expected in cases:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(raw)
            self.assertEqual(cleaned, expected, msg=f"Failed on Kannada case: {raw!r}")
            self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 1, msg=f"Count mismatch on: {raw!r}")

    def test_doctor_preservation_across_languages(self):
        doctor_sentences = [
            "Dr. Ramesh Rao prescribed medication.",
            "Doctor Amit Patel reviewed the patient.",
            "डॉ. रमेश राव ने दवा दी।",
            "डॉक्टर सुनीता वर्मा ने जांच की।",
            "चिकित्सक रमेश राव ने दवा दी।",
            "ಡಾ. ರಮೇಶ್ ರಾವ್ ಔಷಧಿ ನೀಡಿದರು.",
            "ಡಾಕ್ಟರ್ ಅಮಿತ್ ಶರ್ಮಾ ಪರೀಕ್ಷಿಸಿದರು.",
            "ವೈದ್ಯರು ರಮೇಶ್ ರಾವ್ ಔಷಧಿ ನೀಡಿದರು.",
        ]
        for sentence in doctor_sentences:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(sentence)
            self.assertEqual(cleaned, sentence, msg=f"Doctor sentence altered: {sentence!r}")
            self.assertEqual(eng.entity_counts, {}, msg=f"Unexpected redactions on: {sentence!r}")

        # Relationship context elsewhere or preceding doctor prefix must not misclassify doctor
        mixed_cases = [
            ("Her father Ramesh Kumar met Dr. Ramesh Rao.", "Her father [RELATIVE_NAME] met Dr. Ramesh Rao."),
            ("Her father Dr. Ramesh Rao reviewed the case.", "Her father Dr. Ramesh Rao reviewed the case."),
            ("ಡಾ. ರಮೇಶ್ ರಾವ್ ತಂದೆ ರಮೇಶ್ ಕುಮಾರ್ ಅವರೊಂದಿಗೆ ಮಾತನಾಡಿದರು.", "ಡಾ. ರಮೇಶ್ ರಾವ್ ತಂದೆ [RELATIVE_NAME] ಅವರೊಂದಿಗೆ ಮಾತನಾಡಿದರು."),
            ("ವೈದ್ಯರು ರಮೇಶ್ ರಾವ್ ತಂದೆ ರಮೇಶ್ ಕುಮಾರ್ ಅವರೊಂದಿಗೆ ಮಾತನಾಡಿದರು.", "ವೈದ್ಯರು ರಮೇಶ್ ರಾವ್ ತಂದೆ [RELATIVE_NAME] ಅವರೊಂದಿಗೆ ಮಾತನಾಡಿದರು."),
        ]
        for raw, expected in mixed_cases:
            cleaned = self.engine.clean_text_content(raw)
            self.assertEqual(cleaned, expected, msg=f"Mixed doctor/relative mismatch: {raw!r}")

    def test_co_complaint_vs_relative_and_clinical_preservation(self):
        complaint = "C/O fever and Diabetes mellitus. Levodopa 100 mg, Dolo 650, 1-1-1, Pulse 78."
        self.assertEqual(self.engine.clean_text_content(complaint), complaint)

        rel = "C/O Naresh Kumar. Levodopa 100 mg, 1-0-1. BP 120/80. Follow-up after 14 days."
        expected_rel = "C/O [RELATIVE_NAME]. Levodopa 100 mg, 1-0-1. BP 120/80. Follow-up after 14 days."
        self.assertEqual(self.engine.clean_text_content(rel), expected_rel)

        kn_clinical = "ತಂದೆ ರಮೇಶ್ ಕುಮಾರ್ ಅವರಿಗೆ ಪ್ಯಾರಸಿಟಮಾಲ್ 650 mg, 1-0-1 ಮತ್ತು BP 120/80 ದಾಖಲಿಸಲಾಗಿದೆ."
        expected_kn = "ತಂದೆ [RELATIVE_NAME] ಅವರಿಗೆ ಪ್ಯಾರಸಿಟಮಾಲ್ 650 mg, 1-0-1 ಮತ್ತು BP 120/80 ದಾಖಲಿಸಲಾಗಿದೆ."
        self.assertEqual(self.engine.clean_text_content(kn_clinical), expected_kn)

    def test_ambiguous_relationship_sentences_preserved(self):
        ambiguous_cases = [
            "Her father accompanied her.",
            "Father had fever.",
            "His mother was advised rest.",
            "Uske pita hospital aaye.",
            "Patient ke bhai ne bataya.",
            "पिता अस्पताल आए।",
            "माता को बुखार है।",
            "पिता का नाम अज्ञात है।",
            "ತಂದೆ ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು.",
            "ರೋಗಿಯ ತಾಯಿ ಜೊತೆ ಬಂದರು.",
            "ಅಪ್ಪ ಜ್ವರದಿಂದ ಬಳಲುತ್ತಿದ್ದಾರೆ.",
            "ತಂದೆಯ ಹೆಸರು ತಿಳಿದಿಲ್ಲ.",
        ]
        for sentence in ambiguous_cases:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(sentence)
            self.assertEqual(cleaned, sentence, msg=f"Ambiguous text over-redacted: {sentence!r}")
            self.assertEqual(eng.entity_counts, {}, msg=f"Unexpected count on ambiguous text: {sentence!r}")

    def test_multiple_relatives_in_one_sentence(self):
        cases = [
            (
                "Her father Ramesh Kumar and mother Priya Sharma accompanied her.",
                "Her father [RELATIVE_NAME] and mother [RELATIVE_NAME] accompanied her.",
            ),
            (
                "Father: Ramesh Kumar, Mother: Priya Sharma",
                "Father: [RELATIVE_NAME], Mother: [RELATIVE_NAME]",
            ),
            (
                "पिता रमेश कुमार और माता सुनीता देवी आए।",
                "पिता [RELATIVE_NAME] और माता [RELATIVE_NAME] आए।",
            ),
            (
                "ತಂದೆ ರಮೇಶ್ ಕುಮಾರ್ ಮತ್ತು ತಾಯಿ ಸುನಿತಾ ದೇವಿ ಬಂದರು.",
                "ತಂದೆ [RELATIVE_NAME] ಮತ್ತು ತಾಯಿ [RELATIVE_NAME] ಬಂದರು.",
            ),
        ]
        for raw, expected in cases:
            eng = DetectionEngine()
            cleaned = eng.clean_text_content(raw)
            self.assertEqual(cleaned, expected, msg=f"Multi-relative mismatch: {raw!r}")
            self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 2, msg=f"Expected 2 relatives on: {raw!r}")

    def test_no_duplicate_or_overlapping_detections(self):
        samples = [
            "Father: Ramesh Kumar",
            "Patient Priya Nair has Parkinson's disease. Her father Ramesh Kumar accompanied her. Dr. Ramesh Rao prescribed Levodopa 100 mg.",
            "ತಂದೆ ರಮೇಶ್ ಕುಮಾರ್ ಅವರೊಂದಿಗೆ ಬಂದರು.",
            "पिता रमेश कुमार अस्पताल आए।",
            "Shahid ke bhai Zubair Ahmed aaye.",
        ]
        for sample in samples:
            ents = detect_entities(sample)
            for idx in range(len(ents) - 1):
                self.assertLessEqual(
                    ents[idx]["end"],
                    ents[idx + 1]["start"],
                    msg=f"Overlapping/unsorted detections in {sample!r}: {ents}",
                )
            eng = DetectionEngine()
            eng.clean_text_content(sample)
            self.assertEqual(len(eng.last_detections), len(ents))

    def test_hindi_patient_and_relative_multisentence_regression(self):
        text = (
            "मरीज राहुल शर्मा को बुखार और खांसी है।\n"
            "उनके पिता महेश शर्मा उनके साथ अस्पताल आए।\n"
            "डॉक्टर अमित वर्मा ने Paracetamol 650 mg दिया।"
        )
        expected = (
            "मरीज [PATIENT_NAME] को बुखार और खांसी है।\n"
            "उनके पिता [RELATIVE_NAME] उनके साथ अस्पताल आए।\n"
            "डॉक्टर अमित वर्मा ने Paracetamol 650 mg दिया।"
        )
        eng = DetectionEngine()
        cleaned = eng.clean_text_content(text)
        self.assertEqual(cleaned, expected)
        self.assertEqual(eng.entity_counts.get("PATIENT_NAME"), 1)
        self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 1)

        # Varied Hindi patient keywords and clinical boundaries
        varied = [
            ("रोगी का नाम राहुल शर्मा है।", "रोगी का नाम [PATIENT_NAME] है।", 1),
            ("मरीज का नाम: राहुल शर्मा।", "मरीज का नाम: [PATIENT_NAME]।", 1),
            ("रोगी पूजा वर्मा को मधुमेह है।", "रोगी [PATIENT_NAME] को मधुमेह है।", 1),
            ("मरीज को बुखार और खांसी है।", "मरीज को बुखार और खांसी है।", 0),
            ("रोगी को दर्द है।", "रोगी को दर्द है।", 0),
        ]
        for raw, exp, exp_cnt in varied:
            e = DetectionEngine()
            self.assertEqual(e.clean_text_content(raw), exp, msg=f"Failed on Hindi patient case: {raw!r}")
            self.assertEqual(e.entity_counts.get("PATIENT_NAME", 0), exp_cnt)

    def test_kannada_patient_and_relative_multisentence_regression(self):
        text = (
            "ರೋಗಿ ಅರವಿಂದ್ ಕುಮಾರ್ ಅವರಿಗೆ ಮಧುಮೇಹ ಮತ್ತು ಜ್ವರ ಇದೆ.\n"
            "ಅವರ ತಂದೆ ಮಹೇಶ್ ಕುಮಾರ್ ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು.\n"
            "ಡಾ. ಸುರೇಶ್ ರಾವ್ ಅವರಿಗೆ Metformin 500 mg ನೀಡಿದರು."
        )
        expected = (
            "ರೋಗಿ [PATIENT_NAME] ಅವರಿಗೆ ಮಧುಮೇಹ ಮತ್ತು ಜ್ವರ ಇದೆ.\n"
            "ಅವರ ತಂದೆ [RELATIVE_NAME] ಆಸ್ಪತ್ರೆಗೆ ಬಂದರು.\n"
            "ಡಾ. ಸುರೇಶ್ ರಾವ್ ಅವರಿಗೆ Metformin 500 mg ನೀಡಿದರು."
        )
        eng = DetectionEngine()
        cleaned = eng.clean_text_content(text)
        self.assertEqual(cleaned, expected)
        self.assertEqual(eng.entity_counts.get("PATIENT_NAME"), 1)
        self.assertEqual(eng.entity_counts.get("RELATIVE_NAME"), 1)

        # Varied Kannada patient keywords and clinical boundaries
        varied = [
            ("ರೋಗಿಯ ಹೆಸರು ಅರವಿಂದ್ ಕುಮಾರ್.", "ರೋಗಿಯ ಹೆಸರು [PATIENT_NAME].", 1),
            ("ರೋಗಿಯನ್ನು ಸುರೇಶ್ ಗೌಡ ಆಸ್ಪತ್ರೆಗೆ ದಾಖಲಿಸಲಾಯಿತು.", "ರೋಗಿಯನ್ನು [PATIENT_NAME] ಆಸ್ಪತ್ರೆಗೆ ದಾಖಲಿಸಲಾಯಿತು.", 1),
            ("ರೋಗಿ ಕವಿತಾ ರಾವ್ ಅವರಿಗೆ ಜ್ವರ ಇದೆ.", "ರೋಗಿ [PATIENT_NAME] ಅವರಿಗೆ ಜ್ವರ ಇದೆ.", 1),
            ("ರೋಗಿಗೆ ಜ್ವರ ಮತ್ತು ಕೆಮ್ಮು ಇದೆ.", "ರೋಗಿಗೆ ಜ್ವರ ಮತ್ತು ಕೆಮ್ಮು ಇದೆ.", 0),
            ("ರೋಗಿಯ ತಾಯಿ ಸುನಿತಾ ದೇವಿ ಜೊತೆ ಬಂದರು.", "ರೋಗಿಯ ತಾಯಿ [RELATIVE_NAME] ಜೊತೆ ಬಂದರು.", 0),
        ]
        for raw, exp, exp_pt in varied:
            e = DetectionEngine()
            self.assertEqual(e.clean_text_content(raw), exp, msg=f"Failed on Kannada patient case: {raw!r}")
            self.assertEqual(e.entity_counts.get("PATIENT_NAME", 0), exp_pt)

    def test_english_patient_name_and_honorific_patient_contexts(self):
        cases = [
            ("Patient Name Priya Nair has Parkinson's disease.", "Patient Name [PATIENT_NAME] has Parkinson's disease."),
            ("Mr. Ramesh Kumar has Diabetes mellitus.", "[PATIENT_NAME] has Diabetes mellitus."),
            ("Mrs. Sunita Rao reported fever.", "[PATIENT_NAME] reported fever."),
        ]
        for raw, exp in cases:
            e = DetectionEngine()
            self.assertEqual(e.clean_text_content(raw), exp, msg=f"Failed on English patient case: {raw!r}")
            self.assertEqual(e.entity_counts.get("PATIENT_NAME"), 1)

        # Clinical values must remain untouched alongside patient/relative detection
        clinical_note = (
            "Patient Priya Nair has Parkinson's disease and Diabetes mellitus.\n"
            "Metformin 500 mg, Paracetamol 650 mg, Levodopa 100 mg, 1-0-1.\n"
            "BP 120/80, Pulse 78, Temperature 102 F. Follow-up after 14 days."
        )
        e_clin = DetectionEngine()
        cleaned_clin = e_clin.clean_text_content(clinical_note)
        for token in (
            "Parkinson's disease",
            "Diabetes mellitus",
            "Metformin 500 mg",
            "Paracetamol 650 mg",
            "Levodopa 100 mg",
            "1-0-1",
            "BP 120/80",
            "Pulse 78",
            "Temperature 102 F",
            "Follow-up after 14 days",
        ):
            self.assertIn(token, cleaned_clin)
        self.assertEqual(e_clin.entity_counts.get("PATIENT_NAME"), 1)

    def test_multiple_patients_in_separate_records(self):
        records = [
            ("Patient Priya Nair has fever.", "Patient [PATIENT_NAME] has fever."),
            ("मरीज राहुल शर्मा को बुखार है।", "मरीज [PATIENT_NAME] को बुखार है।"),
            ("ರೋಗಿ ಅರವಿಂದ್ ಕುಮಾರ್ ಅವರಿಗೆ ಜ್ವರ ಇದೆ.", "ರೋಗಿ [PATIENT_NAME] ಅವರಿಗೆ ಜ್ವರ ಇದೆ."),
        ]
        for raw, exp in records:
            eng = DetectionEngine()
            self.assertEqual(eng.clean_text_content(raw), exp)
            self.assertEqual(eng.entity_counts.get("PATIENT_NAME"), 1)


if __name__ == "__main__":
    unittest.main()
