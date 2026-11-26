"""Stage 2 tests: Context-aware disambiguation and partial/cross-line guardrails."""
from __future__ import annotations

from backend.detection.multilingual import DetectionEngine


def test_doctor_and_clinical_context_preserved():
    eng = DetectionEngine()
    text = (
        "Consultant: Dr. Ramesh reviewed the patient.\n"
        "Relative: S/o Ramesh\n"
        "Complaint: C/O fever x 3 days\n"
        "Guardian: C/O Naresh Kumar\n"
        "Diagnosis: Parkinson's disease\n"
        "Rx: Levodopa 100 mg, Metformin 500 mg\n"
    )
    out = eng.clean_text_content(text, patient_pseudonym="PSN-CTX001")

    assert "Dr. Ramesh" in out
    assert "S/o [RELATIVE_NAME]" in out
    assert "C/O fever x 3 days" in out
    assert "Naresh Kumar" not in out
    assert "Parkinson's disease" in out
    assert "Levodopa 100 mg" in out
    assert "Metformin 500 mg" in out


def test_cross_line_honorific_and_trailing_clause_bugs():
    eng = DetectionEngine()

    # Bug: HONORIFIC_SUFFIX_RE spans across '\n' and swallows 'NOTE\n' before 'Shahid sahab'
    note = "OPD NOTE\nShahid sahab ka BP 117/82 hai.\n"
    out_note = eng.clean_text_content(note, patient_pseudonym="PSN-SHHD01")
    assert "Shahid" not in out_note
    assert "OPD NOTE" in out_note
    assert "BP 117/82 hai." in out_note

    # Bug: RELATIVE_PREFIX_PATTERN runs to EOL and eats 'ne attendant ke roop mein baat ki.'
    rel_line = "S/o Zubair Ahmed ne attendant ke roop mein baat ki.\n"
    out_rel = eng.clean_text_content(rel_line)
    assert "Zubair Ahmed" not in out_rel
    assert "ne attendant ke roop mein baat ki." in out_rel
