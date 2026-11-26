"""Stage 2 tests: Multilingual PII detection (English, Hindi/Devanagari, Hinglish, IDs, dates)."""
from __future__ import annotations

from backend.detection.multilingual import DetectionEngine, classify_column


def test_english_devanagari_hinglish_names_detected():
    eng = DetectionEngine()

    en_out = eng.clean_text_content("Patient: Aarav Kulkarni", patient_pseudonym="PSN-AARAV1")
    assert "Aarav Kulkarni" not in en_out
    assert "PSN-AARAV1" in en_out

    hi_out = eng.clean_text_content("मरीज का नाम: सीता देवी\nनाम: शाहिद मोहम्मद", patient_pseudonym="PSN-SITA01")
    assert "सीता देवी" not in hi_out
    assert "शाहिद मोहम्मद" not in hi_out

    hg_out = eng.clean_text_content("Shahid sahab ka BP 117/82 hai.", patient_pseudonym="PSN-SHHD01")
    assert "Shahid" not in hg_out
    assert "PSN-SHHD01" in hg_out


def test_direct_identifiers_detected():
    eng = DetectionEngine()
    sample = (
        "MRN: SNJ-26-064508\n"
        "UHID: UHID-770031\n"
        "ABHA: 12-3456-7890-1234\n"
        "Aadhaar: 4321 8765 1098\n"
        "PAN: ABCDE1234F\n"
        "Phone: +91 98765 43210\n"
        "PIN: 560001\n"
        "DOB: 14/08/1978\n"
    )
    out = eng.clean_text_content(sample)
    for secret_val in (
        "SNJ-26-064508",
        "UHID-770031",
        "12-3456-7890-1234",
        "4321 8765 1098",
        "ABCDE1234F",
        "98765 43210",
        "560001",
        "14/08/1978",
    ):
        assert secret_val not in out


def test_insurance_id_and_birth_date_and_hindi_uhid_column_bugs():
    eng = DetectionEngine()

    # Bug 1: birth_date column header must classify as DOB (missed when only 'birthdate' existed)
    assert classify_column("birth_date") == "DOB"
    assert eng.clean_structured_value("1984-03-12", column_category=classify_column("birth_date")) != "1984-03-12"

    # Bug 2: Hindi MRN column 'अस्पताल_आईडी' contains substring 'पता' (ADDRESS) inside 'अस्पताल'
    cat_hi_id = classify_column("अस्पताल_आईडी")
    assert cat_hi_id == "MRN"
    val_hi_id = eng.clean_structured_value("UHID-770031", column_category=cat_hi_id, patient_pseudonym="PSN-SHHD01")
    assert val_hi_id == "PSN-SHHD01"

    # Bug 3: registration_date should NOT classify as DOB; it is a shiftable hospital registration date
    assert classify_column("Registration Date") != "DOB"

    # Bug 4: insurance ID tokens like INS-AX-778812 in free text/fields should be redacted
    ins_out = eng.clean_text_content("Policy: INS-AX-778812")
    assert "INS-AX-778812" not in ins_out
