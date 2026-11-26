"""Stage 2 tests: Clinical terminology, dosages, labs, vitals, and stay intervals."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from backend.core.pipeline import RakshaPipeline
from backend.privacy.dateshift import shift_date_string


def test_utf16_tsv_parkinsons_levodopa_and_structured_meds_preserved(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-clinical-test-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    tsv_content = (
        "रोगी_का_नाम\tअस्पताल_आईडी\tमोबाइल\tगाँव\tनिदान\tदवा\tखुराक\n"
        "शाहिद मोहम्मद\tUHID-770031\t+91 87654 32109\tरामपुर\tParkinson's disease\tLevodopa 100 mg\t1-0-1\n"
    )
    (inp / "hindi_reg.tsv").write_bytes(b"\xff\xfe" + tsv_content.encode("utf-16-le"))

    nested = {
        "patient": {"full_name": "Rohan Das", "mrn": "UHID-770099"},
        "clinical": {
            "diagnosis": "Parkinson's disease",
            "lab": {"HbA1c": "7.8%", "fasting_glucose": "142 mg/dL"},
            "medication": {"name": "Levodopa 100 mg", "dose": "1-0-1"},
        },
        "notes": "BP 117/82 mmHg; Temperature 103 F; SpO2 98%. Continue Dolo 650 mg BD x 5 days.",
    }
    (inp / "clinical_record.json").write_text(json.dumps(nested), encoding="utf-8")

    RakshaPipeline().run(inp, out)

    san_tsv = (out / "sanitized" / "hindi_reg.tsv").read_text(encoding="utf-8")
    assert "Parkinson's disease" in san_tsv
    assert "Levodopa 100 mg" in san_tsv
    assert "1-0-1" in san_tsv
    assert "शाहिद मोहम्मद" not in san_tsv
    # Also check Hindi ID column did not become [ADDRESS]
    assert "[ADDRESS]" not in san_tsv

    san_json = json.loads((out / "sanitized" / "clinical_record.json").read_text(encoding="utf-8"))
    # Bug: clinical.medication.name was overwritten with PSN-...
    assert san_json["clinical"]["medication"]["name"] == "Levodopa 100 mg"
    assert san_json["clinical"]["diagnosis"] == "Parkinson's disease"
    assert san_json["clinical"]["lab"]["HbA1c"] == "7.8%"
    assert san_json["clinical"]["lab"]["fasting_glucose"] == "142 mg/dL"
    assert "BP 117/82 mmHg" in san_json["notes"]
    assert "Temperature 103 F" in san_json["notes"]
    assert "SpO2 98%" in san_json["notes"]


def test_stay_intervals_preserved_after_date_shift(monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-clinical-test-secret")
    d_adm = shift_date_string("2026-05-10", "patient-key-99", max_days=180)
    d_dis = shift_date_string("2026-05-19", "patient-key-99", max_days=180)
    assert (dt.date.fromisoformat(d_dis) - dt.date.fromisoformat(d_adm)).days == 9


def test_end_to_end_date_shift_intervals_age90_pin_and_vitals_untouched(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-clinical-interval-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    (inp / "hosp_a.csv").write_text(
        "patient_name,aadhaar,age,pin,district,village,admission_date,discharge_date,diagnosis\n"
        "Meera Devi,397205839628,94,560001,Lucknow,Kallapura,2026-01-10,2026-01-19,Parkinson's disease\n",
        encoding="utf-8",
    )
    (inp / "hosp_b.json").write_text(
        json.dumps({
            "patient": {"full_name": "Meera Devi", "identifiers": {"aadhaar": "397205839628"}, "age": 94},
            "visit_date": "2026-01-19",
            "follow_up_date": "2026-02-02",
            "clinical": {
                "medication": {"name": "Levodopa 100 mg", "dose": "1-0-1"},
                "vitals": {"bp": "117/82 mmHg", "spo2": "98%"},
                "lab": {"HbA1c": "7.8%"},
            },
        }),
        encoding="utf-8",
    )
    (inp / "hosp_c.txt").write_text(
        "Patient: Meera Devi\nAadhaar: 3972 0583 9628\nAge: 94 yrs\n"
        "Admission Date: 2026-01-10\nDischarge Date: 2026-01-19\n"
        "Complaint: 94-year-old with bradykinesia; Levodopa 100 mg BID.\n",
        encoding="utf-8",
    )

    RakshaPipeline().run(inp, out)

    csv_lines = (out / "sanitized" / "hosp_a.csv").read_text(encoding="utf-8").splitlines()
    row = csv_lines[1].split(",")
    assert row[2] == "90+"
    assert row[3] == "560XXX"
    assert row[4] == "Lucknow"
    assert row[5] == "[VILLAGE]"
    assert row[6] != "2026-01-10"
    assert (dt.date.fromisoformat(row[7]) - dt.date.fromisoformat(row[6])).days == 9

    j_out = json.loads((out / "sanitized" / "hosp_b.json").read_text(encoding="utf-8"))
    assert j_out["patient"]["age"] == "90+"
    assert j_out["visit_date"] == row[7]
    assert (dt.date.fromisoformat(j_out["follow_up_date"]) - dt.date.fromisoformat(j_out["visit_date"])).days == 14
    assert j_out["clinical"]["medication"]["name"] == "Levodopa 100 mg"
    assert j_out["clinical"]["vitals"]["bp"] == "117/82 mmHg"
    assert j_out["clinical"]["lab"]["HbA1c"] == "7.8%"

    txt_out = (out / "sanitized" / "hosp_c.txt").read_text(encoding="utf-8")
    assert "90+" in txt_out
    assert f"Admission Date: {row[6]}" in txt_out
    assert f"Discharge Date: {row[7]}" in txt_out
    assert "Levodopa 100 mg BID" in txt_out
