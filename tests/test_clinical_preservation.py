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
