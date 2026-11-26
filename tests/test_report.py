"""Stage 2 tests: Report honesty (residual PII check), rare suppression count, and records consistency."""
from __future__ import annotations

import json
from pathlib import Path

from backend.core.pipeline import RakshaPipeline


def test_report_must_not_mark_sanitized_if_residual_pii_remains_and_tracks_suppression(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-report-test-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    # File 1: Contains metadata PII & birth_date leak paths identified in Stage 1
    doc = {
        "metadata": {"uploaded_by": "Nisha Verma", "source_file": "patient_Aarav_Kulkarni_MRN-A-10021.json"},
        "patient": {"full_name": "Aarav Kulkarni", "birth_date": "1984-03-12", "age": 93, "district": "Unnao"},
        "clinical": {"diagnosis": "Type 2 diabetes"},
    }
    (inp / "record.json").write_text(json.dumps(doc), encoding="utf-8")

    # File 2: CSV with rare unique quasi-identifier combination (90+ & Unnao appearing once)
    csv_txt = (
        "patient_name,age,district,diagnosis\n"
        "Aarav Kulkarni,93,Unnao,Type 2 diabetes\n"
        "Priya Nair,42,Lucknow,Anaemia\n"
        "Sunita Devi,43,Lucknow,Hypertension\n"
    )
    (inp / "cohort.csv").write_text(csv_txt, encoding="utf-8")

    report = RakshaPipeline().run(inp, out)
    san_json_text = (out / "sanitized" / "record.json").read_text(encoding="utf-8")

    # Bug 1: Residual metadata PII/DOB should never remain in a file reported as "sanitized"
    entry = [e for e in report["files"] if e.get("output") == "sanitized/record.json"][0]
    if entry["status"] == "sanitized":
        assert "Nisha Verma" not in san_json_text
        assert "Aarav_Kulkarni" not in san_json_text
        assert "1984-03-12" not in san_json_text

    # Bug 2: suppress_rare_quasi_identifiers() is not wired into RakshaPipeline, so records_suppressed is 0
    assert report["counts"]["records_suppressed"] >= 1
    assert report["counts"]["files_total"] == report["counts"]["files_sanitized"] + report["counts"]["files_quarantined"]


def test_residual_pii_gate_quarantines_instead_of_claiming_sanitized(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-gate-test-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()
    (inp / "leaker.txt").write_text("Diagnosis: Hypertension\nPhone: 9876543210\n", encoding="utf-8")

    pipeline = RakshaPipeline()
    # Simulate a first-pass detector miss that leaves raw phone intact
    orig_clean = pipeline.detector.clean_text_content
    monkeypatch.setattr(pipeline.detector, "clean_text_content", lambda txt, *a, **kw: txt)

    rep = pipeline.run(inp, out)
    assert rep["counts"]["files_sanitized"] == 0
    assert rep["counts"]["files_quarantined"] == 1
    assert rep["counts"]["records_quarantined"] >= 1
    assert rep["files"][0]["status"] == "quarantined"
    assert rep["files"][0]["reason"] == "residual_pii_detected"
    assert rep["files"][0]["output"] is None
    assert not list((out / "sanitized").rglob("*.txt"))
    assert (out / "records.jsonl").read_text(encoding="utf-8").strip() == ""
    monkeypatch.setattr(pipeline.detector, "clean_text_content", orig_clean)
