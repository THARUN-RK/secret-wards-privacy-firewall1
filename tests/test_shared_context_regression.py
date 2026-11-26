"""Comprehensive Section 6 regression tests for shared detection, Live Scanner parity, and privacy."""
from __future__ import annotations

import base64
import json
from pathlib import Path

from backend.core.pipeline import RakshaPipeline
from backend.detection import (
    DetectionEngine,
    classify_entity_context,
    detect_entities,
    sanitize_text,
)
from tests.test_server import MockSocket
from backend.server import RakshaApiHandler


def _post_live_detect(text: str) -> dict:
    body_bytes = json.dumps({"text": text}).encode("utf-8")
    req_bytes = (
        f"POST /api/detect HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(body_bytes)}\r\n\r\n"
    ).encode("utf-8") + body_bytes
    sock = MockSocket(req_bytes)
    RakshaApiHandler(sock, ("127.0.0.1", 54321), None)
    _, _, body_part = sock.wfile.getvalue().partition(b"\r\n\r\n")
    return json.loads(body_part.decode("utf-8"))


def test_live_and_batch_share_identical_core_functions_for_test_a_and_test_b(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-shared-reg-secret")

    # TEST A: Ambiguous subject + Dr. preservation + C/O complaint + S/o relative
    test_a = "Ramesh reported fever. Dr. Ramesh reviewed the patient. C/O fever. S/o Ramesh."
    raw_a = detect_entities(test_a)
    cls_a = [classify_entity_context(test_a, e) for e in raw_a]
    san_shared_a, counts_shared_a = sanitize_text(test_a, cls_a)
    live_a = _post_live_detect(test_a)

    assert san_shared_a == live_a["sanitized"]
    assert counts_shared_a == live_a["detections"]
    assert "Dr. Ramesh" in live_a["sanitized"]
    assert "C/O fever" in live_a["sanitized"]
    assert "S/o [RELATIVE_NAME]" in live_a["sanitized"]
    assert live_a["sanitized"].startswith("[PATIENT_NAME] reported fever.")
    assert live_a["detections"].get("PATIENT_NAME") == 1
    assert live_a["detections"].get("RELATIVE_NAME") == 1
    assert any(e["role"] == "PATIENT" and e["needs_review"] for e in live_a["entities"])
    assert any(e["role"] == "DOCTOR" and e["action"] == "preserve" for e in live_a["entities"])
    assert any(e["role"] == "COMPLAINT" and e["action"] == "preserve" for e in live_a["entities"])
    assert any(e["role"] == "RELATIVE" and e["action"] == "redact" for e in live_a["entities"])

    # TEST B: Ordinary prose Patient Priya Nair + clinical values untouched
    test_b = "Patient Priya Nair has Parkinson's disease. Prescribed Levodopa 100 mg, 1-0-1. BP 120/80."
    live_b = _post_live_detect(test_b)
    eng_b = DetectionEngine()
    batch_b = eng_b.clean_text_content(test_b)

    assert live_b["sanitized"] == batch_b
    assert "Priya Nair" not in live_b["sanitized"]
    assert "Parkinson's disease" in live_b["sanitized"]
    assert "Levodopa 100 mg" in live_b["sanitized"]
    assert "1-0-1" in live_b["sanitized"]
    assert "BP 120/80" in live_b["sanitized"]
    assert live_b["detections"].get("PATIENT_NAME") == 1

    # Full batch pipeline produces exact same text protection on both TEST A and TEST B
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()
    (inp / "a.txt").write_text(test_a, encoding="utf-8")
    (inp / "b.txt").write_text(test_b, encoding="utf-8")
    rep = RakshaPipeline().run(inp, out)
    out_a = (out / "sanitized" / "a.txt").read_text(encoding="utf-8")
    out_b = (out / "sanitized" / "b.txt").read_text(encoding="utf-8")
    assert "Dr. Ramesh" in out_a and "C/O fever" in out_a and "S/o [RELATIVE_NAME]" in out_a
    assert "Priya Nair" not in out_b and "Parkinson's disease" in out_b and "Levodopa 100 mg" in out_b
    assert rep["counts"]["files_sanitized"] == 2


def test_doctor_policy_toggle_and_co_relative_vs_complaint():
    text = "Dr. Ramesh examined C/O Naresh Kumar for C/O fever."
    san_preserve = DetectionEngine(policy={"preserve_doctors": True}).clean_text_content(text)
    assert "Dr. Ramesh" in san_preserve
    assert "Naresh Kumar" not in san_preserve
    assert "C/O fever" in san_preserve

    san_redact_doc = DetectionEngine(policy={"preserve_doctors": False}).clean_text_content(text)
    assert "Dr. Ramesh" not in san_redact_doc
    assert "[DOCTOR_NAME]" in san_redact_doc


def test_multilingual_hinglish_hindi_and_kannada_plus_clinical_vitals():
    # Hinglish + clinical preservation
    hg = "Shahid sahab ka BP 120/80 hai. Tab Paracetamol 650 mg 1-0-1. SpO2 98%, HbA1c 7.8%."
    san_hg = DetectionEngine().clean_text_content(hg)
    assert "Shahid" not in san_hg
    assert "BP 120/80" in san_hg
    assert "Paracetamol 650 mg" in san_hg
    assert "1-0-1" in san_hg
    assert "SpO2 98%" in san_hg
    assert "HbA1c 7.8%" in san_hg

    # Hindi
    hi = "मरीज का नाम: सीता देवी\nमोबाइल: ९८७६५४३२१०\nडॉ. रमेश ने देखा।"
    san_hi = DetectionEngine().clean_text_content(hi)
    assert "सीता देवी" not in san_hi
    assert "9876543210" not in san_hi
    assert "डॉ. रमेश" in san_hi

    # Kannada
    kn = "ರೋಗಿ: ಪ್ರಿಯಾ ನಾಯರ್\nತಂದೆ: ನರೇಶ್ ಕುಮಾರ್\nಮೊಬೈಲ್: ೯೮೧೨೩೪೫೬೭೮\nಡಾ. ರಮೇಶ್ ಜ್ವರ ಪರೀಕ್ಷಿಸಿದರು."
    san_kn = DetectionEngine().clean_text_content(kn)
    assert "ಪ್ರಿಯಾ ನಾಯರ್" not in san_kn
    assert "ನರೇಶ್ ಕುಮಾರ್" not in san_kn
    assert "9812345678" not in san_kn
    assert "ಡಾ. ರಮೇಶ್" in san_kn
    assert "ಜ್ವರ" in san_kn


def test_structured_json_key_base64_fhir_csv_and_tsv(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-struct16-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    # JSON key + Base64
    b64 = base64.b64encode(b"Patient Priya Nair has fever; Mob: 9876543210; Levodopa 100 mg.").decode("ascii")
    (inp / "key_and_b64.json").write_text(
        json.dumps({
            "Patient: Priya Nair | MRN=JJH-112233": {"diagnosis": "Parkinson's disease"},
            "attachment": {"contentType": "text/plain", "data": b64},
        }),
        encoding="utf-8",
    )

    # FHIR Patient
    (inp / "fhir.json").write_text(
        json.dumps({
            "resourceType": "Patient",
            "id": "p1",
            "name": [{"text": "Priya Nair"}],
            "telecom": [{"system": "phone", "value": "9876543210"}],
        }),
        encoding="utf-8",
    )

    # CSV and TSV
    (inp / "reg.csv").write_text(
        "patient_name,phone,diagnosis,medication,dosage\n"
        "Priya Nair,9876543210,Parkinson's disease,Levodopa 100 mg,1-0-1\n",
        encoding="utf-8",
    )
    (inp / "reg.tsv").write_text(
        "patient_name\tuhid\tdiagnosis\tdrug\n"
        "Priya Nair\tJJH-112233\tFever\tParacetamol 650 mg\n",
        encoding="utf-8",
    )

    rep = RakshaPipeline().run(inp, out)
    assert rep["counts"]["files_sanitized"] == 4

    san_key_json = json.loads((out / "sanitized" / "key_and_b64.json").read_text(encoding="utf-8"))
    assert "Priya Nair" not in json.dumps(san_key_json)
    assert "JJH-112233" not in json.dumps(san_key_json)
    decoded_b64 = base64.b64decode(san_key_json["attachment"]["data"]).decode("utf-8")
    assert "Priya Nair" not in decoded_b64
    assert "9876543210" not in decoded_b64
    assert "Levodopa 100 mg" in decoded_b64

    san_fhir = (out / "sanitized" / "fhir.json").read_text(encoding="utf-8")
    assert "Priya Nair" not in san_fhir and "9876543210" not in san_fhir

    san_csv = (out / "sanitized" / "reg.csv").read_text(encoding="utf-8")
    assert "Parkinson's disease" in san_csv and "Levodopa 100 mg" in san_csv and "1-0-1" in san_csv

    san_tsv = (out / "sanitized" / "reg.tsv").read_text(encoding="utf-8")
    assert "\t" in san_tsv and "Paracetamol 650 mg" in san_tsv
