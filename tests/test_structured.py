"""Stage 2 tests: Structured CSV/TSV, nested JSON, metadata, FHIR R4, and base64."""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from backend.core.pipeline import RakshaPipeline
from backend.detection.multilingual import DetectionEngine
from backend.utils.text import Base64BombError


def test_nested_json_keys_medication_and_metadata_bugs(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-structured-test-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    nested = {
        "resourceType": "PatientRecord",
        "metadata": {
            "uploaded_by": "Nisha Verma",
            "source_file": "patient_Aarav_Kulkarni_MRN-A-10021.json",
            "hospital": "Hospital C",
        },
        "patient": {
            "full_name": "Aarav Kulkarni",
            "mrn": "MRN-C-44019",
            "identifiers": {"aadhaar": "4321 8765 1098", "insurance_id": "INS-AX-778812"},
            "address": {"house": "House 17", "locality": "Lakshmi Layout", "village": "Kallapura", "pin": "560001"},
            "age": 42,
            "dob": "1984-03-12",
        },
        "clinical": {
            "diagnosis": "Type 2 diabetes",
            "medication": {"name": "Metformin 500 mg", "dose": "1-0-1"},
        },
    }
    (inp / "nested_patient_record.json").write_text(json.dumps(nested), encoding="utf-8")

    RakshaPipeline().run(inp, out)
    res = json.loads((out / "sanitized" / "nested_patient_record.json").read_text(encoding="utf-8"))

    # Bug 1: schema key 'mrn' must stay 'mrn', not become PSN-...
    assert "mrn" in res["patient"]
    # Bug 2: key 'village' must stay 'village', not 'vill[VILLAGE]'
    assert "village" in res["patient"]["address"]
    # Bug 3: medication name must stay 'Metformin 500 mg', not become PSN-...
    assert res["clinical"]["medication"]["name"] == "Metformin 500 mg"
    # Bug 4: metadata uploaded_by and source_file PII must not leak
    assert "Nisha Verma" not in json.dumps(res["metadata"])
    assert "Aarav_Kulkarni" not in json.dumps(res["metadata"])
    assert "MRN-A-10021" not in json.dumps(res["metadata"])


def test_csv_and_tsv_header_corruption_bugs(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-structured-test-secret")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    # Bug: 'village' mangled into 'vill[VILLAGE]', and benign Title Case headers mangled to 'patient_0'
    csv_txt = (
        "Reg No,Janm Tithi,Pin Code,village,birth_date,diagnosis\n"
        "JJH-0076928,27-10-1960,228076,Bhimnagar,1984-03-12,Dengue fever\n"
    )
    (inp / "patients.csv").write_text(csv_txt, encoding="utf-8")
    RakshaPipeline().run(inp, out)

    san_csv = (out / "sanitized" / "patients.csv").read_text(encoding="utf-8")
    header = san_csv.splitlines()[0]
    assert header == "Reg No,Janm Tithi,Pin Code,village,birth_date,diagnosis"
    assert "1984-03-12" not in san_csv


def test_fhir_references_and_base64_roundtrip():
    eng = DetectionEngine()
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "urn:uuid:patient-001",
                "resource": {
                    "resourceType": "Patient",
                    "id": "patient-001",
                    "name": [{"use": "official", "family": "Nair", "given": ["Priya"]}],
                },
            },
            {
                "fullUrl": "urn:uuid:condition-001",
                "resource": {
                    "resourceType": "Condition",
                    "subject": {"reference": "urn:uuid:patient-001"},
                    "code": {"text": "Iron deficiency anemia"},
                },
            },
        ],
    }
    cleaned = eng.clean_structured_value(bundle, patient_pseudonym="PSN-FHIR01")
    # Bug: PATIENT_PREFIX_PATTERN matches 'patient-001' because '-' is an optional prefix separator!
    assert cleaned["entry"][0]["fullUrl"] == "urn:uuid:patient-001"
    assert cleaned["entry"][1]["resource"]["subject"]["reference"] == "urn:uuid:patient-001"

    # Base64 attachment round-trip
    raw_msg = "Patient: Geeta Chauhan; MRN: JJH-0077132; Phone: +91 90011 22334; Diagnosis: asthma; Salbutamol 2 mg."
    b64 = base64.b64encode(raw_msg.encode("utf-8")).decode("ascii")
    att = {"contentType": "text/plain", "data": b64}
    cleaned_att = eng.clean_structured_value(att)
    decoded = base64.b64decode(cleaned_att["data"]).decode("utf-8")
    assert "Geeta Chauhan" not in decoded
    assert "JJH-0077132" not in decoded
    assert "90011 22334" not in decoded
    assert "asthma" in decoded
    assert "Salbutamol 2 mg" in decoded


def test_recursive_json_base64_bomb_and_depth_guards(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-structured-test-secret")
    eng = DetectionEngine()
    inner_json = {
        "patient": {"full_name": "Kiran Mehta", "mrn": "MRN-Z-9901"},
        "clinical": {"medication": {"name": "Atorvastatin 20 mg"}},
    }
    inner_b64 = base64.b64encode(json.dumps(inner_json).encode("utf-8")).decode("ascii")
    cleaned = eng.clean_structured_value(
        {"contentType": "application/json", "data": inner_b64},
        patient_pseudonym="PSN-KM99",
    )
    decoded_inner = json.loads(base64.b64decode(cleaned["data"]).decode("utf-8"))
    assert decoded_inner["patient"]["full_name"] == "PSN-KM99"
    assert decoded_inner["patient"]["mrn"] == "PSN-KM99"
    assert decoded_inner["clinical"]["medication"]["name"] == "Atorvastatin 20 mg"

    # >2 MB decoded payload must be rejected
    oversized_b64 = base64.b64encode(b"A" * (2 * 1024 * 1024 + 512)).decode("ascii")
    with pytest.raises(Base64BombError):
        eng.clean_structured_value({"contentType": "text/plain", "data": oversized_b64})

    # >3 nested base64 layers must be rejected
    layer = "Patient: Test Name, MRN: SNJ-11-223344"
    for _ in range(4):
        layer = base64.b64encode(layer.encode("utf-8")).decode("ascii")
    with pytest.raises(Base64BombError):
        eng.clean_structured_value({"contentType": "text/plain", "data": layer})

    # Pipeline quarantines file containing a base64 bomb cleanly
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()
    (inp / "bomb.json").write_text(
        json.dumps({"attachment": {"contentType": "text/plain", "data": oversized_b64}}),
        encoding="utf-8",
    )
    rep = RakshaPipeline().run(inp, out)
    assert rep["counts"]["files_quarantined"] == 1
    assert rep["files"][0]["status"] == "quarantined"


def test_csv_header_pii_redacted_while_fhir_clinical_resources_preserved(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-structured-test-secret")
    eng = DetectionEngine()
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {"resource": {"resourceType": "Organization", "name": "Apex Care Hospital"}},
            {"resource": {"resourceType": "Practitioner", "name": [{"text": "Dr. Meera Iyer"}]}},
            {
                "resource": {
                    "resourceType": "Observation",
                    "code": {"text": "Hemoglobin A1c"},
                    "valueQuantity": {"value": 7.4, "unit": "%"},
                }
            },
        ],
    }
    res = eng.clean_structured_value(bundle, patient_pseudonym="PSN-FHIR99")
    assert res["entry"][0]["resource"]["name"] == "Apex Care Hospital"
    assert res["entry"][1]["resource"]["name"][0]["text"] == "Dr. Meera Iyer"
    assert res["entry"][2]["resource"]["code"]["text"] == "Hemoglobin A1c"
    assert res["entry"][2]["resource"]["valueQuantity"] == {"value": 7.4, "unit": "%"}

    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()
    (inp / "hdr.csv").write_text("Aarav Kulkarni,diagnosis\n9812345670,Asthma\n", encoding="utf-8")
    RakshaPipeline().run(inp, out)
    san_hdr = (out / "sanitized" / "hdr.csv").read_text(encoding="utf-8")
    assert "Aarav Kulkarni" not in san_hdr
    assert "Asthma" in san_hdr
