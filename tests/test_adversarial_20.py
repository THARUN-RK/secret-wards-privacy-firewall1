"""Stage 8 test suite: 20 adversarial mixed-script, encoding, linkage, and security inputs."""
from __future__ import annotations

import base64
import datetime as dt
import json
from pathlib import Path

from backend.core.pipeline import RakshaPipeline


def test_20_adversarial_inputs_end_to_end(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-stage8-adversarial-secret-2026")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    # 01. Mixed English + Devanagari + Hinglish note
    (inp / "01_mixed_note.txt").write_text(
        "OPD NOTE\n"
        "Rameshji ko bukhar hai.\n"
        "Patient: Anita Deshmukh\n"
        "मरीज: अनीता देशमुख\n"
        "Diagnosis: Acute bronchitis; Tab Azithromycin 500 mg OD x 3 days.\n",
        encoding="utf-8",
    )

    # 02. Devanagari numerals for phone & Aadhaar
    (inp / "02_deva_digits.txt").write_text(
        "मोबाइल: +९१ ९८१२३ ४५६७८\nआधार: ३९७२ ०५८३ ९६२८\nDiagnosis: Gastritis\n",
        encoding="utf-8",
    )

    # 03. Verhoeff valid Aadhaar vs random non-Aadhaar 12-digit lab serial (no Aadhaar context)
    (inp / "03_verhoeff_vs_lab_id.txt").write_text(
        "Aadhaar: 397205839628\nAnalyzer Serial No 234567890129\nSpO2 99%\n",
        encoding="utf-8",
    )

    # 04. Insurance ID, PAN, ABHA number & ABHA address, Email
    (inp / "04_ids_pan_abha_ins.txt").write_text(
        "ABHA: 12-3456-7890-1234\nABHA Address: patient123@abdm\n"
        "PAN: ABCDE1234F\nPolicy: PMJAY-KA-889900\nEmail: demo.pt@example.org\n",
        encoding="utf-8",
    )

    # 05. Context traps: Dr., C/O complaint vs C/O relative, Parkinson's, Levodopa
    (inp / "05_context_traps.txt").write_text(
        "Consultant: Dr. Ramesh Verma (MD)\n"
        "Guardian: C/O Naresh Kumar\n"
        "Complaint: C/O fever x 3 days\n"
        "Diagnosis: Parkinson's disease\n"
        "Rx: Levodopa 100 mg, Dolo 650 mg BD x 5 days\n"
        "Labs: HbA1c 7.9%, BP 118/78 mmHg\n",
        encoding="utf-8",
    )

    # 06. Same patient as #01 across hospitals with HIV-unrelated lab + stay interval (hospital B CSV)
    (inp / "06_link_csv.csv").write_text(
        "patient_name,phone,age,district,admission_date,discharge_date,diagnosis\n"
        "Anita Deshmukh,9777766666,92,Unnao,2026-02-01,2026-02-10,Hypertension\n"
        "Kavita Rao,9111122222,42,Lucknow,2026-02-03,2026-02-06,Anaemia\n"
        "Sunita Joshi,9222233333,44,Lucknow,2026-02-05,2026-02-08,Anaemia\n",
        encoding="utf-8",
    )

    # 07. JSON with PII in key AND preserved medication.name AND shifted clinical dates
    (inp / "07_json_key_med_dates.json").write_text(
        json.dumps({
            "Patient: Anita Deshmukh | MRN=JJH-998811": {
                "phone": "9777766666",
                "visit_date": "2026-02-10",
                "follow_up_date": "2026-02-24",
            },
            "clinical": {"medication": {"name": "Metformin 500 mg", "dose": "1-0-1"}},
        }),
        encoding="utf-8",
    )

    # 08. Metadata uploaded_by / source_file / source_path scrubbing
    (inp / "08_metadata.json").write_text(
        json.dumps({
            "metadata": {
                "uploaded_by": "Sonia Kapoor",
                "source_file": "Discharge_Summary_Vikram_Rao_SNJ-26-011223.json",
                "source_path": "/hospital_x/Vikram_Rao/visit.json",
            },
            "diagnosis": "Bronchial asthma",
        }),
        encoding="utf-8",
    )

    # 09. Nested Base64-wrapped JSON attachment linking via same phone
    inner_json_09 = {
        "patient": {"full_name": "Anita Deshmukh", "phone": "+91 97777 66666"},
        "clinical": {"diagnosis": "Hypertension", "drug": "Telmisartan 40 mg"},
    }
    b64_09 = base64.b64encode(json.dumps(inner_json_09).encode("utf-8")).decode("ascii")
    (inp / "09_nested_b64_json.json").write_text(
        json.dumps({"attachment": {"contentType": "application/json", "data": b64_09}}),
        encoding="utf-8",
    )

    # 10. Base64 bomb (>2 MB decoded) -> must quarantine
    bomb_b64 = base64.b64encode(b"B" * (2 * 1024 * 1024 + 256)).decode("ascii")
    (inp / "10_b64_bomb.json").write_text(
        json.dumps({"contentType": "text/plain", "data": bomb_b64}),
        encoding="utf-8",
    )

    # 11. Disguised PKZIP inside .txt -> must quarantine
    (inp / "11_fake_zip.txt").write_bytes(b"PK\x03\x04malicious_archive_bytes")

    # 12. Excessive JSON nesting depth -> must quarantine with max_json_depth policy
    deep = "end"
    for _ in range(40):
        deep = {"nest": deep}
    (inp / "12_deep_json.json").write_text(json.dumps(deep), encoding="utf-8")

    # 13. Mislabeled JSON inside .csv -> must quarantine
    (inp / "13_mislabeled.csv").write_text('{"patient": "Leak Name"}', encoding="utf-8")

    # 14. CSV with literal person name header + protected Hindi/Hinglish headers
    (inp / "14_csv_headers.csv").write_text(
        "Karan Malhotra,Reg No,Janm Tithi,diagnosis\n"
        "9800011122,SNJ-26-554433,1980-04-04,Dengue\n",
        encoding="utf-8",
    )

    # 15. UTF-16 LE BOM TSV preserving Hindi clinical info
    tsv_15 = (
        "रोगी_का_नाम\tअस्पताल_आईडी\tगाँव\tनिदान\tदवा\n"
        "गीता चौहान\tUHID-880011\tमाधोपुर\tParkinson's disease\tLevodopa 100 mg\n"
    )
    (inp / "15_utf16_hindi.tsv").write_bytes(b"\xff\xfe" + tsv_15.encode("utf-16-le"))

    # 16. FHIR R4 Bundle with urn:uuid references, Organization, Practitioner, Condition
    (inp / "16_fhir_bundle.json").write_text(
        json.dumps({
            "resourceType": "Bundle",
            "type": "collection",
            "entry": [
                {
                    "fullUrl": "urn:uuid:patient-777",
                    "resource": {
                        "resourceType": "Patient",
                        "id": "patient-777",
                        "name": [{"text": "Deepak Nair"}],
                        "telecom": [{"system": "phone", "value": "9654321098"}],
                        "address": [{"line": ["Flat 9"], "city": "Bhimnagar", "postalCode": "560038"}],
                    },
                },
                {
                    "fullUrl": "urn:uuid:cond-777",
                    "resource": {
                        "resourceType": "Condition",
                        "subject": {"reference": "urn:uuid:patient-777"},
                        "code": {"text": "Type 2 diabetes mellitus"},
                    },
                },
                {"resource": {"resourceType": "Practitioner", "name": [{"text": "Dr. Anjali Rao"}]}},
                {"resource": {"resourceType": "Organization", "name": "City General Hospital"}},
            ],
        }),
        encoding="utf-8",
    )

    # 17 & 18. Twins sharing household phone + DOB + father -> MUST stay distinct
    (inp / "17_twin_a.json").write_text(
        json.dumps({
            "patient": {
                "full_name": "Rohan Kulkarni",
                "dob": "2016-09-12",
                "relative": "Mohan Kulkarni",
                "phone": "9888877777",
            },
            "clinical": {"diagnosis": "Asthma"},
        }),
        encoding="utf-8",
    )
    (inp / "18_twin_b.json").write_text(
        json.dumps({
            "patient": {
                "full_name": "Sohan Kulkarni",
                "dob": "2016-09-12",
                "relative": "Mohan Kulkarni",
                "phone": "9888877777",
            },
            "clinical": {"diagnosis": "Asthma"},
        }),
        encoding="utf-8",
    )

    # 19 & 20. Father / son sharing exact name & village -> MUST stay distinct
    (inp / "19_father.json").write_text(
        json.dumps({"patient": {"full_name": "Rajesh Gupta", "age": 66, "village": "Rampur"}}),
        encoding="utf-8",
    )
    (inp / "20_son.json").write_text(
        json.dumps({
            "patient": {
                "full_name": "Rajesh Gupta",
                "age": 38,
                "relative_name": "Rajesh Gupta",
                "village": "Rampur",
            }
        }),
        encoding="utf-8",
    )

    rep = RakshaPipeline(policy={"max_json_depth": 25, "k_anonymity_threshold": 2}).run(inp, out)

    # Counts & quarantine verification
    assert rep["counts"]["files_total"] == 20
    assert rep["counts"]["files_quarantined"] == 4
    assert rep["counts"]["files_sanitized"] == 16
    assert rep["counts"]["records_suppressed"] >= 1

    san_dir = out / "sanitized"
    assert not (san_dir / "10_b64_bomb.json").exists()
    assert not (san_dir / "11_fake_zip.txt").exists()
    assert not (san_dir / "12_deep_json.json").exists()
    assert not (san_dir / "13_mislabeled.csv").exists()

    # Check global leaks across ALL sanitized outputs
    all_san_text = "\n".join(p.read_text(encoding="utf-8") for p in san_dir.rglob("*") if p.is_file())
    for forbidden in (
        "Rameshji", "Anita Deshmukh", "अनीता देशमुख", "98123 45678", "3972 0583 9628",
        "397205839628", "12-3456-7890-1234", "patient123@abdm", "ABCDE1234F",
        "PMJAY-KA-889900", "demo.pt@example.org", "Naresh Kumar", "9777766666",
        "JJH-998811", "Sonia Kapoor", "Vikram_Rao", "SNJ-26-011223", "Karan Malhotra",
        "9800011122", "SNJ-26-554433", "गीता चौहान", "UHID-880011", "Deepak Nair",
        "9654321098", "Flat 9", "Bhimnagar", "560038", "Rohan Kulkarni", "Sohan Kulkarni",
        "Mohan Kulkarni", "9888877777",
    ):
        assert forbidden not in all_san_text

    # Check clinical & reference preservation
    assert "Dr. Ramesh Verma" in (san_dir / "05_context_traps.txt").read_text(encoding="utf-8")
    assert "C/O fever x 3 days" in (san_dir / "05_context_traps.txt").read_text(encoding="utf-8")
    assert "Parkinson's disease" in (san_dir / "05_context_traps.txt").read_text(encoding="utf-8")
    assert "Levodopa 100 mg" in (san_dir / "05_context_traps.txt").read_text(encoding="utf-8")
    assert "Metformin 500 mg" in (san_dir / "07_json_key_med_dates.json").read_text(encoding="utf-8")
    assert "Parkinson's disease" in (san_dir / "15_utf16_hindi.tsv").read_text(encoding="utf-8")
    assert "Levodopa 100 mg" in (san_dir / "15_utf16_hindi.tsv").read_text(encoding="utf-8")

    # Check FHIR references & orgs preserved, PIN masked
    fhir_out = json.loads((san_dir / "16_fhir_bundle.json").read_text(encoding="utf-8"))
    assert fhir_out["entry"][0]["fullUrl"] == "urn:uuid:patient-777"
    assert fhir_out["entry"][1]["resource"]["subject"]["reference"] == "urn:uuid:patient-777"
    assert fhir_out["entry"][2]["resource"]["name"][0]["text"] == "Dr. Anjali Rao"
    assert fhir_out["entry"][3]["resource"]["name"] == "City General Hospital"
    assert fhir_out["entry"][0]["resource"]["address"][0]["postalCode"] == "560XXX"

    # Check linkage + date interval preservation + nested base64 linkage + twin/father separation
    recs = [json.loads(l) for l in (out / "records.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    by_loc = {(r["file"], r["loc"]): r["patient"] for r in recs}

    # Anita Deshmukh linked across CSV (#06 row:0), JSON (#07 doc), Base64 JSON (#09 doc)
    p06 = by_loc[("sanitized/06_link_csv.csv", "row:0")]
    p07 = by_loc[("sanitized/07_json_key_med_dates.json", "doc")]
    p09 = by_loc[("sanitized/09_nested_b64_json.json", "doc")]
    assert p06 is not None and p06 == p07 == p09

    # Stay intervals & follow-up intervals exact across shifted dates
    csv06_row0 = (san_dir / "06_link_csv.csv").read_text(encoding="utf-8").splitlines()[1].split(",")
    adm_s = dt.date.fromisoformat(csv06_row0[4])
    dis_s = dt.date.fromisoformat(csv06_row0[5])
    assert (dis_s - adm_s).days == 9
    assert csv06_row0[2] == "[SUPPRESSED]"  # 92 -> 90+ rare combo with Unnao suppressed

    j07 = json.loads((san_dir / "07_json_key_med_dates.json").read_text(encoding="utf-8"))
    k07 = next(k for k in j07 if k != "clinical")
    vis_s = dt.date.fromisoformat(j07[k07]["visit_date"])
    fup_s = dt.date.fromisoformat(j07[k07]["follow_up_date"])
    assert vis_s == dis_s
    assert (fup_s - vis_s).days == 14

    # Twins must NOT merge; father/son must NOT merge
    p17 = by_loc[("sanitized/17_twin_a.json", "doc")]
    p18 = by_loc[("sanitized/18_twin_b.json", "doc")]
    assert p17 != p18 or (p17 is None and p18 is None)
    assert by_loc[("sanitized/19_father.json", "doc")] is None
    assert by_loc[("sanitized/20_son.json", "doc")] is None

    # Check analyzer serial without Verhoeff/Aadhaar context wasn't over-redacted
    assert "234567890129" in (san_dir / "03_verhoeff_vs_lab_id.txt").read_text(encoding="utf-8")
