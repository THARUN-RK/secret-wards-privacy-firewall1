# RAKSHA Final Verification & Audit Report

**Project:** RAKSHA — Multilingual Healthcare Privacy Firewall (Track 3: Secret Wards)  
**Repository:** `C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards`  
**Reference Toolkit:** `C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit`  
**Stages Completed:** Stages 1–8 (incremental repairs, zero LLM/external AI, CPU-only stdlib implementation)

---

## 1. Stage-by-Stage Engineering Summary

| Stage | Scope | Key Engineering Changes | Verification Outcome |
| :--- | :--- | :--- | :--- |
| **1–3** | Diagnosis, Failing Tests & Multilingual Detection | Documented root causes in `docs/DIAGNOSIS.md`; added Stage 2 failing reproduction tests; fixed Verhoeff Aadhaar validation, `INSURANCE_ID_PATTERN`, `अस्पताल_आईडी` vs `पता`, `birth_date`/`registration_date` classification, `Dr.`/`C/O` context disambiguation, `CLINICAL_COMPLAINTS` clinical guard, cross-line regex bounds, and Devanagari transliteration. | **PASS** — `pytest tests/test_detection_multilingual.py tests/test_context.py` (`5 passed`) |
| **4** | Structured JSON, CSV/TSV, FHIR R4 & Base64 | Fixed JSON schema key protection via `is_safe_structured_key()` (prevented `"mrn"` key corruption and prevented `classify_column` substring match from sparing `"Patient: ... \| MRN=..."` keys); added `parent_key` awareness for clinical `medication.name`; scrubbed `uploaded_by` and `source_file`/`source_path` metadata; preserved FHIR `urn:uuid:...` references, `Organization`, `Practitioner`, and `Observation`; fixed CSV/TSV Title Case header mangling; added bounded recursive Base64 cleaning (`MAX_BASE64_DECODED_BYTES = 2 MB`, `MAX_BASE64_DEPTH = 3`, `Base64BombError`); fixed Windows ctypes `GetCurrentProcess.restype`. | **PASS** — `pytest tests/test_structured.py tests/test_clinical_preservation.py` (`5 passed`) |
| **5** | Cross-Hospital Linkage & HMAC Pseudonyms | Diagnosed `patient=null` on starter output (unimplemented stub) and `att.json` `None` (un-decoded base64 & `structured_fields=None`); added schwa-aware Devanagari-to-Latin transliteration, phonetic/OCR folding (`rn -> m`, `vv -> w`, `cl -> d`), recursive nested-JSON/FHIR/base64 clue extraction; implemented conservative Fellegi-Sunter scoring with hard vetoes (divergent Aadhaar/ABHA/PAN, DOB/year/`age > 3` divergence, gender mismatch, incompatible first names, father/son asymmetry, ambiguous ties -> `None`); disambiguated shared family phones across distinct clusters; enforced loud `RuntimeError` when `RAKSHA_SECRET` is unset. | **PASS** — `pytest tests/test_linkage.py tests/test_privacy.py` (`17 passed`) |
| **6** | Privacy Transformations | Verified 5-year age bands with `90+` topcode (including narrative `"N-year-old"`/`"aged N"` and `age_sex` columns); wired configurable `pin_prefix_digits` masking (fixed variable `X` padding length in `mask_pin_code()`); extended HMAC per-patient clinical date shifting across CSV/JSON/FHIR/TXT preserving stay & follow-up intervals; wired `suppress_rare_quasi_identifiers()` (`k_anonymity_threshold`) into `RakshaPipeline` and reported exact `records_suppressed` counts. | **PASS** — `pytest tests/test_privacy.py tests/test_clinical_preservation.py tests/test_report.py` (`32 passed`) |
| **7** | Second-Pass Gate, Quarantine & Security | Built independent `backend/validation/gate.py` (`scan_sanitized_output`) scanning sanitized content, decoded base64, and filenames plus cross-checking source-extracted PII before allowing `status="sanitized"`; added symlink-escape check (`os.walk(..., followlinks=False)`), path-traversal check, streamed max-size limit (`max_file_size_mb`), disguised archive/binary magic-header blocking (`PK\x03\x04`, `\x1f\x8b`, `%PDF`, `MZ`, `\x7fELF`), and exact `records_quarantined` accounting. | **PASS** — `pytest tests/` (`57 passed in 1.22s`) |
| **8** | Full End-to-End Verification & Adversarial Testing | Tested all 200 official practice files, 10 custom lab files, pre-submit determinism/secret harness (`check_submission.py --run`), and 20 new adversarial inputs (`tests/test_adversarial_20.py`). Fixed non-Verhoeff Aadhaar extraction mismatch in `IdentityResolver` (`03_verhoeff_vs_lab_id.txt`), shared-phone twin pseudonym collision (`get_canonical_patient_key`), and delimiter/PII JSON keys (`hospital_d/patient_name_in_json_key.json`). | **PASS** — `pytest tests/` (`58 passed in 1.62s`), `CONTRACT OK`, `READY TO SUBMIT` |

---

## 2. Verification Results

### 2.1 Pytest Unit, Integration & Adversarial Suite
Command:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```
Result: **`58 passed in 1.62s`** (0 failed, 0 skipped) across:
- `tests/test_adversarial.py` (8 passed)
- `tests/test_adversarial_20.py` (1 comprehensive 20-input end-to-end suite passed)
- `tests/test_clinical_preservation.py` (3 passed)
- `tests/test_context.py` (2 passed)
- `tests/test_detection.py` (6 passed)
- `tests/test_detection_multilingual.py` (3 passed)
- `tests/test_linkage.py` (11 passed)
- `tests/test_pipeline_contract.py` (1 passed)
- `tests/test_privacy.py` (6 passed)
- `tests/test_report.py` (2 passed)
- `tests/test_security.py` (3 passed)
- `tests/test_server.py` (7 passed)
- `tests/test_structured.py` (5 passed)

### 2.2 Official Practice Dataset (`Secret-Wards-ToolKit/dev/input`, 200 Files)
Commands:
```powershell
python main.py --input ..\Secret-Wards-ToolKit\dev\input --output <out>
python ..\Secret-Wards-ToolKit\validate_output.py --input ..\Secret-Wards-ToolKit\dev\input --output <out>
python ..\Secret-Wards-ToolKit\check_dev.py --output <out>
```
Observed Results:
- **Output Contract (`validate_output.py`):** `CONTRACT OK` (`files 200 sanitized 193 quarantined 7 records 822`)
- **Personal Data Leaked (`check_dev.py`):** **`0 of 3230` (0.0% leaked)** across all 16 entity categories (`PATIENT_NAME` 0/962, `MRN` 0/850, `PHONE` 0/308, `RELATIVE_NAME` 0/232, `VILLAGE` 0/150, `HOUSE` 0/136, `PIN` 0/136, `DOB` 0/111, `LOCALITY` 0/103, `AADHAAR` 0/71, `LANDMARK` 0/64, `ABHA_NUMBER` 0/46, `INSURANCE_ID` 0/22, `PAN` 0/22, `AADHAAR_MASKED` 0/16, `EMAIL` 0/1), all scripts (`latin 0.0%, deva 0.0%, hinglish 0.0%`), and all channels (`content 0.0%, filename 0.0%, base64 0.0%, metadata 0.0%, key 0.0%, header 0.0%`).
- **Canaries:** `0 of 4` found in output folder.
- **Medical Data Preserved:** `4803 of 4855` (**98.9%** survived).
- **Patient Linkage:** `precision 1.00`, `recall 0.85`, **`F0.5 0.97`**, **`0` pseudonyms merging different people**.
- **Raw Copies of Broken/Unsupported Files:** `0`.
- **Report Counts:** `files_total=200`, `files_sanitized=193`, `files_quarantined=7`, `records_processed=822`, `identifiers_detected=4030`, `records_linked=750`, `records_generalized=367`, `records_suppressed=61`, `records_quarantined=0`.

### 2.3 Official Pre-Submit Harness (`check_submission.py --run`)
Observed Output:
- `exit code 0 in 12.7s`
- `output contract: CONTRACT OK`
- `same secret twice -> identical sanitized/ and records.jsonl`
- `different secret -> different output (pseudonyms / date shifts are keyed)`
- `RAKSHA_SECRET is never written to output or logs`
- `input folder left unchanged`
- Final Verdict: **`READY TO SUBMIT`**

### 2.4 Custom 10-File / 15-Record Lab Dataset (`raksha_lab_dataset/input`)
Whereas the baseline `Secret-Wards-ToolKit/starter/main.py` produced `"patient": null` on all 15 records, exposed original filenames (`Discharge_Summary_...`), leaked metadata/keys, and mangled structured text, the repaired RAKSHA pipeline produced:
- **Summary:** `files 10 sanitized 10 quarantined 0 records 15`, `identifiers_detected=81`, `records_linked=14`, `records_generalized=6`, `CONTRACT OK`, runtime `0.09s`, peak RSS `20.2 MB`.
- **Per-File Verification (PII-Free Summary):**
  1. `clean_clinical_reference.txt` -> `sanitized/clean_clinical_reference.txt` | `sanitized` | 1 record | `patient=null` | clinical dengue reference & `Paracetamol 650 mg` intact.
  2. `hospital_a/attachment_with_encoded_text.json` -> `sanitized/hospital_a/attachment_with_encoded_text.json` | `sanitized` | 1 record | linked `PSN-K15DJW` | base64 decoded, scrubbed, pseudonymized & re-encoded.
  3. `hospital_a/registration_patients.csv` -> `sanitized/hospital_a/registration_patients.csv` | `sanitized` | 3 records | `PSN-EY8EMD`, `PSN-GMGK9V`, `PSN-W4ETZK` | PINs `560XXX`–`572XXX`, doctors `Dr. Ramesh Rao`/`Dr. Meera Shah`/`Dr. S. Iyer` & drugs intact.
  4. `hospital_b/fhir_bundle.json` -> `sanitized/hospital_b/fhir_bundle.json` | `sanitized` | 1 record | cross-linked `PSN-GMGK9V` | `urn:uuid:patient-001` references, `Iron deficiency anemia`, `Ferrous sulfate 200 mg` (`0-1-0`) preserved.
  5. `hospital_b/outpatient_claims.csv` -> `sanitized/hospital_b/outpatient_claims.csv` | `sanitized` | 3 records | cross-linked `PSN-EY8EMD` & `PSN-GMGK9V`, plus `PSN-0KM8HG`.
  6. `hospital_c/nested_patient_record.json` -> `sanitized/hospital_c/nested_patient_record.json` | `sanitized` | 1 record | cross-linked `PSN-EY8EMD` | `uploaded_by` & `source_file` scrubbed; schema keys (`mrn`, `village`) preserved; `age` `"40-44"`; `clinical.medication.name` (`Metformin 500 mg`), `HbA1c` `7.8%`, `fasting_glucose` `142 mg/dL`, `C/O fever`, `Dr. Meera Shah` intact.
  7. `hospital_c/note_shahid_sahab.txt` -> `sanitized/hospital_c/note_shahid_sahab.txt` | `sanitized` | 1 record | cross-linked `PSN-F603G7` across Latin/Hinglish and Devanagari (`हिंदी_रजिस्ट्रेशन.tsv`) | `BP 117/82`, `103 F`, `Dr. Ramesh`, `Dolo 650 mg 1-0-1`, `C/O fever` intact.
  8. `hospital_c/हिंदी_रजिस्ट्रेशन.tsv` -> `sanitized/hospital_c/हिंदी_रजिस्ट्रेशन.tsv` | `sanitized` | 2 records | linked `PSN-F603G7` | Hindi headers, `Parkinson's disease`, `Levodopa 100 mg`, `1-0-1` intact.
  9. `hospital_d/Discharge_Summary_Fatima_Bano_SNJ-26-064508.txt` -> `sanitized/hospital_d/doc_59de63e8f3.txt` | `sanitized` | 1 record | `PSN-6JF54P` | filename anonymized; `Dr. Ramesh Srivastava`, `Dengue fever`, `Paracetamol 650 mg`, `Parkinson's disease` intact.
  10. `hospital_d/patient_name_in_json_key.json` -> `sanitized/hospital_d/patient_name_in_json_key.json` | `sanitized` | 1 record | `PSN-TENDYJ` | embedded `patient: ... | MRN=...` JSON key scrubbed (initially caught by Stage 7 gate, then repaired cleanly); clinical values & `clean_reference` intact.

### 2.5 CPU Runtime & Peak Memory Footprint
- **200-file dev corpus (`dev/input`, 822 records):** `13.19s` wall-clock (`12.7s` in pre-submit run), **peak RSS `25.5 MB`**, offline CPU-only.
- **10-file lab corpus (15 records):** `0.09s` wall-clock, **peak RSS `20.2 MB`**.

---

## 3. Honest Weaknesses, Limitations & Known Tradeoffs

1. **Cross-Hospital Linkage Recall (`0.85` at `1.00` Precision):** Conservative Fellegi-Sunter thresholds, twin/father-son collision vetoes, and tie-abstention prevent false patient merges (`0` wrongly merged on dev), at the cost of leaving ~15% of sparser cross-hospital pairs unlinked when files contain only weak/ambiguous clues or differing relative names without shared national/hospital/phone IDs.
2. **Medical Utility vs. Rare-QI Suppression (`98.9%` vs. `99.5%`):** Enabling default table-level k-anonymity rare-QI suppression (`k_anonymity_threshold = 2`) suppresses `61` rare `(age_band, district)` rows on `dev/input`, lowering `check_dev.py`'s preserved medical strings metric slightly from `4829/4855` (`99.5%`) to `4803/4855` (`98.9%`).
3. **Rule-Based Multilingual Detection:** Offline regex, transliteration, and gazetteer heuristics cannot recognize completely unprefixed, novel single-token person names or arbitrary out-of-vocabulary Hinglish syntax patterns outside known honorific/postposition/key contexts without a contextual prefix or schema column. When ambiguous, the Stage 7 verification gate prioritizes safety (quarantine) over silent leak claims only when extractable/pattern clues exist.
4. **Mandatory Secret Environment Variable (`RAKSHA_SECRET`):** Following strict no-hardcoded-key security, running `main.py` or `RakshaPipeline().run()` fails immediately with `RuntimeError` if `RAKSHA_SECRET` is unset or empty.
5. **Unstructured Free-Text Dates Without Explicit Anchors:** Deterministic date shifting shifts explicit structured clinical dates and labeled clinical header dates (Admission/Discharge/Visit/Follow-up/Lab/Sample dates), leaving unlabeled dates embedded inside free narrative sentences untouched unless preceded by a recognized clinical label.
6. **Non-Admin Windows Symlink Testing:** On restricted Windows accounts without Developer Mode / `SeCreateSymbolicLinkPrivilege`, `os.symlink` raises `OSError`, so external symlink-escape quarantine is fully exercised on privileged/POSIX runners and guarded gracefully in tests.
