# RAKSHA — Stage 1 Comprehensive Diagnosis Report

*(Diagnosis only. Zero source or dataset files were modified during this stage.)*

---

## 1. Repository & Environment Map

During Stage 1 inspection, both the **active RAKSHA project** (`C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards`) and the **organizer reference / starter lab artifacts** (`C:\Users\tharu\Secret-Wards-ToolKit`, `C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit`, and `C:\Users\tharu\OneDrive\Documents\raksha_lab_dataset`) were mapped:

### A. Active Project (`C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards`)
- **Manifest & Entry Points:**
  - `raksha.toml`: `[submission] run = "python main.py --input {input} --output {output}"`
  - `main.py`: `load_policy()` (L25–42), `main()` (L45–73) → invokes `RakshaPipeline`
  - `backend/server.py`: `RakshaApiHandler` (L68–462), `RakshaHTTPServer` (L465–467), `run_server()` (L470–477)
- **Pipeline Stages (`backend/core/pipeline.py`):**
  - `RakshaPipeline.run()` (L118–485):
    - Pass 1 (L140–279): Sorted file walk, extension check (`.csv`, `.tsv`, `.json`, `.txt`), `decode_bytes()`, CSV/TSV/JSON/TXT parsing, `IdentityResolver.register_record()`
    - Pass 2 (L284): `IdentityResolver.resolve_clusters()`
    - Pass 3 (L289–438): `sanitize_relative_path()` (L70–95), table header cleaning (L304–314), structured/free-text redaction + date shifting, UTF-8 export
    - Pass 4 (L440–485): `records.jsonl` & `report.json` writer
- **Detectors & Gazetteers (`backend/detection/`):**
  - `patterns.py`: `PHONE_PATTERN` (L7), `AADHAAR_PATTERN` (L11), `AADHAAR_MASKED_PATTERN` (L15), `ABHA_NUMBER_PATTERN` (L19), `ABHA_ADDRESS_PATTERN` (L23), `PAN_PATTERN` (L27), `EMAIL_PATTERN` (L31), `MRN_PATTERN` (L36–51), `PIN_PATTERN` (L54), `PATIENT_PREFIX_PATTERN` (L59–61), `NOTE_FOR_PATTERN` (L63–65), `RELATIVE_PREFIX_PATTERN` (L67–69), `VILLAGE_PREFIX_PATTERN` (L71–73), `HOUSE_PREFIX_PATTERN` (L75–77), `DATE_PATTERN` (L80–82)
  - `gazetteer.py`: `PRESERVED_DISTRICTS` (L9–15), `DOCTOR_PREFIXES` (L18–20), `CLINICAL_COMPLAINTS` (L23–31), `DOSAGE_FREQUENCY_TERMS` (L34–39), `RELATIONSHIP_MARKERS_EN/HI` (L42–52)
  - `multilingual.py`: `DEVA_DIGIT_MAP` (L38), `COLUMN_CATEGORIES` (L41–106), `classify_column()` (L109–123), `DetectionEngine.clean_text_content()` (L234–522), `DetectionEngine.clean_structured_value()` (L524–799)
- **Parsers & Text Utils:**
  - `backend/ingestion/encoding.py`: `decode_bytes()` (L5–49) — UTF-8 BOM, UTF-16 LE/BE, UTF-8, cp1252, latin-1
  - `backend/utils/text.py`: `normalize_text()` (L14), `encode_crockford()` (L21), `process_base64_chunks()` (L30–47), `is_devanagari()` (L50)
- **Linkage (`backend/linkage/resolver.py`):**
  - `DisjointSet` (L23–49), `IdentityResolver.extract_evidence()` (L66–210), `register_record()` (L212–237), `resolve_clusters()` (L239–256), `get_canonical_patient_key()` (L258–303)
- **Privacy & Security (`backend/privacy/`, `backend/security/`):**
  - `security/crypto.py`: `get_secret()` (L17–26), `derive_pseudonym()` (L29–42), `derive_date_shift_days()` (L45–55), `sha256_bytes()` (L58–60)
  - `privacy/pseudonyms.py`: `get_patient_pseudonym()` (L7–14)
  - `privacy/dateshift.py`: `parse_date_with_format()` (L13–24), `shift_date_by_days()` (L33–40), `shift_iso_timestamp()` (L43–50), `shift_date_string()` (L53–62)
  - `privacy/generalization.py`: `generalize_age()` (L5–14), `mask_pin_code()` (L17–25), `suppress_rare_quasi_identifiers()` (L28–47)
- **Package Stubs (empty `__init__.py` only):** `backend/api/`, `backend/reporting/`, `backend/validation/`
- **Frontend:** `frontend/index.html` & `index.html`
- **Tests (`tests/`):** `test_detection.py`, `test_linkage.py`, `test_privacy.py`, `test_pipeline_contract.py`, `test_server.py`, `test_adversarial.py`

### B. Organizer Toolkit, Starter & Lab Sample Data
- `C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit\` (and `C:\Users\tharu\Secret-Wards-ToolKit\`):
  - **Validators:** `validate_output.py`, `check_dev.py`, `check_submission.py`
  - **Contract Spec:** `docs/SPEC.md`, `docs/SCORING.md`, `docs/ATTACKS.md`, `docs/DATASET.md`
  - **Practice Dataset:** `dev/input/` (200 files) + `dev/truth/truth.json`
  - **Starter Skeleton:** `starter/main.py`
- **10-File / 15-Record Lab Dataset (`C:\Users\tharu\OneDrive\Documents\raksha_lab_dataset\input`):**
  - `clean_clinical_reference.txt`, `hospital_a/attachment_with_encoded_text.json`, `hospital_a/registration_patients.csv`, `hospital_b/fhir_bundle.json`, `hospital_b/outpatient_claims.csv`, `hospital_c/nested_patient_record.json`, `hospital_c/note_shahid_sahab.txt`, `hospital_c/हिंदी_रजिस्ट्रेशन.tsv` (UTF-16LE), `hospital_d/Discharge_Summary_Fatima_Bano_SNJ-26-064508.txt`, `hospital_d/patient_name_in_json_key.json`.
  - *(Note: `C:\Users\tharu\Secret-Wards-ToolKit\lab_output\` contains a prior run of `starter/main.py` on these 10 files / 15 records.)*

---

## 2. Official Output Contract & Validator Summary

Per `C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit\docs\SPEC.md` and `validate_output.py`:

- **Output Tree (`SPEC.md` §4):**
  - `{output}/sanitized/`: Valid UTF-8 sanitized mirror of `.csv`, `.tsv`, `.json`, and `.txt` inputs. Preserves CSV delimiter, column structure (renaming headers only if they contain PII), valid JSON structure/types, and valid FHIR R4 Bundle references. Filenames containing PII must be renamed and mapped in `report.json`. Unsupported/malformed/empty files must be quarantined and never copied into `sanitized/`.
  - `{output}/report.json` (`SPEC.md` §5):
    - `"schema": "raksha-report/1"`
    - `"files"`: array covering every input file by `"input_sha256"`, `"output"` (`"sanitized/..."` or `null`), `"status"` in `{"sanitized", "quarantined", "suppressed"}`, plus `"reason"` on quarantined entries. Never includes raw input filenames.
    - `"counts"`: `files_total`, `files_sanitized`, `files_quarantined`, `records_processed`, `identifiers_detected`, `records_linked`, `records_generalized`, `records_suppressed`, `records_quarantined`.
    - `"entities"`, `"timing": {"seconds": float}`, `"resources": {"peak_rss_mb": float}`.
  - `{output}/records.jsonl` (`SPEC.md` §6):
    - One JSON line per exported patient-bearing record: `{"file": "sanitized/...", "loc": "row:N" | "/pointer/N" | "doc", "patient": "PSN-..." | null}`.
- **Official Validator (`C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit\validate_output.py`):**
  - Verifies existence of `sanitized/`, valid `report.json`, completeness of SHA-256 declarations (`L73–81`), valid `STATUSES` (`L16, L56`), existence of every declared sanitized file (`L63–64`), UTF-8 decodability (`L82–90`), presence of `counts`/`timing`/`resources` (`L65–72`), and valid `records.jsonl` JSON lines (`L91–115`).

---

## 3. Existing Tests & Official Validator Results (As-Is)

1. **Automated Unit/Integration/Adversarial Suite (`raksha-secret-wards/tests`):**
   - Command: `.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -p "test_*.py" -v`
   - Result: **`Ran 31 tests in 0.258s — OK`**
2. **Official Contract Validator on `dev/input` (`raksha-secret-wards/my_output`):**
   - Command: `validate_output.py --input ..\Secret-Wards-ToolKit\dev\input --output my_output`
   - Result: **`CONTRACT OK`**
3. **Practice Self-Check on `dev/input` (`check_dev.py --output my_output`):**
   - `PERSONAL DATA: 0 of 3230 pieces still visible (0.0% leaked)` across Latin, Devanagari, Hinglish, content, filename, base64, metadata, key, header.
   - `CANARIES: 0 of 4` | `MEDICAL DATA KEPT: 4829 of 4855 (99.5%)` | `PATIENT LINKING: precision 1.00, recall 0.90, F0.5 0.98 (0 wrongly merged)` | `RAW COPIES: 0`.
4. **Diagnostic Run (Read-Only into Temp Scratch) on Unseen Lab Dataset (`raksha_lab_dataset/input`):**
   - `files 10 sanitized 10 quarantined 0 records 15` | `validate_output.py`: **`CONTRACT OK`**.
   - **Exposed 8 real latent edge-case bugs in `raksha-secret-wards`** documented in §4 below.

---

## 4. Root-Cause Diagnosis of the 10 Observed Failures

Each of the 10 items is traced across **both** the `starter/main.py` lab run (`C:\Users\tharu\Secret-Wards-ToolKit\lab_output` — exact source of the 15-record symptoms) **and** the active `raksha-secret-wards` pipeline (verified on `dev/input` + `raksha_lab_dataset/input`):

| # | Observed Failure | Status | Verified Code Root Cause (`file + function + line`) |
|---|---|---|---|
| (1) | **Names visible in CSV/JSON** | **CONFIRMED** in `starter/main.py`; **UNCONFIRMED** in `raksha-secret-wards` *(except metadata `uploaded_by`)* | • `starter/main.py` (`PATTERNS` L98–104; `clean_text()` L115–120): only matches `(?<=name:)`, leaving `patient_name`, `patient_full_name`, `full_name` in CSV/JSON untouched.<br>• In `raksha-secret-wards`, `classify_column()` + `clean_structured_value()` (`backend/detection/multilingual.py:109–123, 732–734`) redact these. |
| (2) | **MRN/UHID exposed** | **CONFIRMED** in `starter/main.py`; **PARTIALLY CONFIRMED** in `raksha-secret-wards` *(Hindi TSV column + JSON `source_file`)* | • `starter/main.py` (`PATTERNS` L98–104): lacks MRN/UHID regexes.<br>• **In `raksha-secret-wards` (`raksha_lab_dataset`):** `multilingual.py:41–123` lacks Hindi `"अस्पताल_आईडी"` in `COLUMN_CATEGORIES["MRN"]`, AND substring fallback (`L121: if t in clean_h`) matches `"पता"` (ADDRESS) inside `"अस्पताल"` (`अस[पता]ल_आईडी`), turning `UHID-770031` into `[ADDRESS]` instead of `PSN-...`. |
| (3) | **Hindi/Hinglish names missed** | **CONFIRMED** in `starter/main.py`; **UNCONFIRMED** in `raksha-secret-wards` *(note minor over-eating on `NOTE\nShahid`)* | • `starter/main.py`: no Devanagari numeral/prefix rules or Hinglish honorific/postposition rules.<br>• **In `raksha-secret-wards`:** Devanagari & Hinglish names are redacted, **but** `HONORIFIC_SUFFIX_RE` (`multilingual.py:143–146`) uses `(?:\s+[A-Z][a-z]+)?` where `\s+` spans across `\n`, eating `NOTE\n` before `Shahid sahab`. |
| (4) | **Relative names unprotected** | **CONFIRMED** in `starter/main.py`; **PARTIALLY CONFIRMED** in `raksha-secret-wards` *(sentence over-eating)* | • `starter/main.py`: no `S/o`, `D/o`, `W/o`, `Attendant` rules.<br>• **In `raksha-secret-wards`:** relative names are redacted (`0/232` leaked), **but** `RELATIVE_PREFIX_PATTERN` (`patterns.py:67–69`) matches to EOL (`[^\n,;|/()\t]+`), swallowing trailing Hinglish words in `"S/o Zubair Ahmed ne attendant ke roop mein baat ki."` → `"S/o [RELATIVE_NAME]"`. |
| (5) | **Address/village/PIN/DOB exposed** | **CONFIRMED** in `starter/main.py`; **PARTIALLY CONFIRMED** in `raksha-secret-wards` (`birth_date` leaked & `"village"` header mangled) | • `starter/main.py`: zero address/village/PIN/DOB patterns.<br>• **In `raksha-secret-wards` (`raksha_lab_dataset`):**<br>  1) **`birth_date` leaked raw (`1984-03-12`)** in `outpatient_claims.csv` because `COLUMN_CATEGORIES["DOB"]` (`multilingual.py:92–96`) has `"birthdate"` (no underscore), so `"birthdate" in "birth_date"` (`L121`) is False!<br>  2) **Header/key mangling (`vill[VILLAGE]`):** `VILLAGE_PREFIX_PATTERN` (`patterns.py:72`) has optional `[:=\-]?`, matching `"vill"` inside `"village"` and replacing `"age"` with `"[VILLAGE]"`! |
| (6) | **JSON keys/metadata unprotected** | **CONFIRMED** in both `starter/main.py` **and** `raksha-secret-wards` (`nested_patient_record.json`) | • `starter/main.py` (`clean_value()`, L128–130): `clean_text(k)` misses patient/MRN keys and metadata.<br>• **In `raksha-secret-wards` (`multilingual.py`):**<br>  1) Lines 678–682 only scrub `"source_path"` inside `"_export_meta"`, leaving `"metadata": {"uploaded_by": "Nisha Verma", "source_file": "patient_Aarav_Kulkarni_MRN-A-10021.json"}` **completely exposed**!<br>  2) Line 694 (`elif (isinstance(v, str) and MRN_PATTERN.search(v))`) replaces the legitimate schema key `"mrn"` with `"PSN-QMFRQT"`! |
| (7) | **`patient=null` on all 15 records** | **CONFIRMED** in `starter/main.py`; **PARTIALLY CONFIRMED** in `raksha-secret-wards` *(base64 attachment only)* | • `starter/main.py`: `link_records()` (L135–142) returns `None`; `process_json()` / `process_text()` (L183, L190, L197) hardcode `"patient": None`.<br>• **In `raksha-secret-wards`:** 13/15 records link properly (`clean_clinical_reference.txt` is clean=null), **but** `attachment_with_encoded_text.json` (`Geeta Chauhan`, `JJH-0077132`) gets `patient: null` because `pipeline.py:251` feeds raw JSON text to `IdentityResolver.register_record()` without decoding base64 first. |
| (8) | **No cross-hospital linkage** | **CONFIRMED** in `starter/main.py`; **UNCONFIRMED** in `raksha-secret-wards` | • `starter/main.py`: `link_records()` is unimplemented.<br>• `raksha-secret-wards`: `IdentityResolver` (`backend/linkage/resolver.py`) links `Aarav Kulkarni`/`Aarav K.`, `Priya Nair` across CSV+FHIR, and `शाहिद मोहम्मद`/`Shahid sahab` across TSV+TXT (`0.90` recall / `1.00` precision on `dev/input`), while keeping distinct `Ramesh Kumar` patients separate. |
| (9) | **TSV clinical text corrupted (`Parkinson's disease`, `Levodopa`)** | **UNCONFIRMED** in byte output *(Windows console mojibake)*; **CONFIRMED** for JSON drug `"name"` & TSV headers in `raksha-secret-wards` | • In `lab_output/sanitized/document_000008.tsv` and `raksha-secret-wards` TSV output, `decode_bytes()` (`encoding.py:27–31`) decodes UTF-16LE and writes valid UTF-8 (`Parkinson's disease`, `Levodopa 100 mg` intact); garbled Devanagari appears only if a Windows console reads UTF-8 without `chcp 65001` / `-Encoding UTF8`.<br>• **Real clinical corruption in `raksha-secret-wards`:**<br>  1) **`nested_patient_record.json` `"medication": {"name": "Metformin 500 mg"}` → `{"name": "PSN-QMFRQT"}`!** (`multilingual.py:43` puts `"name"` in `PATIENT_NAME` with no parent-context guard).<br>  2) **`fhir_bundle.json` `"urn:uuid:patient-001"` → `"urn:uuid:patient-PSN-SKF7CB"`!** (`PATIENT_PREFIX_PATTERN` `patterns.py:60` matches `patient` + `-` + `001`).<br>  3) **CSV/TSV benign headers renamed (`Reg No` → `patient_0`, `Registration Date` → `patient_13` & `[DOB]`):** `pipeline.py:310` & `multilingual.py:94`. |
| (10) | **Report says `sanitized` despite residual PII** | **CONFIRMED** in `starter/main.py`; **PARTIALLY CONFIRMED** in `raksha-secret-wards` (`nested_patient_record.json`, `outpatient_claims.csv`) | • `starter/main.py:246` and `pipeline.py:419` unconditionally mark any parsed file `"sanitized"` even when residual PII slips through (as in `metadata.uploaded_by`, `metadata.source_file`, and `birth_date` on `raksha_lab_dataset`). |

*(Also noted: `backend/privacy/generalization.py:28–47` `suppress_rare_quasi_identifiers()` is not wired into `pipeline.py`, leaving `counts.records_suppressed` at `0`.)*

---

## 5. Shared Root Causes

1. **Regex Separator/Multiline Ambiguity (`patterns.py:60,68,72` & `multilingual.py:144`):**
   - Optional separators `[:=\-]?` (`VILLAGE_PREFIX_PATTERN` matching inside `"village"`), `-` matching inside URN UUIDs (`patient-001`), EOL greedy captures (`RELATIVE_PREFIX_PATTERN`), and `\s+` crossing newlines (`HONORIFIC_SUFFIX_RE` eating `NOTE\n`) cause both text mangling and clinical corruption.
2. **Context-Blind Column/Key Semantics (`multilingual.py:41–123, 694` & `pipeline.py:310`):**
   - `classify_column("name")` corrupts `medication.name` (`Metformin 500 mg`), `clean_structured_value` replaces key `"mrn"` when its value looks like an MRN, substring matching matches `"पता"` inside `"अस्पताल_आईडी"`, `"birthdate"` misses `"birth_date"`, `"registration date"` is mapped to `"DOB"`, and `pipeline.py:310` treats any two-word Title Case CSV header as a person name.
3. **Hardcoded Metadata Key Allowlist (`multilingual.py:678`):**
   - Only `"_export_meta"` / `"source_path"` were scrubbed, missing `"metadata"` (`"uploaded_by"`, `"source_file"`).
4. **Raw Pre-Decode Indexing (`pipeline.py:251`):**
   - `IdentityResolver.register_record()` scans raw JSON text before base64 decoding, preventing linkage for base64-only referral records.

---

## 6. Stage 2 Prioritized Implementation Plan

| Order | Task | Files Touched | Risk | Verification Method |
|---|---|---|---|---|
| **1** | **Fix Context-Blind Column/Key Mapping & Clinical Corruption:** Scope `PATIENT_NAME` `"name"` away from clinical parents (`medication`, `drug`, `procedure`, `lab`); protect schema keys (`"mrn"`, `"patient_id"`) from key-value MRN swapping; add `"birth_date"` to `DOB`; add `"अस्पताल_आईडी"` / `"uhid"` word-safe rules avoiding `"पता"` inside `"अस्पताल"`; move `"registration date"` out of `DOB`; check `classify_column(h)` before renaming CSV headers. | `backend/detection/multilingual.py`, `backend/core/pipeline.py` | Low–Medium (verify no false negatives on `patient_index.json` keys or CSV `DOB` columns) | Unit tests for `medication.name`, `birth_date`, `अस्पताल_आईडी`, `jeevanjyoti_patients.tsv` headers + `check_dev.py` (`0%` leaks, `>=99.5%` medical kept). |
| **2** | **Tighten Regex Boundaries (`patterns.py`, `multilingual.py`):** Require separator/word boundary in `VILLAGE_PREFIX_PATTERN` (don't match `"village"`); exclude URN `urn:uuid:` from `PATIENT_PREFIX_PATTERN`; replace `\s` with `[ \t]` in `HONORIFIC_SUFFIX_RE` so it never crosses `\n`; stop `RELATIVE_PREFIX_PATTERN` before Hinglish clause markers (`\bne\b`, `\bka\b`, `\bki\b`, `\bke\b`, `\bko\b`). | `backend/detection/patterns.py`, `backend/detection/multilingual.py` | Medium (re-check `dev/input` discharge summaries & Hindi notes) | Unit tests on `note_shahid_sahab.txt`, `fhir_bundle.json` (`urn:uuid:patient-001`), `village` header + `check_dev.py`. |
| **3** | **Scrub Generic `metadata` Objects (`uploaded_by`, `source_file`, etc.):** Generalize metadata key inspection beyond `"_export_meta"` / `"source_path"` to scrub person names, filenames containing PII/MRNs inside `"metadata"` dicts. | `backend/detection/multilingual.py` | Low | Unit & lab test on `nested_patient_record.json` verifying `"Nisha Verma"` and `"Aarav_Kulkarni_MRN-A-10021"` are removed. |
| **4** | **Decode Base64 Before Linkage Pass (`pipeline.py`):** Extract decodable UTF-8 base64 payloads when calling `IdentityResolver.register_record()` so base64-only referral notes link cross-hospital. | `backend/core/pipeline.py` | Low | Test `attachment_with_encoded_text.json` receives `PSN-...` + `validate_output.py`. |
| **5** | **Wire Rare Quasi-Identifier Suppression & Residual-PII Safety Check (`pipeline.py`, `generalization.py`):** Wire `suppress_rare_quasi_identifiers()` on tabular exports to report accurate `records_suppressed`. | `backend/core/pipeline.py`, `backend/privacy/generalization.py` | Medium (avoid suppressing preserved clinical fields) | `unittest` + `validate_output.py` + `check_submission.py --run` (`READY TO SUBMIT`). |

---

*End of Stage 1 Diagnosis. Stopping here as requested without modifying source code.*
