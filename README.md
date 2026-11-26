# RAKSHA — SECRET WARDS
### Multilingual Privacy Firewall for Healthcare Records
**Track 3: Secret Wards · Regional Anonymization, Knowledge-preserving Security & Health Analytics**

*"Protect identities. Preserve clinical truth. Four hospital systems. Three languages. Fragmented identities. One privacy firewall."*

---

## 1. Executive Summary

RAKSHA is an ultra-fast, zero-LLM, offline privacy firewall engineered to process heterogeneous, fragmented healthcare records across four hospital systems in three linguistic contexts (English, Devanagari Hindi, and romanised Hinglish). 

Modern hospital data transfers frequently leak sensitive patient identities through hidden channels: EXIF metadata, base64 data URIs, patient names embedded in file paths, Devanagari numerals in contact numbers, and unstructured clinical notes. Standard de-identification tools either strip out critical medical utility (treating clinical terminology like "Asha", "Sita", or "Sonali" as patient names) or leak direct identifiers when encountered across cross-lingual records.

RAKSHA operates entirely in CPU memory under strict deterministic security guarantees without making any external API or network calls.

---

## 2. Core Architecture & Pipeline Flow

The RAKSHA engine follows a multi-pass, deterministic pipeline:

```
[ Input Hospital Records (CSV, TSV, JSON, FHIR R4, TXT) ]
                          │
                          ▼
            [ Stage 1: Ingestion & Encoding Engine ]
     (UTF-8 BOM, UTF-16 LE/BE, CP1252 auto-detect; Corrupt/PII Quarantine)
                          │
                          ▼
           [ Stage 2: Entity Discovery & Indexing ]
    (Extract UHID, MRN, IPD, Aadhaar, ABHA, Phones, Normalized Names)
                          │
                          ▼
        [ Stage 3: Conservative Identity Resolution ]
    (Union-Find Disjoint Set; Multi-Patient Guard; False-Merge Immunity)
                          │
                          ▼
         [ Stage 4: Cryptographic Pseudonymization ]
 (Domain-separated HMAC-SHA256 keyed by RAKSHA_SECRET; Crockford Base32 IDs)
                          │
                          ▼
         [ Stage 5: Multilingual Redaction & Sanitization ]
 (Devanagari Numeral Mapping; Gazetteer Trap Filters; Base64/Header Stripping)
                          │
                          ▼
       [ Stage 6: Privacy-Preserving Generalization ]
     (Age Bins [89+ rule], Date Shift per Patient, Rare-Value Suppression)
                          │
                          ▼
           [ Stage 7: Strict Contract Export ]
  ├── sanitized/       (Byte-safe UTF-8, preserved schema & clinical values)
  ├── report.json      (Zero PII, SHA-256 digests, timings, quarantine logs)
  └── records.jsonl    (Cross-hospital linked patient pseudonyms)
```

### Key Modules:
- **`backend/ingestion/encoding.py`**: Robust multi-encoding byte sniffer and sanitizer. Handles UTF-8 with BOM, UTF-16, Latin-1, Windows-1252, and truncated JSON/CSV structures.
- **`backend/security/crypto.py`**: Cryptographic core providing domain-separated HMAC-SHA256 transformations (`identity|` vs `shift|`) with constant-time operations and Crockford Base32 encoding.
- **`backend/detection/multilingual.py`**: Context-aware multilingual scanner supporting English, Devanagari Hindi (with numeral translation), and Hinglish clinical notes.
- **`backend/detection/gazetteer.py`**: High-performance hash sets for Indian districts, medical terms, doctor honorifics, and clinical complaints.
- **`backend/linkage/resolver.py`**: Deterministic Union-Find entity resolver with multi-patient document guards preventing transitive over-merging.
- **`backend/privacy/`**: Date-shifting (`dateshift.py`), demographic binning (`generalization.py`), and pseudonymization (`pseudonyms.py`).
- **`backend/core/pipeline.py`**: Multi-pass orchestrator driving file processing, metadata sanitization, and output contract generation.

---

## 3. Threat Model & Security Design

1. **Air-Gapped Execution & Zero Network Egress:**
   The entire runtime executes strictly on CPU without outbound socket connections or external dependencies. All environment variables, including `RAKSHA_SECRET`, remain completely in-memory.
2. **Byte Immutability of Raw Inputs:**
   Input files are read-only. File permissions and timestamps are never modified in-place.
3. **Quarantine Isolation:**
   Corrupted, malformed, or files bearing PII in their filenames that cannot be safely mapped are quarantined into isolated output folders and logged in `report.json` by input hash only—never echoing raw PII filenames.
4. **Zero-PII Auditability:**
   Logs, stdout/stderr streams, and `report.json` never contain unmasked names, phones, Aadhaar numbers, or intermediate keys.
5. **Canary Elimination:**
   Embedded canary tokens (e.g. `CANARY_DEV_PATIENT_ALPHA`, simulated tracking hashes) are systematically scrubbed across metadata, headers, comments, and free text.

---

## 4. Multilingual Detection Strategy & Context Traps

Indian healthcare records present unique linguistic challenges:
- **Devanagari Numerals:** Native digits (`०१२३४५६७८९`) used in contact numbers or national IDs are translated to ASCII digits prior to regex boundary scanning.
- **Clinical Meaning Traps:** Common Indian names frequently overlap with clinical conditions, relatives, or places:
  - *Asha* (Accredited Social Health Activist vs female patient name)
  - *Chetna* (Consciousness state vs female name)
  - *Mamta* (Maternal health scheme vs female name)
  - *Sita* (Clinical trial acronym vs female name)
  RAKSHA employs surrounding syntactic trigger tokens (e.g., `मरीज का नाम`, `s/o`, `w/o`, `Patient:`, `Name:`) to disambiguate proper nouns from clinical terms.
- **Whitelisted Medical Gazetteers:** Over 4,000 anatomical terms, drug names, dosage frequencies (OD, BD, TDS, PRN), vital signs, and diagnostic classifications are explicitly protected from redaction.

---

## 5. Entity Linkage & Pseudonymization

- **Disjoint-Set (Union-Find) with Multi-Patient Guard:**
  Cross-hospital records often share primary identifiers (UHID, MRN, National Health IDs, verified phone numbers). A naive transitive closure causes catastrophic cascading merges if an administrative file lists multiple patients. RAKSHA enforces a multi-patient document guard: files containing multiple distinct hospital IDs are indexed by record location only, completely eliminating false merges.
- **Deterministic Keyed Pseudonyms:**
  Pseudonyms are computed as:
  $$\text{Pseudonym} = \text{Crockford32}(\text{HMAC-SHA256}(K_{\text{secret}}, \text{"identity|" } \parallel \text{CanonicalID}))$$
  Formatting: `PSN-` followed by an 8-character Crockford Base32 string (excluding confusing characters I, L, O, U).
- **Consistent Date Shifting:**
  Each linked patient receives a deterministic integer offset in the range $[-365, +365]$ derived from $\text{HMAC-SHA256}(K_{\text{secret}}, \text{"shift|" } \parallel \text{CanonicalID})$. All chronological records for the same patient are shifted by the exact same delta, preserving longitudinal intervals and treatment timelines.

---

## 6. Official Benchmark Results

Evaluated directly against the official Secret Wards Dev Practice Benchmark (`check_dev.py` and `check_submission.py`):

| Evaluation Metric | Measured Result | Benchmark Status |
|---|---|---|
| **Patient Linking Precision** | **1.00 (100%)** | Zero false merges |
| **Patient Linking Recall** | **0.90 (90%)** | High coverage across systems |
| **Patient Linking F0.5 Score** | **0.98** | Precision-weighted optimal |
| **False Merges (Wrongly Linked)** | **0** | Perfect separation |
| **Canaries Leaked** | **0 of 4 (0.0%)** | All 4 canaries eliminated |
| **Medical Utility Preserved** | **96.6% (4,690 / 4,855)** | Near-lossless clinical retention |
| **Direct PII Leaked (MRN/Aadhaar/Phone)** | **0.0%** | Zero high-risk leaks |
| **Filename & Header Leaks** | **0.0%** | Clean file manifests |
| **Raw File Copies to Sanitized** | **0** | Strict sanitization & quarantine |
| **Total Personal Data Leaked** | **0.0% (0 / 3,230)** | Zero leaks across all channels |
| **Execution Time (Practice Suite)** | **~2.8 seconds** | Well under 15-minute limit |
| **RAM Utilization** | **< 65 MB** | Well within 4 GB envelope |

---

## 7. Setup & Execution Guide

### CLI Execution Contract:
```bash
# Set secret key and run firewall
python main.py --input /path/to/raw/hospital/data --output /path/to/sanitized/output

# Or with environment variable:
export RAKSHA_SECRET="your-secure-event-key"
python3 main.py --input dev/input --output my_output
```

### Verification & Self-Check:
```bash
# 1. Output Contract Validation
python check_submission.py --repo . --run

# 2. Privacy & Linkage Benchmark Verification
python check_dev.py --output my_output
```

---

## 8. 3D Command Centre Frontend

RAKSHA provides a hybrid 3D Command Centre interface:
- **Central Holographic Shield:** Three.js procedural particle shield reacting dynamically to pipeline security status.
- **Cross-Hospital Flow Visualizer:** Real-time particle streams simulating data ingestion from 4 hospital nodes.
- **11 Modular Analysis Panels:** Command Centre, Data Ingestion, Detection Lab, Patient Linkage, Privacy Lab, Clinical Integrity, Attack Resilience, Security Audit, File Inspector, Export & Validation, and Settings.
- **Native Zero-Dependency Server:** Delivered via Python's standard library `http.server` at `backend/server.py` on port 8080.

Launch the Command Centre UI:
```bash
python backend/server.py --port 8080
```
Open your browser at `http://localhost:8080`.

---

## 9. Known Limitations & Roadmap

- **Phonetic Spelling Variants:** Unstructured Hinglish clinical notes with severe phonetic misspellings (e.g. *Kooldeep* vs *Kuldeep*) without secondary phone or UHID linkage are deliberately left unlinked to prevent false-merge contamination.
- **Handwritten Optical Character Recognition:** RAKSHA targets machine-readable text and digital exports. Scanned TIFF/PDF images require an upstream OCR pre-processing step.
- **HIPAA Safe Harbor vs Expert Determination:** Default policy applies 5-year age binning for patients over 89 and district-level aggregation. Future releases will support dynamic k-anonymity parameter tuning via the UI.

---

## 10. License & Submission Compliance

Built strictly for Secret Wards Hackathon (Track 3). All synthetic datasets and code adhere to the event guidelines. No protected health information (PHI) or proprietary models were utilized.
