"""Multilingual detection, normalization, and sanitation engine.

Distinguishes sensitive PII from preserved clinical entities in English,
Hindi (Devanagari), and Hinglish across structured and unstructured contexts.
"""
from __future__ import annotations

import base64
import binascii
import copy
import json
import re
from pathlib import Path
from typing import Any

from backend.detection.gazetteer import (
    CLINICAL_COMPLAINTS,
    DOCTOR_PREFIXES,
    PRESERVED_DISTRICTS,
)
from backend.detection.patterns import (
    AADHAAR_MASKED_PATTERN,
    AADHAAR_PATTERN,
    ABHA_ADDRESS_PATTERN,
    ABHA_NUMBER_PATTERN,
    EMAIL_PATTERN,
    HOUSE_PREFIX_PATTERN,
    INSURANCE_ID_PATTERN,
    MRN_PATTERN,
    PAN_PATTERN,
    PATIENT_PREFIX_PATTERN,
    NOTE_FOR_PATTERN,
    PHONE_PATTERN,
    PIN_PATTERN,
    RELATIVE_PREFIX_PATTERN,
    VILLAGE_PREFIX_PATTERN,
    is_valid_verhoeff,
)
from backend.privacy.dateshift import shift_date_by_days, shift_iso_timestamp
from backend.privacy.generalization import generalize_age, mask_pin_code
from backend.security.crypto import sha256_bytes
from backend.utils.text import (
    MAX_BASE64_DECODED_BYTES,
    MAX_BASE64_DEPTH,
    Base64BombError,
    process_base64_chunks,
)

# Devanagari digit translation table
DEVA_DIGIT_MAP = str.maketrans("०१२३४५६७८९", "0123456789")

# Column classifications for CSV/TSV and structured JSON objects
COLUMN_CATEGORIES = {
    "PATIENT_NAME": {
        "patient_name", "patient", "pt_name", "name", "full_name", "patient_full_name",
        "first_name", "last_name", "firstname", "lastname", "first", "last",
        "local", "naam", "नाम", "मरीज का नाम", "मरीज", "रोगी का नाम", "रोगी",
        "nam", "patientname"
    },
    "RELATIVE_NAME": {
        "relative_name", "father_name", "husband_name", "guardian", "care_of",
        "c_o", "relation_name", "relative", "attendant", "pita/pati ka naam",
        "pita/pati", "पिता का नाम", "पति का नाम", "guardian_name", "relativename"
    },
    "PHONE": {
        "phone", "mobile", "contact", "phone_number", "mobile_no", "contact_no",
        "mobile no", "callback", "मोबाइल", "फोन", "cell", "phoneno"
    },
    "AADHAAR": {
        "aadhaar", "aadhar", "uid", "aadhaar_no", "aadhar_number", "aadhaar no",
        "aadhar_no", "आधार", "national_id"
    },
    "ABHA": {
        "abha", "abha_number", "health_id", "abha_id", "abha_address", "abha no"
    },
    "PAN": {
        "pan", "pan_no", "pan_card", "payer_pan"
    },
    "INSURANCE_ID": {
        "policy_no", "policy_number", "pmjay_id", "insurance_id", "insurance_no",
        "claim_id", "bill_no"
    },
    "MRN": {
        "mrn", "uhid", "ipd_no", "opd_no", "reg_no", "patient_id", "patientid",
        "patient_ref", "hospital_id", "hospital_record_no", "registration_no",
        "admission_no", "reg no", "अस्पताल_आईडी", "पंजीकरण सं."
    },
    "VILLAGE": {
        "village", "address_village", "gram", "gaon", "mohalla", "गाँव", "ग्राम", "मोहल्ला",
        "village/mohalla"
    },
    "HOUSE": {
        "house", "house_no", "h_no", "flat", "street", "मकान", "address_line_1",
        "address_line_2", "h.no", "house no"
    },
    "ADDRESS": {
        "address", "pata", "पता", "street", "locality", "landmark", "ward",
        "residence", "city", "line"
    },
    "PIN": {
        "pin", "pincode", "postal_code", "zip", "पिन कोड", "पिन", "pin code"
    },
    "AGE": {
        "age", "age_sex", "age/sex", "age_yrs", "age_years", "age_in_years",
        "umar", "उम्र", "आयु"
    },
    "DOB": {
        "dob", "date_of_birth", "birth_date", "janm tithi", "जन्म तिथि",
        "dob (mm/dd/yyyy)", "birthdate"
    },
    "CLINICAL_DATE": {
        "registered (mm/dd/yyyy)", "reg date", "registration date", "registration_date",
        "registered_on", "admission_date", "discharge_date", "visit_date",
        "follow_up_date", "followup_date", "lab_date", "test_date",
        "sample_date", "collection_date"
    },
    "PRESERVED": {
        "diagnosis", "clinical_impression", "prescriptions", "chief_complaint", "symptoms",
        "vitals", "bp", "pulse", "spo2", "temperature", "temp", "lab_test", "result",
        "unit", "units", "drug", "medication", "dosage", "frequency", "instructions",
        "doctor_name", "physician", "treating_doctor", "dr_name", "district", "jila",
        "जिला", "tehsil", "तहसील", "hospital", "hospital_name", "gender", "sex",
        "ling", "लिंग", "package_code", "procedure", "amount_inr", "status",
        "test", "loinc", "value"
    }
}


def classify_column(header: str) -> str | None:
    """Classify a structured column header into a semantic category."""
    clean_h = re.sub(r"[_\s\-]+", "_", header.strip().lower())
    segments = [seg for seg in clean_h.split("_") if seg]
    for category, terms in COLUMN_CATEGORIES.items():
        if clean_h in terms:
            return category
        for t in terms:
            clean_t = re.sub(r"[_\s\-]+", "_", t)
            if clean_t == clean_h:
                return category
    for category in ("DOB", "CLINICAL_DATE", "MRN", "VILLAGE", "PATIENT_NAME", "RELATIVE_NAME", "ADDRESS", "PIN", "PHONE", "AADHAAR", "ABHA", "INSURANCE_ID"):
        for t in COLUMN_CATEGORIES[category]:
            clean_t = re.sub(r"[_\s\-]+", "_", t)
            if t.isascii():
                if clean_t in clean_h:
                    return category
            elif clean_t in segments:
                # Require whole underscore segment match for Devanagari (prevents 'पता' in 'अस्पताल')
                return category
    return None


PRESERVED_NAME_PARENTS = {
    "medication", "medications", "drug", "drugs", "medicine", "medicines",
    "prescription", "prescriptions", "hospital", "clinic", "facility",
    "organization", "practitioner", "doctor", "physician", "treating_doctor",
    "lab", "labs", "test", "tests", "lab_test", "diagnosis", "diagnoses",
    "condition", "conditions", "procedure", "procedures", "department", "ward",
    "clinical", "allergy", "allergies", "vaccine", "vaccination",
}
METADATA_PERSON_KEYS = {
    "uploaded_by", "created_by", "modified_by", "updated_by", "exported_by",
    "entered_by", "approved_by", "reviewed_by", "collected_by", "operator",
    "clerk", "uploader", "recorder", "prepared_by", "signed_by",
}
METADATA_FILENAME_KEYS = {
    "source_file", "source_path", "filename", "file_name", "original_filename",
    "original_path", "export_file", "attachment_name", "document_name",
}
FHIR_RESOURCE_TYPES = {
    "Patient", "Composition", "Encounter", "Condition", "Procedure",
    "Observation", "Bundle", "DocumentReference", "DiagnosticReport",
    "Organization", "Practitioner", "Medication", "MedicationRequest",
    "AllergyIntolerance", "Immunization",
}
SAFE_HEADER_WORDS = {
    "reg", "no", "pin", "code", "date", "birth", "age", "sex", "gender",
    "blood", "group", "unit", "units", "value", "result", "status", "type",
    "id", "name", "full", "first", "last", "address", "city", "state",
    "district", "hospital", "ward", "dept", "department", "test", "lab",
    "vital", "vitals", "dose", "dosage", "freq", "frequency", "note",
    "notes", "remark", "remarks", "visit", "tithi", "janm", "umar",
    "naam", "pata", "gaon", "jila", "admission", "discharge", "doctor",
    "physician", "chief", "complaint", "pulse", "rate", "temp", "spo2",
    "bp", "weight", "height", "diagnosis", "clinical", "record", "report",
    "file", "meta", "metadata", "source", "uploaded", "created",
}


def is_safe_structured_key(key: str) -> bool:
    """Return True when a JSON key or CSV/TSV column header is a benign schema identifier."""
    s = key.strip()
    if not s:
        return True
    # Reject explicit PII patterns or free-text key-value delimiters inside keys FIRST
    if (
        MRN_PATTERN.search(s)
        or PHONE_PATTERN.search(s)
        or ABHA_NUMBER_PATTERN.search(s)
        or PAN_PATTERN.search(s)
        or INSURANCE_ID_PATTERN.search(s)
        or EMAIL_PATTERN.search(s)
    ):
        return False
    if any(ch in s for ch in (":", "=", "|", "\n")):
        return False
    low = s.lower()
    if (
        s in FHIR_RESOURCE_TYPES
        or low in PRESERVED_NAME_PARENTS
        or low in METADATA_PERSON_KEYS
        or low in METADATA_FILENAME_KEYS
    ):
        return True
    # Exact schema header match only (never free-text phrases matching 'patient'/'mrn' substring)
    clean_h = re.sub(r"[_\s\-]+", "_", low)
    for terms in COLUMN_CATEGORIES.values():
        if low in terms or clean_h in terms:
            return True
        for t in terms:
            if re.sub(r"[_\s\-]+", "_", t) == clean_h:
                return True
    if re.fullmatch(r"[a-z_][a-z0-9_]*", s) or re.fullmatch(r"[a-z]+[A-Z][A-Za-z0-9]*", s):
        return True
    tokens = [tok.lower() for tok in re.split(r"[\s_\-]+", s) if tok]
    if tokens and all(tok in SAFE_HEADER_WORDS for tok in tokens):
        return True
    return False


def is_doctor_name(text: str) -> bool:
    """Check if the text represents a doctor's name which must be preserved."""
    norm = text.strip().lower()
    return any(norm.startswith(p) for p in DOCTOR_PREFIXES)


def is_clinical_complaint(text: str) -> bool:
    """Check if the text represents a medical complaint rather than personal name."""
    norm = text.strip().lower()
    return any(c in norm for c in CLINICAL_COMPLAINTS)


def is_preserved_district(text: str) -> bool:
    """Check if the text is a preserved administrative district name."""
    norm = text.strip().lower()
    return norm in PRESERVED_DISTRICTS


# Narrative & contextual patterns (use [ \t] so single-line name rules never span newlines)
HONORIFIC_SUFFIX_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?[ \t]+)?[A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+)?)[ \t]*(?:ji|sahab|bhai|didi|devi|ben|behen|behenji|sahiba)\b",
    re.I
)
ATTENDANT_POSSESSIVE_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?[ \t]+)?[A-Z][a-z]+)'s[ \t]*(?:attendant|relative|family|guardian)\b",
    re.I
)
NOTE_HEADER_REL_RE = re.compile(
    r"(?m)^((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?[ \t]+)?[A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+)?),[ \t]*([WSDC]/o)[ \t]+([A-Za-z \t]+?),"
)
WHATSAPP_SENDER_RE = re.compile(
    r"\[\d{1,2}/\d{1,2}/\d{2,4},[ \t]*[\d:]+[ \t]*(?:am|pm|AM|PM)?\][ \t]*([^:\n]+):"
)
CALL_BY_RE = re.compile(
    r"(?i)(?:called by|witnessed by|referred by|raised by)[ \t]+([A-Za-z]+(?:[ \t]+[A-Za-z]+)+)"
)
VISITOR_LOG_RE = re.compile(
    r"\b\d{1,2}:\d{2}[ \t]*-[ \t]*([A-Za-z]+(?:[ \t]+[A-Za-z]+)+)[ \t]*\((?:attendant|visitor|relative)"
)
HINGLISH_KCO = re.compile(
    r"\b\d{1,2}:\d{2}[ \t]*-[ \t]*([A-Z][a-z]*\.?(?:[ \t]+[A-Za-z]+)+)[ \t]*-[ \t]*K/C/O",
    re.I
)
HINDI_COMPLAINT_REPEAT = re.compile(
    r"([^\n\t]+?)[ \t]*को[ \t]*(\d+[ \t]*दिन[ \t]*से)"
)
HINDI_NAME_PREFIX = re.compile(
    r"(?:नाम|मरीज):[ \t]*([^\n\t]+?)(?=[ \t]+आयु|\n|$)"
)
HINDI_VILLAGE_PREFIX = re.compile(
    r"(?:ग्राम|गाँव):[ \t]*([^\n\t]+)"
)

# Additional patterns for discharge summary address components
DOB_LINE_PATTERN = re.compile(
    r"(?i)(DOB[ \t]*[:=\-][ \t]*)(?:\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|\d{4}[/\-]\d{2}[/\-]\d{2})"
)

ADDRESS_LINE_PATTERN = re.compile(
    r"(?i)(Address[ \t]*[:=\-][ \t]*)([^\n]+)"
)

ATTENDANT_LINE_PATTERN = re.compile(
    r"(?:[Aa]ttendant|[Aa]ccompanied[ \t]+by)[ \t]*[:=\-]?[ \t]*([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){0,3})((?:[ \t]*,[ \t]*(?:[Mm]ob\.?[ \t]*[\d\[\]PHONE ]+|son|daughter|wife|husband|brother|father|mother))?)"
)

# Landmark patterns (English and Hindi)
LANDMARK_EN_PATTERN = re.compile(
    r"(?i)\b(?:near|opp\.?|opposite|behind|beside|in front of|next to|adjacent to)\s+[A-Z][A-Za-z\s]{3,40}(?:Mandir|Masjid|Church|Gurudwara|School|College|Hospital|Temple|Market|Bhawan|Tank[i]?|Chowk|Gate|Bridge|Park|Ground|Station)\b"
)

LANDMARK_HI_PATTERN = re.compile(
    r"(?:[^\n,;]{2,30}(?:मंदिर|मस्जिद|स्कूल|भवन|चौक|गेट|पार्क|अस्पताल|बाज़ार|टंकी|तालाब)\s*(?:के\s*(?:पास|सामने|पीछे)|बगल\s*में|निकट)|(?:के\s*(?:पास|सामने|पीछे)|बगल\s*में|निकट)\s*[^\n,;]{2,30}(?:मंदिर|मस्जिद|स्कूल|भवन|चौक|गेट|पार्क|अस्पताल|बाज़ार|टंकी|तालाब))"
)

# Ward locality pattern (residential Ward 1, Ward 20, etc., excluding hospital Ward 4 (Medicine))
WARD_LOCALITY_PATTERN = re.compile(
    r"(?<!Ward/Bed:\s)\bWard\s+\d{1,3}\b(?!\s*\()", re.I
)

# Mohalla locality pattern
MOHALLA_PATTERN = re.compile(
    r"(?i)\bMohalla\s+[A-Za-z\s]+(?=\s*,|\s*$|\s*\n)"
)

# Hinglish informal name reference: "Brijesh babu", "Zainab amma", "Mohd. Shahid sahab", etc.
HINGLISH_INFORMAL_NAME_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?\s+)?[A-Z][a-z]{2,15})\s+(babu|amma|bhai|bhaiya|didi|behenji|behen|sahab|sahib|chacha|mausi|tai|bibi)\b",
    re.I
)

# Patient name followed by postposition and vitals: "Dinesh ka BP", "Mohd. Shahid ka BP"
NAME_POSTPOSITION_VITALS_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?\s+)?[A-Z][a-z]{2,15})\s+(?:ka|ki|ke|ko)\s+(?:BP|pulse|sugar|temp|fever|bukhar)\b",
    re.I
)


class DetectionEngine:
    """Modular engine to detect, count, and redact healthcare PII."""

    def __init__(self, policy: dict | None = None):
        self.policy = policy or {}
        self.entity_counts: dict[str, int] = {}

    def _record_detection(self, entity_type: str, count: int = 1):
        self.entity_counts[entity_type] = self.entity_counts.get(entity_type, 0) + count

    def clean_text_content(
        self,
        text: str,
        patient_pseudonym: str | None = None,
        date_shift_days: int = 0,
        _b64_depth: int = 0,
    ) -> str:
        """Sanitize free text notes, discharge summaries, and narrative sections."""
        if not text:
            return ""

        # Normalize Devanagari numerals for phone/identifier detection
        text = text.translate(DEVA_DIGIT_MAP)

        # Process embedded base64 blocks recursively (with size & depth guards)
        text = process_base64_chunks(
            text,
            lambda s: self.clean_text_content(
                s, patient_pseudonym, date_shift_days, _b64_depth=_b64_depth + 1
            ),
            _depth=_b64_depth,
        )

        # 1. Direct identifiers
        text, n = PHONE_PATTERN.subn("[PHONE]", text)
        if n:
            self._record_detection("PHONE", n)

        def repl_aadhaar(m: re.Match) -> str:
            raw_tok = m.group(0)
            digits = re.sub(r"\D", "", raw_tok)
            is_grouped = len(raw_tok) > 12
            pre = text[max(0, m.start() - 25):m.start()].lower()
            has_ctx = any(k in pre for k in ("aadhaar", "aadhar", "uid", "आधार"))
            if is_valid_verhoeff(digits) or is_grouped or has_ctx:
                self._record_detection("AADHAAR", 1)
                return "[AADHAAR]"
            return raw_tok

        text = AADHAAR_PATTERN.sub(repl_aadhaar, text)

        text, n = AADHAAR_MASKED_PATTERN.subn("[AADHAAR_MASKED]", text)
        if n:
            self._record_detection("AADHAAR_MASKED", n)

        text, n = ABHA_NUMBER_PATTERN.subn("[ABHA_NUMBER]", text)
        if n:
            self._record_detection("ABHA_NUMBER", n)
        text, n = ABHA_ADDRESS_PATTERN.subn("[ABHA_NUMBER]", text)
        if n:
            self._record_detection("ABHA_NUMBER", n)

        text, n = PAN_PATTERN.subn("[PAN]", text)
        if n:
            self._record_detection("PAN", n)

        text, n = INSURANCE_ID_PATTERN.subn("[INSURANCE_ID]", text)
        if n:
            self._record_detection("INSURANCE_ID", n)

        text, n = EMAIL_PATTERN.subn("[EMAIL]", text)
        if n:
            self._record_detection("EMAIL", n)

        text, n = MRN_PATTERN.subn("[MRN]", text)
        if n:
            self._record_detection("MRN", n)

        # 1b. DOB lines in discharge summaries: "DOB: 12/04/1977"
        text, n = DOB_LINE_PATTERN.subn(lambda m: f"{m.group(1)}[DOB]", text)
        if n:
            self._record_detection("DOB", n)

        # 1c. Address line in discharge summaries
        text = ADDRESS_LINE_PATTERN.sub(lambda m: f"{m.group(1)}[ADDRESS]", text)

        # 1d. Attendant lines: "Attendant: Naresh Chauhan, Mob. ..."
        def repl_attendant(m: re.Match) -> str:
            self._record_detection("RELATIVE_NAME", 1)
            rest = m.group(2) if m.group(2) else ""
            return f"{m.group(0)[:m.start(1)-m.start(0)]}[RELATIVE_NAME]{rest}"
        text = ATTENDANT_LINE_PATTERN.sub(repl_attendant, text)

        # 1e. Landmark patterns (English and Hindi)
        text, n = LANDMARK_EN_PATTERN.subn("[LANDMARK]", text)
        if n:
            self._record_detection("LANDMARK", n)
        text, n = LANDMARK_HI_PATTERN.subn("[LANDMARK]", text)
        if n:
            self._record_detection("LANDMARK", n)

        # 1f. Locality: "Ward NN" pattern
        text, n = WARD_LOCALITY_PATTERN.subn("[LOCALITY]", text)
        if n:
            self._record_detection("LOCALITY", n)

        # 1g. Mohalla locality
        text, n = MOHALLA_PATTERN.subn("[LOCALITY]", text)
        if n:
            self._record_detection("LOCALITY", n)

        # 2. Contextual Narrative Patterns
        # e.g. "Asha, W/o Kamal, discharged"
        def repl_note_header(m: re.Match) -> str:
            rel_marker = m.group(2).strip()
            self._record_detection("PATIENT_NAME", 1)
            self._record_detection("RELATIVE_NAME", 1)
            repl_pt = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            return f"{repl_pt}, {rel_marker} [RELATIVE_NAME],"

        text = NOTE_HEADER_REL_RE.sub(repl_note_header, text)

        # e.g. "Asha's attendant" -> "[PATIENT_NAME]'s attendant"
        def repl_possessive(m: re.Match) -> str:
            self._record_detection("PATIENT_NAME", 1)
            repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            return f"{repl}'s attendant"

        text = ATTENDANT_POSSESSIVE_RE.sub(repl_possessive, text)

        # e.g. "Asha ji", "Reena behenji", "Shahid sahab"
        def repl_honorific(m: re.Match) -> str:
            cand = m.group(1).strip()
            if not is_doctor_name(cand):
                self._record_detection("PATIENT_NAME", 1)
                repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
                return repl
            return m.group(0)

        text = HONORIFIC_SUFFIX_RE.sub(repl_honorific, text)

        # WhatsApp sender: [30/05/26, 9:32 pm] Kamal Bhaiya: <...>
        def repl_whatsapp(m: re.Match) -> str:
            full = m.group(0)
            sender = m.group(1).strip()
            if not is_doctor_name(sender):
                self._record_detection("RELATIVE_NAME", 1)
                return full.replace(sender, "[RELATIVE_NAME]")
            return full

        text = WHATSAPP_SENDER_RE.sub(repl_whatsapp, text)

        # "called by Kaveri Nambiar", "witnessed by Tsering Wangmo"
        def repl_call_by(m: re.Match) -> str:
            full = m.group(0)
            cand = m.group(1).strip()
            if not is_doctor_name(cand) and not is_clinical_complaint(cand):
                self._record_detection("PATIENT_NAME", 1)
                return full.replace(cand, "[PATIENT_NAME]")
            return full

        text = CALL_BY_RE.sub(repl_call_by, text)

        # "18:40 - Zorawar Qadri (attendant, bed 12)"
        def repl_visitor(m: re.Match) -> str:
            full = m.group(0)
            cand = m.group(1).strip()
            if not is_doctor_name(cand):
                self._record_detection("RELATIVE_NAME", 1)
                return full.replace(cand, "[RELATIVE_NAME]")
            return full

        text = VISITOR_LOG_RE.sub(repl_visitor, text)

        # Hinglish K/C/O
        def repl_kco(m: re.Match) -> str:
            self._record_detection("PATIENT_NAME", 1)
            repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            matched = m.group(0)
            name_part = m.group(1)
            return matched.replace(name_part, repl)

        text = HINGLISH_KCO.sub(repl_kco, text)

        # Hindi OPD Prescriptions
        def repl_hindi_complaint(m: re.Match) -> str:
            cand = m.group(1).strip()
            if not is_doctor_name(cand):
                self._record_detection("PATIENT_NAME", 1)
                repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
                return f"{repl} को {m.group(2)}"
            return m.group(0)

        text = HINDI_COMPLAINT_REPEAT.sub(repl_hindi_complaint, text)

        def repl_hindi_name(m: re.Match) -> str:
            cand = m.group(1).strip()
            if not is_doctor_name(cand):
                self._record_detection("PATIENT_NAME", 1)
                repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
                return f"नाम: {repl}"
            return m.group(0)

        text = HINDI_NAME_PREFIX.sub(repl_hindi_name, text)

        def repl_hindi_village(m: re.Match) -> str:
            cand = m.group(1).strip()
            if not is_preserved_district(cand):
                self._record_detection("VILLAGE", 1)
                return "ग्राम: [VILLAGE]"
            return m.group(0)

        text = HINDI_VILLAGE_PREFIX.sub(repl_hindi_village, text)

        # Contextual prefix redaction
        def replace_patient_prefix(m: re.Match) -> str:
            full = m.group(0)
            candidate = m.group(1).strip()
            if is_doctor_name(candidate) or is_clinical_complaint(candidate):
                return full
            self._record_detection("PATIENT_NAME", 1)
            replacement = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            prefix = full[: m.start(1) - m.start(0)]
            return f"{prefix}{replacement}"

        text = PATIENT_PREFIX_PATTERN.sub(replace_patient_prefix, text)

        def replace_note_for(m: re.Match) -> str:
            full = m.group(0)
            candidate = m.group(1).strip()
            if is_doctor_name(candidate) or is_clinical_complaint(candidate):
                return full
            self._record_detection("PATIENT_NAME", 1)
            replacement = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            return full.replace(candidate, replacement)

        text = NOTE_FOR_PATTERN.sub(replace_note_for, text)

        def replace_relative_prefix(m: re.Match) -> str:
            full = m.group(0)
            raw_cap = m.group(1)
            candidate = raw_cap.strip()
            if not candidate or is_clinical_complaint(candidate) or is_doctor_name(candidate):
                return full
            self._record_detection("RELATIVE_NAME", 1)
            prefix = full[: m.start(1) - m.start(0)]
            trailing_ws = raw_cap[len(raw_cap.rstrip(" \t")):]
            return f"{prefix}[RELATIVE_NAME]{trailing_ws}"

        text = RELATIVE_PREFIX_PATTERN.sub(replace_relative_prefix, text)

        def replace_village_prefix(m: re.Match) -> str:
            full = m.group(0)
            candidate = m.group(1).strip()
            if is_preserved_district(candidate):
                return full
            self._record_detection("VILLAGE", 1)
            prefix = full[: m.start(1) - m.start(0)]
            return f"{prefix}[VILLAGE]"

        text = VILLAGE_PREFIX_PATTERN.sub(replace_village_prefix, text)

        def replace_house_prefix(m: re.Match) -> str:
            full = m.group(0)
            self._record_detection("HOUSE", 1)
            prefix = full[: m.start(1) - m.start(0)]
            return f"{prefix}[HOUSE]"

        text = HOUSE_PREFIX_PATTERN.sub(replace_house_prefix, text)

        pin_prefix = int(self.policy.get("pin_prefix_digits", 3))
        def replace_pin(m: re.Match) -> str:
            val = m.group(0)
            self._record_detection("PIN", 1)
            return mask_pin_code(val, prefix_len=pin_prefix)

        text = PIN_PATTERN.sub(replace_pin, text)

        # Hinglish informal name references: "Brijesh babu", "Zainab amma", etc.
        def repl_hinglish_informal(m: re.Match) -> str:
            cand = m.group(1).strip()
            if is_doctor_name(cand) or is_clinical_complaint(cand):
                return m.group(0)
            self._record_detection("PATIENT_NAME", 1)
            repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            return repl + " " + m.group(2)
        text = HINGLISH_INFORMAL_NAME_RE.sub(repl_hinglish_informal, text)

        # Name followed by postposition and vitals: "Dinesh ka BP", "Anita ka BP"
        def repl_postposition_vitals(m: re.Match) -> str:
            cand = m.group(1).strip()
            if is_doctor_name(cand) or is_clinical_complaint(cand) or cand.lower() in ("patient", "review", "tablet", "tab", "inj"):
                return m.group(0)
            self._record_detection("PATIENT_NAME", 1)
            repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            return m.group(0).replace(cand, repl)
        text = NAME_POSTPOSITION_VITALS_RE.sub(repl_postposition_vitals, text)

        # Shift clinical dates deterministically if date_shift_days is set
        if date_shift_days:
            clinical_date_re = re.compile(
                r"(?i)((?:Date\s+of\s+(?:Admission|Discharge|Visit|Follow[\-\s]*up)|(?:Admission|Discharge|Visit|Follow[\-\s]*up|Lab|Sample|Test)\s+Date|Admitted\s+on|Discharged\s+on|Visited\s+on|Date|भर्ती\s+की\s+तारीख|छुट्टी\s+की\s+तारीख)\s*[:=\-]\s*)(\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|\d{4}[/\-]\d{2}[/\-]\d{2})"
            )
            text = clinical_date_re.sub(
                lambda m: f"{m.group(1)}{shift_date_by_days(m.group(2), date_shift_days)}",
                text,
            )

        # Generalize explicit age values in clinical headers and narrative phrasing (90+ topcode)
        band_w = int(self.policy.get("age_band_years", 5))
        age_header_re = re.compile(
            r"(?i)((?:Age(?:/Sex)?|आयु|उम्र)\s*[:=\-]\s*)(\d{1,3})(\s*(?:Yrs|yrs|Years|years|वर्ष)?(?:\s*/\s*[MFmf]| पुरुष| महिला)?)"
        )
        def repl_age_header(m: re.Match) -> str:
            age_n = int(m.group(2))
            self._record_detection("AGE", 1)
            return f"{m.group(1)}{generalize_age(age_n, band_w)}{m.group(3)}"
        text = age_header_re.sub(repl_age_header, text)

        age_phrase_re = re.compile(
            r"(?i)\b(\d{1,3})([ \t]*[-\s]?(?:year|yr)s?[ \t]*[-\s]?old)\b"
        )
        def repl_age_phrase(m: re.Match) -> str:
            age_n = int(m.group(1))
            if age_n > 125:
                return m.group(0)
            self._record_detection("AGE", 1)
            return f"{generalize_age(age_n, band_w)}{m.group(2)}"
        text = age_phrase_re.sub(repl_age_phrase, text)

        aged_re = re.compile(r"(?i)\b(aged[ \t]+)(\d{1,3})\b")
        def repl_aged(m: re.Match) -> str:
            age_n = int(m.group(2))
            if age_n > 125:
                return m.group(0)
            self._record_detection("AGE", 1)
            return f"{m.group(1)}{generalize_age(age_n, band_w)}"
        text = aged_re.sub(repl_aged, text)

        return text

    def _sanitize_attachment_payload(
        self,
        work: dict[str, Any],
        patient_pseudonym: str | None,
        date_shift_days: int,
        _depth: int,
    ) -> None:
        """Decode base64 attachment safely with bomb/depth guards and sanitize inner text/JSON."""
        raw_b64 = work["data"]
        compact_b64 = re.sub(r"\s+", "", raw_b64)
        if (len(compact_b64) * 3) // 4 > MAX_BASE64_DECODED_BYTES:
            raise Base64BombError("Base64 attachment exceeds maximum decoded size (2 MB)")

        pad = "=" * (-len(compact_b64) % 4)
        try:
            raw_bytes = base64.b64decode(compact_b64 + pad)
        except (binascii.Error, ValueError):
            return

        if len(raw_bytes) > MAX_BASE64_DECODED_BYTES:
            raise Base64BombError("Base64 attachment exceeds maximum decoded size (2 MB)")
        if raw_bytes.startswith(b"\x1f\x8b"):
            raise Base64BombError("Compressed payload inside base64 attachment rejected")
        if _depth >= MAX_BASE64_DEPTH:
            raise Base64BombError("Base64 attachment nesting depth exceeds limit")

        ct = str(work.get("contentType", "")).lower()
        is_text_like = any(t in ct for t in ("text/", "json", "xml", "fhir"))
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            if is_text_like:
                decoded = raw_bytes.decode("utf-8", "ignore")
            else:
                return

        if not is_text_like and any(ord(c) < 32 and c not in "\r\n\t" for c in decoded):
            return

        if "json" in ct or decoded.lstrip().startswith(("{", "[")):
            try:
                inner_obj = json.loads(decoded)
                cleaned_inner_obj = self.clean_structured_value(
                    inner_obj,
                    column_category=None,
                    patient_pseudonym=patient_pseudonym,
                    date_shift_days=date_shift_days,
                    _depth=_depth + 1,
                )
                cleaned_inner = json.dumps(cleaned_inner_obj, ensure_ascii=False)
            except json.JSONDecodeError:
                cleaned_inner = self.clean_text_content(
                    decoded, patient_pseudonym, date_shift_days, _b64_depth=_depth + 1
                )
        else:
            cleaned_inner = self.clean_text_content(
                decoded, patient_pseudonym, date_shift_days, _b64_depth=_depth + 1
            )

        work["data"] = base64.b64encode(cleaned_inner.encode("utf-8")).decode("ascii")

    def _sanitize_metadata_filename(self, raw_val: str) -> str:
        """Sanitize filename/path metadata so embedded names, MRNs, or paths never leak."""
        has_path_sep = "/" in raw_val or "\\" in raw_val
        has_pii_token = bool(
            MRN_PATTERN.search(raw_val)
            or PHONE_PATTERN.search(raw_val)
            or AADHAAR_PATTERN.search(raw_val)
            or PAN_PATTERN.search(raw_val)
            or INSURANCE_ID_PATTERN.search(raw_val)
            or re.search(r"[A-Z][a-z]+[_\-\s]+[A-Z][a-z]+", raw_val)
            or re.search(r"\d{4,}", raw_val)
        )
        if has_path_sep or has_pii_token:
            self._record_detection("PATIENT_NAME", 1)
            suffix = Path(raw_val.strip()).suffix
            digest = sha256_bytes(raw_val.encode("utf-8"))[:10]
            return f"document_{digest}{suffix}"
        return self.clean_text_content(raw_val)

    def clean_structured_value(
        self,
        value: Any,
        column_category: str | None = None,
        patient_pseudonym: str | None = None,
        date_shift_days: int = 0,
        parent_key: str | None = None,
        _depth: int = 0,
    ) -> Any:
        """Sanitize a structured field value based on its classified column."""
        if value is None:
            return None

        # Numbers & primitives
        if isinstance(value, (int, float, bool)):
            if column_category == "AGE":
                age_val = int(value)
                band_w = int(self.policy.get("age_band_years", 5))
                self._record_detection("AGE", 1)
                return generalize_age(age_val, band_w)
            elif column_category == "AADHAAR":
                self._record_detection("AADHAAR", 1)
                return 0
            elif column_category == "PHONE":
                self._record_detection("PHONE", 1)
                return 0
            elif column_category == "PIN":
                self._record_detection("PIN", 1)
                return 0
            return value

        if isinstance(value, list):
            return [
                self.clean_structured_value(
                    x,
                    column_category,
                    patient_pseudonym,
                    date_shift_days,
                    parent_key=parent_key,
                    _depth=_depth,
                )
                for x in value
            ]

        if isinstance(value, dict):
            # Specialized FHIR Patient resource handling
            if value.get("resourceType") == "Patient":
                res = copy.deepcopy(value)
                repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
                real_patient_name = None
                if "name" in res and isinstance(res["name"], list):
                    for n_obj in res["name"]:
                        if isinstance(n_obj, dict):
                            if n_obj.get("text"):
                                real_patient_name = n_obj["text"].strip()
                            elif n_obj.get("given"):
                                g = " ".join(n_obj.get("given", []))
                                f = n_obj.get("family", "")
                                real_patient_name = f"{g} {f}".strip()
                    res["name"] = [{"text": repl, "given": [repl], "family": ""}]
                if "text" in res and isinstance(res["text"], dict):
                    div_text = res["text"].get("div", "")
                    if real_patient_name and real_patient_name in div_text:
                        div_text = div_text.replace(real_patient_name, repl)
                        self._record_detection("PATIENT_NAME", 1)
                    res["text"]["div"] = self.clean_text_content(div_text, patient_pseudonym)
                if "birthDate" in res and isinstance(res["birthDate"], str):
                    self._record_detection("DOB", 1)
                    res["birthDate"] = "1970-01-01"
                if "extension" in res and isinstance(res["extension"], list):
                    for ext in res["extension"]:
                        if isinstance(ext, dict):
                            u = ext.get("url", "").lower()
                            if "mothers-name" in u or "father-name" in u or "relative" in u:
                                self._record_detection("RELATIVE_NAME", 1)
                                ext["valueString"] = "[RELATIVE_NAME]"
                if "contact" in res and isinstance(res["contact"], list):
                    for c in res["contact"]:
                        if isinstance(c, dict):
                            if "name" in c:
                                self._record_detection("RELATIVE_NAME", 1)
                                c["name"] = {"text": "[RELATIVE_NAME]", "given": ["[RELATIVE_NAME]"], "family": ""}
                            if "telecom" in c and isinstance(c["telecom"], list):
                                for tel in c["telecom"]:
                                    if isinstance(tel, dict) and "value" in tel:
                                        self._record_detection("PHONE", 1)
                                        tel["value"] = "[PHONE]"
                if "address" in res and isinstance(res["address"], list):
                    for addr in res["address"]:
                        if isinstance(addr, dict):
                            self._record_detection("HOUSE", 1)
                            addr["line"] = ["[ADDRESS]"]
                            if "city" in addr and isinstance(addr["city"], str):
                                if not is_preserved_district(addr["city"]):
                                    self._record_detection("VILLAGE", 1)
                                    addr["city"] = "[VILLAGE]"
                            if "postalCode" in addr and isinstance(addr["postalCode"], str):
                                self._record_detection("PIN", 1)
                                pin_prefix = int(self.policy.get("pin_prefix_digits", 3))
                                addr["postalCode"] = mask_pin_code(addr["postalCode"], prefix_len=pin_prefix)
                if "telecom" in res and isinstance(res["telecom"], list):
                    for tel in res["telecom"]:
                        if isinstance(tel, dict) and "value" in tel:
                            self._record_detection("PHONE", 1)
                            tel["value"] = "[PHONE]"
                if "identifier" in res and isinstance(res["identifier"], list):
                    for ident in res["identifier"]:
                        if isinstance(ident, dict) and "value" in ident:
                            self._record_detection("MRN", 1)
                            ident["value"] = repl
                return res

            # Preserve FHIR Organization (hospital) and Practitioner (doctor) names
            if value.get("resourceType") in ("Organization", "Practitioner"):
                return copy.deepcopy(value)

            work = copy.deepcopy(value)
            repl = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
            if "subject" in work and isinstance(work["subject"], dict):
                if "display" in work["subject"]:
                    if not is_doctor_name(work["subject"]["display"]):
                        self._record_detection("PATIENT_NAME", 1)
                        work["subject"]["display"] = repl
            if "patient" in work and isinstance(work["patient"], dict):
                if "display" in work["patient"]:
                    if not is_doctor_name(work["patient"]["display"]):
                        self._record_detection("PATIENT_NAME", 1)
                        work["patient"]["display"] = repl
            if "participant" in work and isinstance(work["participant"], list):
                for p in work["participant"]:
                    if isinstance(p, dict) and "individual" in p and isinstance(p["individual"], dict):
                        disp = p["individual"].get("display", "")
                        if disp and not is_doctor_name(disp):
                            self._record_detection("RELATIVE_NAME", 1)
                            p["individual"]["display"] = "[RELATIVE_NAME]"

            # Check if visit object with patient name and narrative notes
            if isinstance(work.get("patient"), dict) and "name" in work["patient"]:
                pt_val = work["patient"]["name"]
                if isinstance(pt_val, str) and pt_val.strip():
                    names_to_scrub = [pt_val.strip()]
                    first_n = pt_val.strip().split()[0]
                    if len(first_n) >= 3 and not is_doctor_name(first_n):
                        names_to_scrub.append(first_n)
                    if "notes" in work and isinstance(work["notes"], str):
                        notes_s = work["notes"]
                        for n_scrub in names_to_scrub:
                            if n_scrub in notes_s:
                                notes_s = notes_s.replace(n_scrub, repl)
                                self._record_detection("PATIENT_NAME", 1)
                        work["notes"] = notes_s

            # Check for attachment data (base64) with size & depth guards
            if "contentType" in work and "data" in work and isinstance(work["data"], str):
                self._sanitize_attachment_payload(work, patient_pseudonym, date_shift_days, _depth)

            cleaned_dict = {}
            low_parent = (parent_key or "").lower()
            for k, v in work.items():
                str_k = str(k)
                low_k = str_k.lower()
                if str_k == "data" and "contentType" in work and isinstance(v, str):
                    cleaned_dict["data"] = v
                    continue

                if is_safe_structured_key(str_k):
                    clean_k = str_k
                elif any(ch in str_k for ch in (":", "=", "|")):
                    clean_k = self.clean_text_content(str_k, patient_pseudonym, _b64_depth=_depth)
                elif MRN_PATTERN.search(str_k):
                    self._record_detection("MRN", 1)
                    clean_k = patient_pseudonym if patient_pseudonym else "[MRN]"
                elif PHONE_PATTERN.search(str_k):
                    self._record_detection("PHONE", 1)
                    clean_k = "[PHONE]"
                elif (
                    re.match(r"^[A-Z][a-z]+(?:\s+[A-Za-z]+){1,3}$", str_k)
                    and not is_doctor_name(str_k)
                    and not is_clinical_complaint(str_k)
                ) or re.match(r"^[A-Z][a-z]+_[A-Z][a-z]+(?:_\d+)?$", str_k):
                    self._record_detection("PATIENT_NAME", 1)
                    clean_k = patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"
                else:
                    clean_k = self.clean_text_content(str_k, patient_pseudonym, _b64_depth=_depth)

                sub_cat = classify_column(str_k)
                if low_k in ("name", "title", "label", "text", "display") and (
                    low_parent in PRESERVED_NAME_PARENTS or classify_column(low_parent) == "PRESERVED"
                ):
                    sub_cat = "PRESERVED"
                elif low_k in ("name", "full_name", "first_name", "last_name") and classify_column(low_parent) == "RELATIVE_NAME":
                    sub_cat = "RELATIVE_NAME"

                # Preserve FHIR URI / UUID / URL references verbatim
                if (
                    low_k in ("fullurl", "reference", "system", "url")
                    and isinstance(v, str)
                    and re.match(r"^(?:urn:(?:uuid|oid):[A-Za-z0-9._:-]+|https?://[^\s]+)$", v.strip())
                ):
                    cleaned_dict[clean_k] = v
                    continue

                # Sanitize uploader/operator person names in metadata
                if low_k in METADATA_PERSON_KEYS and isinstance(v, str) and v.strip():
                    if not is_doctor_name(v):
                        self._record_detection("PATIENT_NAME", 1)
                        cleaned_dict[clean_k] = "[REDACTED_USER]"
                    else:
                        cleaned_dict[clean_k] = v
                    continue

                # Sanitize embedded source filenames/paths in metadata
                if low_k in METADATA_FILENAME_KEYS and isinstance(v, str) and v.strip():
                    cleaned_dict[clean_k] = self._sanitize_metadata_filename(v)
                    continue

                if (
                    date_shift_days
                    and isinstance(v, str)
                    and (
                        sub_cat == "CLINICAL_DATE"
                        or low_k in (
                            "admission_date", "discharge_date", "visit_date",
                            "registration_date", "follow_up_date", "followup_date",
                            "lab_date", "test_date", "sample_date", "collection_date",
                            "timestamp", "date", "start", "end", "effectivedatetime",
                            "performeddatetime", "recordeddate", "issued",
                        )
                    )
                ):
                    cleaned_dict[clean_k] = (
                        shift_iso_timestamp(v, date_shift_days)
                        if "T" in v
                        else shift_date_by_days(v, date_shift_days)
                    )
                else:
                    cleaned_dict[clean_k] = self.clean_structured_value(
                        v,
                        sub_cat,
                        patient_pseudonym,
                        date_shift_days,
                        parent_key=str_k,
                        _depth=_depth,
                    )
            return cleaned_dict

        str_val = str(value).strip()
        if not str_val:
            return str_val

        # Category mapping
        if column_category == "PATIENT_NAME":
            self._record_detection("PATIENT_NAME", 1)
            return patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]"

        if column_category == "RELATIVE_NAME":
            if not is_doctor_name(str_val) and not is_clinical_complaint(str_val):
                self._record_detection("RELATIVE_NAME", 1)
                return "[RELATIVE_NAME]"
            return str_val

        if column_category == "PHONE":
            self._record_detection("PHONE", 1)
            return "[PHONE]"

        if column_category == "AADHAAR":
            self._record_detection("AADHAAR", 1)
            return "[AADHAAR]"

        if column_category == "ABHA":
            self._record_detection("ABHA_NUMBER", 1)
            return "[ABHA_NUMBER]"

        if column_category == "PAN":
            self._record_detection("PAN", 1)
            return "[PAN]"

        if column_category == "INSURANCE_ID":
            self._record_detection("INSURANCE_ID", 1)
            return "[INSURANCE_ID]"

        if column_category == "MRN":
            self._record_detection("MRN", 1)
            return patient_pseudonym if patient_pseudonym else "[MRN]"

        if column_category == "VILLAGE":
            if is_preserved_district(str_val):
                return str_val
            self._record_detection("VILLAGE", 1)
            return "[VILLAGE]"

        if column_category == "HOUSE":
            self._record_detection("HOUSE", 1)
            return "[HOUSE]"

        if column_category == "ADDRESS":
            self._record_detection("HOUSE", 1)
            self._record_detection("LOCALITY", 1)
            self._record_detection("LANDMARK", 1)
            return "[ADDRESS]"

        if column_category == "PIN":
            self._record_detection("PIN", 1)
            pin_prefix = int(self.policy.get("pin_prefix_digits", 3))
            return mask_pin_code(str_val, prefix_len=pin_prefix)

        if column_category == "AGE":
            m_age = re.match(r"^(\s*)(\d{1,3})(.*)$", str_val)
            if m_age:
                age_val = int(m_age.group(2))
                band_w = int(self.policy.get("age_band_years", 5))
                self._record_detection("AGE", 1)
                return f"{m_age.group(1)}{generalize_age(age_val, band_w)}{m_age.group(3)}"
            return str_val

        if column_category == "DOB":
            self._record_detection("DOB", 1)
            return "[DOB]"

        if column_category == "CLINICAL_DATE":
            if date_shift_days:
                return shift_date_by_days(str_val, date_shift_days)
            return str_val

        return self.clean_text_content(str_val, patient_pseudonym, date_shift_days)
