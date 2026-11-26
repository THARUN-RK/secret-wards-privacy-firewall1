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
    DOSAGE_FREQUENCY_TERMS,
    PRESERVED_DISTRICTS,
    PROSE_NON_NAME_WORDS,
)
from backend.detection.patterns import (
    AADHAAR_MASKED_PATTERN,
    AADHAAR_PATTERN,
    ABHA_ADDRESS_PATTERN,
    ABHA_NUMBER_PATTERN,
    DOCTOR_ENTITY_PATTERN,
    EMAIL_PATTERN,
    HOUSE_PREFIX_PATTERN,
    INSURANCE_ID_PATTERN,
    MRN_PATTERN,
    PAN_PATTERN,
    PATIENT_PREFIX_PATTERN,
    PROSE_PATIENT_HI_PATTERN,
    PROSE_PATIENT_KN_PATTERN,
    PROSE_PATIENT_NAME_PATTERN,
    PROSE_REL_EN_PATTERN,
    PROSE_REL_HINGLISH_PATTERN,
    PROSE_REL_HI_PATTERN,
    PROSE_REL_KN_PATTERN,
    NOTE_FOR_PATTERN,
    PHONE_PATTERN,
    PIN_PATTERN,
    RELATIVE_PREFIX_PATTERN,
    SUBJECT_VERB_PERSON_PATTERN,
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

# Devanagari and Kannada digit translation tables (1:1 character length preserved)
DEVA_DIGIT_MAP = str.maketrans("०१२३४५६७८९", "0123456789")
KANNADA_DIGIT_MAP = str.maketrans("೦೧೨೩೪೫೬೭೮೯", "0123456789")

# Column classifications for CSV/TSV and structured JSON objects
COLUMN_CATEGORIES = {
    "PATIENT_NAME": {
        "patient_name", "patient", "pt_name", "name", "full_name", "patient_full_name",
        "first_name", "last_name", "firstname", "lastname", "first", "last",
        "local", "naam", "नाम", "मरीज का नाम", "मरीज", "रोगी का नाम", "रोगी",
        "nam", "patientname", "ಹೆಸರು", "ರೋಗಿಯ ಹೆಸರು"
    },
    "RELATIVE_NAME": {
        "relative_name", "father_name", "husband_name", "guardian", "care_of",
        "c_o", "relation_name", "relative", "attendant", "pita/pati ka naam",
        "pita/pati", "पिता का नाम", "पति का नाम", "guardian_name", "relativename",
        "ತಂದೆಯ ಹೆಸರು", "ಪತಿಯ ಹೆಸರು"
    },
    "PHONE": {
        "phone", "mobile", "contact", "phone_number", "mobile_no", "contact_no",
        "mobile no", "callback", "मोबाइल", "फोन", "cell", "phoneno",
        "ಮೊಬೈಲ್", "ದೂರವಾಣಿ"
    },
    "AADHAAR": {
        "aadhaar", "aadhar", "uid", "aadhaar_no", "aadhar_number", "aadhaar no",
        "aadhar_no", "आधार", "national_id", "ಆಧಾರ್"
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
        "village/mohalla", "ಗ್ರಾಮ", "ಹಳ್ಳಿ"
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
        "umar", "उम्र", "आयु", "ವಯಸ್ಸು"
    },
    "DOB": {
        "dob", "date_of_birth", "birth_date", "janm tithi", "जन्म तिथि",
        "dob (mm/dd/yyyy)", "birthdate", "ಜನ್ಮ ದಿನಾಂಕ"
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


_DOCTOR_PREFIX_ALL = tuple(dict.fromkeys([
    *DOCTOR_PREFIXES,
    "dr.", "dr ", "doctor ", "डॉ.", "डॉ ", "डॉक्टर ", "चिकित्सक ",
    "ಡಾ.", "ಡಾ ", "ಡಾಕ್ಟರ್ ", "ವೈದ್ಯರು ",
]))
_DOCTOR_FIRST_TOKENS = {
    "dr", "doctor", "डॉ", "डॉक्टर", "चिकित्सक", "ಡಾ", "ಡಾಕ್ಟರ್", "ವೈದ್ಯರು",
}
_DOCTOR_PRE_WINDOW_RE = re.compile(
    r"(?:^|[\s,(])(?:dr\.?|doctor|डॉ\.?|डॉक्टर|चिकित्सक|ಡಾ\.?|ಡಾಕ್ಟರ್|ವೈದ್ಯರು)[ \t.:=\-]*$",
    re.IGNORECASE,
)


def is_doctor_name(text: str) -> bool:
    """Check if the text represents a doctor's name which must be preserved."""
    norm = text.strip().lower()
    if norm.startswith(("dr.", "डॉ.", "ಡಾ.")):
        return True
    return any(
        norm == p.strip()
        or norm.startswith(p.strip() + " ")
        or norm.startswith(p.strip() + "\t")
        for p in _DOCTOR_PREFIX_ALL
    )


def is_clinical_complaint(text: str) -> bool:
    """Check if the text represents a medical complaint rather than personal name."""
    norm = text.strip().lower()
    return any(c in norm for c in CLINICAL_COMPLAINTS)


def is_preserved_district(text: str) -> bool:
    """Check if the text is a preserved administrative district name."""
    norm = text.strip().lower()
    return norm in PRESERVED_DISTRICTS


# Narrative & contextual patterns (use [ \t] so single-line name rules never span newlines)
# Case-sensitive on name tokens so lowercase Hinglish connectors (e.g. "ke" in "Shahid ke bhai") never merge
HONORIFIC_SUFFIX_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?[ \t]+)?[A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+)?)[ \t]*(?i:ji|sahab|bhai|didi|devi|ben|behen|behenji|sahiba)\b"
)
ATTENDANT_POSSESSIVE_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?[ \t]+)?(?!(?:Patient|Her|His|Their)\b)[A-Z][a-z]+)'s[ \t]+(?i:attendant|relative|family|guardian)\b"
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
    r"(?:नाम|मरीज):[ \t]*([^\n\t\u0964\u0965]+?)(?=[ \t]+आयु|[\u0964\u0965]|\n|$)"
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
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?\s+)?[A-Z][a-z]{2,15})\s+(?i:babu|amma|bhai|bhaiya|didi|behenji|behen|sahab|sahib|chacha|mausi|tai|bibi)\b"
)

# Patient name followed by postposition and vitals: "Dinesh ka BP", "Mohd. Shahid ka BP"
NAME_POSTPOSITION_VITALS_RE = re.compile(
    r"\b((?:(?:Mohd|Md|Smt|Shri|Sri|Km)\.?\s+)?[A-Z][a-z]{2,15})\s+(?:ka|ki|ke|ko)\s+(?:BP|pulse|sugar|temp|fever|bukhar)\b",
    re.I
)


CLINICAL_DATE_RE = re.compile(
    r"(?i)((?:Date\s+of\s+(?:Admission|Discharge|Visit|Follow[\-\s]*up)|(?:Admission|Discharge|Visit|Follow[\-\s]*up|Lab|Sample|Test)\s+Date|Admitted\s+on|Discharged\s+on|Visited\s+on|Date|भर्ती\s+की\s+तारीख|छुट्टी\s+की\s+तारीख)\s*[:=\-]\s*)(\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|\d{4}[/\-]\d{2}[/\-]\d{2})"
)
AGE_HEADER_RE = re.compile(
    r"(?i)((?:Age(?:/Sex)?|आयु|उम्र|ವಯಸ್ಸು)\s*[:=\-]\s*)(\d{1,3})(\s*(?:Yrs|yrs|Years|years|वर्ष|ವರ್ಷ)?(?:\s*/\s*[MFmf]| पुरुष| महिला)?)"
)
AGE_PHRASE_RE = re.compile(
    r"(?i)\b(\d{1,3})([ \t]*[-\s]?(?:year|yr)s?[ \t]*[-\s]?old)\b"
)
AGED_RE = re.compile(r"(?i)\b(aged[ \t]+)(\d{1,3})\b")

_INDIC_DOCTOR_STOP_TOKENS = {
    "ने", "को", "के", "का", "की", "से", "में", "पर", "और", "द्वारा",
    "देखा", "किया", "परामर्श", "दिया", "दी", "लिखा", "लिखी", "बताया",
    "दवा", "दवाई", "औषधि", "औषधी", "इलाज", "मरीज", "मरीज़", "रोगी",
    "पिता", "पिताजी", "माता", "माताजी", "माँ", "बेटा", "बेटी", "पति", "पत्नी", "भाई", "बहन",
    "ಜ್ವರ", "ಪರೀಕ್ಷಿಸಿದರು", "ನೋಡಿದರು", "ನೀಡಿದರು", "ಕೊಟ್ಟರು", "ಹೇಳಿದರು", "ತಿಳಿಸಿದರು",
    "ಔಷಧಿ", "ಔಷಧ", "ಚಿಕಿತ್ಸೆ", "ರೋಗಿ", "ರೋಗಿಯ", "ರೋಗಿಯನ್ನು",
    "ಅವರು", "ಅವರಿಗೆ", "ಅವರೊಂದಿಗೆ", "ಗೆ", "ಮತ್ತು",
    "ತಂದೆ", "ಅಪ್ಪ", "ತಾಯಿ", "ಅಮ್ಮ", "ಮಗ", "ಮಗಳು", "ಗಂಡ", "ಹೆಂಡತಿ", "ಪತ್ನಿ",
    "ಅಣ್ಣ", "ತಮ್ಮ", "ಅಕ್ಕ", "ತಂಗಿ", "ಸಹೋದರ", "ಸಹೋದರಿ", "ಪೋಷಕರು", "ಪಾಲಕರು",
}

_EN_REL_STOP_TOKENS = (
    PROSE_NON_NAME_WORDS
    | CLINICAL_COMPLAINTS
    | DOSAGE_FREQUENCY_TERMS
    | {
        "father", "mother", "son", "daughter", "husband", "wife",
        "brother", "sister", "guardian", "attendant", "caregiver",
        "pita", "pitaji", "mata", "mataji", "mummy", "papa", "bhai", "bhaiya",
        "behen", "bahan", "beta", "beti", "pati", "patni", "maa", "baap",
        "naam", "ke", "ki", "ka", "ne", "ko", "se", "me", "mein", "par",
        "hai", "hain", "tha", "the", "thi", "aaye", "aayi", "gaye", "gayi",
        "saath", "bole", "boli", "kaha", "bataya", "diya", "liya", "pata",
        "nahi", "nhi", "nai", "maloom", "likha", "gyat", "koi", "kuch", "kaun",
        "mareez", "mariz", "rogi", "bimar", "bukhar", "dard", "khansi", "dawa", "dawai",
        "her", "his", "their", "our", "my", "your", "who", "whom", "whose",
        "which", "with", "without", "from", "into", "onto", "upon", "about",
        "after", "before", "during", "under", "over", "near", "beside",
        "at", "by", "for", "in", "of", "on", "to", "and", "or", "but", "nor",
        "is", "are", "was", "were", "be", "been", "being", "had", "has", "have",
        "do", "does", "did", "can", "could", "may", "might", "must", "shall",
        "should", "will", "would", "accompanied", "arrived", "visited", "came",
        "brought", "went", "reported", "complained", "works", "lives", "stays",
        "waits", "gave", "took", "asked", "told", "said", "signed", "consented",
        "refused", "died", "passed", "expired", "stated", "mentioned", "confirmed",
        "denied", "present", "absent", "alive", "deceased", "healthy", "unknown",
        "nil", "none", "na", "self", "home", "room", "ward", "bed", "floor",
        "shift", "law", "prescribed", "reviewed", "examined", "attended", "met",
        "dr", "doctor",
    }
)

_HI_REL_STOP_TOKENS = {
    "ने", "को", "के", "का", "की", "से", "में", "पर", "तक", "द्वारा", "लिए",
    "साथ", "पास", "बिना", "अलावा", "और", "तथा", "एवं", "या", "परंतु", "लेकिन",
    "क्योंकि", "कि", "जो", "यह", "वह", "ये", "वे", "इस", "उस", "इन", "उन",
    "उनका", "उनकी", "उनके", "उसका", "उसकी", "उसके", "इसका", "इनका",
    "मेरा", "मेरी", "मेरे", "अपना", "अपनी", "अपने", "स्वयं", "खुद", "यहाँ", "वहाँ",
    "बाहर", "अंदर", "आगे", "पीछे", "यही", "वही",
    "है", "हैं", "था", "थे", "थी", "थीं", "हुआ", "हुई", "हुए", "हो", "होता",
    "होती", "होते", "कर", "करते", "करती", "किया", "गया", "गई", "गए", "आए",
    "आई", "आईं", "आया", "आयी", "लेकर", "लाए", "लाई", "बोले", "बोली", "कहा",
    "कही", "बताया", "बताई", "दिया", "दी", "दिए", "लिया", "ली", "देखा", "देखी",
    "मिला", "मिली", "मिले", "भेंट", "रहते", "रहती", "रहे", "रही", "पहुंचे",
    "पहुंची", "चले", "सकते", "चाहिए", "नहीं", "ना", "मत", "भी", "ही", "तो",
    "अभी", "कल", "आज", "पहले", "बाद", "दौरान", "अनुसार",
    "अस्पताल", "क्लिनिक", "वार्ड", "मरीज", "मरीज़", "रोगी", "डॉ", "डॉ.", "डॉक्टर",
    "चिकित्सक", "नर्स", "दवा", "दवाई", "औषधि", "औषधी", "इलाज", "उपचार",
    "जांच", "जाँच", "रिपोर्ट", "सहमति", "हस्ताक्षर", "सलाह", "नाम", "उम्र",
    "आयु", "पता", "मोबाइल", "फोन", "नंबर", "अज्ञात", "उपलब्ध", "मालूम", "कोई",
    "अन्य", "पिता", "पिताजी", "माता", "माताजी", "माँ", "बेटा", "बेटे", "बेटी",
    "पति", "पत्नी", "भाई", "बहन", "पुत्र", "पुत्री", "अभिभावक", "रिश्तेदार", "देखभालकर्ता",
    "बुखार", "दर्द", "खांसी", "उल्टी", "दस्त", "चक्कर", "कमजोरी", "सूजन",
    "खुजली", "घबराहट", "मधुमेह", "रक्तचाप", "शुगर", "सुगर", "बीपी", "पल्स",
    "दिन", "हफ्ते", "सप्ताह", "महीने", "साल", "वर्ष",
    "रोग", "बीमारी", "लक्षण", "शिकायत", "परीक्षण", "भर्ती", "छुट्टी",
    "पुरुष", "महिला", "बच्चा", "गंभीर", "सामान्य", "स्थिर", "तबीयत",
    "हालत", "स्थिति", "सर्जरी", "ऑपरेशन", "गोली", "दवाइयां", "सुबह", "शाम", "रात", "दोपहर",
}

_KN_REL_STOP_TOKENS = {
    "ಮತ್ತು", "ಅಥವಾ", "ಆದರೆ", "ಜೊತೆ", "ಜೊತೆಗೆ", "ಸಹ", "ಕೂಡ", "ಇಲ್ಲಿ", "ಅಲ್ಲಿ",
    "ಹೊರಗೆ", "ಒಳಗೆ", "ಮೇಲೆ", "ಕೆಳಗೆ", "ಮುಂದೆ", "ಹಿಂದೆ", "ಎಂದು", "ಅಂತ", "ಆಗಿ",
    "ಇದೆ", "ಇವೆ", "ಇತ್ತು", "ಇಲ್ಲ", "ಅಲ್ಲ", "ಆಗಿದೆ", "ಆದರು", "ಹಾಗೂ", "ಬಗ್ಗೆ",
    "ಕುರಿತು", "ಸಲುವಾಗಿ", "ಕಾರಣ", "ಮೂಲಕ", "ಗೆ", "ನಲ್ಲಿ", "ಇಂದ", "ಗೆಂದು",
    "ಅವರು", "ಅವರಿಗೆ", "ಅವರನ್ನು", "ಅವರೊಂದಿಗೆ", "ಅವರ", "ಇವರು", "ಇವರಿಗೆ", "ಇವರನ್ನು",
    "ಅವನು", "ಅವನಿಗೆ", "ಅವನನ್ನು", "ಅವಳು", "ಅವಳಿಗೆ", "ಅವಳನ್ನು", "ನಾನು", "ನನ್ನ",
    "ನಮ್ಮ", "ತಮ್ಮ", "ಯಾವುದೇ", "ಯಾರು", "ಎಲ್ಲರೂ",
    "ಬಂದರು", "ಬಂದಿದ್ದಾರೆ", "ಬಂದಿರುತ್ತಾರೆ", "ಬಂದಿತ್ತು", "ಬಂದು", "ಹೋದರು",
    "ಭೇಟಿಯಾದರು", "ಭೇಟಿ", "ತಿಳಿಸಿದರು", "ಹೇಳಿದರು", "ಮಾತನಾಡಿದರು", "ನೀಡಿದರು",
    "ಕೊಟ್ಟರು", "ತಂದರು", "ಕರೆತಂದರು", "ಪರೀಕ್ಷಿಸಿದರು", "ನೋಡಿದರು", "ದಾಖಲಿಸಲಾಗಿದೆ",
    "ದಾಖಲಾದರು", "ಸಹಿ", "ಒಪ್ಪಿಗೆ", "ಸಹಾಯ", "ಬಳಲುತ್ತಿದ್ದಾರೆ", "ಹೊಂದಿದ್ದಾರೆ",
    "ನೀಡಲಾಗಿದೆ", "ಕೊಡಲಾಗಿದೆ", "ತೆಗೆದುಕೊಳ್ಳುತ್ತಿದ್ದಾರೆ", "ಗುರುತಿಸಲಾಗಿದೆ",
    "ಆಸ್ಪತ್ರೆ", "ಆಸ್ಪತ್ರೆಗೆ", "ಆಸ್ಪತ್ರೆಯಲ್ಲಿ", "ಕ್ಲಿನಿಕ್", "ವಾರ್ಡ್",
    "ರೋಗಿ", "ರೋಗಿಯ", "ರೋಗಿಯು", "ರೋಗಿಗೆ", "ರೋಗಿಯನ್ನು",
    "ಡಾ", "ಡಾ.", "ಡಾಕ್ಟರ್", "ವೈದ್ಯರು", "ವೈದ್ಯರನ್ನು", "ವೈದ್ಯರಿಗೆ", "ವೈದ್ಯರೊಂದಿಗೆ", "ವೈದ್ಯರ", "ವೈದ್ಯರಿಂದ",
    "ನರ್ಸ್", "ಸಿಬ್ಬಂದಿ", "ಔಷಧಿ", "ಔಷಧ", "ಮಾತ್ರೆ", "ಚಿಕಿತ್ಸೆ", "ಚಿಕಿತ್ಸೆಗೆ", "ಪರೀಕ್ಷೆ", "ವರದಿ", "ವಿವರ",
    "ಹೆಸರು", "ವಯಸ್ಸು", "ಲಿಂಗ", "ಪುರುಷ", "ಮಹಿಳೆ", "ಸ್ಥಿತಿ", "ಸಾಮಾನ್ಯ", "ಸ್ಥಿರ", "ಗಂಭೀರ", "ತೀವ್ರ", "ಸೌಮ್ಯ",
    "ವಿಳಾಸ", "ಮೊಬೈಲ್", "ಫೋನ್", "ಸಂಖ್ಯೆ",
    "ತಿಳಿದಿಲ್ಲ", "ಗೊತ್ತಿಲ್ಲ", "ಅಜ್ಞಾತ", "ಲಭ್ಯವಿಲ್ಲ", "ಮನೆ", "ಹಳ್ಳಿ", "ಊರು",
    "ಜ್ವರ", "ಕೆಮ್ಮು", "ನೋವು", "ತಲೆನೋವು", "ವಾಂತಿ", "ಮಧುಮೇಹ", "ರಕ್ತದೊತ್ತಡ",
    "ಶುಗರ್", "ಬಿಪಿ", "ಪಲ್ಸ್", "ದಿನ", "ವಾರ", "ತಿಂಗಳು", "ವರ್ಷ", "ರಕ್ತ", "ಒತ್ತಡ", "ಸಕ್ಕರೆ",
    "ತಪಾಸಣೆ", "ದಾಖಲು", "ಸಹಿತ", "ನಂತರ", "ಮುಂಚೆ", "ಬೆಳಿಗ್ಗೆ", "ಸಂಜೆ", "ರಾತ್ರಿ", "ಇಂದು", "ನಿನ್ನೆ", "ನಾಳೆ",
    "ಕಾಯಿಲೆ", "ಸೋಂಕು", "ಅಲರ್ಜಿ", "ಗಾಯ", "ಶಸ್ತ್ರಚಿಕಿತ್ಸೆ", "ಲಕ್ಷಣ", "ರೋಗಲಕ್ಷಣ",
    "ತಂದೆ", "ಅಪ್ಪ", "ಅಪ್ಪನ", "ತಂದೆಯ", "ತಾಯಿ", "ಅಮ್ಮ", "ತಾಯಿಯ",
    "ಮಗ", "ಮಗಳು", "ಮಗಳ", "ಗಂಡ", "ಹೆಂಡತಿ", "ಪತ್ನಿ", "ಅಣ್ಣ", "ತಮ್ಮ", "ಅಕ್ಕ", "ತಂಗಿ",
    "ಸಹೋದರ", "ಸಹೋದರಿ", "ಪೋಷಕರು", "ಪಾಲಕರು", "ಸಂಬಂಧಿಕರು", "ಆರೈಕೆದಾರರು",
    "ಬಂದವರು", "ಜೊತೆಯಾಗಿ",
}

_KN_REL_STOP_PREFIXES = (
    "ಅವರ", "ಇವರ", "ಅವನ", "ಅವಳ", "ಆಸ್ಪತ್ರ", "ಜ್ವರ", "ಕೆಮ್ಮ", "ನೋವ",
    "ತಲೆನೋವ", "ವಾಂತಿ", "ಮಧುಮೇಹ", "ರಕ್ತದೊತ್ತಡ", "ಔಷಧ", "ಮಾತ್ರೆ", "ಚಿಕಿತ್ಸ",
    "ಪರೀಕ್ಷ", "ರೋಗಿ", "ಡಾಕ್ಟ", "ಬಂದಿ", "ಬಂದರು", "ಹೇಳಿ", "ತಿಳಿಸಿ",
    "ನೀಡಿ", "ಕೊಟ್ಟ", "ನೋಡಿ", "ಭೇಟಿ", "ಜೊತೆ", "ದಾಖಲ", "ಬಳಲ", "ಒಪ್ಪಿ",
    "ಗೊತ್ತಿ", "ತಿಳಿದಿ", "ಲಭ್ಯ", "ಹೊಂದಿ", "ತಪಾಸಣ", "ಕಾಯಿಲೆ",
)

_ALL_REL_NON_NAME_WORDS = _EN_REL_STOP_TOKENS | _HI_REL_STOP_TOKENS | _KN_REL_STOP_TOKENS


def _is_stop_rel_token(
    tok_low: str,
    stop_tokens: set[str],
    stop_prefixes: tuple[str, ...] = (),
) -> bool:
    if not tok_low or tok_low in stop_tokens:
        return True
    return bool(stop_prefixes and any(tok_low.startswith(p) for p in stop_prefixes))


def _trim_rel_span_by_tokens(
    norm: str,
    start: int,
    end: int,
    stop_tokens: set[str],
    stop_prefixes: tuple[str, ...] = (),
    max_tokens: int = 4,
) -> tuple[int, int] | None:
    """Keep leading name tokens in [start:end] up to the first non-name stop token."""
    segment = norm[start:end]
    keep_end_rel: int | None = None
    kept = 0
    for tok_m in re.finditer(r"[^\s]+", segment):
        raw_tok = tok_m.group(0)
        cleaned = raw_tok.strip(".,;:!?()'\"-\u0964\u0965")
        low = cleaned.lower()
        if _is_stop_rel_token(low, stop_tokens, stop_prefixes) or any(ch.isdigit() for ch in cleaned):
            break
        trimmed_right = raw_tok.rstrip(".,;:!?()'\"\u0964\u0965")
        if not trimmed_right:
            break
        keep_end_rel = tok_m.start() + len(trimmed_right)
        kept += 1
        if kept >= max_tokens:
            break
    if keep_end_rel is None or keep_end_rel <= 0:
        return None
    return start, start + keep_end_rel


def detect_entities(text: str, policy: dict | None = None) -> list[dict[str, Any]]:
    """Shared candidate entity detector across English, Hindi (Devanagari), Hinglish, and Kannada.

    Used by both the Live Scanner API and batch processing pipeline.
    """
    if not text:
        return []

    norm = text.translate(DEVA_DIGIT_MAP).translate(KANNADA_DIGIT_MAP)
    entities: list[dict[str, Any]] = []

    def _add(start: int, end: int, raw_type: str, rule: str, priority: int, **meta: Any):
        snippet = norm[start:end]
        if not snippet or not snippet.strip():
            return
        # Trim outer whitespace cleanly so start/end align to exact token span
        ltrim = len(snippet) - len(snippet.lstrip(" \t"))
        rtrim = len(snippet) - len(snippet.rstrip(" \t"))
        s = start + ltrim
        e = end - rtrim
        if s >= e:
            return
        entities.append({
            "text": norm[s:e],
            "start": s,
            "end": e,
            "raw_type": raw_type,
            "rule": rule,
            "priority": priority,
            "meta": dict(meta),
        })

    # 1. Direct identifiers
    for m in PHONE_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "PHONE", "PHONE", 100)

    for m in ABHA_NUMBER_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "ABHA_NUMBER", "ABHA_NUMBER", 102)
    for m in ABHA_ADDRESS_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "ABHA_NUMBER", "ABHA_ADDRESS", 102)

    for m in AADHAAR_MASKED_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "AADHAAR_MASKED", "AADHAAR_MASKED", 101)

    for m in AADHAAR_PATTERN.finditer(norm):
        pre = norm[max(0, m.start() - 25):m.start()].lower()
        _add(m.start(), m.end(), "AADHAAR", "AADHAAR", 101, pre_context=pre)

    for m in PAN_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "PAN", "PAN", 100)

    for m in INSURANCE_ID_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "INSURANCE_ID", "INSURANCE_ID", 100)

    for m in EMAIL_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "EMAIL", "EMAIL", 100)

    for m in MRN_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "MRN", "MRN", 100)

    # 2. Explicit clinician spans (evaluated policy-wise and locked against name over-redaction)
    for m in DOCTOR_ENTITY_PATTERN.finditer(norm):
        s, e = m.start(), m.end()
        span_txt = norm[s:e]
        toks = span_txt.split()
        # Truncate left-to-right at the first stop token so verbs/relationship words never join doctor span
        kept_end_toks: list[str] = []
        for idx_tok, tok in enumerate(toks):
            tok_low = tok.strip(".,;:()'\"\u0964\u0965").lower()
            if idx_tok == 0 and tok_low in _DOCTOR_FIRST_TOKENS:
                kept_end_toks.append(tok)
                continue
            if (
                tok_low in _INDIC_DOCTOR_STOP_TOKENS
                or tok_low in CLINICAL_COMPLAINTS
                or tok_low in PROSE_NON_NAME_WORDS
            ):
                break
            kept_end_toks.append(tok)
        if len(kept_end_toks) >= 2:
            # Slice end offset exactly at the last kept token in norm (handling variable internal whitespace)
            rel_cursor = 0
            last_end = s
            for k_tok in kept_end_toks:
                pos = span_txt.find(k_tok, rel_cursor)
                if pos == -1:
                    break
                rel_cursor = pos + len(k_tok)
                last_end = s + rel_cursor
            # Leave trailing Hindi danda / sentence punctuation outside span if attached to last token
            if last_end > s:
                trimmed = norm[s:last_end].rstrip(".,;:\u0964\u0965")
                # Restore trailing dot on initials like "Dr. A."
                if len(trimmed) < (last_end - s) and norm[last_end - 1] == "." and re.search(r"\b[A-Za-z]$", trimmed):
                    last_end_final = s + len(trimmed) + 1
                else:
                    last_end_final = s + len(trimmed)
                if last_end_final > s:
                    _add(s, last_end_final, "DOCTOR_NAME", "DOCTOR_ENTITY", 95)

    # 3. Delimited discharge summary & structured lines
    for m in DOB_LINE_PATTERN.finditer(norm):
        _add(m.end(1), m.end(0), "DOB", "DOB_LINE", 90)

    for m in ADDRESS_LINE_PATTERN.finditer(norm):
        _add(m.start(2), m.end(2), "ADDRESS", "ADDRESS_LINE", 88, count_detection=False)

    for m in ATTENDANT_LINE_PATTERN.finditer(norm):
        _add(m.start(1), m.end(1), "RELATIVE_NAME", "ATTENDANT_LINE", 85)

    for m in LANDMARK_EN_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "LANDMARK", "LANDMARK_EN", 82)

    for m in LANDMARK_HI_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "LANDMARK", "LANDMARK_HI", 82)

    for m in WARD_LOCALITY_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "LOCALITY", "WARD_LOCALITY", 82)

    for m in MOHALLA_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "LOCALITY", "MOHALLA", 82)

    # 4. Multilingual narrative & role-context markers
    for m in NOTE_HEADER_REL_RE.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "NOTE_HEADER_PT", 78)
        _add(m.start(3), m.end(3), "RELATIVE_NAME", "NOTE_HEADER_REL", 78)

    for m in ATTENDANT_POSSESSIVE_RE.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "ATTENDANT_POSSESSIVE", 77)

    for m in HONORIFIC_SUFFIX_RE.finditer(norm):
        if re.search(r"\b(?:ke|ki|ka)\b", m.group(1), re.IGNORECASE):
            continue
        _add(m.start(0), m.end(0), "PATIENT_NAME", "HONORIFIC_SUFFIX", 76, cand=m.group(1).strip())

    for m in WHATSAPP_SENDER_RE.finditer(norm):
        _add(m.start(1), m.end(1), "RELATIVE_NAME", "WHATSAPP_SENDER", 76)

    for m in CALL_BY_RE.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "CALL_BY", 75)

    for m in VISITOR_LOG_RE.finditer(norm):
        _add(m.start(1), m.end(1), "RELATIVE_NAME", "VISITOR_LOG", 76)

    for m in HINGLISH_KCO.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "HINGLISH_KCO", 76)

    for m in HINDI_COMPLAINT_REPEAT.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "HINDI_COMPLAINT", 75)

    for m in HINDI_NAME_PREFIX.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "HINDI_NAME_PREFIX", 75)

    for m in HINDI_VILLAGE_PREFIX.finditer(norm):
        _add(m.start(1), m.end(1), "VILLAGE", "HINDI_VILLAGE_PREFIX", 74)

    for m in RELATIVE_PREFIX_PATTERN.finditer(norm):
        pfx = norm[m.start(0):m.start(1)]
        s1, e1 = m.start(1), m.end(1)
        cand_slice = norm[s1:e1]
        if re.search(r"[\u0900-\u097F\u0C80-\u0CFF]", cand_slice):
            trimmed = _trim_rel_span_by_tokens(
                norm,
                s1,
                e1,
                _HI_REL_STOP_TOKENS | _KN_REL_STOP_TOKENS,
                _KN_REL_STOP_PREFIXES,
                max_tokens=4,
            )
            if trimmed is None:
                continue
            s1, e1 = trimmed
        _add(s1, e1, "RELATIVE_OR_COMPLAINT", "RELATIVE_PREFIX", 79, prefix=pfx)

    def _scan_prose_entity(
        pattern: re.Pattern[str],
        raw_type: str,
        rule_name: str,
        priority: int,
        stop_tokens: set[str],
        stop_prefixes: tuple[str, ...] = (),
        max_tokens: int = 4,
    ):
        pos = 0
        while True:
            m = pattern.search(norm, pos)
            if not m:
                break
            g_start, g_end = m.start(1), m.end(1)
            trimmed = _trim_rel_span_by_tokens(
                norm, g_start, g_end, stop_tokens, stop_prefixes, max_tokens=max_tokens
            )
            if trimmed is not None:
                _add(trimmed[0], trimmed[1], raw_type, rule_name, priority)
                next_pos = trimmed[1]
            else:
                next_pos = g_start
            pos = max(pos + 1, next_pos)

    _scan_prose_entity(PROSE_REL_EN_PATTERN, "RELATIVE_NAME", "PROSE_REL_EN", 78, _EN_REL_STOP_TOKENS, max_tokens=4)
    _scan_prose_entity(PROSE_REL_HINGLISH_PATTERN, "RELATIVE_NAME", "PROSE_REL_HINGLISH", 78, _EN_REL_STOP_TOKENS, max_tokens=4)
    _scan_prose_entity(PROSE_REL_HI_PATTERN, "RELATIVE_NAME", "PROSE_REL_HI", 78, _HI_REL_STOP_TOKENS | _EN_REL_STOP_TOKENS, max_tokens=4)
    _scan_prose_entity(
        PROSE_REL_KN_PATTERN,
        "RELATIVE_NAME",
        "PROSE_REL_KN",
        78,
        _KN_REL_STOP_TOKENS | _EN_REL_STOP_TOKENS,
        _KN_REL_STOP_PREFIXES,
        max_tokens=4,
    )

    for m in PATIENT_PREFIX_PATTERN.finditer(norm):
        s1, e1 = m.start(1), m.end(1)
        cand_slice = norm[s1:e1]
        if re.search(r"[\u0900-\u097F\u0C80-\u0CFF]", cand_slice):
            trimmed = _trim_rel_span_by_tokens(
                norm,
                s1,
                e1,
                _HI_REL_STOP_TOKENS | _KN_REL_STOP_TOKENS,
                _KN_REL_STOP_PREFIXES,
                max_tokens=4,
            )
            if trimmed is None:
                continue
            s1, e1 = trimmed
        _add(s1, e1, "PATIENT_NAME", "PATIENT_PREFIX", 74)

    _scan_prose_entity(
        PROSE_PATIENT_HI_PATTERN,
        "PATIENT_NAME",
        "PROSE_PATIENT_HI",
        74,
        _HI_REL_STOP_TOKENS | _EN_REL_STOP_TOKENS,
        max_tokens=4,
    )
    _scan_prose_entity(
        PROSE_PATIENT_KN_PATTERN,
        "PATIENT_NAME",
        "PROSE_PATIENT_KN",
        74,
        _KN_REL_STOP_TOKENS | _EN_REL_STOP_TOKENS,
        _KN_REL_STOP_PREFIXES,
        max_tokens=4,
    )

    for m in NOTE_FOR_PATTERN.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "NOTE_FOR", 73)

    for m in PROSE_PATIENT_NAME_PATTERN.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "PROSE_PATIENT_NAME", 72)

    for m in VILLAGE_PREFIX_PATTERN.finditer(norm):
        _add(m.start(1), m.end(1), "VILLAGE", "VILLAGE_PREFIX", 72)

    for m in HOUSE_PREFIX_PATTERN.finditer(norm):
        _add(m.start(1), m.end(1), "HOUSE", "HOUSE_PREFIX", 72)

    for m in HINGLISH_INFORMAL_NAME_RE.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "HINGLISH_INFORMAL", 70)

    for m in NAME_POSTPOSITION_VITALS_RE.finditer(norm):
        _add(m.start(1), m.end(1), "PATIENT_NAME", "POSTPOSITION_VITALS", 70)

    for m in SUBJECT_VERB_PERSON_PATTERN.finditer(norm):
        after = norm[m.end(1):m.end(1) + 40]
        before = norm[max(0, m.start(1) - 16):m.start(1)]
        _add(m.start(1), m.end(1), "SUBJECT_CANDIDATE", "SUBJECT_VERB_PERSON", 58, after=after, before=before)

    # 5. Dates, PINs, and ages
    for m in PIN_PATTERN.finditer(norm):
        _add(m.start(), m.end(), "PIN", "PIN", 60)

    for m in CLINICAL_DATE_RE.finditer(norm):
        _add(m.start(2), m.end(2), "CLINICAL_DATE", "CLINICAL_DATE", 65)

    for m in AGE_HEADER_RE.finditer(norm):
        _add(m.start(2), m.end(2), "AGE", "AGE_HEADER", 66)

    for m in AGE_PHRASE_RE.finditer(norm):
        _add(m.start(1), m.end(1), "AGE", "AGE_PHRASE", 64)

    for m in AGED_RE.finditer(norm):
        _add(m.start(2), m.end(2), "AGE", "AGED", 64)

    # Resolve duplicate and overlapping candidate spans deterministically (highest priority, longest span, earliest offset)
    ordered = sorted(
        entities,
        key=lambda d: (-int(d.get("priority", 0)), -(int(d["end"]) - int(d["start"])), int(d["start"])),
    )
    resolved: list[dict[str, Any]] = []
    occupied: list[tuple[int, int]] = []
    for ent in ordered:
        s, e = int(ent["start"]), int(ent["end"])
        if any(s < oe and os_ < e for os_, oe in occupied):
            continue
        occupied.append((s, e))
        resolved.append(ent)
    resolved.sort(key=lambda d: int(d["start"]))
    return resolved


def classify_entity_context(
    text: str,
    entity: dict[str, Any],
    policy: dict | None = None,
) -> dict[str, Any]:
    """Classify contextual role and action (preserve, redact, generalize, shift) for a candidate span."""
    pol = policy or {}
    norm = text.translate(DEVA_DIGIT_MAP).translate(KANNADA_DIGIT_MAP)
    ent = dict(entity)
    raw_txt = str(ent.get("text", "")).strip()
    rule = str(ent.get("rule", ""))
    raw_type = str(ent.get("raw_type", ""))
    meta = dict(ent.get("meta") or {})

    if "start" not in ent or "end" not in ent:
        idx = norm.find(raw_txt)
        ent["start"] = max(0, idx)
        ent["end"] = ent["start"] + len(raw_txt) if idx >= 0 else 0

    start = int(ent["start"])
    end = int(ent["end"])
    cand = raw_txt.strip(" \t.,;")
    cand_low = cand.lower()
    cand_words = [w.strip(".,;:()'\"") for w in cand.split() if w.strip(".,;:()'\"")]
    cand_words_low = [w.lower() for w in cand_words]
    pre_window = norm[max(0, start - 20):start]

    preserve_doctors = bool(pol.get("preserve_doctors", True))

    def _finish(
        role: str,
        entity_type: str,
        action: str,
        confidence: float,
        needs_review: bool = False,
        replacement_tag: str | None = None,
    ) -> dict[str, Any]:
        ent.update({
            "role": role,
            "entity_type": entity_type,
            "action": action,
            "confidence": round(confidence, 2),
            "needs_review": needs_review,
            "replacement_tag": replacement_tag,
        })
        return ent

    # Explicit clinician role check
    if rule == "DOCTOR_ENTITY" or is_doctor_name(cand) or bool(_DOCTOR_PRE_WINDOW_RE.search(pre_window)):
        action = "preserve" if preserve_doctors else "redact"
        return _finish("DOCTOR", "DOCTOR_NAME", action, 0.96, False, "[DOCTOR_NAME]")

    # Direct identifiers
    if rule in ("PHONE", "AADHAAR_MASKED", "ABHA_NUMBER", "ABHA_ADDRESS", "PAN", "INSURANCE_ID", "EMAIL", "MRN"):
        return _finish("DIRECT_ID", raw_type, "redact", 0.99, False, f"[{raw_type}]")

    if rule == "AADHAAR":
        digits = re.sub(r"\D", "", raw_txt)
        is_grouped = len(raw_txt) > 12
        pre = meta.get("pre_context", pre_window.lower())
        has_ctx = any(k in pre for k in ("aadhaar", "aadhar", "uid", "आधार", "ಆಧಾರ್"))
        if is_valid_verhoeff(digits) or is_grouped or has_ctx:
            return _finish("DIRECT_ID", "AADHAAR", "redact", 0.98, False, "[AADHAAR]")
        return _finish("CLINICAL", "NUMERIC_CODE", "preserve", 0.90, False, None)

    if rule == "DOB_LINE":
        return _finish("DOB", "DOB", "redact", 0.96, False, "[DOB]")

    if rule == "ADDRESS_LINE":
        return _finish("LOCATION", "ADDRESS", "redact", 0.92, False, "[ADDRESS]")

    if rule in ("LANDMARK_EN", "LANDMARK_HI"):
        return _finish("LOCATION", "LANDMARK", "redact", 0.93, False, "[LANDMARK]")

    if rule in ("WARD_LOCALITY", "MOHALLA"):
        return _finish("LOCATION", "LOCALITY", "redact", 0.92, False, "[LOCALITY]")

    if rule in ("HINDI_VILLAGE_PREFIX", "VILLAGE_PREFIX"):
        if is_preserved_district(cand):
            return _finish("DISTRICT", "DISTRICT", "preserve", 0.95, False, None)
        return _finish("LOCATION", "VILLAGE", "redact", 0.92, False, "[VILLAGE]")

    if rule == "HOUSE_PREFIX":
        return _finish("LOCATION", "HOUSE", "redact", 0.93, False, "[HOUSE]")

    if rule == "PIN":
        return _finish("LOCATION", "PIN", "generalize", 0.94, False, None)

    if rule == "CLINICAL_DATE":
        return _finish("CLINICAL_DATE", "CLINICAL_DATE", "shift", 0.95, False, None)

    if rule in ("AGE_HEADER", "AGE_PHRASE", "AGED"):
        try:
            age_n = int(raw_txt)
        except ValueError:
            age_n = 999
        if age_n > 125:
            return _finish("CLINICAL", "NUMERIC_CODE", "preserve", 0.95, False, None)
        return _finish("AGE", "AGE", "generalize", 0.95, False, None)

    # Disambiguate relative prefixes / natural-language relative names vs "C/O <complaint>" or non-name prose
    if rule in ("RELATIVE_PREFIX", "PROSE_REL_EN", "PROSE_REL_HINGLISH", "PROSE_REL_HI", "PROSE_REL_KN"):
        is_kn_rule = rule == "PROSE_REL_KN"
        has_stop = any(
            _is_stop_rel_token(w, _ALL_REL_NON_NAME_WORDS, _KN_REL_STOP_PREFIXES if is_kn_rule else ())
            for w in cand_words_low
        )
        if not cand or not cand_words_low or is_clinical_complaint(cand) or has_stop:
            if rule == "RELATIVE_PREFIX":
                return _finish("COMPLAINT", "CLINICAL_COMPLAINT", "preserve", 0.95, False, None)
            return _finish("AMBIGUOUS", "NON_NAME_PROSE", "preserve", 0.90, False, None)
        return _finish("RELATIVE", "RELATIVE_NAME", "redact", 0.93, False, "[RELATIVE_NAME]")

    if rule in ("ATTENDANT_LINE", "NOTE_HEADER_REL", "WHATSAPP_SENDER", "VISITOR_LOG"):
        if is_clinical_complaint(cand):
            return _finish("COMPLAINT", "CLINICAL_COMPLAINT", "preserve", 0.90, False, None)
        return _finish("RELATIVE", "RELATIVE_NAME", "redact", 0.93, False, "[RELATIVE_NAME]")

    # Patient & prose subject NLP disambiguation
    name_to_check = meta.get("cand", cand)
    n_words = [w.strip(".,;:()'\"") for w in name_to_check.split() if w.strip(".,;:()'\"")]
    n_low = name_to_check.lower()
    if (
        not n_words
        or is_clinical_complaint(name_to_check)
        or any(
            _is_stop_rel_token(w.lower(), _ALL_REL_NON_NAME_WORDS, _KN_REL_STOP_PREFIXES)
            for w in n_words
        )
        or n_low in ("review", "tablet", "tab", "inj")
    ):
        return _finish("CLINICAL", "CLINICAL_TERM", "preserve", 0.94, False, None)

    if rule == "SUBJECT_VERB_PERSON":
        # Standalone single-token sentence subject is flagged as needing review and conservatively suppressed
        needs_rev = len(n_words) == 1
        conf = 0.78 if needs_rev else 0.90
        return _finish("PATIENT", "PATIENT_NAME", "redact", conf, needs_rev, "[PATIENT_NAME]")

    if rule in ("PROSE_PATIENT_NAME", "PROSE_PATIENT_HI", "PROSE_PATIENT_KN", "PATIENT_PREFIX", "NOTE_FOR", "CALL_BY", "HONORIFIC_SUFFIX",
                "ATTENDANT_POSSESSIVE", "NOTE_HEADER_PT", "HINGLISH_KCO", "HINGLISH_INFORMAL",
                "POSTPOSITION_VITALS", "HINDI_COMPLAINT", "HINDI_NAME_PREFIX"):
        return _finish("PATIENT", "PATIENT_NAME", "redact", 0.92, False, "[PATIENT_NAME]")

    return _finish("AMBIGUOUS", "UNKNOWN", "preserve", 0.50, True, None)


def sanitize_text(
    text: str,
    detections: list[dict[str, Any]],
    patient_pseudonym: str | None = None,
    date_shift_days: int = 0,
    policy: dict | None = None,
) -> tuple[str, dict[str, int]]:
    """Apply classified span actions (preserve, redact, generalize, shift) cleanly to text."""
    if not text:
        return "", {}

    norm = text.translate(DEVA_DIGIT_MAP).translate(KANNADA_DIGIT_MAP)
    pol = policy or {}
    band_w = int(pol.get("age_band_years", 5))
    pin_prefix = int(pol.get("pin_prefix_digits", 3))

    # Resolve overlapping spans deterministically: highest priority, longest span, earliest offset
    ordered = sorted(
        detections,
        key=lambda d: (-int(d.get("priority", 0)), -(int(d["end"]) - int(d["start"])), int(d["start"])),
    )
    selected: list[dict[str, Any]] = []
    occupied: list[tuple[int, int]] = []
    for d in ordered:
        s, e = int(d["start"]), int(d["end"])
        if s >= e:
            continue
        if any(s < oe and os_ < e for os_, oe in occupied):
            continue
        occupied.append((s, e))
        selected.append(d)

    # Apply replacements back-to-front in chronological tracking for accurate counts
    selected.sort(key=lambda d: int(d["start"]))
    counts: dict[str, int] = {}
    out_parts: list[str] = []
    cursor = 0

    for d in selected:
        s, e = int(d["start"]), int(d["end"])
        action = d.get("action", "preserve")
        etype = d.get("entity_type", "")
        meta = d.get("meta") or {}

        out_parts.append(norm[cursor:s])
        span_text = norm[s:e]

        if action == "preserve":
            out_parts.append(span_text)
        elif action == "shift":
            if date_shift_days:
                out_parts.append(shift_date_by_days(span_text, date_shift_days))
            else:
                out_parts.append(span_text)
        elif action == "generalize":
            if etype == "AGE":
                counts["AGE"] = counts.get("AGE", 0) + 1
                out_parts.append(generalize_age(int(span_text), band_w))
            elif etype == "PIN":
                counts["PIN"] = counts.get("PIN", 0) + 1
                out_parts.append(mask_pin_code(span_text, prefix_len=pin_prefix))
            else:
                out_parts.append(span_text)
        else:  # redact or flag_review
            if meta.get("count_detection", True):
                counts[etype] = counts.get(etype, 0) + 1
            if etype == "PATIENT_NAME":
                out_parts.append(patient_pseudonym if patient_pseudonym else "[PATIENT_NAME]")
            else:
                out_parts.append(d.get("replacement_tag") or f"[{etype}]")

        cursor = e

    out_parts.append(norm[cursor:])
    return "".join(out_parts), counts


class DetectionEngine:
    """Modular engine to detect, count, and redact healthcare PII."""

    def __init__(self, policy: dict | None = None):
        self.policy = policy or {}
        self.entity_counts: dict[str, int] = {}
        self.last_detections: list[dict[str, Any]] = []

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
            self.last_detections = []
            return ""

        # Normalize Devanagari & Kannada numerals and handle embedded base64 recursively
        text = text.translate(DEVA_DIGIT_MAP).translate(KANNADA_DIGIT_MAP)
        text = process_base64_chunks(
            text,
            lambda s: self.clean_text_content(
                s, patient_pseudonym, date_shift_days, _b64_depth=_b64_depth + 1
            ),
            _depth=_b64_depth,
        )

        raw_entities = detect_entities(text, policy=self.policy)
        classified = [classify_entity_context(text, ent, policy=self.policy) for ent in raw_entities]
        sanitized, counts = sanitize_text(
            text,
            classified,
            patient_pseudonym=patient_pseudonym,
            date_shift_days=date_shift_days,
            policy=self.policy,
        )
        for etype, cnt in counts.items():
            self._record_detection(etype, cnt)
        self.last_detections = classified
        return sanitized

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
