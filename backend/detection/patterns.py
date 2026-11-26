"""Context-aware regular expressions and rule patterns for healthcare PII detection."""
from __future__ import annotations

import re

# Direct identifier patterns
PHONE_PATTERN = re.compile(
    r"(?<!\d)(?:\+?91[\s\.\-]?)?(?:[0]?[6-9]\d{4}[\s\.\-]?\d{5}|[6-9]\d{9})(?!\d)"
)

AADHAAR_PATTERN = re.compile(
    r"(?<!\d)(?:[2-9]\d{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4})(?!\d)"
)

AADHAAR_MASKED_PATTERN = re.compile(
    r"(?i)\b(?:x{4}[\s\-]?[x]{4}[\s\-]?\d{4}|\*{4}[\s\-]?\*{4}[\s\-]?\d{4})\b"
)

ABHA_NUMBER_PATTERN = re.compile(
    r"\b\d{2}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b"
)

ABHA_ADDRESS_PATTERN = re.compile(
    r"\b[a-zA-Z0-9_\.\-]+@abdm\b"
)

PAN_PATTERN = re.compile(
    r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
)

# Strict Hospital MRN / UHID / IPD / OPD patterns including full multi-segment dashes
MRN_PATTERN = re.compile(
    r"\b(?:"
    r"UHID[-_/A-Za-z0-9]+"
    r"|SNJ[-_/A-Za-z0-9]+"
    r"|JJH[-_/A-Za-z0-9]+"
    r"|IPD[-_/A-Za-z0-9]+"
    r"|IP[-_/A-Za-z0-9]+"
    r"|ADM\d{4,}"
    r"|DHH[-_/A-Za-z0-9]+"
    r"|CLAIM[-_/A-Za-z0-9]+"
    r"|BIL[-_/A-Za-z0-9]+"
    r"|MRN[-_/A-Za-z0-9]+"
    r"|REG[-_/A-Za-z0-9]+"
    r")\b",
    re.IGNORECASE
)

# Postal PIN codes (6 digits, starting 1-9)
PIN_PATTERN = re.compile(
    r"\b[1-9][0-9]{5}\b"
)

# Contextual patterns for free text notes
PATIENT_PREFIX_PATTERN = re.compile(
    r"(?i)\b(?:patient(?:\s*name)?|pt\.?(?:\s*name)?|referral(?:\s*for)?|name|मरीज(?:\s*का\s*नाम)?|रोगी(?:\s*का\s*नाम)?)\s*[:=\-]\s*((?:(?!\s{2,}|\b(?:age|sex|reg|uhid|ipd|mob|phone|date|dob|आयु|उम्र)\b)[^\n,;|/()\t])+)"
)

NOTE_FOR_PATTERN = re.compile(
    r"(?i)\b(?:opd\s+)?note\s+for\s+((?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?\s+)?[A-Z][a-z]+(?:\s+[A-Za-z]+){0,3})"
)

RELATIVE_PREFIX_PATTERN = re.compile(
    r"(?i)(?<![Kk]/)\b(?:[swd]/o|c/o|father(?:'s)?(?:\s*name)?|husband(?:'s)?(?:\s*name)?|guardian|attendant(?:\s*name)?|caregiver|माता|पिता|पति|पुत्र|पुत्री)\s*[:=\-]?\s*((?:(?!\s{2,}|\b(?:mob|phone|age|bed)\b)[^\n,;|/()\t])+)"
)

VILLAGE_PREFIX_PATTERN = re.compile(
    r"(?i)(?:village|vill|gram|mohalla|gaon|गाँव|ग्राम|मोहल्ला)\s*[:=\-]?\s*([^\n,;|/()]+)"
)

HOUSE_PREFIX_PATTERN = re.compile(
    r"(?i)(?:house|flat|h\.no|h\s*no|मकान)\s*(?:no\.?|number)?\s*[:=\-]?\s*([^\n,;|/()]+)"
)

# Date formats (DD/MM/YYYY, MM/DD/YYYY, YYYY-MM-DD, DD-MM-YYYY, etc.)
DATE_PATTERN = re.compile(
    r"\b(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4})\b"
)
