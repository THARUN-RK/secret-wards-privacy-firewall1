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

# Verhoeff dihedral group tables for offline Aadhaar checksum verification
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_verhoeff(digits: str) -> bool:
    """Validate 12-digit Aadhaar checksum using Verhoeff dihedral D5 algorithm."""
    clean = re.sub(r"\D", "", digits)
    if len(clean) != 12 or clean[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(clean)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


# Insurance / Policy ID pattern (e.g., INS-AX-778812, PMJAY-UP-12345)
INSURANCE_ID_PATTERN = re.compile(
    r"\b(?:INS|PMJAY|ABPMJAY|CGHS|ESIC|POL)[-_][A-Z0-9]{1,8}(?:[-_][A-Z0-9]{2,12})+\b",
    re.IGNORECASE,
)

# Contextual patterns for free text notes
PATIENT_PREFIX_PATTERN = re.compile(
    r"(?i)(?<!:)\b(?:patient(?:[ \t]*name)?|pt\.?(?:[ \t]*name)?|referral(?:[ \t]*for)?|name|मरीज(?:[ \t]*का[ \t]*नाम)?|रोगी(?:[ \t]*का[ \t]*नाम)?|ರೋಗಿ(?:ಯ)?(?:[ \t]*ಹೆಸರು)?|ಹೆಸರು)[ \t]*(?:[:=][ \t]*|-[ \t]+(?=[A-Za-z\u0900-\u097F\u0C80-\u0CFF]))((?:(?![ \t]{2,}|\b(?:age|sex|reg|uhid|ipd|mob|phone|date|dob|आयु|उम्र|ವಯಸ್ಸು)\b|(?<=[a-z\u0900-\u097F\u0C80-\u0CFF])\.(?=[ \t]|$))[^\n,;|/()\t])+)"
)

PROSE_PATIENT_NAME_PATTERN = re.compile(
    r"(?<!:)\b(?:[Pp]atient|[Pp]t\.?)[ \t]+((?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?\s+)?[A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,}){0,3})(?=[ \t]+(?:is|was|had|has|have|reported|reports|complained|complains|presented|presents|admitted|discharged|developed|denied|tested|visited|feels|felt|suffers|suffered|c/o|k/c/o|aged?|with|for)\b|[ \t]*[,;.()\n]|$)"
)

SUBJECT_VERB_PERSON_PATTERN = re.compile(
    r"(?:^|[.\n;!?][ \t]*)((?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?\s+)?[A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,}){0,2})(?=[ \t]+(?:reported|reports|complained|complains|presented|presents|developed|develops|denied|denies|visited|feels|felt|suffered|suffers|has[ \t]+(?:fever|pain|cough|cold|diabetes|parkinson|hypertension|asthma|headache|vomiting|nausea|dengue|anemia|anaemia|typhoid)|had[ \t]+(?:fever|pain|cough|diabetes|parkinson)|was[ \t]+admitted|was[ \t]+discharged|is[ \t]+diagnosed|is[ \t]+experiencing)\b)"
)

DOCTOR_ENTITY_PATTERN = re.compile(
    r"(?:(?<!\w)(?:Dr\.?|Doctor)[ \t]+[A-Z](?:\.|[A-Za-z\-]+)(?:[ \t]+[A-Z](?:\.|[A-Za-z\-]+)){0,2}|(?:डॉ\.?|डॉक्टर|ಡಾ\.?|ಡಾಕ್ಟರ್)[ \t]*[^\s\n,;|/()]{2,}(?:[ \t]+[^\s\n,;|/()]{2,}){0,2})"
)

NOTE_FOR_PATTERN = re.compile(
    r"(?i)\b(?:opd[ \t]+)?note[ \t]+for[ \t]+((?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?[ \t]+)?[A-Z][a-z]+(?:[ \t]+[A-Za-z]+){0,3})"
)

RELATIVE_PREFIX_PATTERN = re.compile(
    r"(?i)(?<![Kk]/)(?:\b(?:guardian|attendant|caregiver|father|husband|mother)(?:'s)?(?:[ \t]*name)?[ \t]*[:=\-][ \t]*(?:[csdw]/o[ \t]*[:=\-]?[ \t]*)?|(?:माता|पिता|पति|ತಂದೆ|ಪತಿ|ತಾಯಿ|ಪೋಷಕರು)(?:[ \t]*(?:का[ \t]*नाम|ಯ[ \t]*ಹೆಸರು))?[ \t]*[:=\-]?[ \t]*|\b(?:[swd]/o|c/o|पुत्र|पुत्री|ಮಗ|ಮಗಳು)[ \t]*[:=\-]?[ \t]*)((?:(?![ \t]{2,}|[ \t]+\b(?:mob|phone|age|bed|ne|ka|ki|ke|ko|se|is|are|was|has|for|with|and|reported|reviewed|complaining|[csdw]/o)\b|(?<=[a-z\u0900-\u097F\u0C80-\u0CFF])\.(?=[ \t]|$))[^\n,;|/()\t])+)"
)

VILLAGE_PREFIX_PATTERN = re.compile(
    r"(?i)\b(?:village|vill\.?|gram|mohalla|gaon|गाँव|ग्राम|मोहल्ला|ಗ್ರಾಮ|ಹಳ್ಳಿ)(?=[ \t]*[:=\-]|[ \t]+[A-Za-z\u0900-\u097F\u0C80-\u0CFF])[ \t]*[:=\-]?[ \t]*([^\n,;|/()\t]+)"
)

HOUSE_PREFIX_PATTERN = re.compile(
    r"(?i)\b(?:house|flat|h\.no|h[ \t]*no|makan|मकान|ಮನೆ)(?:[ \t]*(?:no\.?|number|नं\.?|ಸಂ\.?|ಸಂಖ್ಯೆ))?(?=[ \t]*[:=\-]|[ \t]+\d)[ \t]*[:=\-]?[ \t]*([^\n,;|/()\t]+)"
)

# Date formats (DD/MM/YYYY, MM/DD/YYYY, YYYY-MM-DD, DD-MM-YYYY, etc.)
DATE_PATTERN = re.compile(
    r"\b(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4})\b"
)
