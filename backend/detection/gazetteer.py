"""Gazetteers and domain knowledge for multilingual detection and preservation.

Covers English, Hindi (Devanagari), and Hinglish contexts.
Distinguishes personal identifiers from preserved clinical entities and administrative geography.
"""
from __future__ import annotations

# Administrative districts to preserve (districts are public administrative areas, not personal PII)
PRESERVED_DISTRICTS = {
    "lucknow", "hardoi", "sitapur", "unnao", "rae bareli", "raebareli",
    "barabanki", "sultanpur", "bahraich", "kanpur", "ayodhya", "faizabad",
    "pratapgarh", "amethi", "lakhimpur", "kheri", "varanasi", "gorakhpur",
    "प्रयागराज", "लखनऊ", "हरदोई", "सीतापुर", "उन्नाव", "रायबरेली",
    "बाराबंकी", "सुल्तानपुर", "बहराइच", "कानपुर", "अयोध्या", "फैजाबाद"
}

# Doctor indicators
DOCTOR_PREFIXES = (
    "dr.", "dr ", "doctor ", "dr", "डॉ.", "डॉ ", "डॉक्टर "
)

# Common clinical complaints, diagnoses, and drug names to protect from redaction
CLINICAL_COMPLAINTS = {
    "fever", "cough", "cold", "pain", "headache", "giddiness", "vomiting",
    "diarrhea", "diarrhoea", "nausea", "weakness", "dyspnea", "breathlessness",
    "swelling", "edema", "rash", "itching", "injury", "burn", "trauma",
    "chest pain", "abdominal pain", "pain abdomen", "loose stools", "backache",
    "body pain", "asha worker", "health worker", "anm worker", "staff nurse", "ward boy",
    "parkinson", "parkinson's disease", "levodopa", "carbidopa", "metformin",
    "amlodipine", "salbutamol", "pantoprazole", "paracetamol", "dolo", "aspirin",
    "ramipril", "atorvastatin", "azithromycin", "ceftriaxone", "doxycycline",
    "glimepiride", "insulin", "levothyroxine", "ferrous sulfate", "ferrous sulphate",
    "telmisartan", "dengue", "diabetes", "hypertension", "asthma", "anemia",
    "anaemia", "gastritis", "tuberculosis", "hypothyroidism", "typhoid",
    "बुखार", "दर्द", "खांसी", "उल्टी", "दस्त", "चक्कर", "पेट दर्द", "कमजोरी",
    "सांस लेने में तकलीफ", "सूजन", "खुजली", "घबराहट"
}

# Medication and clinical frequency/dosage keywords to protect
DOSAGE_FREQUENCY_TERMS = {
    "od", "bd", "tds", "qid", "hs", "sos", "stat", "prn",
    "1-0-1", "1-1-1", "0-0-1", "1-0-0", "0-1-0", "1-1-0", "0-1-1",
    "mg", "mcg", "gm", "g", "ml", "tab", "cap", "syr", "inj",
    "days", "weeks", "months", "दिन", "हफ्ते"
}

# Common relationship context markers
RELATIONSHIP_MARKERS_EN = [
    r"\b[sS]/[oO]\b", r"\b[dD]/[oO]\b", r"\b[wW]/[oO]\b", r"\b[cC]/[oO]\b",
    r"\bfather(?:'s)?\s*(?:name)?\b", r"\bhusband(?:'s)?\s*(?:name)?\b",
    r"\bmother(?:'s)?\s*(?:name)?\b", r"\bguardian(?:'s)?\s*(?:name)?\b",
    r"\battendant\b", r"\brelation\b"
]

RELATIONSHIP_MARKERS_HI = [
    r"पिता(?:\s*का\s*नाम)?", r"पति(?:\s*का\s*नाम)?", r"माता(?:\s*का\s*नाम)?",
    r"पुत्र", r"पुत्री", r"आत्मज", r"अभिभावक"
]
