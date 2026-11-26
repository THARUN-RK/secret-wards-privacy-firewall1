"""Second-pass residual-PII verification gate for sanitized outputs."""
from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from backend.detection.gazetteer import CLINICAL_COMPLAINTS, DOCTOR_PREFIXES, PRESERVED_DISTRICTS
from backend.detection.patterns import (
    AADHAAR_PATTERN,
    ABHA_ADDRESS_PATTERN,
    ABHA_NUMBER_PATTERN,
    EMAIL_PATTERN,
    INSURANCE_ID_PATTERN,
    MRN_PATTERN,
    PAN_PATTERN,
    PHONE_PATTERN,
    is_valid_verhoeff,
)
from backend.utils.text import decode_base64_safely

_RESIDUAL_DOB_JSON_RE = re.compile(
    r'(?i)"(?:dob|birth_date|birthdate|date_of_birth|janm[_\s]?tithi)"\s*:\s*"(?!1970-01-01")\d{1,4}[-/]\d{1,2}[-/]\d{1,4}"'
)
_RESIDUAL_DOB_TEXT_RE = re.compile(
    r"(?i)\b(?:dob|date\s+of\s+birth|birth\s*date|जन्म\s*तिथि)\s*[:=\-]\s*\d{1,4}[-/]\d{1,2}[-/]\d{2,4}\b"
)
_RESIDUAL_META_RE = re.compile(
    r'(?i)"(?:uploaded_by|created_by|modified_by|source_file|source_path|filename|file_name)"\s*:\s*"(?!(?:\[REDACTED_USER\]|Dr\.|document_[0-9a-f]+))([^"]+)"'
)
_RESIDUAL_UNMASKED_PIN_JSON_RE = re.compile(
    r'(?i)"(?:pin|pincode|postalCode|postal_code)"\s*:\s*"?[1-9]\d{5}"?'
)
_RESIDUAL_UNMASKED_PIN_TEXT_RE = re.compile(
    r"(?i)\b(?:pin(?:\s*code)?|pincode|पिन(?:\s*कोड)?)\s*[:=\-]\s*[1-9]\d{5}\b"
)
_RESIDUAL_PATIENT_HDR_RE = re.compile(
    r"(?i)(?:^|[\n;])(?:Patient\s+Name|नाम|मरीज(?:\s+का\s+नाम)?|रोगी(?:\s+का\s+नाम)?|ರೋಗಿ(?:ಯ)?\s+ಹೆಸರು)\s*[:=\-]\s*(?!\[PATIENT_NAME\]|\[SUPPRESSED\]|N/A|PSN-|Dr\.|डॉ\.|ಡಾ\.)([A-Za-z\u0900-\u097F\u0C80-\u0CFF][A-Za-z\u0900-\u097F\u0C80-\u0CFF \t]{3,})"
)
_RESIDUAL_RELATIVE_HDR_RE = re.compile(
    r"(?i)(?:^|[\s,(])(?:([SWD]/o)\s*[:=\-]?\s*|(पिता|पति|ತಂದೆ|ತಾಯಿ|ಪತಿ|ಪತ್ನಿ)\s*[:=\-]\s*)(?!\[RELATIVE_NAME\]|Dr\.|डॉ\.|ಡಾ\.)([A-Za-z\u0900-\u097F\u0C80-\u0CFF]{3,}(?:[ \t]+[A-Za-z\u0900-\u097F\u0C80-\u0CFF]{2,})*)"
)
_FNAME_MRN_RE = re.compile(r"(?:JJH|IPD|SNJ|UHID|ADM|DHH)[-_]\d+", re.I)
_FNAME_PHONE_RE = re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)")
_FNAME_DISCHARGE_RE = re.compile(r"Discharge_Summary_[A-Za-z]+_[A-Za-z]+_", re.I)
_FHIR_REF_MASK_RE = re.compile(
    r'\burn:(?:uuid|oid):[0-9a-zA-Z._:-]+\b|"(?:id|fullUrl|reference|system|url)"\s*:\s*"[^"]+"'
)
_CLINICAL_NOISE_TOKENS = {
    "with", "since", "days", "day", "hrs", "hours", "weeks", "week", "months",
    "month", "years", "year", "for", "from", "of", "on", "in", "at", "and",
    "the", "history", "complaint", "complaints", "severe", "mild", "acute",
    "chronic", "left", "right", "bilateral", "pain", "fever", "cough", "ache",
    "follow", "review", "normal", "stable", "positive", "negative", "test",
}


def scan_sanitized_output(
    safe_rel: str,
    sanitized_text: str,
    raw_evidence_list: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Independently inspect a sanitized output and its filename for residual PII.

    Returns a list of finding category codes (empty list means clean).
    Never includes raw PII values in returned codes.
    """
    findings: list[str] = []

    fname = Path(safe_rel).name
    if (
        _FNAME_MRN_RE.search(fname)
        or _FNAME_PHONE_RE.search(fname)
        or _FNAME_DISCHARGE_RE.search(fname)
    ):
        findings.append("FILENAME_PII")

    extra_b64 = decode_base64_safely(sanitized_text)
    texts = [sanitized_text] + ([extra_b64] if extra_b64 else [])

    for raw_txt in texts:
        if not raw_txt:
            continue
        # Mask FHIR opaque UUIDs / URI references so hex substrings inside UUIDs aren't treated as phones/Aadhaars
        txt = _FHIR_REF_MASK_RE.sub('"[FHIR_REF]"', raw_txt)
        if PHONE_PATTERN.search(txt):
            findings.append("PHONE")
        for m in AADHAAR_PATTERN.finditer(txt):
            raw_tok = m.group(0)
            digits = re.sub(r"\D", "", raw_tok)
            pre = txt[max(0, m.start() - 25):m.start()].lower()
            has_ctx = any(k in pre for k in ("aadhaar", "aadhar", "uid", "आधार"))
            if is_valid_verhoeff(digits) or len(raw_tok) > 12 or has_ctx:
                findings.append("AADHAAR")
                break
        if ABHA_NUMBER_PATTERN.search(txt) or ABHA_ADDRESS_PATTERN.search(txt):
            findings.append("ABHA_NUMBER")
        if PAN_PATTERN.search(txt):
            findings.append("PAN")
        if INSURANCE_ID_PATTERN.search(txt):
            findings.append("INSURANCE_ID")
        if EMAIL_PATTERN.search(txt):
            findings.append("EMAIL")
        for m in MRN_PATTERN.finditer(txt):
            tok = m.group(0)
            if not tok.upper().startswith("PSN-") and len(re.findall(r"\d", tok)) >= 2:
                findings.append("MRN")
                break
        if _RESIDUAL_DOB_JSON_RE.search(txt) or _RESIDUAL_DOB_TEXT_RE.search(txt):
            findings.append("DOB")
        if _RESIDUAL_UNMASKED_PIN_JSON_RE.search(txt) or _RESIDUAL_UNMASKED_PIN_TEXT_RE.search(txt):
            findings.append("PIN")
        if _RESIDUAL_PATIENT_HDR_RE.search(txt):
            findings.append("PATIENT_NAME")
        for m in _RESIDUAL_META_RE.finditer(txt):
            val = m.group(1)
            if (
                MRN_PATTERN.search(val)
                or PHONE_PATTERN.search(val)
                or "/" in val
                or "\\" in val
                or re.search(r"[A-Z][a-z]+[_\s]+[A-Z][a-z]+", val)
            ):
                findings.append("METADATA_PII")
                break
        for m in _RESIDUAL_RELATIVE_HDR_RE.finditer(txt):
            cand = m.group(2).strip().lower()
            if not any(c in cand for c in CLINICAL_COMPLAINTS) and not any(cand.startswith(p) for p in DOCTOR_PREFIXES):
                findings.append("RELATIVE_NAME")
                break

    # Cross-check against verified multi-word names & strong IDs extracted from raw source
    if raw_evidence_list:
        joined_lower = "\n".join(texts).lower()
        for ev in raw_evidence_list:
            for sid in ev.get("strong_ids", ()):
                kind, val = sid.split(":", 1)
                if kind in ("phone", "aadhaar", "abha", "pan", "email") and len(val) >= 6:
                    if val.lower() in joined_lower:
                        findings.append(f"RESIDUAL_{kind.upper()}")
            for attr, tag in (("name", "RESIDUAL_PATIENT_NAME"), ("relative", "RESIDUAL_RELATIVE_NAME")):
                raw_val = (ev.get(attr) or "").strip()
                words = raw_val.split()
                low_val = raw_val.lower()
                if (
                    2 <= len(words) <= 3
                    and len(raw_val) >= 6
                    and all(re.fullmatch(r"[A-Za-z.\u0900-\u097f]+", w) for w in words)
                    and not any(w.lower() in _CLINICAL_NOISE_TOKENS or w.lower() in CLINICAL_COMPLAINTS for w in words)
                    and low_val not in PRESERVED_DISTRICTS
                    and not any(low_val.startswith(p) for p in DOCTOR_PREFIXES)
                    and not any(c in low_val for c in CLINICAL_COMPLAINTS)
                ):
                    if low_val in joined_lower:
                        findings.append(tag)

    return sorted(set(findings))
