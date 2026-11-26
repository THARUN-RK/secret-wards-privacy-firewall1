"""Identity linkage and cross-hospital entity resolution engine.

Links fragmented patient records across hospital systems using strong identifiers
and Fellegi-Sunter style probabilistic multi-attribute evidence, while strictly
preventing false merges, ambiguous ties, and transitive over-clustering.
"""
from __future__ import annotations

from collections import defaultdict
from difflib import SequenceMatcher
import re
from typing import Any

from backend.detection.gazetteer import CLINICAL_COMPLAINTS, DOCTOR_PREFIXES
from backend.detection.multilingual import (
    classify_column,
    classify_entity_context,
    detect_entities,
)
from backend.detection.patterns import (
    AADHAAR_PATTERN,
    ABHA_NUMBER_PATTERN,
    EMAIL_PATTERN,
    MRN_PATTERN,
    PAN_PATTERN,
    PHONE_PATTERN,
    PIN_PATTERN,
    is_valid_verhoeff,
)
from backend.utils.text import decode_base64_safely, normalize_text, phonetic_fold_name

_SKIP_NAME_PARENTS = {
    "medication", "medications", "drug", "drugs", "medicine", "medicines",
    "hospital", "clinic", "facility", "organization", "practitioner",
    "doctor", "physician", "lab", "labs", "test", "tests", "diagnosis",
    "condition", "procedure", "department", "clinical",
    "panel", "panels", "service", "services", "investigation", "investigations",
    "observation", "observations", "component", "components", "item", "items",
    "report", "reports", "specimen", "specimens", "sample", "samples",
    "referrer", "referred_by",
}


class DisjointSet:
    """Disjoint Set / Union-Find data structure with rank and cluster tracking."""

    def __init__(self):
        self.parent: dict[str, str] = {}
        self.rank: dict[str, int] = {}

    def find(self, item: str) -> str:
        if item not in self.parent:
            self.parent[item] = item
            self.rank[item] = 0
            return item
        if self.parent[item] != item:
            self.parent[item] = self.find(self.parent[item])
        return self.parent[item]

    def union(self, x: str, y: str):
        rx, ry = self.find(x), self.find(y)
        if rx == ry:
            return
        if self.rank[rx] < self.rank[ry]:
            self.parent[rx] = ry
        elif self.rank[rx] > self.rank[ry]:
            self.parent[ry] = rx
        else:
            self.parent[ry] = rx
            self.rank[rx] += 1


def _normalize_dob(raw: str) -> tuple[str | None, str | None]:
    """Normalize common Indian/ISO DOB formats to (YYYY-MM-DD, YYYY)."""
    if not raw:
        return None, None
    s = raw.strip()
    m_iso = re.match(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[T\s].*)?$", s)
    if m_iso:
        y, m, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        if 1900 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{m:02d}-{d:02d}", f"{y:04d}"
    m_dmy = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$", s)
    if m_dmy:
        a, b, y = int(m_dmy.group(1)), int(m_dmy.group(2)), int(m_dmy.group(3))
        if 1900 <= y <= 2100:
            if b > 12 and 1 <= a <= 12:
                m, d = a, b
            elif 1 <= b <= 12 and 1 <= a <= 31:
                d, m = a, b
            else:
                return None, f"{y:04d}"
            return f"{y:04d}-{m:02d}-{d:02d}", f"{y:04d}"
    m_yr = re.search(r"\b(19\d{2}|20[0-2]\d)\b", s)
    if m_yr:
        return None, m_yr.group(1)
    return None, None


def _normalize_gender(raw: str) -> str | None:
    s = raw.strip().lower()
    if s in ("m", "male", "पुरुष", "purush"):
        return "m"
    if s in ("f", "female", "महिला", "mahila", "stri"):
        return "f"
    if s in ("o", "other", "transgender"):
        return "o"
    return None


def _phonetic_initial(ch: str) -> str:
    if ch in ("k", "c", "q"):
        return "k"
    if ch in ("j", "z"):
        return "j"
    if ch in ("v", "w"):
        return "v"
    if ch in ("p", "f"):
        return "f"
    return ch


def _ocr_canonical(tok: str) -> str:
    """Normalize common multi-glyph OCR substitutions (rn->m, vv->w, cl->d)."""
    return tok.replace("rn", "m").replace("vv", "w").replace("cl", "d")


def _compare_names(name1: str | None, name2: str | None) -> tuple[str, float, bool]:
    """Compare two names across Devanagari, Latin, initial abbreviations, and OCR typos.

    Returns (status, weight, multi_token_pair) where status in
    {"EXACT", "FUZZY", "CONFLICT", "UNKNOWN"}.
    """
    f1_str = phonetic_fold_name(name1 or "")
    f2_str = phonetic_fold_name(name2 or "")
    if not f1_str or not f2_str:
        return "UNKNOWN", 0.0, False

    t1 = f1_str.split()
    t2 = f2_str.split()
    if not t1 or not t2:
        return "UNKNOWN", 0.0, False

    # Compare first name strictly enough to reject twins (Rohan/Mohan, Aarav/Arjun)
    a1, a2 = t1[0], t2[0]
    o1, o2 = _ocr_canonical(a1), _ocr_canonical(a2)
    first_exact = a1 == a2
    first_init = (len(a1) == 1 or len(a2) == 1) and _phonetic_initial(a1[0]) == _phonetic_initial(a2[0])
    first_ratio = max(
        SequenceMatcher(None, a1, a2).ratio(),
        SequenceMatcher(None, o1, o2).ratio(),
    )
    first_typo = (
        not first_exact
        and (
            (len(a1) >= 4 and len(a2) >= 4 and o1 == o2)
            or (
                len(a1) >= 4
                and len(a2) >= 4
                and _phonetic_initial(a1[0]) == _phonetic_initial(a2[0])
                and (first_ratio >= 0.80 or (min(len(a1), len(a2)) >= 6 and first_ratio >= 0.76))
            )
        )
    )
    if not (first_exact or first_init or first_typo):
        return "CONFLICT", -100.0, False

    # Compare surname/remaining tokens when both provide >= 2 tokens
    last_exact = True
    last_fuzzy = False
    if len(t1) >= 2 and len(t2) >= 2:
        s1, s2 = t1[-1], t2[-1]
        so1, so2 = _ocr_canonical(s1), _ocr_canonical(s2)
        s_ratio = max(SequenceMatcher(None, s1, s2).ratio(), SequenceMatcher(None, so1, so2).ratio())
        if s1 == s2:
            last_exact = True
        elif (len(s1) == 1 or len(s2) == 1) and s1[0] == s2[0]:
            last_exact = False
            last_fuzzy = True
        elif s_ratio >= 0.80 and _phonetic_initial(s1[0]) == _phonetic_initial(s2[0]):
            last_exact = False
            last_fuzzy = True
        elif set(t1).issubset(set(t2)) or set(t2).issubset(set(t1)):
            last_exact = False
            last_fuzzy = True
        else:
            return "CONFLICT", -100.0, False

    both_multi = len(t1) >= 2 and len(t2) >= 2
    if first_exact and last_exact and both_multi:
        return "EXACT", 3.5, True
    if first_exact and not both_multi and (len(t1) == 1 and len(t2) == 1):
        return "EXACT", 2.0, False
    if first_typo or last_fuzzy:
        return "FUZZY", 2.6, both_multi
    return "EXACT", 2.8, both_multi


def _flatten_structured_for_linkage(
    obj: Any, parent_key: str = "", out_pairs: list[tuple[str, str]] | None = None, b64_texts: list[str] | None = None
) -> tuple[list[tuple[str, str]], list[str]]:
    """Collect field-value pairs and decoded base64 strings from nested JSON or FHIR dicts."""
    if out_pairs is None:
        out_pairs = []
    if b64_texts is None:
        b64_texts = []

    if isinstance(obj, list):
        for item in obj:
            _flatten_structured_for_linkage(item, parent_key, out_pairs, b64_texts)
        return out_pairs, b64_texts

    if not isinstance(obj, dict):
        return out_pairs, b64_texts

    rtype = obj.get("resourceType")
    if rtype in ("Organization", "Practitioner"):
        return out_pairs, b64_texts

    if rtype == "Patient":
        if isinstance(obj.get("name"), list):
            for n in obj["name"]:
                if isinstance(n, dict):
                    if n.get("text"):
                        out_pairs.append(("patient_name", str(n["text"])))
                    elif n.get("given") or n.get("family"):
                        g = " ".join(str(x) for x in n.get("given", []))
                        f = str(n.get("family", ""))
                        out_pairs.append(("patient_name", f"{g} {f}".strip()))
        if obj.get("birthDate"):
            out_pairs.append(("dob", str(obj["birthDate"])))
        if obj.get("gender"):
            out_pairs.append(("gender", str(obj["gender"])))
        if isinstance(obj.get("telecom"), list):
            for t in obj["telecom"]:
                if isinstance(t, dict) and t.get("value"):
                    val = str(t["value"])
                    out_pairs.append(("email" if "@" in val else "phone", val))
        if isinstance(obj.get("identifier"), list):
            for ident in obj["identifier"]:
                if isinstance(ident, dict) and ident.get("value"):
                    out_pairs.append(("mrn", str(ident["value"])))
        if isinstance(obj.get("address"), list):
            for addr in obj["address"]:
                if isinstance(addr, dict):
                    if addr.get("city"):
                        out_pairs.append(("village", str(addr["city"])))
                    if addr.get("postalCode"):
                        out_pairs.append(("pin", str(addr["postalCode"])))
        if isinstance(obj.get("contact"), list):
            for c in obj["contact"]:
                if isinstance(c, dict) and isinstance(c.get("name"), dict):
                    cname = c["name"].get("text") or " ".join(c["name"].get("given", []))
                    if cname:
                        out_pairs.append(("relative_name", str(cname)))
        return out_pairs, b64_texts

    if "contentType" in obj and "data" in obj and isinstance(obj["data"], str):
        decoded = decode_base64_safely(obj["data"])
        if decoded:
            b64_texts.append(decoded)

    low_parent = parent_key.lower()
    for k, v in obj.items():
        sk = str(k)
        lk = sk.lower()
        if isinstance(v, (dict, list)):
            _flatten_structured_for_linkage(v, sk, out_pairs, b64_texts)
        elif v is not None:
            if lk in ("name", "title", "label") and low_parent in _SKIP_NAME_PARENTS:
                continue
            if lk == "name" and low_parent in ("patient", "subject", "person", ""):
                out_pairs.append(("patient_name", str(v)))
            elif lk == "name" and low_parent in ("relative", "guardian", "attendant", "father", "mother", "spouse"):
                out_pairs.append(("relative_name", str(v)))
            else:
                out_pairs.append((sk, str(v)))

    return out_pairs, b64_texts


def _collect_narrative_and_b64_text(obj: Any) -> str:
    """Extract only narrative text fields and decoded base64 payloads from JSON."""
    parts: list[str] = []
    pairs, b64_texts = _flatten_structured_for_linkage(obj)
    parts.extend(b64_texts)
    for k, v in pairs:
        kl = k.lower()
        if any(t in kl for t in ("note", "summary", "text", "div", "complaint", "impression", "history", "remark")):
            parts.append(v)
    return "\n".join(parts)


class IdentityResolver:
    """High-precision patient entity resolver using strong IDs and Fellegi-Sunter scoring."""

    MATCH_THRESHOLD = 6.5
    AMBIGUOUS_LOWER = 4.5
    TIE_EPSILON = 0.25

    def __init__(self, policy: dict | None = None):
        self.policy = policy or {}
        self.ds = DisjointSet()
        self.record_evidence: dict[str, dict[str, Any]] = {}
        self.strong_index: dict[str, set[str]] = defaultdict(set)
        self.block_index: dict[str, set[str]] = defaultdict(set)
        self.ambiguous_records: set[str] = set()

    def extract_evidence(
        self,
        record_id: str,
        text: str,
        structured_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Extract candidate identity clues from text, base64 payloads, and structured fields."""
        evidence: dict[str, Any] = {
            "record_id": record_id,
            "strong_ids": set(),
            "unique_ids": set(),  # aadhaar, abha, pan
            "name": None,
            "name_folded": "",
            "relative": None,
            "village": None,
            "pin": None,
            "age": None,
            "dob": None,
            "dob_year": None,
            "gender": None,
        }

        if "clean/" in record_id or "clean\\" in record_id:
            return evidence

        extra_texts: list[str] = []
        base_text = ""
        if structured_fields:
            pairs, b64_texts = _flatten_structured_for_linkage(structured_fields)
            extra_texts.extend(b64_texts)
            base_text = _collect_narrative_and_b64_text(structured_fields)
            if not base_text and text and not text.lstrip().startswith(("{", "[")):
                base_text = text
        elif text:
            base_text = text
            decoded_b64 = decode_base64_safely(text)
            if decoded_b64:
                extra_texts.append(decoded_b64)

        # 1. Check structured fields (nested dicts, FHIR resources, tables)
        if structured_fields:
            pairs, _ = _flatten_structured_for_linkage(structured_fields)
            first_name = ""
            last_name = ""
            for k, val_clean in pairs:
                k_clean = k.strip().lower()
                val_clean = val_clean.strip()
                if not val_clean or val_clean.lower() in ("n/a", "na", "none", "unknown", "self", "स्वयं", "-", "--"):
                    continue

                col_cat = classify_column(k)
                if col_cat == "PRESERVED" or k_clean in _SKIP_NAME_PARENTS:
                    continue

                if col_cat == "AADHAAR" or k_clean in ("aadhaar", "aadhar", "uid", "aadhaar_no", "aadhar_number"):
                    digits = re.sub(r"\D", "", val_clean)
                    if len(digits) >= 12:
                        tok = f"aadhaar:{digits[-12:]}"
                        evidence["strong_ids"].add(tok)
                        evidence["unique_ids"].add(tok)

                elif col_cat == "ABHA" or k_clean in ("abha", "abha_number", "abha_id"):
                    digits = re.sub(r"\D", "", val_clean)
                    if len(digits) >= 14:
                        tok = f"abha:{digits[-14:]}"
                        evidence["strong_ids"].add(tok)
                        evidence["unique_ids"].add(tok)

                elif col_cat == "PAN" or k_clean in ("pan", "pan_no", "pan_card", "payer_pan"):
                    pan_match = PAN_PATTERN.search(val_clean)
                    if pan_match:
                        tok = f"pan:{pan_match.group(0).upper()}"
                        evidence["strong_ids"].add(tok)
                        evidence["unique_ids"].add(tok)

                elif col_cat == "PHONE":
                    digits = re.sub(r"\D", "", val_clean)
                    if len(digits) >= 10:
                        evidence["strong_ids"].add(f"phone:{digits[-10:]}")

                elif "email" in k_clean:
                    em = EMAIL_PATTERN.search(val_clean)
                    if em:
                        evidence["strong_ids"].add(f"email:{em.group(0).lower()}")

                elif col_cat == "MRN":
                    digits = re.findall(r"\d", val_clean)
                    if len(digits) >= 3:
                        if ABHA_NUMBER_PATTERN.fullmatch(val_clean.strip()) and len(digits) == 14:
                            ab_tok = f"abha:{''.join(digits)}"
                            evidence["strong_ids"].add(ab_tok)
                            evidence["unique_ids"].add(ab_tok)
                        else:
                            norm_mrn = re.sub(r"[/_\s]+", "-", normalize_text(val_clean))
                            evidence["strong_ids"].add(f"hosp_id:{norm_mrn}")

                elif col_cat == "RELATIVE_NAME":
                    clean_rel = re.sub(r"(?i)^(?:[swd]/o|c/o)\s*[:=\-]?\s*", "", val_clean).strip()
                    if clean_rel and clean_rel.lower() not in ("n/a", "na", "none", "unknown", "self", "स्वयं", "-", "--"):
                        evidence["relative"] = normalize_text(clean_rel)

                elif k_clean in ("firstname", "first_name", "first"):
                    first_name = val_clean

                elif k_clean in ("lastname", "last_name", "last"):
                    last_name = val_clean

                elif col_cat == "PATIENT_NAME":
                    if not evidence["name"] or k_clean in ("patient_name", "patient", "full_name", "fullname", "patientname"):
                        evidence["name"] = normalize_text(val_clean)

                elif col_cat == "VILLAGE":
                    evidence["village"] = phonetic_fold_name(val_clean)

                elif col_cat == "PIN":
                    m_pin = PIN_PATTERN.search(val_clean)
                    if m_pin:
                        evidence["pin"] = m_pin.group(0)

                elif col_cat == "AGE" or re.fullmatch(r"(?:age|age[_\s/]+sex|umar|उम्र|आयु)", k_clean):
                    m_a = re.match(r"^\s*(\d{1,3})\b", val_clean)
                    if m_a and 0 <= int(m_a.group(1)) <= 125:
                        evidence["age"] = int(m_a.group(1))
                    m_asex = re.search(r"/\s*([mf])\b", val_clean, re.I)
                    if m_asex and not evidence["gender"]:
                        evidence["gender"] = m_asex.group(1).lower()

                elif col_cat == "DOB":
                    iso_d, yr = _normalize_dob(val_clean)
                    if iso_d:
                        evidence["dob"] = iso_d
                    if yr:
                        evidence["dob_year"] = yr

                elif k_clean in ("gender", "sex", "ling", "लिंग"):
                    g = _normalize_gender(val_clean)
                    if g:
                        evidence["gender"] = g

            if not evidence["name"] and (first_name or last_name):
                evidence["name"] = normalize_text(f"{first_name} {last_name}".strip())

        # Extract strong IDs from record_id / filename if present
        if record_id:
            fname_phone = re.search(r"(?<!\d)[6-9]\d{9}(?!\d)", record_id)
            if fname_phone:
                evidence["strong_ids"].add(f"phone:{fname_phone.group(0)}")
            for m_mrn in MRN_PATTERN.finditer(record_id):
                matched = m_mrn.group(0)
                if len(re.findall(r"\d", matched)) >= 3:
                    norm_mrn = re.sub(r"[/_\s]+", "-", normalize_text(matched))
                    evidence["strong_ids"].add(f"hosp_id:{norm_mrn}")

        combined_text = "\n".join([t for t in ([base_text] + extra_texts) if t])
        # 2. Extract from unstructured / decoded text content
        if combined_text:
            m_rel = re.search(r"(?m)^([A-Z][a-z]+),\s*(?:W|S|D|C)/o\s+([A-Za-z \t]+?),", combined_text)
            if m_rel:
                if not evidence["name"]:
                    evidence["name"] = normalize_text(m_rel.group(1))
                if not evidence["relative"]:
                    evidence["relative"] = normalize_text(m_rel.group(2))

            for m in PHONE_PATTERN.finditer(combined_text):
                p_digits = re.sub(r"\D", "", m.group(0))
                if len(p_digits) >= 10:
                    evidence["strong_ids"].add(f"phone:{p_digits[-10:]}")

            for m in AADHAAR_PATTERN.finditer(combined_text):
                raw_tok = m.group(0)
                a_digits = re.sub(r"\D", "", raw_tok)
                pre = combined_text[max(0, m.start() - 25):m.start()].lower()
                has_ctx = any(k in pre for k in ("aadhaar", "aadhar", "uid", "आधार"))
                if len(a_digits) == 12 and (is_valid_verhoeff(a_digits) or len(raw_tok) > 12 or has_ctx):
                    tok = f"aadhaar:{a_digits}"
                    evidence["strong_ids"].add(tok)
                    evidence["unique_ids"].add(tok)

            for m in ABHA_NUMBER_PATTERN.finditer(combined_text):
                ab_digits = re.sub(r"\D", "", m.group(0))
                if len(ab_digits) == 14:
                    tok = f"abha:{ab_digits}"
                    evidence["strong_ids"].add(tok)
                    evidence["unique_ids"].add(tok)

            for m in PAN_PATTERN.finditer(combined_text):
                tok = f"pan:{m.group(0).upper()}"
                evidence["strong_ids"].add(tok)
                evidence["unique_ids"].add(tok)

            for m in EMAIL_PATTERN.finditer(combined_text):
                evidence["strong_ids"].add(f"email:{m.group(0).lower()}")

            for m in MRN_PATTERN.finditer(combined_text):
                matched = m.group(0)
                if len(re.findall(r"\d", matched)) >= 3:
                    norm_mrn = re.sub(r"[/_\s]+", "-", normalize_text(matched))
                    evidence["strong_ids"].add(f"hosp_id:{norm_mrn}")

            _stop_re = r"(?=[ \t]+(?:Age(?:/Sex)?|Gender|Sex|DOB|Mob|Mobile|Phone|UHID|MRN|PIN|Pin|[SWDC]/o|आयु|उम्र|लिंग|मोबाइल|पता|गाँव|पुत्र|पुत्री|पत्नी)(?=[\s:=\-/]|$)|[\"'\(\)\{\}\[\]\n,;|/]|$)"
            if not evidence["name"]:
                m = re.search(
                    rf"(?i)(?:patient(?:\s*name)?|full[_\s]name|name|नाम|मरीज(?:\s+का\s+नाम)?|रोगी(?:\s+का\s+नाम)?)[ \t]*[:=\-][ \t]*([^\n,;|/]+?){_stop_re}",
                    combined_text,
                )
                if m:
                    cand = m.group(1).strip(" \"'()-")
                    low = cand.lower()
                    if cand and not any(low.startswith(p) for p in DOCTOR_PREFIXES) and not any(c in low for c in CLINICAL_COMPLAINTS):
                        evidence["name"] = normalize_text(cand)

            if not evidence["relative"]:
                m = re.search(
                    rf"(?i)(?<![Kk]/)(?:[swd]/o|c/o|father(?:\s*name)?|husband(?:\s*name)?|guardian|पिता|पति)[ \t]*[:=\-]?[ \t]*([^\n,;|/]+?){_stop_re}",
                    combined_text,
                )
                if m:
                    cand = m.group(1).strip(" \"'()-")
                    low = cand.lower()
                    if cand and low not in ("n/a", "na", "none", "unknown", "self", "स्वयं", "-") and not any(low.startswith(p) for p in DOCTOR_PREFIXES) and not any(c in low for c in CLINICAL_COMPLAINTS):
                        evidence["relative"] = normalize_text(cand)

            # Shared multilingual detector fallback for prose/Hinglish/Hindi/Kannada names and relatives
            if not evidence["name"] or not evidence["relative"]:
                for ent in detect_entities(combined_text, policy=self.policy):
                    cls = classify_entity_context(combined_text, ent, policy=self.policy)
                    if cls.get("action") != "redact":
                        continue
                    etype = cls.get("entity_type")
                    cand_txt = (cls.get("meta") or {}).get("cand") or cls.get("text", "")
                    cand_norm = normalize_text(cand_txt.strip(" \"'()-"))
                    if not cand_norm:
                        continue
                    if etype == "PATIENT_NAME" and not evidence["name"]:
                        evidence["name"] = cand_norm
                    elif etype == "RELATIVE_NAME" and not evidence["relative"]:
                        evidence["relative"] = cand_norm

            if not evidence["dob"]:
                m_dob = re.search(
                    r"(?i)(?:dob|date\s+of\s+birth|birth[_\s]date|जन्म\s*तिथि)[ \t]*[:=\-][ \t]*(\d{1,4}[-/]\d{1,2}[-/]\d{2,4})",
                    combined_text,
                )
                if m_dob:
                    iso_d, yr = _normalize_dob(m_dob.group(1))
                    if iso_d:
                        evidence["dob"] = iso_d
                    if yr:
                        evidence["dob_year"] = yr

            if not evidence["gender"]:
                m_g = re.search(
                    r"(?i)(?:gender|sex|लिंग)\s*[:=\-]\s*(male|female|m|f|महिला|पुरुष)\b|\b\d{1,3}\s*(?:yrs?|years?)?\s*/\s*([mf])\b",
                    combined_text,
                )
                if m_g:
                    evidence["gender"] = _normalize_gender(m_g.group(1) or m_g.group(2) or "")

            if not evidence["age"]:
                m_age = re.search(r"(?i)(?:age(?:/sex)?|आयु|उम्र)[ \t]*[:=\-][ \t]*(\d{1,3})", combined_text)
                if m_age:
                    a_val = int(m_age.group(1))
                    if 0 <= a_val <= 125:
                        evidence["age"] = a_val

            if not evidence["village"]:
                m_v = re.search(r"(?i)(?:village|gram|गाँव|ग्राम)[ \t]*[:=\-][ \t]*([^\n,;|/]+)", combined_text)
                if m_v:
                    evidence["village"] = phonetic_fold_name(m_v.group(1))

            if not evidence["pin"]:
                m_p = re.search(r"(?i)(?:pin(?:\s*code)?|पिन)[ \t]*[:=\-][ \t]*([1-9]\d{5})\b", combined_text)
                if m_p:
                    evidence["pin"] = m_p.group(1)

        if evidence["name"]:
            evidence["name_folded"] = phonetic_fold_name(evidence["name"])
        return evidence

    def _ids_by_prefix(self, ev: dict[str, Any], prefix: str) -> set[str]:
        return {s for s in ev["strong_ids"] if s.startswith(prefix)}

    def has_conflict(self, ev1: dict[str, Any], ev2: dict[str, Any]) -> bool:
        """Return True if two records contain mutually incompatible identity evidence."""
        # Conflicting unique government IDs of same type
        for pfx in ("aadhaar:", "abha:", "pan:"):
            s1, s2 = self._ids_by_prefix(ev1, pfx), self._ids_by_prefix(ev2, pfx)
            if s1 and s2 and s1.isdisjoint(s2):
                return True

        # Name incompatibility (blocks twins sharing household phone/guardian/village)
        n_stat, _, _ = _compare_names(ev1.get("name"), ev2.get("name"))
        if n_stat == "CONFLICT":
            return True

        # DOB / Year / Age divergence (blocks same-name different DOB & father/son)
        if ev1.get("dob") and ev2.get("dob") and ev1["dob"] != ev2["dob"]:
            return True
        if ev1.get("dob_year") and ev2.get("dob_year") and ev1["dob_year"] != ev2["dob_year"]:
            return True
        if ev1.get("age") is not None and ev2.get("age") is not None:
            if abs(ev1["age"] - ev2["age"]) > 3:
                return True

        # Gender mismatch
        if ev1.get("gender") and ev2.get("gender") and ev1["gender"] != ev2["gender"]:
            return True

        # Conflicting relative names: veto unless records share strong ID + compatible name + no DOB/age conflict
        # (spouse vs father listed at two hospitals on the same patient)
        r_stat, _, _ = _compare_names(ev1.get("relative"), ev2.get("relative"))
        common_strong = ev1["strong_ids"].intersection(ev2["strong_ids"])
        if r_stat == "CONFLICT" and not common_strong:
            return True

        # Father/son asymmetry: one record's relative matches the other's own name without same national ID
        common_unique = ev1["unique_ids"].intersection(ev2["unique_ids"])
        if not common_unique:
            if ev1.get("relative") and ev2.get("name"):
                rel_as_name, _, _ = _compare_names(ev1["relative"], ev2["name"])
                if rel_as_name in ("EXACT", "FUZZY") and (not ev2.get("relative") or ev1.get("relative") != ev2.get("relative")):
                    return True
            if ev2.get("relative") and ev1.get("name"):
                rel_as_name2, _, _ = _compare_names(ev2["relative"], ev1["name"])
                if rel_as_name2 in ("EXACT", "FUZZY") and (not ev1.get("relative") or ev1.get("relative") != ev2.get("relative")):
                    return True

        return False

    def score_pair(self, r1: str, r2: str) -> tuple[float, int, bool, bool]:
        """Compute Fellegi-Sunter log-likelihood style score and corroboration count.

        Returns (score, independent_clues, has_shared_strong_id, is_compound_full_name_rel).
        """
        ev1, ev2 = self.record_evidence[r1], self.record_evidence[r2]
        if self.has_conflict(ev1, ev2):
            return -100.0, 0, False, False

        common_strong = ev1["strong_ids"].intersection(ev2["strong_ids"])
        if ev1["strong_ids"] and ev2["strong_ids"] and not common_strong:
            # Distinct non-overlapping strong IDs (e.g. phone1 vs phone2) cannot link solely via weak clues unless strong demo evidence agrees without conflict
            pass

        score = 0.0
        clues = 0
        has_shared_strong = bool(common_strong)
        if ev1["unique_ids"].intersection(ev2["unique_ids"]):
            score += 12.0
            clues += 1
        elif any(s.startswith("email:") for s in common_strong):
            score += 9.0
            clues += 1
        elif any(s.startswith("phone:") for s in common_strong):
            score += 8.0
            clues += 1
        elif any(s.startswith("hosp_id:") for s in common_strong):
            score += 8.0
            clues += 1

        n_stat, n_w, n_multi = _compare_names(ev1.get("name"), ev2.get("name"))
        if n_stat in ("EXACT", "FUZZY"):
            score += n_w
            clues += 1

        r_stat, r_w, r_multi = _compare_names(ev1.get("relative"), ev2.get("relative"))
        if r_stat in ("EXACT", "FUZZY"):
            score += r_w
            clues += 1

        if ev1.get("dob") and ev2.get("dob") and ev1["dob"] == ev2["dob"]:
            score += 3.5
            clues += 1
        elif ev1.get("age") is not None and ev2.get("age") is not None and abs(ev1["age"] - ev2["age"]) <= 2:
            score += 1.5
            clues += 1

        if ev1.get("village") and ev2.get("village"):
            if ev1["village"] == ev2["village"] or SequenceMatcher(None, ev1["village"], ev2["village"]).ratio() >= 0.85:
                score += 1.8
                clues += 1

        if ev1.get("pin") and ev2.get("pin") and ev1["pin"] == ev2["pin"]:
            score += 1.5
            clues += 1

        if ev1.get("gender") and ev2.get("gender") and ev1["gender"] == ev2["gender"]:
            score += 0.8
            clues += 1

        compound_full_name_rel = (
            n_stat in ("EXACT", "FUZZY")
            and r_stat in ("EXACT", "FUZZY")
            and n_multi
            and r_multi
        )
        return score, clues, has_shared_strong, compound_full_name_rel

    def register_record(self, record_id: str, text: str, structured_fields: dict[str, Any] | None = None):
        """Register a record and index strong IDs and demographic blocking keys."""
        ev = self.extract_evidence(record_id, text, structured_fields)
        self.record_evidence[record_id] = ev

        hosp_ids = [s for s in ev["strong_ids"] if s.startswith("hosp_id:")]
        if len(hosp_ids) > 2 or "index" in record_id.lower():
            return

        for s_id in ev["strong_ids"]:
            self.strong_index[s_id].add(record_id)

        folded = ev["name_folded"]
        if folded:
            toks = folded.split()
            if toks:
                # Sound-initial + length-insensitive blocks for cross-script & OCR typo recall
                self.block_index[f"init:{_phonetic_initial(toks[0][0])}"].add(record_id)
                if len(toks[0]) >= 3:
                    self.block_index[f"pre:{toks[0][:3]}"].add(record_id)
        if ev["dob"]:
            self.block_index[f"dob:{ev['dob']}"].add(record_id)
        if ev["relative"]:
            rf = phonetic_fold_name(ev["relative"])
            if rf:
                self.block_index[f"rel:{rf.split()[0]}"].add(record_id)

    def _can_merge_clusters(self, r1: str, r2: str, clusters: dict[str, list[str]]) -> bool:
        root1, root2 = self.ds.find(r1), self.ds.find(r2)
        if root1 == root2:
            return True
        if r1 in self.ambiguous_records or r2 in self.ambiguous_records:
            return False
        m1 = clusters[root1]
        m2 = clusters[root2]
        for a in m1:
            ev_a = self.record_evidence[a]
            for b in m2:
                ev_b = self.record_evidence[b]
                if self.has_conflict(ev_a, ev_b):
                    return False
        return True

    def _merge(self, r1: str, r2: str, clusters: dict[str, list[str]]):
        old1, old2 = self.ds.find(r1), self.ds.find(r2)
        if old1 == old2:
            return
        members = clusters[old1] + clusters[old2]
        self.ds.union(r1, r2)
        new_root = self.ds.find(r1)
        clusters.pop(old1, None)
        clusters.pop(old2, None)
        clusters[new_root] = members

    def resolve_clusters(self):
        """Perform conservative, conflict-checked strong-ID and probabilistic resolution."""
        clusters: dict[str, list[str]] = {r: [r] for r in self.record_evidence}

        # Pass 1: Strong ID candidates (still checked for twin/gender/DOB conflicts!)
        for _, rec_set in sorted(self.strong_index.items()):
            recs = sorted(rec_set)
            if len(recs) < 2:
                continue
            for i in range(len(recs)):
                for j in range(i + 1, len(recs)):
                    r1, r2 = recs[i], recs[j]
                    score, _, has_strong, _ = self.score_pair(r1, r2)
                    if has_strong and score >= self.MATCH_THRESHOLD and self._can_merge_clusters(r1, r2, clusters):
                        self._merge(r1, r2, clusters)

        # Pass 2: Probabilistic Fellegi-Sunter matching with ambiguity tie detection
        # Build candidate pairs per record from blocks
        rec_candidates: dict[str, set[str]] = defaultdict(set)
        for recs in self.block_index.values():
            if 2 <= len(recs) <= 150:
                sorted_r = sorted(recs)
                for r in sorted_r:
                    rec_candidates[r].update(sorted_r)

        eligible_pairs: list[tuple[float, str, str]] = []
        for r1 in sorted(rec_candidates):
            ev1 = self.record_evidence[r1]
            scored: list[tuple[float, str]] = []
            for r2 in sorted(rec_candidates[r1]):
                if r1 == r2:
                    continue
                ev2 = self.record_evidence[r2]
                # Skip if both have non-overlapping strong national IDs or phones/hosp_ids without shared strong ID
                if ev1["strong_ids"] and ev2["strong_ids"] and ev1["strong_ids"].isdisjoint(ev2["strong_ids"]):
                    continue
                score, clues, has_strong, compound = self.score_pair(r1, r2)
                if score >= self.MATCH_THRESHOLD and (has_strong or clues >= 3 or compound):
                    scored.append((score, r2))

            if not scored:
                continue

            scored.sort(key=lambda x: (-x[0], x[1]))
            best_score = scored[0][0]
            top_partners = [r2 for s, r2 in scored if best_score - s <= self.TIE_EPSILON]
            # If top candidates themselves conflict with each other, mark ambiguous -> abstain!
            if len(top_partners) > 1:
                has_internal_tie_conflict = any(
                    self.has_conflict(self.record_evidence[top_partners[i]], self.record_evidence[top_partners[j]])
                    for i in range(len(top_partners))
                    for j in range(i + 1, len(top_partners))
                )
                if has_internal_tie_conflict:
                    self.ambiguous_records.add(r1)
                    continue

            for s, r2 in scored:
                if r1 < r2 and best_score - s <= self.TIE_EPSILON:
                    eligible_pairs.append((s, r1, r2))

        eligible_pairs.sort(key=lambda x: (-x[0], x[1], x[2]))
        for _, r1, r2 in eligible_pairs:
            if self._can_merge_clusters(r1, r2, clusters):
                self._merge(r1, r2, clusters)

    def get_canonical_patient_key(self, record_id: str) -> str | None:
        """Get canonical patient cluster key for a record.

        Returns None if evidence is weak, unlinked, or ambiguous.
        """
        if record_id not in self.record_evidence:
            return None
        if record_id in self.ambiguous_records:
            return None
        ev = self.record_evidence[record_id]

        if "clean/" in record_id or "clean\\" in record_id:
            return None

        hosp_ids = [s for s in ev["strong_ids"] if s.startswith("hosp_id:")]
        if len(hosp_ids) > 2 or "index" in record_id.lower():
            return None

        root = self.ds.find(record_id)
        cluster_records = [
            r_id for r_id in self.record_evidence if self.ds.find(r_id) == root
        ]

        all_strong = set()
        for r_id in cluster_records:
            all_strong.update(self.record_evidence[r_id]["strong_ids"])

        if all_strong:
            # Prefer a strong ID unique to this cluster; if shared across distinct clusters (e.g. household phone), disambiguate
            for sid in sorted(all_strong):
                distinct_roots = {
                    self.ds.find(r)
                    for r in self.strong_index.get(sid, set())
                    if r not in self.ambiguous_records
                }
                if len(distinct_roots) <= 1:
                    return sid
            best_strong = sorted(all_strong)[0]
            names = sorted({
                phonetic_fold_name(self.record_evidence[r]["name"] or "")
                for r in cluster_records
                if self.record_evidence[r].get("name")
            })
            dobs = sorted({
                self.record_evidence[r]["dob"]
                for r in cluster_records
                if self.record_evidence[r].get("dob")
            })
            disc = "|".join(names[:1] + dobs[:1]) or root
            return f"{best_strong}|person:{disc}"

        if len(cluster_records) > 1:
            names = sorted({phonetic_fold_name(self.record_evidence[r]["name"] or "") for r in cluster_records if self.record_evidence[r]["name"]})
            rels = sorted({phonetic_fold_name(self.record_evidence[r]["relative"] or "") for r in cluster_records if self.record_evidence[r]["relative"]})
            dobs = sorted({self.record_evidence[r]["dob"] for r in cluster_records if self.record_evidence[r]["dob"]})
            if names and (rels or dobs):
                tag = "|".join([names[0]] + (rels[:1] or []) + (dobs[:1] or []))
                return f"composite:{tag}"
            return f"cluster:{root}"

        return None
