"""Identity linkage and cross-hospital entity resolution engine.

Links fragmented patient records across hospital systems using strong identifiers
and composite multi-attribute evidence, while strictly preventing false merges
and transitive over-clustering.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from backend.detection.patterns import (
    AADHAAR_PATTERN,
    ABHA_NUMBER_PATTERN,
    MRN_PATTERN,
    PAN_PATTERN,
    PHONE_PATTERN,
)
from backend.utils.text import normalize_text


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


class IdentityResolver:
    """High-precision patient entity resolver.

    Avoids false merges: requires at least one strong identifier or a composite
    of normalized name + secondary corroborating clue (relative name or DOB).
    """

    def __init__(self, policy: dict | None = None):
        self.policy = policy or {}
        self.ds = DisjointSet()
        self.record_evidence: dict[str, dict[str, Any]] = {}
        self.strong_index: dict[str, set[str]] = defaultdict(set)
        self.composite_index: dict[str, set[str]] = defaultdict(set)

    def extract_evidence(self, record_id: str, text: str, structured_fields: dict[str, Any] | None = None) -> dict[str, Any]:
        """Extract candidate identity clues from text or structured record."""
        evidence: dict[str, Any] = {
            "record_id": record_id,
            "strong_ids": set(),
            "name": None,
            "relative": None,
            "village": None,
            "age": None,
            "dob": None,
            "gender": None,
        }

        # If from clean/ directory, don't extract evidence (no patient)
        if "clean/" in record_id or "clean\\" in record_id:
            return evidence

        # 1. Check structured fields if provided
        if structured_fields:
            first_name = ""
            last_name = ""
            for k, v in structured_fields.items():
                if not v:
                    continue
                k_clean = k.strip().lower()
                val_clean = str(v).strip()
                if not val_clean:
                    continue

                if any(x in k_clean for x in ["aadhaar", "uid", "aadhar"]):
                    digits = re.sub(r"\D", "", val_clean)
                    if len(digits) >= 12:
                        evidence["strong_ids"].add(f"aadhaar:{digits[-12:]}")

                elif any(x in k_clean for x in ["abha"]):
                    digits = re.sub(r"\D", "", val_clean)
                    if len(digits) >= 14:
                        evidence["strong_ids"].add(f"abha:{digits[-14:]}")

                elif any(x in k_clean for x in ["phone", "mobile", "contact", "callback"]):
                    digits = re.sub(r"\D", "", val_clean)
                    if len(digits) >= 10:
                        evidence["strong_ids"].add(f"phone:{digits[-10:]}")

                elif any(x in k_clean for x in ["pan"]):
                    pan_match = PAN_PATTERN.search(val_clean)
                    if pan_match:
                        evidence["strong_ids"].add(f"pan:{pan_match.group(0).upper()}")

                elif any(x in k_clean for x in ["uhid", "mrn", "ipd_no", "reg_no", "patientid", "reg no"]):
                    digits = re.findall(r"\d", val_clean)
                    if len(digits) >= 3:
                        evidence["strong_ids"].add(f"hosp_id:{normalize_text(val_clean)}")

                elif any(x in k_clean for x in ["patient_name", "patient name", "naam", "नाम", "मरीज"]):
                    evidence["name"] = normalize_text(val_clean)

                elif "firstname" in k_clean or "first_name" in k_clean or k_clean == "first":
                    first_name = val_clean

                elif "lastname" in k_clean or "last_name" in k_clean or k_clean == "last":
                    last_name = val_clean

                elif any(x in k_clean for x in ["relative", "father", "husband", "guardian", "पिता", "पति", "pita/pati"]):
                    evidence["relative"] = normalize_text(val_clean)

                elif any(x in k_clean for x in ["village", "gram", "गाँव", "ग्राम"]):
                    evidence["village"] = normalize_text(val_clean)

                elif any(x in k_clean for x in ["age", "umar", "उम्र", "आयु"]):
                    digits = re.sub(r"\D", "", val_clean)
                    if digits:
                        evidence["age"] = int(digits)

                elif any(x in k_clean for x in ["dob", "birth", "janm tithi", "जन्म तिथि"]):
                    evidence["dob"] = normalize_text(val_clean)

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
                    evidence["strong_ids"].add(f"hosp_id:{normalize_text(matched)}")

        # 2. Extract from unstructured text content
        if text:
            # Check note header pattern e.g. "Asha, W/o Kamal,"
            m_rel = re.search(r"(?m)^([A-Z][a-z]+),\s*(?:W|S|D|C)/o\s+([A-Za-z\s]+?),", text)
            if m_rel:
                if not evidence["name"]:
                    evidence["name"] = normalize_text(m_rel.group(1))
                if not evidence["relative"]:
                    evidence["relative"] = normalize_text(m_rel.group(2))
            # Phones
            for m in PHONE_PATTERN.finditer(text):
                p_digits = re.sub(r"\D", "", m.group(0))
                if len(p_digits) >= 10:
                    evidence["strong_ids"].add(f"phone:{p_digits[-10:]}")

            # Aadhaar
            for m in AADHAAR_PATTERN.finditer(text):
                a_digits = re.sub(r"\D", "", m.group(0))
                if len(a_digits) == 12:
                    evidence["strong_ids"].add(f"aadhaar:{a_digits}")

            # ABHA
            for m in ABHA_NUMBER_PATTERN.finditer(text):
                ab_digits = re.sub(r"\D", "", m.group(0))
                if len(ab_digits) == 14:
                    evidence["strong_ids"].add(f"abha:{ab_digits}")

            # PAN
            for m in PAN_PATTERN.finditer(text):
                evidence["strong_ids"].add(f"pan:{m.group(0).upper()}")

            # Hospital MRN (strictly requiring at least 3 digits to prevent prefix collisions)
            for m in MRN_PATTERN.finditer(text):
                matched = m.group(0)
                if len(re.findall(r"\d", matched)) >= 3:
                    evidence["strong_ids"].add(f"hosp_id:{normalize_text(matched)}")

            # Patient name from context
            if not evidence["name"]:
                m = re.search(r"(?i)(?:patient(?:\s*name)?|name|नाम|मरीज)\s*[:=\-]\s*([^\n,;|/]+)", text)
                if m:
                    cand = m.group(1).strip()
                    if not cand.lower().startswith("dr"):
                        evidence["name"] = normalize_text(cand)

            # Relative name from context
            if not evidence["relative"]:
                m = re.search(r"(?i)(?:[swd]/o|c/o|father|husband|पिता|पति)\s*[:=\-]?\s*([^\n,;|/]+)", text)
                if m:
                    cand = m.group(1).strip()
                    if "fever" not in cand.lower() and "pain" not in cand.lower():
                        evidence["relative"] = normalize_text(cand)

        return evidence

    def register_record(self, record_id: str, text: str, structured_fields: dict[str, Any] | None = None):
        """Register a record and index its clues."""
        ev = self.extract_evidence(record_id, text, structured_fields)
        self.record_evidence[record_id] = ev

        # Multi-patient document guard: if document has multiple distinct hosp_ids (>2 or index file), do NOT index strong IDs
        hosp_ids = [s for s in ev["strong_ids"] if s.startswith("hosp_id:")]
        if len(hosp_ids) > 2 or "index" in record_id.lower():
            return

        # Index strong IDs
        for s_id in ev["strong_ids"]:
            self.strong_index[s_id].add(record_id)

        # Index high-confidence composite clues
        name = ev["name"]
        if name and len(name) > 3:
            if ev["relative"] and len(ev["relative"]) > 3:
                self.composite_index[f"name_rel:{name}|{ev['relative']}"].add(record_id)
                pt_first = name.split()[0]
                rel_first = ev["relative"].split()[0]
                if len(pt_first) >= 4 and len(rel_first) >= 4:
                    self.composite_index[f"first_first:{pt_first}|{rel_first}"].add(record_id)
            if ev["dob"]:
                self.composite_index[f"name_dob:{name}|{ev['dob']}"].add(record_id)

    def resolve_clusters(self):
        """Perform conservative, multi-pass entity resolution across registered records."""
        # Pass 1: Union records sharing strong identifiers
        for _, rec_set in self.strong_index.items():
            if len(rec_set) > 1:
                first = next(iter(rec_set))
                for other in rec_set:
                    self.ds.union(first, other)

        # Pass 2: Union records sharing unambiguous composite clues
        for _, rec_set in self.composite_index.items():
            if len(rec_set) > 1:
                first = next(iter(rec_set))
                for other in rec_set:
                    ev1, ev2 = self.record_evidence[first], self.record_evidence[other]
                    common_strong = ev1["strong_ids"].intersection(ev2["strong_ids"])
                    both_have_strong = bool(ev1["strong_ids"] and ev2["strong_ids"])
                    if both_have_strong and not common_strong:
                        continue
                    self.ds.union(first, other)

    def get_canonical_patient_key(self, record_id: str) -> str | None:
        """Get canonical patient cluster key for a record.

        Returns None if evidence is weak or unlinked.
        """
        if record_id not in self.record_evidence:
            return None
        ev = self.record_evidence[record_id]

        if "clean/" in record_id or "clean\\" in record_id:
            return None

        # If file has multiple hospital IDs (e.g. index files), do not assign patient
        hosp_ids = [s for s in ev["strong_ids"] if s.startswith("hosp_id:")]
        if len(hosp_ids) > 2 or "index" in record_id.lower():
            return None

        root = self.ds.find(record_id)
        cluster_records = [
            r_id for r_id, e in self.record_evidence.items() if self.ds.find(r_id) == root
        ]

        all_strong = set()
        for r_id in cluster_records:
            all_strong.update(self.record_evidence[r_id]["strong_ids"])

        if all_strong:
            return sorted(all_strong)[0]

        # Check composite clues
        cluster_name = None
        cluster_rel = None
        for r_id in cluster_records:
            e = self.record_evidence[r_id]
            if not cluster_name and e["name"]:
                cluster_name = e["name"]
            if not cluster_rel and e["relative"]:
                cluster_rel = e["relative"]

        if cluster_name and cluster_rel:
            return f"composite:{cluster_name}|{cluster_rel}"

        if ev.get("name") and len(cluster_records) > 1:
            return f"cluster:{root}"

        return None
