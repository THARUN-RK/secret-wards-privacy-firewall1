"""Core processing pipeline for RAKSHA Secret Wards.

Executes deterministic, multi-pass, offline healthcare record sanitization:
1. Ingestion & Format Verification
2. Multi-Script Entity Detection & Classification
3. High-Precision Cross-Hospital Identity Linkage
4. Keyed HMAC Pseudonymization & Date Shifting
5. Quasi-Identifier Generalization & Suppression
6. Clinical Integrity Preservation
7. Contract-Compliant Export & Cryptographic Reporting
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Tuple

from backend.detection.multilingual import (
    DetectionEngine,
    classify_column,
    is_clinical_complaint,
    is_doctor_name,
    is_preserved_district,
    is_safe_structured_key,
)
from backend.detection.patterns import (
    ABHA_NUMBER_PATTERN,
    EMAIL_PATTERN,
    INSURANCE_ID_PATTERN,
    MRN_PATTERN,
    PAN_PATTERN,
)
from backend.ingestion.encoding import decode_bytes
from backend.linkage.resolver import IdentityResolver
from backend.privacy.dateshift import shift_date_by_days, shift_date_string
from backend.privacy.generalization import (
    generalize_age,
    mask_pin_code,
    suppress_rare_quasi_identifiers,
)
from backend.privacy.pseudonyms import get_patient_pseudonym
from backend.security.crypto import (
    derive_date_shift_days,
    derive_safe_filename_token,
    get_secret,
    sha256_bytes,
)
from backend.validation.gate import scan_sanitized_output

# Regex for detecting PII inside filenames
PHONE_IN_FNAME = re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)")
NAME_IN_FNAME = re.compile(r"Discharge_Summary_([A-Za-z]+_[A-Za-z]+)_", re.I)
MRN_IN_FNAME = re.compile(r"(?:JJH|IPD|SNJ|UHID|ADM|DHH|IP)[-_0-9A-Za-z]+", re.I)


def get_peak_rss_mb() -> float:
    """Measure peak resident set size in megabytes across platforms."""
    try:
        import resource
        ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(ru / 1024.0 if sys.platform != "darwin" else ru / 1048576.0, 1)
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            kernel32 = ctypes.windll.kernel32
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            handle = kernel32.GetCurrentProcess()
            fn = getattr(kernel32, "K32GetProcessMemoryInfo", None) or ctypes.windll.psapi.GetProcessMemoryInfo
            fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
            fn.restype = wintypes.BOOL
            if fn(handle, ctypes.byref(pmc), pmc.cb):
                return round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 1)
        except Exception:
            pass
    return 0.0


def sanitize_relative_path(
    rel_path: str,
    file_sha: str,
    known_names: list[str] | None = None,
) -> Tuple[str, bool]:
    """Sanitize filename if it contains personal identifiers (names, phones, MRNs, national IDs).

    Returns (safe_relative_path, was_renamed).
    """
    p = Path(rel_path)
    fname = p.name
    fname_norm = re.sub(r"[_\-]+", " ", fname).casefold()

    has_phone = bool(PHONE_IN_FNAME.search(fname))
    has_name = bool(NAME_IN_FNAME.search(fname))
    if not has_name and known_names:
        for nm in known_names:
            toks = [t for t in re.split(r"\s+", nm.strip().casefold()) if len(t) >= 3]
            if len(toks) >= 2 and all(t in fname_norm for t in toks[:2]):
                has_name = True
                break
            if len(toks) == 1 and len(toks[0]) >= 4 and re.search(rf"(?<![a-z]){re.escape(toks[0])}(?![a-z])", fname_norm):
                has_name = True
                break

    has_mrn = bool(
        MRN_IN_FNAME.search(fname)
        or any(len(re.findall(r"\d", m.group(0))) >= 3 for m in MRN_PATTERN.finditer(fname))
        or any(len(re.findall(r"\d", m.group(0))) >= 3 for m in MRN_PATTERN.finditer(fname_norm))
    )
    has_direct_id = bool(
        ABHA_NUMBER_PATTERN.search(fname)
        or PAN_PATTERN.search(fname)
        or EMAIL_PATTERN.search(fname)
        or INSURANCE_ID_PATTERN.search(fname)
    )

    if not (has_phone or has_name or has_mrn or has_direct_id):
        return rel_path, False

    try:
        token = derive_safe_filename_token(rel_path, file_sha)
    except RuntimeError:
        token = file_sha[:12]

    clean_name = f"doc_{token}{p.suffix}"
    safe_rel = (p.parent / clean_name).as_posix()
    return safe_rel, True


_PERSON_NAME_CELL_RE = re.compile(
    r"^(?:(?:Mohd|Md|Smt|Shri|Sri|Km|Mr|Mrs|Ms)\.?\s+)?[A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{1,25}){1,2}$"
)


def _infer_unknown_column_categories(
    header: list[str],
    rows: list[list[str]],
    base_cats: list[str | None],
) -> list[str | None]:
    """Infer PII categories for unknown/opaque CSV/TSV column headers using cell value distributions."""
    inferred = list(base_cats)
    if not rows:
        return inferred
    has_pii_or_demo_col = any(
        c in ("PATIENT_NAME", "PHONE", "AADHAAR", "ABHA", "PAN", "MRN", "DOB", "AGE", "PIN", "RELATIVE_NAME")
        for c in base_cats
    )
    for c_idx, cat in enumerate(inferred):
        if cat is not None:
            continue
        h_low = header[c_idx].strip().lower() if c_idx < len(header) else ""
        # Never infer clinical/reference columns as person names
        if any(k in h_low for k in ("diag", "med", "drug", "dose", "dosage", "vital", "lab", "test", "range", "unit", "note", "complaint", "symptom", "hospital", "clinic", "dept", "ward", "doctor", "dr")):
            continue
        vals = [str(r[c_idx]).strip() for r in rows[:50] if c_idx < len(r) and str(r[c_idx]).strip()]
        if not vals:
            continue
        # Only infer person names when table has corroborating demographic/PII columns or header hints person/patient
        hint_pt = any(tok in re.split(r"[_\-\s]+", h_low) for tok in ("pt", "pat", "person", "member", "beneficiary", "client", "cust"))
        if not (has_pii_or_demo_col or hint_pt):
            continue
        person_hits = 0
        for v in vals:
            if (
                any(ch.isdigit() for ch in v)
                or is_doctor_name(v)
                or is_clinical_complaint(v)
                or is_preserved_district(v)
            ):
                person_hits = -1
                break
            if _PERSON_NAME_CELL_RE.match(v):
                person_hits += 1
        if person_hits > 0 and (person_hits / len(vals)) >= 0.6:
            inferred[c_idx] = "PATIENT_NAME"
    return inferred


class PipelineStats:
    def __init__(self):
        self.files_total = 0
        self.files_sanitized = 0
        self.files_quarantined = 0
        self.records_processed = 0
        self.identifiers_detected = 0
        self.records_linked = 0
        self.records_generalized = 0
        self.records_suppressed = 0
        self.records_quarantined = 0


class RakshaPipeline:
    def __init__(self, policy: dict | None = None):
        self.policy = policy or {}
        self.detector = DetectionEngine(policy=self.policy)
        self.resolver = IdentityResolver(policy=self.policy)
        self.stats = PipelineStats()

    def run(self, input_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
        """Execute full pipeline on input directory and write to output directory."""
        # Fail loudly if RAKSHA_SECRET is unset or empty before generating outputs
        get_secret()

        t0 = time.monotonic()
        inp, out = Path(input_dir).resolve(), Path(output_dir).resolve()
        san = out / "sanitized"
        san.mkdir(parents=True, exist_ok=True)
        resolved_san = san.resolve()

        sys.setrecursionlimit(10000)

        max_file_bytes = int(self.policy.get("max_file_size_mb", 50)) * 1024 * 1024
        max_json_depth = int(self.policy.get("max_json_depth", 500))

        # Collect input files safely without following external symlinks
        discovered: list[tuple[str, Path, bool]] = []
        for dp, dn, fn in os.walk(inp, followlinks=False):
            dn.sort()
            # Exclude symlinked subdirectories from traversal while flagging symlink entries
            safe_dirs = []
            for dname in dn:
                dpath = Path(dp) / dname
                if dpath.is_symlink():
                    rel_d = dpath.relative_to(inp).as_posix()
                    discovered.append((rel_d, dpath, True))
                else:
                    safe_dirs.append(dname)
            dn[:] = safe_dirs
            for fname in sorted(fn):
                fpath = Path(dp) / fname
                rel_f = fpath.relative_to(inp).as_posix()
                is_sym = fpath.is_symlink() or not fpath.resolve().is_relative_to(inp)
                discovered.append((rel_f, fpath, is_sym))

        discovered.sort(key=lambda x: x[0])
        self.stats.files_total = len(discovered)

        file_entries: list[dict[str, Any]] = []
        exported_records: list[dict[str, Any]] = []

        # =====================================================================
        # PASS 1: Inspection, Registration & Evidence Gathering
        # =====================================================================
        parsed_files: dict[str, Any] = {}

        for rel, path, is_sym_escape in discovered:
            if is_sym_escape:
                entry = {
                    "input_sha256": sha256_bytes(rel.encode("utf-8")),
                    "output": None,
                    "status": "quarantined",
                    "reason": "symlink_escape",
                }
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            if ".." in Path(rel).parts:
                entry = {
                    "input_sha256": sha256_bytes(rel.encode("utf-8")),
                    "output": None,
                    "status": "quarantined",
                    "reason": "path_traversal",
                }
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            try:
                fsize = path.stat().st_size
            except OSError:
                entry = {
                    "input_sha256": sha256_bytes(rel.encode("utf-8")),
                    "output": None,
                    "status": "quarantined",
                    "reason": "unreadable_file",
                }
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            if fsize > max_file_bytes:
                import hashlib as _hl
                h = _hl.sha256()
                with open(path, "rb") as bf:
                    for chunk in iter(lambda: bf.read(65536), b""):
                        h.update(chunk)
                entry = {
                    "input_sha256": h.hexdigest(),
                    "output": None,
                    "status": "quarantined",
                    "reason": "file_too_large",
                }
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            raw_bytes = path.read_bytes()
            sha = sha256_bytes(raw_bytes)
            ext = path.suffix.lower()

            entry = {"input_sha256": sha}

            # Check format support
            if ext not in (".csv", ".tsv", ".json", ".jsonl", ".txt"):
                entry.update(output=None, status="quarantined", reason="unsupported_format")
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            # Check disguised binary / archive / zip-bomb magic headers
            if raw_bytes.startswith((
                b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"7z\xbc\xaf",
                b"%PDF", b"MZ", b"\x7fELF", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff",
            )):
                entry.update(output=None, status="quarantined", reason="unsafe_binary_payload")
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            # Check empty file
            if not raw_bytes.strip():
                entry.update(output=None, status="quarantined", reason="empty_file")
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            # Check text decodability
            text = decode_bytes(raw_bytes)
            if text is None:
                entry.update(output=None, status="quarantined", reason="undecodable_text")
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue

            # Format-specific validation & Pass 1 clue extraction
            try:
                if ext in (".csv", ".tsv"):
                    delimiter = "\t" if ext == ".tsv" else ","
                    if text.strip().startswith(("{", "[")):
                        entry.update(output=None, status="quarantined", reason="mislabeled_format")
                        file_entries.append(entry)
                        self.stats.files_quarantined += 1
                        continue

                    reader = list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter))
                    if not reader:
                        entry.update(output=None, status="quarantined", reason="empty_csv")
                        file_entries.append(entry)
                        self.stats.files_quarantined += 1
                        continue

                    header, rows = reader[0], reader[1:]

                    # Register rows for identity resolution (with inferred schema for unknown columns)
                    col_cats = _infer_unknown_column_categories(
                        header, rows, [classify_column(h) for h in header]
                    )
                    for i, row in enumerate(rows):
                        rec_id = f"{rel}#row:{i}"
                        row_dict = {
                            ("patient_name" if col_cats[c_idx] == "PATIENT_NAME" and classify_column(header[c_idx]) is None else header[c_idx]): row[c_idx]
                            for c_idx in range(min(len(header), len(row)))
                        }
                        self.resolver.register_record(rec_id, text=delimiter.join(row), structured_fields=row_dict)

                    parsed_files[rel] = {
                        "type": "table",
                        "delimiter": delimiter,
                        "header": header,
                        "col_cats": col_cats,
                        "rows": rows,
                        "sha": sha,
                        "entry": entry
                    }

                elif ext == ".json":
                    try:
                        data = json.loads(text)
                    except Exception:
                        entry.update(output=None, status="quarantined", reason="malformed_json")
                        file_entries.append(entry)
                        self.stats.files_quarantined += 1
                        continue

                    def get_depth(d, cur=1):
                        if cur > max_json_depth:
                            raise RecursionError("excessive_depth")
                        if isinstance(d, dict):
                            return max([get_depth(v, cur + 1) for v in d.values()], default=cur)
                        if isinstance(d, list):
                            return max([get_depth(v, cur + 1) for v in d], default=cur)
                        return cur

                    try:
                        get_depth(data)
                    except RecursionError:
                        entry.update(output=None, status="quarantined", reason="excessive_depth")
                        file_entries.append(entry)
                        self.stats.files_quarantined += 1
                        continue

                    is_doc = (
                        not isinstance(data, dict)
                        or bool(data.get("resourceType"))
                        or not any(
                            isinstance(v, list) and v and all(isinstance(x, dict) for x in v)
                            for v in data.values()
                        )
                    )
                    if is_doc:
                        self.resolver.register_record(f"{rel}#doc", text=text, structured_fields=data)
                    else:
                        for k, v in data.items():
                            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                                for i, item in enumerate(v):
                                    pointer_k = k.replace("~", "~0").replace("/", "~1")
                                    self.resolver.register_record(
                                        f"{rel}#/{pointer_k}/{i}",
                                        text=json.dumps(item, ensure_ascii=False),
                                        structured_fields=item
                                    )

                    parsed_files[rel] = {
                        "type": "json",
                        "data": data,
                        "sha": sha,
                        "entry": entry
                    }

                elif ext == ".jsonl":
                    lines = [ln for ln in text.splitlines() if ln.strip()]
                    if not lines:
                        entry.update(output=None, status="quarantined", reason="empty_file")
                        file_entries.append(entry)
                        self.stats.files_quarantined += 1
                        continue
                    parsed_lines: list[Any] = []
                    malformed_jsonl = False
                    for ln in lines:
                        try:
                            obj = json.loads(ln)
                        except Exception:
                            malformed_jsonl = True
                            break
                        parsed_lines.append(obj)
                    if malformed_jsonl:
                        entry.update(output=None, status="quarantined", reason="malformed_jsonl")
                        file_entries.append(entry)
                        self.stats.files_quarantined += 1
                        continue

                    for idx_ln, obj in enumerate(parsed_lines):
                        rec_id = f"{rel}#line:{idx_ln}"
                        sf = obj if isinstance(obj, dict) else None
                        self.resolver.register_record(
                            rec_id,
                            text=json.dumps(obj, ensure_ascii=False),
                            structured_fields=sf,
                        )

                    parsed_files[rel] = {
                        "type": "jsonl",
                        "lines": parsed_lines,
                        "sha": sha,
                        "entry": entry,
                    }

                else:  # .txt note
                    self.resolver.register_record(f"{rel}#doc", text=text, structured_fields=None)
                    parsed_files[rel] = {
                        "type": "txt",
                        "text": text,
                        "sha": sha,
                        "entry": entry
                    }

            except Exception as exc:
                entry.update(output=None, status="quarantined", reason=type(exc).__name__)
                file_entries.append(entry)
                self.stats.files_quarantined += 1

        # =====================================================================
        # PASS 2: Entity Resolution & Cluster Linkage
        # =====================================================================
        self.resolver.resolve_clusters()

        # =====================================================================
        # PASS 3: Sanitization, Transformation & File Export
        # =====================================================================
        for rel, item in parsed_files.items():
            entry = item["entry"]
            sha = item["sha"]
            known_names = [
                nm
                for rid, ev in self.resolver.record_evidence.items()
                if (rid == f"{rel}#doc" or rid.startswith(f"{rel}#"))
                for nm in (ev.get("name"), ev.get("relative"))
                if nm
            ]
            safe_rel, was_renamed = sanitize_relative_path(rel, sha, known_names=known_names)
            out_dest = (san / safe_rel).resolve()
            if not out_dest.is_relative_to(resolved_san):
                entry.update(output=None, status="quarantined", reason="path_traversal")
                file_entries.append(entry)
                self.stats.files_quarantined += 1
                continue
            out_dest.parent.mkdir(parents=True, exist_ok=True)

            is_clean_folder = "clean/" in rel or "clean\\" in rel
            file_rec_start = len(exported_records)
            final_text = ""

            try:
                if item["type"] == "table":
                    header = item["header"]
                    rows = item["rows"]
                    delimiter = item["delimiter"]
                    col_cats = item.get("col_cats") or [classify_column(h) for h in header]

                    # Sanitize header: preserve schema/clinical headers; redact explicit PII headers
                    clean_header = []
                    for h_idx, h in enumerate(header):
                        h_strip = h.strip()
                        if is_safe_structured_key(h_strip):
                            clean_header.append(h)
                        elif (
                            MRN_IN_FNAME.search(h_strip)
                            or PHONE_IN_FNAME.search(h_strip)
                            or (
                                re.match(r"^[A-Z][a-z]+(?:[\s_]+[A-Z][a-z]+)+$", h_strip)
                                and not is_doctor_name(h_strip)
                                and not is_clinical_complaint(h_strip)
                            )
                        ):
                            clean_header.append(f"patient_{h_idx}")
                        else:
                            clean_header.append(self.detector.clean_text_content(h))

                    buf = io.StringIO()
                    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
                    writer.writerow(clean_header)

                    max_shift = int(self.policy.get("date_shift_max_days", 180))
                    cleaned_rows: list[list[Any]] = []
                    for i, row in enumerate(rows):
                        rec_id = f"{rel}#row:{i}"
                        canon_key = self.resolver.get_canonical_patient_key(rec_id) if not is_clean_folder else None
                        pid = get_patient_pseudonym(canon_key)
                        shift_days = derive_date_shift_days(canon_key, max_days=max_shift) if canon_key else 0

                        cleaned_row = []
                        for c_idx in range(len(row)):
                            cat = col_cats[c_idx] if c_idx < len(col_cats) else None
                            h_low = header[c_idx].strip().lower() if c_idx < len(header) else ""
                            val = row[c_idx]
                            if (
                                shift_days
                                and cat == "PRESERVED"
                                and any(
                                    d in h_low
                                    for d in (
                                        "admission_date", "discharge_date", "visit_date",
                                        "follow_up_date", "followup_date", "lab_date",
                                        "test_date", "sample_date", "collection_date",
                                        "registration_date",
                                    )
                                )
                            ):
                                cleaned_val = shift_date_by_days(str(val), shift_days)
                            else:
                                cleaned_val = self.detector.clean_structured_value(
                                    val, column_category=cat, patient_pseudonym=pid, date_shift_days=shift_days
                                )
                            cleaned_row.append(cleaned_val)

                        if any(c in ("AGE", "PIN") for c in col_cats):
                            self.stats.records_generalized += 1

                        cleaned_rows.append(cleaned_row)

                        exported_records.append({
                            "file": f"sanitized/{safe_rel}",
                            "loc": f"row:{i}",
                            "patient": pid if not is_clean_folder else None
                        })
                        self.stats.records_processed += 1
                        if pid and not is_clean_folder:
                            self.stats.records_linked += 1

                    # Stage 6: Configurable k-threshold rare quasi-identifier suppression
                    min_k = int(self.policy.get("k_anonymity_threshold", 2))
                    explicit_k = "k_anonymity_threshold" in self.policy
                    if min_k > 1 and cleaned_rows:
                        age_idx = next((idx for idx, c in enumerate(col_cats) if c == "AGE"), None)
                        dist_idx = next(
                            (idx for idx, h in enumerate(header) if h.strip().lower() in ("district", "jila", "जिला")),
                            None,
                        )
                        if age_idx is not None and dist_idx is not None and (explicit_k or len(cleaned_rows) >= min_k + 1):
                            qi_recs = [
                                {
                                    "age_band": str(r[age_idx]) if age_idx < len(r) else "",
                                    "district": str(r[dist_idx]) if dist_idx < len(r) else "",
                                }
                                for r in cleaned_rows
                            ]
                            upd_recs, sup_cnt = suppress_rare_quasi_identifiers(
                                qi_recs, quasi_keys=("age_band", "district"), min_k=min_k
                            )
                            if sup_cnt:
                                self.stats.records_suppressed += sup_cnt
                                for row_idx, upd in enumerate(upd_recs):
                                    if upd.get("age_band") == "[SUPPRESSED]" and age_idx < len(cleaned_rows[row_idx]):
                                        cleaned_rows[row_idx][age_idx] = "[SUPPRESSED]"
                                    if upd.get("district") == "[SUPPRESSED]" and dist_idx < len(cleaned_rows[row_idx]):
                                        cleaned_rows[row_idx][dist_idx] = "[SUPPRESSED]"

                    for cleaned_row in cleaned_rows:
                        writer.writerow(cleaned_row)

                    final_text = buf.getvalue()
                    out_dest.write_text(final_text, encoding="utf-8", newline="")

                elif item["type"] == "json":
                    data = item["data"]
                    is_doc = (
                        not isinstance(data, dict)
                        or bool(data.get("resourceType"))
                        or not any(
                            isinstance(v, list) and v and all(isinstance(x, dict) for x in v)
                            for v in data.values()
                        )
                    )

                    max_shift = int(self.policy.get("date_shift_max_days", 180))
                    if is_doc:
                        rec_id = f"{rel}#doc"
                        canon_key = self.resolver.get_canonical_patient_key(rec_id) if not is_clean_folder else None
                        pid = get_patient_pseudonym(canon_key)
                        shift_days = derive_date_shift_days(canon_key, max_days=max_shift) if canon_key else 0

                        cleaned_data = self.detector.clean_structured_value(
                            data, patient_pseudonym=pid, date_shift_days=shift_days
                        )

                        exported_records.append({
                            "file": f"sanitized/{safe_rel}",
                            "loc": "doc",
                            "patient": pid if not is_clean_folder else None
                        })
                        self.stats.records_processed += 1
                        if pid and not is_clean_folder:
                            self.stats.records_linked += 1

                    else:
                        cleaned_data = {}
                        for k, v in data.items():
                            str_k = str(k)
                            clean_k = str_k if is_safe_structured_key(str_k) else self.detector.clean_text_content(str_k)
                            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                                cleaned_list = []
                                pointer_k = k.replace("~", "~0").replace("/", "~1")
                                for i, sub_item in enumerate(v):
                                    rec_id = f"{rel}#/{pointer_k}/{i}"
                                    canon_key = self.resolver.get_canonical_patient_key(rec_id) if not is_clean_folder else None
                                    pid = get_patient_pseudonym(canon_key)
                                    shift_days = derive_date_shift_days(canon_key, max_days=max_shift) if canon_key else 0
                                    cleaned_sub = self.detector.clean_structured_value(
                                        sub_item, patient_pseudonym=pid, date_shift_days=shift_days, parent_key=str_k
                                    )
                                    cleaned_list.append(cleaned_sub)

                                    exported_records.append({
                                        "file": f"sanitized/{safe_rel}",
                                        "loc": f"/{pointer_k}/{i}",
                                        "patient": pid if not is_clean_folder else None
                                    })
                                    self.stats.records_processed += 1
                                    if pid and not is_clean_folder:
                                        self.stats.records_linked += 1
                                cleaned_data[clean_k] = cleaned_list
                            else:
                                cleaned_data[clean_k] = self.detector.clean_structured_value(
                                    v, column_category=classify_column(str_k), parent_key=str_k
                                )

                    final_text = json.dumps(cleaned_data, ensure_ascii=False, indent=2) + "\n"
                    out_dest.write_text(final_text, encoding="utf-8")

                elif item["type"] == "jsonl":
                    max_shift = int(self.policy.get("date_shift_max_days", 180))
                    out_lines: list[str] = []
                    for idx_ln, obj in enumerate(item["lines"]):
                        rec_id = f"{rel}#line:{idx_ln}"
                        canon_key = self.resolver.get_canonical_patient_key(rec_id) if not is_clean_folder else None
                        pid = get_patient_pseudonym(canon_key)
                        shift_days = derive_date_shift_days(canon_key, max_days=max_shift) if canon_key else 0

                        cleaned_obj = self.detector.clean_structured_value(
                            obj, patient_pseudonym=pid, date_shift_days=shift_days
                        )
                        out_lines.append(json.dumps(cleaned_obj, ensure_ascii=False))
                        exported_records.append({
                            "file": f"sanitized/{safe_rel}",
                            "loc": f"line:{idx_ln}",
                            "patient": pid if not is_clean_folder else None,
                        })
                        self.stats.records_processed += 1
                        if pid and not is_clean_folder:
                            self.stats.records_linked += 1

                    final_text = "\n".join(out_lines) + "\n"
                    out_dest.write_text(final_text, encoding="utf-8", newline="")

                else:  # TXT note
                    rec_id = f"{rel}#doc"
                    canon_key = self.resolver.get_canonical_patient_key(rec_id) if not is_clean_folder else None
                    pid = get_patient_pseudonym(canon_key)
                    max_shift = int(self.policy.get("date_shift_max_days", 180))
                    shift_days = derive_date_shift_days(canon_key, max_days=max_shift) if canon_key else 0

                    cleaned_text = self.detector.clean_text_content(
                        item["text"], patient_pseudonym=pid, date_shift_days=shift_days
                    )
                    if pid and pid not in cleaned_text and not is_clean_folder:
                        cleaned_text = f"Patient: {pid}\n" + cleaned_text

                    final_text = cleaned_text
                    out_dest.write_text(final_text, encoding="utf-8", newline="")

                    exported_records.append({
                        "file": f"sanitized/{safe_rel}",
                        "loc": "doc",
                        "patient": pid if not is_clean_folder else None
                    })
                    self.stats.records_processed += 1
                    if pid and not is_clean_folder:
                        self.stats.records_linked += 1

                # Stage 7: Independent residual-PII verification gate before marking sanitized
                raw_ev_list = (
                    []
                    if is_clean_folder
                    else [
                        ev
                        for rid, ev in self.resolver.record_evidence.items()
                        if rid == f"{rel}#doc" or rid.startswith(f"{rel}#")
                    ]
                )
                residual_findings = scan_sanitized_output(safe_rel, final_text, raw_evidence_list=raw_ev_list)
                if residual_findings:
                    out_dest.unlink(missing_ok=True)
                    dropped = len(exported_records) - file_rec_start
                    del exported_records[file_rec_start:]
                    self.stats.records_quarantined += dropped
                    entry.update(output=None, status="quarantined", reason="residual_pii_detected")
                    file_entries.append(entry)
                    self.stats.files_quarantined += 1
                else:
                    entry.update(output=f"sanitized/{safe_rel}", status="sanitized")
                    file_entries.append(entry)
                    self.stats.files_sanitized += 1

            except Exception as exc:
                out_dest.unlink(missing_ok=True)
                dropped = len(exported_records) - file_rec_start
                del exported_records[file_rec_start:]
                self.stats.records_quarantined += max(dropped, 1 if item["type"] != "table" else len(item.get("rows", [])))
                entry.update(output=None, status="quarantined", reason=type(exc).__name__)
                file_entries.append(entry)
                self.stats.files_quarantined += 1

        # =====================================================================
        # PASS 4: Export Contract Outputs
        # =====================================================================
        exported_files = {e["output"] for e in file_entries if e["output"]}
        exported_records = [r for r in exported_records if r["file"] in exported_files]

        # Write records.jsonl
        records_path = out / "records.jsonl"
        with open(records_path, "w", encoding="utf-8") as rf:
            for r in exported_records:
                rf.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")

        total_ident_count = sum(self.detector.entity_counts.values())
        self.stats.identifiers_detected = total_ident_count

        # Write report.json
        report_data = {
            "schema": "raksha-report/1",
            "files": file_entries,
            "counts": {
                "files_total": self.stats.files_total,
                "files_sanitized": self.stats.files_sanitized,
                "files_quarantined": self.stats.files_quarantined,
                "records_processed": len(exported_records),
                "identifiers_detected": total_ident_count,
                "records_linked": sum(r["patient"] is not None for r in exported_records),
                "records_generalized": self.stats.records_generalized,
                "records_suppressed": self.stats.records_suppressed,
                "records_quarantined": self.stats.records_quarantined,
            },
            "entities": self.detector.entity_counts,
            "timing": {"seconds": round(time.monotonic() - t0, 2)},
            "resources": {"peak_rss_mb": get_peak_rss_mb()},
        }

        report_path = out / "report.json"
        report_path.write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")

        print(
            f"files {self.stats.files_total} "
            f"sanitized {self.stats.files_sanitized} "
            f"quarantined {self.stats.files_quarantined} "
            f"records {len(exported_records)}"
        )

        return report_data
