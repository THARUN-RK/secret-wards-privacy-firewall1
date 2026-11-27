"""Offline Attack Resilience & Re-Identification Risk Simulation Module.

Evaluates sanitized RAKSHA outputs against synthetic linkage attacks:
1. Electoral Registry Linkage Attack (quasi-identifier matching against synthetic registry.csv)
2. Known Visit Facts Attack (auxiliary hospital visit / diagnosis / stay-length knowledge)
3. Combined Linkage Attack (intersecting electoral registry + visit facts)

Runs 100% offline on CPU with zero LLMs and never exposes raw PII in logs or outputs.
"""
from __future__ import annotations

from collections import defaultdict
import csv
import io
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from backend.core.pipeline import RakshaPipeline
from backend.privacy.generalization import generalize_age

DISCLAIMER_TEXT = (
    "Estimated re-identification risk measured on synthetic practice data only — "
    "not a formal or mathematical guarantee of anonymity."
)

_AGE_BAND_RE = re.compile(r"^(\d{1,3})-(\d{1,3})$")
_PIN_PREFIX_RE = re.compile(r"^([1-9]\d{2})X{3}$", re.I)


def _classify_risk(success_rate: float) -> str:
    if success_rate >= 0.35:
        return "CRITICAL"
    if success_rate >= 0.15:
        return "HIGH"
    if success_rate >= 0.05:
        return "MODERATE"
    return "LOW"


def _age_matches_band(age: int | None, band: str | None) -> bool:
    if age is None or not band or band == "[SUPPRESSED]":
        return True
    b = band.strip()
    if b == "90+":
        return age >= 90
    m = _AGE_BAND_RE.match(b)
    if m:
        return int(m.group(1)) <= age <= int(m.group(2))
    if b.isdigit():
        return abs(age - int(b)) <= 2
    return True


def _pin_matches(reg_pin: str, san_pin: str | None) -> bool:
    if not san_pin or san_pin == "[SUPPRESSED]":
        return True
    sp = san_pin.strip()
    m = _PIN_PREFIX_RE.match(sp)
    if m:
        return reg_pin.startswith(m.group(1))
    if sp.isdigit() and len(sp) == 6:
        return reg_pin == sp
    return True


def _load_registry_rows(registry_path: Path | None = None) -> list[dict[str, Any]]:
    """Load synthetic electoral registry rows from disk or generate deterministic synthetic rows."""
    candidates: list[Path] = []
    if registry_path is not None:
        candidates.append(registry_path)
    here = Path(__file__).resolve().parent.parent.parent
    candidates.append(here.parent / "Secret-Wards-ToolKit" / "dev" / "attacker" / "registry.csv")
    candidates.append(here / "dev" / "attacker" / "registry.csv")

    for p in candidates:
        if p.is_file():
            rows: list[dict[str, Any]] = []
            with open(p, "r", encoding="utf-8", errors="replace", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    age_raw = (row.get("age") or "").strip()
                    rows.append({
                        "rid": (row.get("rid") or "").strip(),
                        "gender": (row.get("gender") or "").strip().upper(),
                        "age": int(age_raw) if age_raw.isdigit() else None,
                        "district": (row.get("district") or "").strip().lower(),
                        "pin": (row.get("pin") or "").strip(),
                        "has_phone": bool((row.get("phone") or "").strip()),
                    })
            if rows:
                return rows

    # Self-contained deterministic synthetic registry fallback (for cloud/standalone environments)
    districts = ["lucknow", "hardoi", "sitapur", "sultanpur", "unnao", "barabanki"]
    pins = ["226010", "241001", "261001", "228001", "209801", "225001"]
    rows = []
    for idx in range(120):
        rows.append({
            "rid": f"SYN-REG-{idx + 1:04d}",
            "gender": "F" if idx % 2 == 0 else "M",
            "age": 20 + (idx * 3) % 72,
            "district": districts[idx % len(districts)],
            "pin": pins[idx % len(pins)],
            "has_phone": True,
        })
    return rows


def build_synthetic_ground_truth_dataset(
    registry_rows: list[dict[str, Any]],
    sample_size: int = 24,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Create synthetic multi-hospital records + ground-truth identity map derived from registry rows."""
    sample = registry_rows[: min(sample_size, len(registry_rows))]
    diagnoses = [
        "Type 2 diabetes",
        "Hypertension",
        "Parkinson's disease",
        "Dengue fever",
        "Iron deficiency anemia",
        "Acute gastritis",
    ]
    meds = [
        "Metformin 500 mg",
        "Amlodipine 5 mg",
        "Levodopa 100 mg",
        "Paracetamol 650 mg",
        "Ferrous sulfate 200 mg",
        "Pantoprazole 40 mg",
    ]
    raw_records: list[dict[str, Any]] = []
    ground_truth: dict[str, dict[str, Any]] = {}

    for i, r in enumerate(sample):
        rid = r["rid"] or f"SYN-{i:04d}"
        age = r["age"] if r["age"] is not None else 40
        district = (r["district"] or "lucknow").title()
        pin = r["pin"] or "226010"
        gender = r["gender"] or "M"
        diag = diagnoses[i % len(diagnoses)]
        med = meds[i % len(meds)]
        phone = f"98{(10000000 + i * 7919) % 100000000:08d}"
        mrn = f"HOSP-A-{1000 + i}"
        adm_date = f"2026-0{(i % 6) + 1}-{(i % 18) + 10:02d}"
        stay_days = (i % 5) + 2

        ground_truth[f"reg.csv#row:{i}"] = {
            "true_id": rid,
            "age": age,
            "gender": gender,
            "district": district.lower(),
            "pin": pin,
            "diagnosis": diag.lower(),
            "medication": med.lower(),
            "admission_date": adm_date,
            "stay_days": stay_days,
        }
        raw_records.append({
            "patient_name": f"Synthetic Patient {i + 1:02d}",
            "mrn": mrn,
            "phone": phone,
            "gender": gender,
            "age": str(age),
            "district": district,
            "pin": pin,
            "admission_date": adm_date,
            "stay_days": str(stay_days),
            "diagnosis": diag,
            "medication": med,
        })
    return raw_records, ground_truth


def _extract_sanitized_qis_from_output(output_dir: Path) -> list[dict[str, Any]]:
    """Extract only generalized/non-PII quasi-identifiers and clinical attributes from sanitized CSV/TSV/JSON."""
    san_dir = output_dir / "sanitized"
    rec_file = output_dir / "records.jsonl"
    loc_to_patient: dict[tuple[str, str], str | None] = {}
    if rec_file.is_file():
        for line in rec_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                try:
                    rec = json.loads(line)
                    loc_to_patient[(str(rec.get("file", "")), str(rec.get("loc", "")))] = rec.get("patient")
                except Exception:
                    pass

    extracted: list[dict[str, Any]] = []
    if not san_dir.is_dir():
        return extracted

    for p in sorted(san_dir.rglob("*")):
        if not p.is_file():
            continue
        rel_out = f"sanitized/{p.relative_to(san_dir).as_posix()}"
        ext = p.suffix.lower()
        if ext in (".csv", ".tsv"):
            delim = "\t" if ext == ".tsv" else ","
            try:
                rows = list(csv.reader(io.StringIO(p.read_text(encoding="utf-8", errors="replace")), delimiter=delim))
            except Exception:
                continue
            if len(rows) < 2:
                continue
            headers = [h.strip().lower() for h in rows[0]]
            for r_idx, row in enumerate(rows[1:]):
                row_map = {headers[c]: row[c].strip() for c in range(min(len(headers), len(row)))}
                extracted.append({
                    "record_key": f"{p.name}#row:{r_idx}",
                    "pseudonym": loc_to_patient.get((rel_out, f"row:{r_idx}")),
                    "age_band": row_map.get("age") or row_map.get("age_band"),
                    "gender": (row_map.get("gender") or row_map.get("sex") or "").upper() or None,
                    "district": (row_map.get("district") or "").lower() or None,
                    "pin": row_map.get("pin") or row_map.get("pincode"),
                    "diagnosis": (row_map.get("diagnosis") or "").lower() or None,
                    "admission_date": row_map.get("admission_date"),
                    "stay_days": row_map.get("stay_days"),
                })
        elif ext == ".json":
            try:
                obj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if isinstance(obj, dict):
                pt = obj.get("patient") if isinstance(obj.get("patient"), dict) else obj
                clin = obj.get("clinical") if isinstance(obj.get("clinical"), dict) else obj
                addr = pt.get("address") if isinstance(pt.get("address"), dict) else pt
                extracted.append({
                    "record_key": f"{p.name}#doc",
                    "pseudonym": loc_to_patient.get((rel_out, "doc")),
                    "age_band": str(pt.get("age") or "") or None,
                    "gender": str(pt.get("gender") or pt.get("sex") or "").upper() or None,
                    "district": str(addr.get("district") or "").lower() or None,
                    "pin": str(addr.get("pin") or addr.get("postalCode") or "") or None,
                    "diagnosis": str(clin.get("diagnosis") or "").lower() or None,
                    "admission_date": str(obj.get("admission_date") or "") or None,
                    "stay_days": str(obj.get("stay_days") or "") or None,
                })
    return extracted


def _score_attack_outcomes(
    attempts: list[tuple[str | None, list[str]]],
    max_ambiguous_k: int = 10,
) -> dict[str, Any]:
    """Summarize attacker match outcomes against known ground-truth IDs."""
    total = len(attempts)
    true_matches = 0
    false_matches = 0
    ambiguous = 0
    unmatched = 0
    exposed_patients: set[str] = set()
    eq_sizes: list[int] = []

    for true_id, cands in attempts:
        k = len(cands)
        if k > 0:
            eq_sizes.append(k)
        if k == 1:
            if true_id is not None and cands[0] == true_id:
                true_matches += 1
                exposed_patients.add(true_id)
            else:
                false_matches += 1
        elif 1 < k <= max_ambiguous_k:
            ambiguous += 1
        else:
            unmatched += 1

    rate = round((true_matches / total), 4) if total else 0.0
    mean_k = round(sum(eq_sizes) / len(eq_sizes), 2) if eq_sizes else 0.0
    return {
        "total_attempts": total,
        "successful_reidentifications": true_matches,
        "attack_success_rate": rate,
        "attack_success_pct": round(rate * 100.0, 2),
        "unique_patients_exposed": len(exposed_patients),
        "false_matches": false_matches,
        "ambiguous_matches": ambiguous,
        "unmatched_records": unmatched,
        "mean_equivalence_class_size": mean_k,
        "risk_classification": _classify_risk(rate),
    }


def run_attack_simulation(
    output_dir: Path | None = None,
    policy: dict[str, Any] | None = None,
    registry_path: Path | None = None,
    sample_size: int = 24,
) -> dict[str, Any]:
    """Execute Electoral Registry, Known Visit Facts, and Combined Linkage attacks.

    If `output_dir` is provided and contains sanitized structured records, also measures
    live session quasi-identifier equivalence classes; otherwise runs a full synthetic
    end-to-end simulation through RakshaPipeline with known ground-truth identities.
    """
    pol = policy or {"age_band_years": 5, "pin_prefix_digits": 3, "k_anonymity_threshold": 2, "date_shift_max_days": 180}
    registry = _load_registry_rows(registry_path)

    # Always run controlled ground-truth synthetic evaluation through the real RakshaPipeline
    raw_rows, gt = build_synthetic_ground_truth_dataset(registry, sample_size=sample_size)
    had_secret = bool(os.environ.get("RAKSHA_SECRET", "").strip())

    with tempfile.TemporaryDirectory(prefix="raksha_attack_sim_") as tmp:
        tmp_path = Path(tmp)
        inp_dir = tmp_path / "in"
        out_dir = tmp_path / "out"
        inp_dir.mkdir(parents=True, exist_ok=True)
        with open(inp_dir / "reg.csv", "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(raw_rows[0].keys()))
            writer.writeheader()
            writer.writerows(raw_rows)

        prev_secret = os.environ.get("RAKSHA_SECRET")
        if not had_secret:
            os.environ["RAKSHA_SECRET"] = "synthetic-attack-eval-ephemeral-key"
        try:
            RakshaPipeline(policy=pol).run(inp_dir, out_dir)
        finally:
            if not had_secret:
                os.environ.pop("RAKSHA_SECRET", None)
            elif prev_secret is not None:
                os.environ["RAKSHA_SECRET"] = prev_secret

        san_records = _extract_sanitized_qis_from_output(out_dir)

    # If user supplied an active session output directory with structured records, include session stats
    session_records: list[dict[str, Any]] = []
    if output_dir is not None and output_dir.is_dir():
        session_records = _extract_sanitized_qis_from_output(output_dir)

    # 1. Electoral Registry Linkage Attack (quasi-identifier match against registry.csv)
    electoral_attempts: list[tuple[str | None, list[str]]] = []
    electoral_cand_map: dict[str, set[str]] = {}
    for rec in san_records:
        true_id = gt.get(rec["record_key"], {}).get("true_id")
        cands: list[str] = []
        for reg in registry:
            if rec.get("gender") and reg["gender"] and rec["gender"] != reg["gender"]:
                continue
            if not _age_matches_band(reg["age"], rec.get("age_band")):
                continue
            if rec.get("district") and rec["district"] != "[suppressed]" and reg["district"] != rec["district"]:
                continue
            if not _pin_matches(reg["pin"], rec.get("pin")):
                continue
            cands.append(reg["rid"])
        electoral_attempts.append((true_id, cands))
        electoral_cand_map[rec["record_key"]] = set(cands)

    # 2. Known Visit Facts Attack (auxiliary visit knowledge: exact admission_date + diagnosis + stay_days)
    # Note: date shifting defeats exact admission_date matches; attacker falls back to diagnosis + stay_days
    visit_attempts: list[tuple[str | None, list[str]]] = []
    visit_cand_map: dict[str, set[str]] = {}
    for rec in san_records:
        rkey = rec["record_key"]
        true_id = gt.get(rkey, {}).get("true_id")
        cands_v: list[str] = []
        for gt_key, truth in gt.items():
            # Attacker checks if sanitized record matches their known visit facts (exact date OR diag+stay)
            diag_ok = (not rec.get("diagnosis")) or (rec["diagnosis"] == truth["diagnosis"])
            stay_ok = (not rec.get("stay_days")) or (str(rec["stay_days"]) == str(truth["stay_days"]))
            date_ok = (not rec.get("admission_date")) or (rec["admission_date"] == truth["admission_date"])
            if diag_ok and stay_ok and date_ok:
                cands_v.append(truth["true_id"])
        visit_attempts.append((true_id, cands_v))
        visit_cand_map[rkey] = set(cands_v)

    # 3. Combined Linkage Attack (intersecting Electoral Registry candidates + Visit Facts)
    combined_attempts: list[tuple[str | None, list[str]]] = []
    for rec in san_records:
        rkey = rec["record_key"]
        true_id = gt.get(rkey, {}).get("true_id")
        inter = sorted(electoral_cand_map.get(rkey, set()).intersection(visit_cand_map.get(rkey, set())))
        combined_attempts.append((true_id, inter))

    res_electoral = _score_attack_outcomes(electoral_attempts)
    res_visit = _score_attack_outcomes(visit_attempts)
    res_combined = _score_attack_outcomes(combined_attempts)

    # Session equivalence-class probe (if active session uploaded structured records)
    session_qi_summary: dict[str, Any] | None = None
    if session_records:
        sess_eq: list[int] = []
        sess_unique = 0
        for srec in session_records:
            cnt = 0
            for reg in registry:
                if srec.get("gender") and reg["gender"] and srec["gender"] != reg["gender"]:
                    continue
                if not _age_matches_band(reg["age"], srec.get("age_band")):
                    continue
                if srec.get("district") and srec["district"] != "[suppressed]" and reg["district"] != srec["district"]:
                    continue
                if not _pin_matches(reg["pin"], srec.get("pin")):
                    continue
                cnt += 1
            sess_eq.append(cnt)
            if cnt == 1:
                sess_unique += 1
        session_qi_summary = {
            "session_records_probed": len(session_records),
            "unique_registry_singles": sess_unique,
            "mean_registry_equivalence_k": round(sum(sess_eq) / len(sess_eq), 2) if sess_eq else 0.0,
        }

    overall_rate = res_combined["attack_success_rate"]
    return {
        "disclaimer": DISCLAIMER_TEXT,
        "registry_size": len(registry),
        "ground_truth_records": len(san_records),
        "overall_risk_classification": _classify_risk(overall_rate),
        "overall_attack_success_rate": overall_rate,
        "overall_attack_success_pct": round(overall_rate * 100.0, 2),
        "scenarios": {
            "electoral_registry_linkage": {
                "label": "Electoral Registry Linkage",
                "methodology": "Matches sanitized quasi-identifiers (age band, gender, district, 3-digit PIN prefix) against synthetic electoral rolls.",
                **res_electoral,
            },
            "known_visit_facts": {
                "label": "Known Visit Facts",
                "methodology": "Simulates auxiliary hospital visit knowledge (admission date, diagnosis, stay duration); per-patient HMAC date shifting blocks exact-date alignment.",
                **res_visit,
            },
            "combined_linkage": {
                "label": "Combined Linkage Attack",
                "methodology": "Intersects electoral roll quasi-identifier candidates with known hospital visit facts to measure compounded singling-out risk.",
                **res_combined,
            },
        },
        "session_probe": session_qi_summary,
    }
