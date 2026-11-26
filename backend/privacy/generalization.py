"""Generalization and suppression policies for quasi-identifiers."""
from __future__ import annotations

from collections import Counter


def generalize_age(age: int, band_width: int = 5) -> str:
    """Generalize an age integer into a truthful age band containing the actual age.

    Enforces top-coding at 90+ (HIPAA >89 rule) to protect extreme-age outliers.
    E.g. age 42, band_width 5 -> "40-44"; age 93 -> "90+"
    """
    if age < 0:
        return "0-4"
    band_width = max(1, int(band_width))
    if age >= 90:
        return "90+"
    lo = (age // band_width) * band_width
    hi = min(89, lo + band_width - 1)
    return f"{lo}-{hi}"


def mask_pin_code(pin_str: str, prefix_len: int = 3) -> str:
    """Mask a 6-digit postal PIN code to retain prefix and mask remainder.

    E.g. 226001 -> 226XXX
    """
    clean = "".join(filter(str.isdigit, pin_str))
    if len(clean) == 6:
        plen = max(0, min(6, int(prefix_len)))
        return f"{clean[:plen]}{'X' * (6 - plen)}"
    return "[PIN]"


def suppress_rare_quasi_identifiers(
    records: list[dict],
    quasi_keys: tuple[str, ...] = ("age_band", "district"),
    min_k: int = 2,
) -> tuple[list[dict], int]:
    """Detect and suppress rare quasi-identifier combinations (k-anonymity < min_k).

    Returns (updated_records, suppression_count).
    """
    counts = Counter(
        tuple(str(r.get(k, "")).strip().lower() for k in quasi_keys)
        for r in records
        if any(r.get(k) for k in quasi_keys)
    )
    suppressed = 0
    for r in records:
        key = tuple(str(r.get(k, "")).strip().lower() for k in quasi_keys)
        if any(r.get(k) for k in quasi_keys) and counts[key] < min_k:
            for k in quasi_keys:
                if k in r and r[k]:
                    r[k] = "[SUPPRESSED]"
            suppressed += 1
    return records, suppressed
