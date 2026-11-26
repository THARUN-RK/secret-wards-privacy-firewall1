"""Deterministic per-patient date shifting.

All events for a given patient are shifted by the exact same number of days,
preserving intervals such as length of stay, follow-up durations, and symptom timelines.
"""
from __future__ import annotations

import datetime as dt
import re
from backend.security.crypto import derive_date_shift_days


def parse_iso_date(date_str: str) -> dt.date | None:
    """Parse date in common formats: YYYY-MM-DD, DD/MM/YYYY, MM/DD/YYYY."""
    date_str = date_str.strip()
    formats = [
        "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y",
        "%d-%m-%Y", "%Y/%m/%d"
    ]
    for fmt in formats:
        try:
            return dt.datetime.strptime(date_str, fmt).date()
        except ValueError:
            continue
    return None


def shift_date_string(date_str: str, patient_key: str, max_days: int = 180) -> str:
    """Shift a date string deterministically by the patient's secret-derived offset."""
    d = parse_iso_date(date_str)
    if not d:
        return date_str
    offset = derive_date_shift_days(patient_key, max_days=max_days)
    shifted = d + dt.timedelta(days=offset)
    return shifted.isoformat()
