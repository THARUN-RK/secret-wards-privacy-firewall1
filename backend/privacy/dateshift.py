"""Deterministic per-patient date shifting.

All events for a given patient are shifted by the exact same number of days,
preserving intervals such as length of stay, follow-up durations, and symptom timelines.
"""
from __future__ import annotations

import datetime as dt
import re
from backend.security.crypto import derive_date_shift_days


def parse_date_with_format(date_str: str) -> tuple[dt.date, str] | tuple[None, None]:
    """Parse date in common formats and return (date, strptime_format)."""
    s = date_str.strip()
    formats = [
        "%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y",
        "%m/%d/%Y", "%Y/%m/%d",
    ]
    for fmt in formats:
        try:
            return dt.datetime.strptime(s, fmt).date(), fmt
        except ValueError:
            continue
    return None, None


def parse_iso_date(date_str: str) -> dt.date | None:
    """Parse date in common formats: YYYY-MM-DD, DD/MM/YYYY, MM/DD/YYYY."""
    d, _ = parse_date_with_format(date_str)
    return d


def shift_date_by_days(date_str: str, offset_days: int) -> str:
    """Shift a date string by an explicit day offset, preserving its format."""
    if not offset_days:
        return date_str
    d, fmt = parse_date_with_format(date_str)
    if not d or not fmt:
        return date_str
    shifted = d + dt.timedelta(days=offset_days)
    return shifted.strftime(fmt)


def shift_iso_timestamp(ts_str: str, offset_days: int) -> str:
    """Shift an ISO-8601 timestamp string (YYYY-MM-DDTHH:MM:SS...) by offset_days."""
    if not offset_days or not isinstance(ts_str, str) or len(ts_str) < 10:
        return ts_str
    date_part = ts_str[:10]
    rest = ts_str[10:]
    shifted_date = shift_date_by_days(date_part, offset_days)
    return shifted_date + rest


def shift_date_string(date_str: str, patient_key: str, max_days: int = 180) -> str:
    """Shift a date string deterministically by the patient's secret-derived offset."""
    d = parse_iso_date(date_str)
    if not d:
        return date_str
    offset = derive_date_shift_days(patient_key, max_days=max_days)
    shifted = d + dt.timedelta(days=offset)
    return shifted.isoformat()
