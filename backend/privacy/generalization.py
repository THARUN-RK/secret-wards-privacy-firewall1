"""Generalization and suppression policies for quasi-identifiers."""
from __future__ import annotations


def generalize_age(age: int, band_width: int = 5) -> str:
    """Generalize an age integer into a truthful age band containing the actual age.

    E.g. age 42, band_width 5 -> "40-44"
    """
    lo = (age // band_width) * band_width
    hi = lo + band_width - 1
    return f"{lo}-{hi}"


def mask_pin_code(pin_str: str, prefix_len: int = 3) -> str:
    """Mask a 6-digit postal PIN code to retain prefix and mask remainder.

    E.g. 226001 -> 226XXX
    """
    clean = "".join(filter(str.isdigit, pin_str))
    if len(clean) == 6:
        return f"{clean[:prefix_len]}XXX"
    return "[PIN]"
