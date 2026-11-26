"""Pseudonym generation and management for RAKSHA."""
from __future__ import annotations

from backend.security.crypto import derive_pseudonym


def get_patient_pseudonym(canonical_key: str | None) -> str | None:
    """Generate deterministic pseudonym PSN-XXXXXX from canonical cluster key.

    Returns None if key is None (unlinked).
    """
    if not canonical_key:
        return None
    return derive_pseudonym(canonical_key)
