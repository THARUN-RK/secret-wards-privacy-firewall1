"""Cryptographic and key-management routines for RAKSHA.

Provides stable, non-reversible pseudonyms and deterministic date-shift offsets
using keyed HMAC-SHA256. Never exposes or stores secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from backend.utils.text import encode_crockford

# Environment variable name for the release secret
SECRET_ENV_VAR = "RAKSHA_SECRET"


def get_secret() -> bytes:
    """Retrieve required secret key from environment variable.

    Fails loudly if RAKSHA_SECRET is unset or empty; never falls back to a hardcoded secret.
    """
    secret = os.environ.get(SECRET_ENV_VAR, "").strip()
    if not secret:
        raise RuntimeError(
            f"{SECRET_ENV_VAR} environment variable is required and must be set."
        )
    return secret.encode("utf-8")


def derive_pseudonym(patient_key: str, secret: bytes | None = None) -> str:
    """Generate a stable, non-reversible pseudonym: PSN-{6-char Crockford Base32}.

    Same key + same secret -> same pseudonym.
    Different secret -> completely different pseudonym.
    """
    if not patient_key:
        return ""
    key = secret if secret is not None else get_secret()
    # Domain separation: identity|
    digest = hmac.new(key, b"identity|" + patient_key.encode("utf-8"), hashlib.sha256).digest()
    n = int.from_bytes(digest[:5], "big")
    code = encode_crockford(n, length=6)
    return f"PSN-{code}"


def derive_date_shift_days(patient_key: str, max_days: int = 180, secret: bytes | None = None) -> int:
    """Derive deterministic date shift in [-max_days, +max_days], never 0.

    Domain separation: shift|
    """
    if not patient_key:
        return 1
    key = secret if secret is not None else get_secret()
    digest = hmac.new(key, b"shift|" + patient_key.encode("utf-8"), hashlib.sha256).digest()
    v = int.from_bytes(digest[:4], "big") % (2 * max_days) - max_days
    return v if v != 0 else 1


def derive_safe_filename_token(
    rel_path: str,
    file_sha: str,
    secret: bytes | None = None,
) -> str:
    """Derive a deterministic keyed HMAC-SHA256 filename token (12 hex chars).

    Domain separation: filename|
    """
    key = secret if secret is not None else get_secret()
    payload = f"filename|{rel_path}|{file_sha}".encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()[:12]


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()
