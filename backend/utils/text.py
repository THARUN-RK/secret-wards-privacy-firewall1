"""Text processing, normalization, and encoding utilities for RAKSHA."""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Callable

_B64_REGEX = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
MAX_BASE64_DECODED_BYTES = 2 * 1024 * 1024
MAX_BASE64_DEPTH = 3


class Base64BombError(ValueError):
    """Raised when a base64 payload exceeds size, compression, or nesting safety limits."""


def normalize_text(text: str) -> str:
    """Normalize text using NFKC normalization, fold casing and normalize whitespace."""
    if not text:
        return ""
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def encode_crockford(num: int, length: int = 6) -> str:
    """Encode an integer into a Crockford base32 string (no ambiguous I, L, O, U)."""
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD_ALPHABET[num & 31])
        num >>= 5
    return "".join(chars)


def process_base64_chunks(
    text: str,
    cleaner_fn: Callable[[str], str],
    _depth: int = 0,
    max_depth: int = MAX_BASE64_DEPTH,
    max_decoded_bytes: int = MAX_BASE64_DECODED_BYTES,
) -> str:
    """Find base64 blocks in text (e.g. attachments), decode, sanitize inner content,

    and replace with sanitized base64. Rejects payloads exceeding decoded size or nesting limits.
    """
    def _repl(match: re.Match) -> str:
        tok = match.group(0)
        if (len(tok) * 3) // 4 > max_decoded_bytes:
            raise Base64BombError("Base64 decoded payload exceeds maximum allowed size")
        pad = "=" * (-len(tok) % 4)
        try:
            raw_bytes = base64.b64decode(tok + pad, validate=True)
        except (binascii.Error, ValueError):
            return tok

        if len(raw_bytes) > max_decoded_bytes:
            raise Base64BombError("Base64 decoded payload exceeds maximum allowed size")
        if raw_bytes.startswith(b"\x1f\x8b"):
            raise Base64BombError("Compressed payload inside base64 rejected")

        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return tok

        if not any(ch.isalpha() for ch in decoded) or any(ord(c) < 32 and c not in "\r\n\t" for c in decoded):
            return tok
        if _depth >= max_depth:
            raise Base64BombError("Base64 nesting depth exceeds maximum allowed limit")

        cleaned = cleaner_fn(decoded)
        re_encoded = base64.b64encode(cleaned.encode("utf-8")).decode("ascii")
        return re_encoded

    return _B64_REGEX.sub(_repl, text)


def is_devanagari(text: str) -> bool:
    """Check if the text contains Devanagari script characters."""
    return any("\u0900" <= ch <= "\u097f" for ch in text)


_DEVA_TO_LATIN = {
    "अ": "a", "आ": "aa", "इ": "i", "ई": "ee", "उ": "u", "ऊ": "oo", "ऋ": "ri",
    "ए": "e", "ऐ": "ai", "ओ": "o", "औ": "au",
    "क": "k", "ख": "kh", "ग": "g", "घ": "gh", "च": "ch", "छ": "chh",
    "ज": "j", "झ": "jh", "ट": "t", "ठ": "th", "ड": "d", "ढ": "dh", "ण": "n",
    "त": "t", "थ": "th", "द": "d", "ध": "dh", "न": "n",
    "प": "p", "फ": "ph", "ब": "b", "भ": "bh", "म": "m",
    "य": "y", "र": "r", "ल": "l", "व": "v", "श": "sh", "ष": "sh", "स": "s", "ह": "h",
    "क़": "q", "ख़": "kh", "ग़": "gh", "ज़": "z", "ड़": "r", "ढ़": "rh", "फ़": "f",
    "ा": "a", "ि": "i", "ी": "ee", "ु": "u", "ू": "oo", "ृ": "ri",
    "े": "e", "ै": "ai", "ो": "o", "ौ": "au", "ं": "n", "ः": "h", "ँ": "n", "्": "",
    "०": "0", "१": "1", "२": "2", "३": "3", "४": "4",
    "५": "5", "६": "6", "७": "7", "८": "8", "९": "9",
}


def devanagari_to_latin(text: str) -> str:
    """Offline rule-based Devanagari to Latin transliteration for cross-script normalization."""
    if not text:
        return ""
    out = []
    for ch in text:
        out.append(_DEVA_TO_LATIN.get(ch, ch))
    return "".join(out)
