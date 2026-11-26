"""Text processing, normalization, and encoding utilities for RAKSHA."""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Callable

_B64_REGEX = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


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


def process_base64_chunks(text: str, cleaner_fn: Callable[[str], str]) -> str:
    """Find base64 blocks in text (e.g. attachments), decode, sanitize inner content,

    and replace with sanitized base64.
    """
    def _repl(match: re.Match) -> str:
        tok = match.group(0)
        pad = "=" * (-len(tok) % 4)
        try:
            raw_bytes = base64.b64decode(tok + pad)
            decoded = raw_bytes.decode("utf-8")
            cleaned = cleaner_fn(decoded)
            re_encoded = base64.b64encode(cleaned.encode("utf-8")).decode("ascii")
            return re_encoded
        except Exception:
            return tok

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
