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


def decode_base64_safely(text: str, _depth: int = 0) -> str:
    """Best-effort bounded decoding of base64 text blocks for linkage clue extraction."""
    if not text or _depth >= MAX_BASE64_DEPTH:
        return ""
    extracted: list[str] = []
    for m in _B64_REGEX.finditer(text):
        tok = m.group(0)
        if (len(tok) * 3) // 4 > MAX_BASE64_DECODED_BYTES:
            continue
        pad = "=" * (-len(tok) % 4)
        try:
            raw_bytes = base64.b64decode(tok + pad, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw_bytes) > MAX_BASE64_DECODED_BYTES or raw_bytes.startswith(b"\x1f\x8b"):
            continue
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not any(ch.isalpha() for ch in decoded) or any(ord(c) < 32 and c not in "\r\n\t" for c in decoded):
            continue
        extracted.append(decoded)
        nested = decode_base64_safely(decoded, _depth=_depth + 1)
        if nested:
            extracted.append(nested)
    return "\n".join(extracted)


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


_DEVA_CONSONANTS = {
    "क": "k", "ख": "kh", "ग": "g", "घ": "gh", "ङ": "ng",
    "च": "ch", "छ": "chh", "ज": "j", "झ": "jh", "ञ": "ny",
    "ट": "t", "ठ": "th", "ड": "d", "ढ": "dh", "ण": "n",
    "त": "t", "थ": "th", "द": "d", "ध": "dh", "न": "n",
    "प": "p", "फ": "ph", "ब": "b", "भ": "bh", "म": "m",
    "य": "y", "र": "r", "ल": "l", "व": "v",
    "श": "sh", "ष": "sh", "स": "s", "ह": "h",
    "क़": "q", "ख़": "kh", "ग़": "gh", "ज़": "z", "ड़": "r", "ढ़": "rh", "फ़": "f",
    "य़": "y",
}
_DEVA_NUKTA_COMBINED = {
    "क\u093c": "q", "ख\u093c": "kh", "ग\u093c": "gh",
    "ज\u093c": "z", "ड\u093c": "r", "ढ\u093c": "rh", "फ\u093c": "f",
}
_DEVA_VOWELS = {
    "अ": "a", "आ": "aa", "इ": "i", "ई": "ee", "उ": "u", "ऊ": "oo", "ऋ": "ri",
    "ए": "e", "ऐ": "ai", "ओ": "o", "औ": "au",
}
_DEVA_MATRAS = {
    "ा": "a", "ि": "i", "ी": "ee", "ु": "u", "ू": "oo", "ृ": "ri",
    "े": "e", "ै": "ai", "ो": "o", "ौ": "au", "ॉ": "o", "ॅ": "e",
}
_DEVA_SIGNS = {
    "ं": "n", "ः": "h", "ँ": "n", "्": "",
    "०": "0", "१": "1", "२": "2", "३": "3", "४": "4",
    "५": "5", "६": "6", "७": "7", "८": "8", "९": "9",
}


def devanagari_to_latin(text: str) -> str:
    """Offline rule-based Devanagari to Latin transliteration with inherent schwa handling."""
    if not text:
        return ""
    norm = unicodedata.normalize("NFC", text)
    out: list[str] = []
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        # Nukta bigram (decomposed base + \u093c)
        cons_val = None
        step = 1
        if i + 1 < n and norm[i + 1] == "\u093c" and (ch + "\u093c") in _DEVA_NUKTA_COMBINED:
            cons_val = _DEVA_NUKTA_COMBINED[ch + "\u093c"]
            step = 2
        elif ch in _DEVA_CONSONANTS:
            cons_val = _DEVA_CONSONANTS[ch]

        if cons_val is not None:
            out.append(cons_val)
            j = i + step
            if j < n:
                nxt = norm[j]
                if nxt == "्":
                    i = j + 1
                    continue
                if nxt in _DEVA_MATRAS:
                    i = j
                    continue
                nxt_is_nukta_cons = (
                    j + 1 < n
                    and norm[j + 1] == "\u093c"
                    and (nxt + "\u093c") in _DEVA_NUKTA_COMBINED
                )
                if (
                    nxt in _DEVA_CONSONANTS
                    or nxt_is_nukta_cons
                    or nxt in _DEVA_SIGNS
                    or nxt in _DEVA_VOWELS
                ):
                    out.append("a")
            i = j
            continue

        if ch in _DEVA_VOWELS:
            out.append(_DEVA_VOWELS[ch])
        elif ch in _DEVA_MATRAS:
            out.append(_DEVA_MATRAS[ch])
        elif ch in _DEVA_SIGNS:
            out.append(_DEVA_SIGNS[ch])
        else:
            out.append(ch)
        i += 1
    return "".join(out)


_HONORIFIC_TOKEN_RE = re.compile(r"^(?:mr|mrs|ms|smt|shri|sri|km|dr)$")


def phonetic_fold_name(name: str) -> str:
    """Normalize multilingual personal names across Devanagari, Latin, and phonetic spelling."""
    if not name:
        return ""
    latin = devanagari_to_latin(name)
    norm = unicodedata.normalize("NFKC", latin).casefold()
    norm = re.sub(r"[^\w\s]", " ", norm)
    tokens = []
    for raw_tok in norm.split():
        if _HONORIFIC_TOKEN_RE.match(raw_tok):
            continue
        # Restore common OCR digit confusions inside mostly alphabetic tokens
        if re.search(r"[a-z]", raw_tok):
            raw_tok = raw_tok.replace("0", "o").replace("1", "i")
        if raw_tok in ("mohd", "md", "mohammed", "muhammad", "mohammad", "mohamad"):
            tokens.append("mohamad")
            continue
        t = raw_tok
        t = re.sub(r"ph", "f", t)
        t = re.sub(r"w", "v", t)
        t = re.sub(r"aa+", "a", t)
        t = re.sub(r"ee+", "i", t)
        t = re.sub(r"ii+", "i", t)
        t = re.sub(r"oo+", "u", t)
        t = re.sub(r"uu+", "u", t)
        t = re.sub(r"([bcdfghjklmnpqrstvwxz])\1+", r"\1", t)
        tokens.append(t)
    return " ".join(tokens)
