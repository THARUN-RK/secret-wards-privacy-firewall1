"""Multi-encoding detection and safe decoding for hospital data exports."""
from __future__ import annotations


def decode_bytes(raw: bytes) -> str | None:
    """Decode raw bytes using encoding detection with priority for healthcare exports:

    1. UTF-8 with BOM (e.g. Sanjeevani CSVs)
    2. UTF-16 LE/BE (e.g. Jeevan Jyoti TSVs)
    3. UTF-8 strict
    4. cp1252 (e.g. Arogya legacy CSVs)
    5. iso-8859-1 fallback if decodable

    Returns None if the content cannot be decoded or is corrupted binary.
    """
    if not raw:
        return ""

    # UTF-8 BOM
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw[3:].decode("utf-8")
        except UnicodeDecodeError:
            pass

    # UTF-16 BOM
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass

    # Try UTF-8 strict first
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass

    # Try cp1252 (common in legacy Indian hospital MIS / Windows exports)
    try:
        return raw.decode("cp1252")
    except UnicodeDecodeError:
        pass

    # Fallback attempt
    try:
        return raw.decode("latin-1")
    except Exception:
        return None
