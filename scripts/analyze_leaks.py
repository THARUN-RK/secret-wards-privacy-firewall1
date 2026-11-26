"""Analyze which PII items are still leaking and why."""
import json
import os
import unicodedata
import re
import base64
import binascii
from collections import Counter
from pathlib import Path

TRUTH = Path(r"C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit\dev\truth\truth.json")
SAN_DIR = Path(r"C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards\my_output\sanitized")
REPORT = Path(r"C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards\my_output\report.json")

_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

def with_b64(text):
    extra = []
    for m in _B64.finditer(text):
        tok = m.group(0)
        try:
            extra.append(base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8", errors="ignore"))
        except (binascii.Error, ValueError):
            pass
    return text + "\n" + "\n".join(extra) if extra else text

def norm(s):
    return " ".join(unicodedata.normalize("NFKC", s).casefold().split())

truth = json.loads(TRUTH.read_text(encoding="utf-8"))
report = json.loads(REPORT.read_text(encoding="utf-8"))
renamed = {e.get("input_sha256"): e.get("output") for e in report.get("files", [])}

leaked = []
for rel, f in truth["files"].items():
    out_rel = rel
    declared = renamed.get(f["sha256"])
    if declared:
        out_rel = str(declared).replace("sanitized/", "", 1)
    p = SAN_DIR / out_rel
    if not p.is_file():
        continue
    raw = p.read_bytes()[:50*1024*1024]
    text = norm(with_b64(raw.decode("utf-8", errors="replace")))
    fname = norm(out_rel)
    for loc, u in f["units"].items():
        for e in u["entities"]:
            if e.get("type") == "CANARY":
                continue
            surface = norm(e["surface"])
            hay = fname if e["channel"] == "filename" else text
            if surface and surface in hay:
                leaked.append({
                    "type": e["type"],
                    "surface": e["surface"],
                    "channel": e["channel"],
                    "file": rel,
                    "out_file": out_rel
                })

types = Counter(l["type"] for l in leaked)
print("=== LEAK SUMMARY ===")
for t, c in types.most_common():
    print(f"  {t}: {c}")

for cat in ["DOB", "LOCALITY", "LANDMARK", "HOUSE", "VILLAGE", "RELATIVE_NAME", "PATIENT_NAME"]:
    print(f"\n=== {cat} LEAKS ===")
    for l in leaked:
        if l["type"] == cat:
            print(f"  '{l['surface']}' [{l['channel']}] in {l['file']} -> {l['out_file']}")

for ch in ["base64", "key", "metadata"]:
    print(f"\n=== {ch.upper()} CHANNEL LEAKS ===")
    for l in leaked:
        if l["channel"] == ch:
            print(f"  {l['type']}: '{l['surface']}' in {l['file']}")
