"""Find which medical preserve items were lost in my_output/sanitized."""
import json
import unicodedata
from collections import Counter
from pathlib import Path

TRUTH = Path(r"C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit\dev\truth\truth.json")
SAN_DIR = Path(r"C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards\my_output\sanitized")
REPORT = Path(r"C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards\my_output\report.json")

def norm(s):
    return " ".join(unicodedata.normalize("NFKC", s).casefold().split())

truth = json.loads(TRUTH.read_text(encoding="utf-8"))
report = json.loads(REPORT.read_text(encoding="utf-8"))
renamed = {e.get("input_sha256"): e.get("output") for e in report.get("files", [])}

lost = []
for rel, f in truth["files"].items():
    out_rel = renamed.get(f["sha256"]) or rel
    out_rel = str(out_rel).replace("sanitized/", "", 1)
    p = SAN_DIR / out_rel
    if not p.is_file():
        continue
    text = norm(p.read_text(encoding="utf-8", errors="replace"))
    for loc, u in f["units"].items():
        for pv in u.get("preserve") or []:
            if norm(pv["text"]) not in text:
                lost.append((pv.get("type", "?"), pv["text"], rel))

print(f"Total lost medical values: {len(lost)}")
print("By type:", Counter(x[0] for x in lost).most_common())
for t, txt, rel in lost[:30]:
    print(f"  [{t}] '{txt}' in {rel}")
