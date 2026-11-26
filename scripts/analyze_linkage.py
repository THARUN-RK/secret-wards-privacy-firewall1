"""Analyze unlinked records that missed patient linkage."""
import json
from collections import defaultdict
from pathlib import Path

truth = json.loads(Path(r"C:\Users\tharu\.gemini\antigravity\scratch\Secret-Wards-ToolKit\dev\truth\truth.json").read_text(encoding="utf-8"))
report = json.loads(Path(r"C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards\my_output\report.json").read_text(encoding="utf-8"))
renamed = {e.get("input_sha256"): e.get("output") for e in report.get("files", [])}

recs = defaultdict(dict)
for line in open(r"C:\Users\tharu\.gemini\antigravity\scratch\raksha-secret-wards\my_output\records.jsonl", encoding="utf-8"):
    if line.strip():
        r = json.loads(line)
        recs[r["file"].replace("sanitized/", "", 1)][r["loc"]] = r.get("patient")

def record_for(loc, f_recs):
    if loc in f_recs:
        return f_recs[loc]
    if loc.startswith("/"):
        parts = loc.split("/")
        for i in range(len(parts) - 1, 1, -1):
            anc = "/".join(parts[:i])
            if anc in f_recs:
                return f_recs[anc]
    return f_recs.get("doc")

unlinked = []
linked_clusters = defaultdict(list)
for rel, f in truth["files"].items():
    out_rel = rel
    declared = renamed.get(f["sha256"])
    if declared:
        out_rel = str(declared).replace("sanitized/", "", 1)
    for loc, u in f["units"].items():
        if u.get("link") == "required" and u.get("patient"):
            tp = u["patient"]
            yp = record_for(loc, recs.get(out_rel, {}))
            if not yp:
                unlinked.append((tp, rel, loc))
            else:
                linked_clusters[tp].append((yp, rel, loc))

print(f"Total unlinked required units: {len(unlinked)}")
for tp, rel, loc in unlinked[:20]:
    print(f"  True {tp}: {rel} # {loc}")
