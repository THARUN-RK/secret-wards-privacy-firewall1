"""Local API Server and Command Centre Service for RAKSHA.

Provides REST endpoints and static UI delivery with zero external dependencies.
Reads truthful results from completed pipeline outputs and enforces strict path confinement.
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import sys
import threading
import time
from collections import Counter, defaultdict
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

# Ensure project root in sys.path
HERE = Path(__file__).resolve().parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from backend.core.pipeline import RakshaPipeline
from backend.detection.multilingual import DetectionEngine

# In-memory job history and active state
JOB_HISTORY: list[dict[str, Any]] = []
CURRENT_JOB: dict[str, Any] | None = None
ACTIVE_POLICY_PATH = HERE / "config" / "policy.yaml"
DEFAULT_OUTPUT_DIR = HERE / "my_output"


def load_policy_dict() -> dict[str, Any]:
    """Load flat key-value settings from policy.yaml without external YAML libs."""
    if not ACTIVE_POLICY_PATH.exists():
        return {}
    res: dict[str, Any] = {}
    for line in ACTIVE_POLICY_PATH.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" in line:
            k, v = (x.strip() for x in line.split(":", 1))
            if not v:
                continue  # Skip YAML section headers like "privacy:"
            if v.isdigit():
                res[k] = int(v)
            elif v.lower() == "true":
                res[k] = True
            elif v.lower() == "false":
                res[k] = False
            else:
                res[k] = v.strip('"').strip("'")
    return res


def _read_latest_report() -> dict[str, Any] | None:
    """Return latest completed job report or read from DEFAULT_OUTPUT_DIR/report.json."""
    if JOB_HISTORY:
        latest = JOB_HISTORY[-1]
        if "report" in latest:
            return latest["report"]
    rep_path = DEFAULT_OUTPUT_DIR / "report.json"
    if rep_path.is_file():
        try:
            return json.loads(rep_path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def _read_latest_records() -> list[dict[str, Any]]:
    """Read records.jsonl from DEFAULT_OUTPUT_DIR if present."""
    rec_path = DEFAULT_OUTPUT_DIR / "records.jsonl"
    if not rec_path.is_file():
        return []
    records = []
    try:
        for line in rec_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    except Exception:
        pass
    return records


class RakshaApiHandler(SimpleHTTPRequestHandler):
    """Handler supporting CORS, REST API endpoints, and UI static assets."""

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default noisy/unsafe logging of query params
        pass

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path.startswith("/api/"):
            self._handle_api_get(path, qs)
        else:
            frontend_dir = HERE / "frontend"
            dist_dir = frontend_dir / "dist"
            doc_root = dist_dir if dist_dir.exists() else frontend_dir

            rel_path = path.lstrip("/")
            target = (doc_root / rel_path).resolve() if rel_path else (doc_root / "index.html").resolve()

            # Prevent directory traversal outside doc_root
            if not target.is_relative_to(doc_root.resolve()) or not target.exists() or target.is_dir():
                target = (doc_root / "index.html").resolve()

            if target.exists():
                ctype, _ = mimetypes.guess_type(str(target))
                if target.suffix == ".js":
                    ctype = "application/javascript"
                elif target.suffix == ".css":
                    ctype = "text/css"
                elif target.suffix == ".html":
                    ctype = "text/html; charset=utf-8"

                raw = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype or "application/octet-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self.send_response(404)
                self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/"):
            self._handle_api_post(path)
        else:
            self.send_response(404)
            self.end_headers()

    def _serve_export_file(self, filename: str, content_type: str):
        """Serve an allowlisted export artifact from DEFAULT_OUTPUT_DIR safely."""
        out_root = DEFAULT_OUTPUT_DIR.resolve()
        target = (out_root / filename).resolve()
        if not target.is_relative_to(out_root) or not target.is_file():
            self._send_json({"error": f"No {filename} generated yet"}, 404)
            return
        raw = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_json(self, data: Any, code: int = 200):
        body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_api_get(self, path: str, qs: dict[str, list[str]]):
        if path == "/api/status":
            has_secret = bool(os.environ.get("RAKSHA_SECRET"))
            self._send_json({
                "status": "online",
                "system": "RAKSHA Secret Wards",
                "version": "1.1.0",
                "mode": "offline-cpu",
                "has_secret": has_secret,
                "current_job": CURRENT_JOB,
                "jobs_count": len(JOB_HISTORY),
                "timestamp": time.time(),
            })

        elif path == "/api/jobs":
            self._send_json({"jobs": JOB_HISTORY, "current": CURRENT_JOB})

        elif path == "/api/metrics":
            rep = _read_latest_report()
            records = _read_latest_records()
            if rep:
                counts = rep.get("counts", {})
                unique_patients = len({r["patient"] for r in records if r.get("patient")})
                records_unlinked = sum(1 for r in records if r.get("patient") is None)
                self._send_json({
                    "has_results": True,
                    "files_total": counts.get("files_total", 0),
                    "files_sanitized": counts.get("files_sanitized", 0),
                    "files_quarantined": counts.get("files_quarantined", 0),
                    "records_processed": counts.get("records_processed", 0),
                    "records_linked": counts.get("records_linked", 0),
                    "records_unlinked": records_unlinked,
                    "unique_patients": unique_patients,
                    "identifiers_detected": counts.get("identifiers_detected", 0),
                    "records_generalized": counts.get("records_generalized", 0),
                    "records_suppressed": counts.get("records_suppressed", 0),
                    "entities": rep.get("entities", {}),
                    "timing": rep.get("timing", {}),
                    "resources": rep.get("resources", {}),
                })
            else:
                self._send_json({
                    "has_results": False,
                    "files_total": 0,
                    "files_sanitized": 0,
                    "files_quarantined": 0,
                    "records_processed": 0,
                    "records_linked": 0,
                    "records_unlinked": 0,
                    "unique_patients": 0,
                    "identifiers_detected": 0,
                    "records_generalized": 0,
                    "records_suppressed": 0,
                    "entities": {},
                    "timing": {"seconds": 0.0},
                    "resources": {"peak_rss_mb": 0.0},
                })

        elif path == "/api/files":
            rep = _read_latest_report()
            if rep:
                self._send_json({
                    "files": rep.get("files", []),
                    "counts": rep.get("counts", {}),
                })
            else:
                self._send_json({"files": [], "counts": {}})

        elif path == "/api/file-preview":
            rel_out = qs.get("file", [""])[0].strip()
            if not rel_out:
                self._send_json({"error": "Missing file parameter"}, 400)
                return

            san_root = (DEFAULT_OUTPUT_DIR / "sanitized").resolve()
            clean_rel = rel_out.replace("sanitized/", "", 1).lstrip("/\\")
            target = (san_root / clean_rel).resolve()

            # Strict path confinement: only allow reading sanitized outputs
            if not target.is_relative_to(san_root) or not target.is_file():
                self._send_json({"error": "Sanitized file not found"}, 404)
                return

            san_text = target.read_text(encoding="utf-8", errors="replace")[:4000]
            self._send_json({
                "file": f"sanitized/{clean_rel}",
                "sanitized_preview": san_text,
            })

        elif path == "/api/linkage-graph":
            records = _read_latest_records()
            clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
            unlinked = 0
            for r in records:
                p = r.get("patient")
                if p:
                    clusters[p].append(r)
                else:
                    unlinked += 1

            nodes = []
            for pid, items in sorted(clusters.items(), key=lambda x: -len(x[1]))[:25]:
                sources = sorted({
                    str(it.get("file", "")).split("/")[1] if "/" in str(it.get("file", "")) else "export"
                    for it in items
                })
                nodes.append({
                    "id": pid,
                    "records": len(items),
                    "sources": sources,
                })
            self._send_json({
                "total_clusters": len(clusters),
                "unlinked_records": unlinked,
                "nodes": nodes,
            })

        elif path == "/api/audit":
            san_ok = (DEFAULT_OUTPUT_DIR / "sanitized").is_dir()
            rep = _read_latest_report()
            rec_ok = (DEFAULT_OUTPUT_DIR / "records.jsonl").is_file()
            secret_val = os.environ.get("RAKSHA_SECRET", "")
            secret_leaked = False
            if secret_val and rep:
                rep_str = json.dumps(rep)
                if secret_val in rep_str:
                    secret_leaked = True
            counts = (rep or {}).get("counts", {})
            total = counts.get("files_total", 0)
            san_c = counts.get("files_sanitized", 0)
            q_c = counts.get("files_quarantined", 0)
            counts_consistent = bool(rep) and (total == san_c + q_c)
            quarantine_reasons = Counter(
                f.get("reason", "unknown")
                for f in (rep or {}).get("files", [])
                if f.get("status") == "quarantined"
            )
            self._send_json({
                "audit_timestamp": time.time(),
                "has_output": bool(rep),
                "secret_protection": {
                    "env_secret_configured": bool(secret_val),
                    "secret_leaked_in_report": secret_leaked,
                    "status": "SECURE" if not secret_leaked else "LEAK_DETECTED",
                },
                "contract_compliance": {
                    "sanitized_folder": san_ok,
                    "report_json": rep is not None,
                    "records_jsonl": rec_ok,
                    "counts_consistent": counts_consistent,
                    "status": "CONTRACT OK" if (san_ok and rep is not None and rec_ok and counts_consistent) else "PENDING",
                },
                "quarantine_reasons": dict(quarantine_reasons),
            })

        elif path == "/api/export/report.json":
            self._serve_export_file("report.json", "application/json; charset=utf-8")

        elif path == "/api/export/records.jsonl":
            self._serve_export_file("records.jsonl", "application/x-ndjson; charset=utf-8")

        elif path == "/api/policy":
            self._send_json(load_policy_dict())

        else:
            self._send_json({"error": "Endpoint not found"}, 404)

    def _handle_api_post(self, path: str):
        global CURRENT_JOB, JOB_HISTORY
        length = int(self.headers.get("Content-Length", 0))
        if length > 20 * 1024 * 1024:
            self._send_json({"error": "Payload too large"}, 413)
            return
        body = self.rfile.read(length) if length > 0 else b"{}"

        try:
            req_data = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            self._send_json({"error": "Invalid JSON body"}, 400)
            return

        if path == "/api/detect":
            text = str(req_data.get("text", ""))
            policy = load_policy_dict()
            eng = DetectionEngine(policy=policy)
            sanitized = eng.clean_text_content(text)
            self._send_json({
                "sanitized": sanitized,
                "detections": eng.entity_counts,
                "total_detections": sum(eng.entity_counts.values()),
                "entities": [
                    {
                        "role": d.get("role"),
                        "entity_type": d.get("entity_type"),
                        "action": d.get("action"),
                        "confidence": d.get("confidence"),
                        "needs_review": d.get("needs_review"),
                        "start": d.get("start"),
                        "end": d.get("end"),
                    }
                    for d in eng.last_detections
                ],
            })

        elif path == "/api/process":
            if CURRENT_JOB and CURRENT_JOB.get("status") == "running":
                self._send_json({"error": "Job already running"}, 409)
                return

            default_inp = HERE.parent / "Secret-Wards-ToolKit" / "dev" / "input"
            inp_str = str(req_data.get("input") or default_inp)
            inp_path = Path(inp_str).resolve()
            if not inp_path.is_dir():
                self._send_json({"error": "Input directory does not exist"}, 400)
                return

            out_dir = str(DEFAULT_OUTPUT_DIR)
            job_id = f"job_{int(time.time())}"
            CURRENT_JOB = {
                "id": job_id,
                "status": "running",
                "start_time": time.time(),
            }

            def run_job():
                global CURRENT_JOB, JOB_HISTORY
                try:
                    pipeline = RakshaPipeline(policy=load_policy_dict())
                    rep = pipeline.run(inp_path, out_dir)
                    CURRENT_JOB["status"] = "completed"
                    CURRENT_JOB["end_time"] = time.time()
                    CURRENT_JOB["report"] = rep
                    JOB_HISTORY.append(dict(CURRENT_JOB))
                except Exception as exc:
                    CURRENT_JOB["status"] = "failed"
                    CURRENT_JOB["error"] = type(exc).__name__
                    CURRENT_JOB["end_time"] = time.time()
                    JOB_HISTORY.append(dict(CURRENT_JOB))

            threading.Thread(target=run_job, daemon=True).start()
            self._send_json({"message": "Pipeline processing started", "job": CURRENT_JOB}, 202)

        elif path == "/api/upload":
            import tempfile
            files = req_data.get("files")
            if not isinstance(files, list) or not files:
                self._send_json({"error": "Expected non-empty files array"}, 400)
                return

            try:
                with tempfile.TemporaryDirectory(prefix="raksha_upload_") as tmp_dir:
                    upload_dir = Path(tmp_dir)
                    saved = 0
                    for f in files[:200]:
                        fname = Path(str(f.get("name", "file.txt"))).name
                        fname = re.sub(r"[^A-Za-z0-9._\-]", "_", fname)
                        content = str(f.get("content", ""))
                        (upload_dir / fname).write_text(content, encoding="utf-8")
                        saved += 1

                    pipeline = RakshaPipeline(policy=load_policy_dict())
                    rep = pipeline.run(upload_dir, DEFAULT_OUTPUT_DIR)
            except RuntimeError as exc:
                self._send_json({"error": str(exc)}, 500)
                return

            JOB_HISTORY.append({
                "id": f"upload_{int(time.time())}",
                "status": "completed",
                "files_uploaded": saved,
                "report": rep,
            })
            self._send_json({"message": f"Processed {saved} uploaded files", "report": rep})

        elif path == "/api/policy":
            if not isinstance(req_data, dict):
                self._send_json({"error": "Invalid policy format"}, 400)
                return
            current = load_policy_dict()
            if "age_band_years" in req_data:
                val = int(req_data["age_band_years"])
                if not 1 <= val <= 20:
                    self._send_json({"error": "age_band_years must be 1..20"}, 400)
                    return
                current["age_band_years"] = val
            if "date_shift_max_days" in req_data:
                val = int(req_data["date_shift_max_days"])
                if not 1 <= val <= 3650:
                    self._send_json({"error": "date_shift_max_days must be 1..3650"}, 400)
                    return
                current["date_shift_max_days"] = val

            lines = ["# RAKSHA Privacy & Security Policy Configuration\n"]
            for k, v in current.items():
                lines.append(f"{k}: {v}\n")
            ACTIVE_POLICY_PATH.write_text("".join(lines), encoding="utf-8")
            self._send_json({"message": "Policy updated successfully", "policy": load_policy_dict()})

        else:
            self._send_json({"error": "Endpoint not found"}, 404)


class RakshaHTTPServer(HTTPServer):
    """Prevent silent port shadowing on Windows when another process holds the port."""
    allow_reuse_address = False


def run_server(port: int = 8080):
    server = RakshaHTTPServer(("127.0.0.1", port), RakshaApiHandler)
    print(f"RAKSHA Command Centre running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down RAKSHA server.")
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RAKSHA Command Centre API Server")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on")
    args = parser.parse_args()
    run_server(port=args.port)
