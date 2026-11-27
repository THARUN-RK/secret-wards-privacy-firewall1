"""FastAPI backend for RAKSHA — Multilingual Healthcare Privacy Firewall.

Provides isolated per-session dataset upload, real pipeline execution,
processing status, sanitization & quarantine reports, ZIP/file downloads,
and live PII scanning with zero external LLM calls.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import asynccontextmanager
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import threading
import time
from typing import Any
import uuid
import zipfile

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse

HERE = Path(__file__).resolve().parent.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from backend.core.pipeline import RakshaPipeline
from backend.detection.multilingual import DetectionEngine
from backend.privacy.attacks import run_attack_simulation

ACTIVE_POLICY_PATH = HERE / "config" / "policy.yaml"
SESSION_ROOT = Path(tempfile.gettempdir()) / "raksha_sessions"
SESSION_ID_RE = re.compile(r"^[a-f0-9]{32}$")
ALLOWED_UPLOAD_EXTENSIONS = {".csv", ".tsv", ".json", ".jsonl", ".txt"}

MAX_UPLOAD_FILES = int(os.environ.get("RAKSHA_MAX_UPLOAD_FILES", "100"))
MAX_FILE_BYTES = int(os.environ.get("RAKSHA_MAX_FILE_MB", "10")) * 1024 * 1024
MAX_TOTAL_BYTES = int(os.environ.get("RAKSHA_MAX_TOTAL_MB", "25")) * 1024 * 1024
SESSION_TTL_SECONDS = int(os.environ.get("RAKSHA_SESSION_TTL_SECONDS", "1800"))

_STATE_LOCK = threading.Lock()
JOBS: dict[str, dict[str, Any]] = {}
SESSION_META: dict[str, dict[str, Any]] = {}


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
                continue
            if v.isdigit():
                res[k] = int(v)
            elif v.lower() == "true":
                res[k] = True
            elif v.lower() == "false":
                res[k] = False
            else:
                res[k] = v.strip('"').strip("'")
    return res


def _validate_session_id(session_id: str | None) -> str:
    if not session_id or not SESSION_ID_RE.fullmatch(session_id):
        raise HTTPException(status_code=400, detail="Valid 32-char hex session_id required")
    return session_id


def _session_dir(session_id: str) -> Path:
    _validate_session_id(session_id)
    target = (SESSION_ROOT / session_id).resolve()
    if not target.is_relative_to(SESSION_ROOT.resolve()):
        raise HTTPException(status_code=400, detail="Invalid session path")
    return target


def _cleanup_expired_sessions() -> None:
    """Remove expired isolated session workspaces from temporary storage."""
    if not SESSION_ROOT.exists():
        return
    now = time.time()
    with _STATE_LOCK:
        expired = [
            sid for sid, meta in SESSION_META.items()
            if now - float(meta.get("updated_at", now)) > SESSION_TTL_SECONDS
        ]
        for sid in expired:
            SESSION_META.pop(sid, None)
            sdir = SESSION_ROOT / sid
            shutil.rmtree(sdir, ignore_errors=True)
        # Also sweep orphaned disk directories past TTL
        for child in SESSION_ROOT.iterdir():
            if child.is_dir() and child.name not in SESSION_META:
                try:
                    if now - child.stat().st_mtime > SESSION_TTL_SECONDS:
                        shutil.rmtree(child, ignore_errors=True)
                except OSError:
                    pass


def _touch_session(session_id: str) -> Path:
    sdir = _session_dir(session_id)
    (sdir / "output").mkdir(parents=True, exist_ok=True)
    with _STATE_LOCK:
        meta = SESSION_META.setdefault(session_id, {"created_at": time.time()})
        meta["updated_at"] = time.time()
    return sdir


def _read_session_report(session_id: str | None) -> dict[str, Any] | None:
    if not session_id or not SESSION_ID_RE.fullmatch(session_id):
        return None
    rep_path = _session_dir(session_id) / "output" / "report.json"
    if not rep_path.is_file():
        return None
    try:
        return json.loads(rep_path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _read_session_records(session_id: str | None) -> list[dict[str, Any]]:
    if not session_id or not SESSION_ID_RE.fullmatch(session_id):
        return []
    rec_path = _session_dir(session_id) / "output" / "records.jsonl"
    if not rec_path.is_file():
        return []
    records: list[dict[str, Any]] = []
    try:
        for line in rec_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    except Exception:
        return []
    return records


def _safe_upload_filename(raw_name: str, idx: int) -> str:
    base = Path(str(raw_name or f"file_{idx}.txt")).name
    base = base.replace("\x00", "").strip()
    # Replace path/control chars while preserving valid Unicode script filenames
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base)
    if not cleaned or cleaned in (".", ".."):
        cleaned = f"upload_{idx}.txt"
    return cleaned


def _execute_session_pipeline(session_id: str, input_dir: Path, job_id: str) -> dict[str, Any]:
    """Run RakshaPipeline in isolated session workspace and purge raw input immediately."""
    sdir = _touch_session(session_id)
    out_dir = sdir / "output"
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    with _STATE_LOCK:
        JOBS[job_id] = {
            "job_id": job_id,
            "session_id": session_id,
            "status": "running",
            "started_at": time.time(),
            "finished_at": None,
            "error": None,
        }

    try:
        pipeline = RakshaPipeline(policy=load_policy_dict())
        rep = pipeline.run(input_dir, out_dir)
        with _STATE_LOCK:
            JOBS[job_id].update({
                "status": "completed",
                "finished_at": time.time(),
                "counts": rep.get("counts", {}),
                "timing": rep.get("timing", {}),
            })
        return rep
    except Exception as exc:
        with _STATE_LOCK:
            JOBS[job_id].update({
                "status": "failed",
                "finished_at": time.time(),
                "error": type(exc).__name__,
            })
        raise
    finally:
        shutil.rmtree(input_dir, ignore_errors=True)
        _touch_session(session_id)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    SESSION_ROOT.mkdir(parents=True, exist_ok=True)
    _cleanup_expired_sessions()
    yield


app = FastAPI(
    title="RAKSHA Privacy Firewall API",
    version="1.2.0",
    description="Deterministic, offline, CPU-only multilingual healthcare privacy firewall.",
    lifespan=lifespan,
)

_cors_raw = os.environ.get("RAKSHA_CORS_ORIGINS", "*").strip()
_cors_origins = ["*"] if _cors_raw == "*" else [o.strip() for o in _cors_raw.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    """Serve the Command Centre UI for direct Render/local access."""
    dist_index = HERE / "frontend" / "dist" / "index.html"
    src_index = HERE / "frontend" / "index.html"
    target = dist_index if dist_index.is_file() else src_index
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Frontend entrypoint not found")
    return HTMLResponse(content=target.read_text(encoding="utf-8"))


@app.get("/health")
@app.get("/api/health")
def health_check():
    """Health check endpoint for Render/load balancers."""
    return {
        "status": "ok",
        "service": "raksha-privacy-firewall",
        "version": "1.2.0",
        "mode": "offline-cpu",
        "llm_dependencies": False,
        "has_secret": bool(os.environ.get("RAKSHA_SECRET")),
        "timestamp": time.time(),
    }


@app.get("/api/status")
def api_status(session_id: str | None = Query(default=None)):
    _cleanup_expired_sessions()
    current_job = None
    if session_id and SESSION_ID_RE.fullmatch(session_id):
        with _STATE_LOCK:
            sess_jobs = [j for j in JOBS.values() if j.get("session_id") == session_id]
            if sess_jobs:
                current_job = dict(sess_jobs[-1])
    return {
        "status": "online",
        "system": "RAKSHA Secret Wards",
        "version": "1.2.0",
        "mode": "offline-cpu",
        "has_secret": bool(os.environ.get("RAKSHA_SECRET")),
        "current_job": current_job,
        "timestamp": time.time(),
    }


@app.get("/api/jobs/{job_id}")
def get_job_status(job_id: str, session_id: str = Query(...)):
    _validate_session_id(session_id)
    with _STATE_LOCK:
        job = JOBS.get(job_id)
        if not job or job.get("session_id") != session_id:
            raise HTTPException(status_code=404, detail="Job not found for session")
        return dict(job)


@app.post("/api/upload")
async def upload_and_process(
    request: Request,
    files: list[UploadFile] | None = File(default=None),
    session_id: str | None = Query(default=None),
):
    """Upload CSV, TSV, JSON, FHIR R4 JSON, or TXT files into an isolated session and run the pipeline."""
    _cleanup_expired_sessions()
    if not os.environ.get("RAKSHA_SECRET"):
        raise HTTPException(status_code=500, detail="RAKSHA_SECRET environment variable is not configured")

    sid = session_id if (session_id and SESSION_ID_RE.fullmatch(session_id)) else uuid.uuid4().hex
    sdir = _touch_session(sid)
    raw_input_dir = sdir / f"input_{uuid.uuid4().hex[:8]}"
    raw_input_dir.mkdir(parents=True, exist_ok=True)

    total_bytes = 0
    saved = 0

    try:
        if files:
            if len(files) > MAX_UPLOAD_FILES:
                raise HTTPException(status_code=400, detail=f"Too many files (max {MAX_UPLOAD_FILES})")
            for idx, uf in enumerate(files):
                fname = _safe_upload_filename(uf.filename or f"file_{idx}.txt", idx)
                ext = Path(fname).suffix.lower()
                if ext not in ALLOWED_UPLOAD_EXTENSIONS:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unsupported file extension '{ext}'. Allowed: CSV, TSV, JSON, TXT.",
                    )
                content = await uf.read()
                if len(content) > MAX_FILE_BYTES:
                    raise HTTPException(status_code=413, detail=f"File '{fname}' exceeds {MAX_FILE_BYTES // (1024*1024)} MB limit")
                total_bytes += len(content)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise HTTPException(status_code=413, detail=f"Total upload exceeds {MAX_TOTAL_BYTES // (1024*1024)} MB limit")
                dest = (raw_input_dir / fname).resolve()
                if not dest.is_relative_to(raw_input_dir.resolve()):
                    raise HTTPException(status_code=400, detail="Invalid filename path")
                dest.write_bytes(content)
                saved += 1
        else:
            # Backward-compatible JSON payload: {"files": [{"name": ..., "content": ...}]}
            try:
                body = await request.json()
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Expected multipart files or valid JSON body") from exc
            json_files = body.get("files") if isinstance(body, dict) else None
            if not isinstance(json_files, list) or not json_files:
                raise HTTPException(status_code=400, detail="Expected non-empty files list")
            if len(json_files) > MAX_UPLOAD_FILES:
                raise HTTPException(status_code=400, detail=f"Too many files (max {MAX_UPLOAD_FILES})")
            for idx, item in enumerate(json_files):
                fname = _safe_upload_filename(str(item.get("name", f"file_{idx}.txt")), idx)
                ext = Path(fname).suffix.lower()
                if ext not in ALLOWED_UPLOAD_EXTENSIONS:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unsupported file extension '{ext}'. Allowed: CSV, TSV, JSON, TXT.",
                    )
                content = str(item.get("content", "")).encode("utf-8")
                if len(content) > MAX_FILE_BYTES:
                    raise HTTPException(status_code=413, detail=f"File '{fname}' exceeds per-file size limit")
                total_bytes += len(content)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise HTTPException(status_code=413, detail="Total upload exceeds size limit")
                (raw_input_dir / fname).write_bytes(content)
                saved += 1

        if saved == 0:
            raise HTTPException(status_code=400, detail="No files uploaded")

        job_id = f"job_{uuid.uuid4().hex[:12]}"
        report = _execute_session_pipeline(sid, raw_input_dir, job_id)
        return {
            "session_id": sid,
            "job_id": job_id,
            "status": "completed",
            "files_uploaded": saved,
            "report": report,
        }
    except HTTPException:
        shutil.rmtree(raw_input_dir, ignore_errors=True)
        raise
    except RuntimeError as exc:
        shutil.rmtree(raw_input_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/process")
async def trigger_pipeline(request: Request):
    """Run the pipeline on local practice dataset (when available) into a session."""
    _cleanup_expired_sessions()
    if not os.environ.get("RAKSHA_SECRET"):
        raise HTTPException(status_code=500, detail="RAKSHA_SECRET environment variable is not configured")

    try:
        req_data = await request.json()
    except Exception:
        req_data = {}

    demo_dir = HERE.parent / "Secret-Wards-ToolKit" / "dev" / "input"
    if not demo_dir.is_dir():
        raise HTTPException(
            status_code=400,
            detail="No bundled demo dataset on server. Please upload CSV, TSV, JSON, FHIR R4, or TXT files via /api/upload.",
        )

    sid = req_data.get("session_id")
    if not (sid and SESSION_ID_RE.fullmatch(str(sid))):
        sid = uuid.uuid4().hex
    sdir = _touch_session(sid)
    out_dir = sdir / "output"
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    job_id = f"job_{uuid.uuid4().hex[:12]}"
    with _STATE_LOCK:
        JOBS[job_id] = {
            "job_id": job_id,
            "session_id": sid,
            "status": "running",
            "started_at": time.time(),
            "finished_at": None,
            "error": None,
        }

    def _run_bg():
        try:
            rep = RakshaPipeline(policy=load_policy_dict()).run(demo_dir, out_dir)
            with _STATE_LOCK:
                JOBS[job_id].update({
                    "status": "completed",
                    "finished_at": time.time(),
                    "counts": rep.get("counts", {}),
                    "timing": rep.get("timing", {}),
                })
        except Exception as exc:
            with _STATE_LOCK:
                JOBS[job_id].update({
                    "status": "failed",
                    "finished_at": time.time(),
                    "error": type(exc).__name__,
                })

    threading.Thread(target=_run_bg, daemon=True).start()
    return JSONResponse(
        status_code=202,
        content={"message": "Pipeline processing started", "session_id": sid, "job_id": job_id, "status": "running"},
    )


@app.get("/api/metrics")
def get_metrics(session_id: str | None = Query(default=None)):
    rep = _read_session_report(session_id)
    records = _read_session_records(session_id)
    if not rep:
        return {
            "has_results": False,
            "session_id": session_id,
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
            "quarantine_reasons": {},
            "timing": {"seconds": 0.0},
            "resources": {"peak_rss_mb": 0.0},
        }

    counts = rep.get("counts", {})
    unique_patients = len({r["patient"] for r in records if r.get("patient")})
    records_unlinked = sum(1 for r in records if r.get("patient") is None)
    q_reasons = Counter(
        f.get("reason", "unknown")
        for f in rep.get("files", [])
        if f.get("status") == "quarantined"
    )
    return {
        "has_results": True,
        "session_id": session_id,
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
        "quarantine_reasons": dict(q_reasons),
        "timing": rep.get("timing", {}),
        "resources": rep.get("resources", {}),
    }


@app.get("/api/files")
def get_files(session_id: str | None = Query(default=None)):
    rep = _read_session_report(session_id)
    if not rep:
        return {"files": [], "counts": {}}
    return {"files": rep.get("files", []), "counts": rep.get("counts", {})}


@app.get("/api/quarantine")
def get_quarantine_report(session_id: str = Query(...)):
    _validate_session_id(session_id)
    rep = _read_session_report(session_id)
    if not rep:
        raise HTTPException(status_code=404, detail="No report found for session")
    quarantined = [f for f in rep.get("files", []) if f.get("status") == "quarantined"]
    reasons = Counter(f.get("reason", "unknown") for f in quarantined)
    return {
        "session_id": session_id,
        "files_quarantined": len(quarantined),
        "reasons": dict(reasons),
        "items": quarantined,
    }


@app.get("/api/file-preview")
def preview_sanitized_file(file: str = Query(...), session_id: str = Query(...)):
    sdir = _session_dir(session_id)
    san_root = (sdir / "output" / "sanitized").resolve()
    clean_rel = file.replace("sanitized/", "", 1).lstrip("/\\")
    target = (san_root / clean_rel).resolve()
    if not target.is_relative_to(san_root) or not target.is_file():
        raise HTTPException(status_code=404, detail="Sanitized file not found")
    return {
        "file": f"sanitized/{clean_rel}",
        "sanitized_preview": target.read_text(encoding="utf-8", errors="replace")[:8000],
    }


@app.get("/api/download/file")
def download_sanitized_file(file: str = Query(...), session_id: str = Query(...)):
    sdir = _session_dir(session_id)
    san_root = (sdir / "output" / "sanitized").resolve()
    clean_rel = file.replace("sanitized/", "", 1).lstrip("/\\")
    target = (san_root / clean_rel).resolve()
    if not target.is_relative_to(san_root) or not target.is_file():
        raise HTTPException(status_code=404, detail="Sanitized file not found")
    return FileResponse(
        path=target,
        filename=target.name,
        media_type="application/octet-stream",
    )


@app.get("/api/download/bundle")
def download_sanitized_bundle(session_id: str = Query(...)):
    sdir = _session_dir(session_id)
    out_root = (sdir / "output").resolve()
    if not (out_root / "report.json").is_file():
        raise HTTPException(status_code=404, detail="No sanitized output bundle available for session")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(out_root.rglob("*")):
            if p.is_file():
                zf.write(p, arcname=p.relative_to(out_root).as_posix())
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="raksha_sanitized_{session_id[:8]}.zip"'},
    )


@app.get("/api/export/report.json")
def export_report(session_id: str = Query(...)):
    sdir = _session_dir(session_id)
    target = (sdir / "output" / "report.json").resolve()
    if not target.is_file():
        raise HTTPException(status_code=404, detail="No report.json available for session")
    return Response(
        content=target.read_bytes(),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="report.json"'},
    )


@app.get("/api/export/records.jsonl")
def export_records(session_id: str = Query(...)):
    sdir = _session_dir(session_id)
    target = (sdir / "output" / "records.jsonl").resolve()
    if not target.is_file():
        raise HTTPException(status_code=404, detail="No records.jsonl available for session")
    return Response(
        content=target.read_bytes(),
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="records.jsonl"'},
    )


@app.get("/api/linkage-graph")
def get_linkage_graph(session_id: str | None = Query(default=None)):
    records = _read_session_records(session_id)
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
            str(it.get("file", "")).split("/")[1] if "/" in str(it.get("file", "")) else "upload"
            for it in items
        })
        nodes.append({"id": pid, "records": len(items), "sources": sources})
    return {"total_clusters": len(clusters), "unlinked_records": unlinked, "nodes": nodes}


@app.get("/api/audit")
def get_audit(session_id: str | None = Query(default=None)):
    rep = _read_session_report(session_id)
    secret_val = os.environ.get("RAKSHA_SECRET", "")
    secret_leaked = bool(secret_val and rep and secret_val in json.dumps(rep))
    counts = (rep or {}).get("counts", {})
    total = counts.get("files_total", 0)
    consistent = bool(rep) and (total == counts.get("files_sanitized", 0) + counts.get("files_quarantined", 0))
    q_reasons = Counter(
        f.get("reason", "unknown")
        for f in (rep or {}).get("files", [])
        if f.get("status") == "quarantined"
    )
    return {
        "audit_timestamp": time.time(),
        "has_output": bool(rep),
        "secret_protection": {
            "env_secret_configured": bool(secret_val),
            "secret_leaked_in_report": secret_leaked,
            "status": "SECURE" if not secret_leaked else "LEAK_DETECTED",
        },
        "contract_compliance": {
            "sanitized_folder": bool(rep),
            "report_json": rep is not None,
            "records_jsonl": bool(session_id and (_session_dir(session_id) / "output" / "records.jsonl").is_file()) if rep else False,
            "counts_consistent": consistent,
            "status": "CONTRACT OK" if consistent else "PENDING",
        },
        "quarantine_reasons": dict(q_reasons),
    }


@app.post("/api/detect")
async def live_detect(request: Request):
    try:
        req_data = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
    text = str(req_data.get("text", ""))
    eng = DetectionEngine(policy=load_policy_dict())
    sanitized = eng.clean_text_content(text)
    return {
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
    }


@app.get("/api/attacks")
@app.post("/api/attacks/run")
def api_run_attacks(session_id: str | None = Query(default=None)):
    """Execute offline synthetic re-identification attack simulations and return measured metrics."""
    out_dir: Path | None = None
    if session_id and SESSION_ID_RE.fullmatch(session_id):
        cand = _session_dir(session_id) / "output"
        if cand.is_dir():
            out_dir = cand
    return run_attack_simulation(output_dir=out_dir, policy=load_policy_dict())


@app.get("/api/policy")
def get_policy():
    return load_policy_dict()


@app.post("/api/policy")
async def update_policy(request: Request):
    try:
        req_data = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
    if not isinstance(req_data, dict):
        raise HTTPException(status_code=400, detail="Invalid policy format")

    current = load_policy_dict()
    if "age_band_years" in req_data:
        try:
            val = int(req_data["age_band_years"])
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="age_band_years must be an integer") from exc
        if not 1 <= val <= 20:
            raise HTTPException(status_code=400, detail="age_band_years must be 1..20")
        current["age_band_years"] = val
    if "date_shift_max_days" in req_data:
        try:
            val = int(req_data["date_shift_max_days"])
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="date_shift_max_days must be an integer") from exc
        if not 1 <= val <= 3650:
            raise HTTPException(status_code=400, detail="date_shift_max_days must be 1..3650")
        current["date_shift_max_days"] = val

    lines = ["# RAKSHA Privacy & Security Policy Configuration\n"]
    for k, v in current.items():
        lines.append(f"{k}: {v}\n")
    ACTIVE_POLICY_PATH.write_text("".join(lines), encoding="utf-8")
    return {"message": "Policy updated successfully", "policy": load_policy_dict()}
