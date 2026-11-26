"""Stage 2 tests: Security (zero PII/secret in stdout/stderr/logs/temp, quarantine safety)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from backend.core.pipeline import RakshaPipeline


def test_no_pii_or_secret_in_stdout_stderr_and_quarantine(tmp_path: Path, capsys):
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    (inp / "patient_note.txt").write_text(
        "Patient: Fatima Bano\nMRN: SNJ-26-064508\nMob: +91 99887 12345\nDiagnosis: Dengue fever\n",
        encoding="utf-8",
    )
    # Unsafe / unsupported files that must NEVER be copied to sanitized/
    (inp / "scan.pdf").write_bytes(b"%PDF-1.4 Fatima Bano SNJ-26-064508")
    (inp / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0EXIF Fatima Bano")
    (inp / "broken.json").write_text('{"patient": "Fatima Bano"', encoding="utf-8")
    (inp / "empty.csv").write_bytes(b"")

    old_secret = os.environ.get("RAKSHA_SECRET")
    try:
        os.environ["RAKSHA_SECRET"] = "super-sensitive-release-key-999"
        report = RakshaPipeline().run(inp, out)
    finally:
        if old_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = old_secret

    captured = capsys.readouterr()
    combined_logs = captured.out + captured.err + (out / "report.json").read_text(encoding="utf-8")
    assert "Fatima Bano" not in combined_logs
    assert "99887 12345" not in combined_logs
    assert "SNJ-26-064508" not in combined_logs
    assert "super-sensitive-release-key-999" not in combined_logs

    # Quarantined unsafe files must not exist in sanitized/
    san_files = {p.name for p in (out / "sanitized").rglob("*") if p.is_file()}
    assert "scan.pdf" not in san_files
    assert "photo.jpg" not in san_files
    assert "broken.json" not in san_files
    assert "empty.csv" not in san_files
    assert report["counts"]["files_quarantined"] == 4
    assert report["counts"]["files_sanitized"] == 1


def test_secret_fallback_must_not_silently_use_hardcoded_key_when_unset(tmp_path: Path):
    """Security check: running without RAKSHA_SECRET must fail loudly (no hardcoded fallback)."""
    from backend.security.crypto import get_secret

    old = os.environ.pop("RAKSHA_SECRET", None)
    try:
        with pytest.raises(RuntimeError):
            get_secret()
        inp = tmp_path / "inp"
        out = tmp_path / "out"
        inp.mkdir()
        (inp / "note.txt").write_text("Patient: Test\n", encoding="utf-8")
        with pytest.raises(RuntimeError):
            RakshaPipeline().run(inp, out)
    finally:
        if old is not None:
            os.environ["RAKSHA_SECRET"] = old


def test_quarantine_disguised_zip_oversized_deep_json_and_symlink(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RAKSHA_SECRET", "raksha-sec-quarantine-key")
    inp = tmp_path / "inp"
    out = tmp_path / "out"
    inp.mkdir()

    # Disguised zip-bomb magic header inside .txt and .zip extension
    (inp / "disguised.txt").write_bytes(b"PK\x03\x04fake_zip_archive_data")
    (inp / "bundle.zip").write_bytes(b"PK\x03\x04zip_data")
    # Oversized file beyond policy limit
    (inp / "huge.txt").write_text("X" * 4096, encoding="utf-8")
    # Excessive nesting depth JSON
    deep = "leaf"
    for _ in range(30):
        deep = {"n": deep}
    (inp / "deep.json").write_text(json.dumps(deep), encoding="utf-8")
    # Valid note
    (inp / "valid.txt").write_text("Complaint: fever\nSpO2 98%\n", encoding="utf-8")

    # External symlink escape check (best-effort if OS/user permits symlinks; skipped silently on restricted Windows accounts without Weakening checks)
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("SECRET_OUTSIDE_CONTENT", encoding="utf-8")
    expected_q = 4
    try:
        os.symlink(outside, inp / "escape_link.txt")
        expected_q = 5
    except (OSError, NotImplementedError):
        pass

    rep = RakshaPipeline(policy={"max_file_size_mb": 0, "max_json_depth": 10}).run(inp, out)
    # Wait: max_file_size_mb=0 would reject everything; set tiny file check via 0? Better test oversized with 1 MB limit:
    assert rep["counts"]["files_sanitized"] == 0  # when max_file_size_mb=0 all files exceed 0 bytes

    out2 = tmp_path / "out2"
    (inp / "huge.txt").write_text("A" * (2 * 1024 * 1024), encoding="utf-8")
    rep2 = RakshaPipeline(policy={"max_file_size_mb": 1, "max_json_depth": 10}).run(inp, out2)
    assert rep2["counts"]["files_sanitized"] == 1
    assert rep2["counts"]["files_quarantined"] == expected_q
    san_files = {p.name for p in (out2 / "sanitized").rglob("*") if p.is_file()}
    assert san_files == {"valid.txt"}
    assert "SECRET_OUTSIDE_CONTENT" not in (out2 / "report.json").read_text(encoding="utf-8")
