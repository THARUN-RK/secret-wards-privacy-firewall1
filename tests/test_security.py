"""Stage 2 tests: Security (zero PII/secret in stdout/stderr/logs/temp, quarantine safety)."""
from __future__ import annotations

import json
import os
from pathlib import Path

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


def test_secret_fallback_must_not_silently_use_hardcoded_key_when_unset():
    """Security check: running without RAKSHA_SECRET should be detectable (not silent static key in prod)."""
    from backend.security.crypto import get_secret

    old = os.environ.pop("RAKSHA_SECRET", None)
    try:
        # In strict security mode, empty RAKSHA_SECRET should not match a known hardcoded string like 'raksha-default-dev-secret-2026'
        assert get_secret() != b"raksha-default-dev-secret-2026"
    finally:
        if old is not None:
            os.environ["RAKSHA_SECRET"] = old
