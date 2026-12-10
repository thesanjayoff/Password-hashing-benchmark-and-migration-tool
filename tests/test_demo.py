from __future__ import annotations

from pathlib import Path

from kadavuchol.audit import AuditOptions, audit_file, format_audit

ROOT = Path(__file__).resolve().parents[1]


def test_demo_dump_is_synthetic_and_auditable() -> None:
    path = ROOT / "demo/sample_users.csv"
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    assert text.count("\n") >= 9
    report = audit_file(path, AuditOptions(restricted=True))
    assert report.rows_scanned == 9
    assert report.rehash_required >= 4
    assert report.by_risk["critical"] >= 3
    assert report.duplicate_hashes == 0
    assert report.samples == {}
    table = format_audit(report)
    assert "No password guesses" in table
    assert "demo01@example.invalid" not in table
