from pathlib import Path

from hashguard.engine import AuditFinding, compute_keyspace_size
from hashguard.reporting import classify_severity, write_json_report


def test_keyspace_calculation() -> None:
    # 10 digits, lengths 1..3 => 10 + 100 + 1000 = 1110
    assert compute_keyspace_size(10, 1, 3) == 1110


def test_severity_and_json_report(tmp_path: Path) -> None:
    findings = [
        AuditFinding("abc", "MD5", False, False, True, "123", 0.01),
        AuditFinding("def", "SHA-256", False, False, False, None, None),
        AuditFinding("$2b$12$...", "bcrypt", True, True, False, None, None),
    ]
    assert [classify_severity(f) for f in findings] == ["Critical", "Weak", "Strong"]

    out = tmp_path / "report.json"
    write_json_report(findings, out)
    assert '"cracked": 1' in out.read_text(encoding="utf-8")
