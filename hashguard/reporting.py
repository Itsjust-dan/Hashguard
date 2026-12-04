"""Audit report exporter (HTML, JSON, CSV) with NIST SP 800-63B remediation."""

from __future__ import annotations

import csv
import html
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from hashguard.engine import AuditFinding


def classify_severity(finding: AuditFinding) -> str:
    if finding.cracked:
        return "Critical"
    if not finding.nist_compliant:
        return "Weak"
    return "Strong"


def remediation_note(finding: AuditFinding) -> str:
    if finding.cracked:
        return (
            "Rotate credential immediately to a 15+ char passphrase and migrate storage "
            "to Argon2id (m=64MiB, t=3) or bcrypt (cost>=12)."
        )
    if not finding.nist_compliant:
        return (
            f"{finding.algorithm} does not meet NIST 800-63B §5.1.1.2 adaptive KDF guidance. "
            "Migrate verifiers to Argon2id or bcrypt."
        )
    return "Compliant salted adaptive KDF configuration."


def write_json_report(findings: list[AuditFinding], out_path: Path) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total": len(findings),
        "cracked": sum(1 for f in findings if f.cracked),
        "findings": [
            {**asdict(f), "severity": classify_severity(f), "remediation": remediation_note(f)}
            for f in findings
        ],
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_csv_report(findings: list[AuditFinding], out_path: Path) -> None:
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["hash", "algorithm", "salted", "severity", "cracked", "remediation"])
        for f in findings:
            writer.writerow([
                f.raw_hash,
                f.algorithm,
                f.salted,
                classify_severity(f),
                f.cracked,
                remediation_note(f),
            ])


def write_html_report(findings: list[AuditFinding], out_path: Path) -> None:
    rows = "\n".join(
        f"<tr><td><code>{html.escape(f.raw_hash[:28])}...</code></td>"
        f"<td>{html.escape(f.algorithm)}</td>"
        f"<td>{classify_severity(f)}</td>"
        f"<td>{'Recovered' if f.cracked else 'Unrecovered'}</td>"
        f"<td>{html.escape(remediation_note(f))}</td></tr>"
        for f in findings
    )
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>HashGuard Audit Report</title></head>
<body>
  <h1>HashGuard Offline Password Security Audit</h1>
  <p>Authorized defensive audit report mapped to NIST SP 800-63B.</p>
  <table border="1" cellpadding="6" cellspacing="0">
    <thead><tr><th>Hash</th><th>Algorithm</th><th>Severity</th><th>Status</th><th>Remediation</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body></html>"""
    out_path.write_text(doc, encoding="utf-8")
