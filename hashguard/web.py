"""Localhost-only FastAPI dashboard for bounded offline hash auditing."""

from __future__ import annotations

import html
import itertools
import logging
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import HTMLResponse
from hashguard import AUTHORIZED_USE_DISCLAIMER
from hashguard.engine import AuditFinding, iter_bruteforce_keyspace
from hashguard.hashing import identify_hash, verify_candidate
from hashguard.estimator import estimate_password
from hashguard.markov import MarkovModel
from hashguard.reporting import classify_severity, remediation_note
from hashguard.rules import apply_rule, load_rules, parse_rule_line

logger = logging.getLogger(__name__)
app = FastAPI(title="HashGuard Local Audit Dashboard", docs_url=None, redoc_url=None)

# Hard caps for synchronous web requests so large keyspaces never hang the browser
_WEB_MAX_CANDIDATES = 5000
_WEB_MAX_BRUTE_LEN = 4
_DEFAULT_FALLBACK_RULES = [":", "c", "u", "$1", "$!", "$1 $2 $3", "c $!", "c $2 $0 $2 $5 $!", "sa@ se3 $!"]

_BASE_STYLES = """
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b0f17; color: #e2e8f0; padding: 32px; line-height: 1.5; max-width: 1080px; margin: 0 auto; }
  h1, h2 { color: #f8fafc; margin-bottom: 8px; }
  label { display: block; font-size: 13px; color: #94a3b8; margin: 14px 0 6px; font-weight: 600; }
  textarea, select, input[type=text], input[type=password],
input[type=number], input[type=file] {
    width: 100%; box-sizing: border-box; background: #111827; color: #e2e8f0;
    border: 1px solid #1e293b; border-radius: 6px; padding: 10px; font-family: monospace; font-size: 13px;
  }
  button { margin-top: 18px; background: #34d399; color: #022c22; font-weight: 700; border: none; border-radius: 6px; padding: 10px 18px; cursor: pointer; }
  table { width: 100%; border-collapse: collapse; margin-top: 20px; background: #111827; border: 1px solid #1e293b; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; font-size: 13px; vertical-align: top; }
  th { background: #0f172a; color: #94a3b8; }
  .sev-Critical { color: #f87171; font-weight: 700; }
  .sev-Weak { color: #fbbf24; font-weight: 700; }
  .sev-Strong { color: #34d399; font-weight: 700; }
  footer { margin-top: 28px; padding-top: 16px; border-top: 1px solid #1e293b; color: #94a3b8; font-size: 12px; }
    .section {
    margin-top: 35px;
    padding: 22px;
    background: #111827;
    border: 1px solid #1e293b;
    border-radius: 10px;
  }

  .metric {
    background: #0f172a;
    padding: 15px;
    border-radius: 8px;
    margin: 10px 0;
  }

  .metric strong {
    color: #34d399;
    font-size: 22px;
  }

  .warning {
    color: #fbbf24;
    margin: 8px 0;
  }

  .success {
    color: #34d399;
  }
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>HashGuard Local Audit Dashboard</title><style>{_BASE_STYLES}</style></head>
<body>
  <h1>HashGuard Local Audit Dashboard</h1>
  <p style="color:#94a3b8;font-size:13px;">Bounded synchronous offline audit (max {_WEB_MAX_CANDIDATES:,} candidates per request). Bound to 127.0.0.1 only.</p>
    <div class="section">
    <h2>Password Strength Checker</h2>

    <p style="color:#94a3b8;font-size:13px;">
      Evaluate password strength, entropy and estimated
      cracking time using HashGuard's local estimator.
    </p>

    <form method="post" action="/estimate">

      <label for="password">
        Enter a sample password
      </label>

      <input
        type="password"
        id="password"
        name="password"
        autocomplete="off"
        required
      />

      <button type="submit">
        Check Password Strength
      </button>

    </form>

    <p style="color:#94a3b8;font-size:11px;">
      Use sample passwords only. Do not enter your actual
      account passwords.
    </p>
  </div>
  <form method="post" action="/audit" enctype="multipart/form-data">
    <label for="hashes">Exported Password Hashes (one per line)</label>
    <textarea id="hashes" name="hashes" rows="5" placeholder="Paste MD5, SHA-1, SHA-256, SHA-512, bcrypt, or Argon2id hashes..." required></textarea>

    <label for="mode">Audit Mode</label>
    <select id="mode" name="mode">
      <option value="dictionary">Dictionary</option>
      <option value="rules">Rule Mutations (Hashcat-style)</option>
      <option value="markov">Markov Frequency-Weighted</option>
      <option value="bruteforce">Bounded Brute-Force (max len {_WEB_MAX_BRUTE_LEN})</option>
    </select>

    <label for="wordlist">Small Wordlist (paste lines, used by Dictionary / Rules / Markov)</label>
    <textarea id="wordlist" name="wordlist" rows="4" placeholder="password&#10;admin&#10;welcome"></textarea>

    <label for="wordlist_file">Or Upload Wordlist (.txt)</label>
    <input id="wordlist_file" type="file" name="wordlist_file" accept=".txt" />

    <label for="charset">Brute-Force Charset (used when Brute-Force mode selected)</label>
    <input id="charset" type="text" name="charset" value="abcdefghijklmnopqrstuvwxyz0123456789" />

    <label for="max_len">Brute-Force Max Length (1-{_WEB_MAX_BRUTE_LEN})</label>
    <input id="max_len" type="number" name="max_len" min="1" max="{_WEB_MAX_BRUTE_LEN}" value="3" />

    <button type="submit">Run Bounded Offline Audit</button>
  </form>
  <footer>{html.escape(AUTHORIZED_USE_DISCLAIMER)}</footer>
</body></html>"""


@app.post("/audit", response_class=HTMLResponse)
async def run_web_audit(
    hashes: str = Form(...),
    mode: str = Form("dictionary"),
    wordlist: str = Form(""),
    wordlist_file: UploadFile | None = File(None),
    charset: str = Form("abcdefghijklmnopqrstuvwxyz0123456789"),
    max_len: int = Form(3),
) -> str:
    raw_hashes = [line.strip() for line in hashes.splitlines() if line.strip()]
    words = [w.strip() for w in wordlist.splitlines() if w.strip()]
    if wordlist_file and wordlist_file.filename:
        uploaded = (await wordlist_file.read()).decode("utf-8", errors="ignore")
        words.extend(w.strip() for w in uploaded.splitlines() if w.strip())

    # Build bounded candidate list
    if mode == "rules":
        rule_path = Path("rules/default.rule")
        rules = load_rules(rule_path) if rule_path.exists() else [
            r for line in _DEFAULT_FALLBACK_RULES if (r := parse_rule_line(line))
        ]
        candidates = list(dict.fromkeys(apply_rule(w, r) for w in words for r in rules))[:_WEB_MAX_CANDIDATES]
    elif mode == "markov":
        model = MarkovModel()
        model.train(words or ["password123", "admin2025", "welcome1!"])
        candidates = model.generate_ordered(min_len=4, max_len=10, limit=_WEB_MAX_CANDIDATES)
    elif mode == "bruteforce":
        bounded_len = max(1, min(max_len, _WEB_MAX_BRUTE_LEN))
        candidates = list(itertools.islice(iter_bruteforce_keyspace(charset, 1, bounded_len), _WEB_MAX_CANDIDATES))
    else:
        candidates = list(dict.fromkeys(words))[:_WEB_MAX_CANDIDATES]

    started = time.perf_counter()
    findings: list[AuditFinding] = []
    for raw in raw_hashes:
        meta = identify_hash(raw)
        cracked_plain: str | None = None
        crack_sec: float | None = None
        for cand in candidates:
            if verify_candidate(cand, meta):
                cracked_plain = cand
                crack_sec = round(time.perf_counter() - started, 4)
                break
        findings.append(
            AuditFinding(
                raw_hash=meta.raw,
                algorithm=meta.algorithm.value,
                salted=meta.salted,
                nist_compliant=meta.nist_compliant,
                cracked=cracked_plain is not None,
                plaintext=cracked_plain,
                time_to_crack_sec=crack_sec,
            )
        )

    elapsed = round(time.perf_counter() - started, 3)
    rows_html = "\n".join(
        f"<tr>"
        f"<td><code>{html.escape(f.raw_hash[:28])}{'...' if len(f.raw_hash) > 28 else ''}</code></td>"
        f"<td>{html.escape(f.algorithm)} ({'Salted' if f.salted else 'Unsalted'})</td>"
        f"<td class='sev-{classify_severity(f)}'>{classify_severity(f)}</td>"
        f"<td>{('Cracked: <code>' + html.escape(f.plaintext or '') + '</code>') if f.cracked else 'Not Cracked'}</td>"
        f"<td>{html.escape(remediation_note(f))}</td>"
        f"</tr>"
        for f in findings
    )

    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>HashGuard Audit Results</title><style>{_BASE_STYLES}</style></head>
<body>
  <h1>HashGuard Offline Password Security Audit</h1>
  <p style="color:#94a3b8;font-size:13px;">Mode: <strong>{html.escape(mode)}</strong> · Tested {len(candidates):,} bounded candidates in {elapsed}s · {sum(1 for f in findings if f.cracked)}/{len(findings)} cracked</p>
  <table>
    <thead><tr><th>Hash</th><th>Algorithm &amp; Salt</th><th>Severity</th><th>Result</th><th>Remediation (NIST 800-63B)</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
  <p style="margin-top:20px;"><a href="/" style="color:#34d399;">Run another offline audit</a></p>
  <footer>{html.escape(AUTHORIZED_USE_DISCLAIMER)}</footer>
</body></html>"""

@app.post("/estimate", response_class=HTMLResponse)
async def estimate_web_password(
    password: str = Form(...)
) -> HTMLResponse:

    if not password or len(password) > 256:
        return HTMLResponse(
            "<h2>Invalid input</h2><a href='/'>Go back</a>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    report = estimate_password(password)

    # Classify estimated strength for display.
    entropy = report.effective_entropy_bits

    if entropy < 28:
        strength = "Weak"
        color = "#f87171"
    elif entropy < 50:
        strength = "Moderate"
        color = "#fbbf24"
    elif entropy < 75:
        strength = "Strong"
        color = "#34d399"
    else:
        strength = "Very Strong"
        color = "#34d399"

    warnings_html = ""

    if report.warnings:
        warnings_html = "".join(
            f"<li class='warning'>{html.escape(w)}</li>"
            for w in report.warnings
        )
    else:
        warnings_html = (
            "<li class='success'>"
            "No estimator warnings detected."
            "</li>"
        )

    crack_times_html = "".join(
        f"<tr><td>{html.escape(algo)}</td>"
        f"<td>{html.escape(duration)}</td></tr>"
        for algo, duration in report.crack_times_local.items()
    )

    nist_status = (
        "<span class='success'>Passed</span>"
        if report.nist_800_63b_ok
        else "<span class='warning'>Not passed</span>"
    )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password Strength Results</title>
<style>
{_BASE_STYLES}

.metric {{
    background: #111827;
    padding: 18px;
    border-radius: 8px;
    margin: 12px 0;
}}

.metric strong {{
    font-size: 24px;
}}

a {{ color: #34d399; }}

</style>
</head>

<body>

<h1>Password Strength Results</h1>

<div class="section">

    <h2 style="color:{color};">{strength}</h2>

    <div class="metric">
        <strong>{report.effective_entropy_bits:.1f} bits</strong>
        <p>Effective Entropy</p>
    </div>

    <div class="metric">
        <strong>{report.length}</strong>
        <p>Password Length</p>
    </div>

    <div class="metric">
        <strong>{report.raw_entropy_bits:.1f} bits</strong>
        <p>Raw Entropy</p>
    </div>

    <div class="metric">
        <strong>{report.pool_size}</strong>
        <p>Estimated Character Pool Size</p>
    </div>

    <h2>Security Warnings</h2>

    <ul>{warnings_html}</ul>

    <h2>NIST Screening</h2>

    <p>{nist_status}</p>

    <h2>Estimated Local Cracking Times</h2>

    <table>
        <thead>
            <tr>
                <th>Algorithm</th>
                <th>Estimated Time</th>
            </tr>
        </thead>
        <tbody>
            {crack_times_html}
        </tbody>
    </table>

    <p style="color:#94a3b8;font-size:12px;">
        These are model estimates based on local benchmark
        rates, not guaranteed real-world cracking times.
    </p>

</div>

<p><a href="/">Return to Dashboard</a></p>

<footer>
{html.escape(AUTHORIZED_USE_DISCLAIMER)}
</footer>

</body>
</html>"""

    return HTMLResponse(
        content=page,
        headers={"Cache-Control": "no-store"},
    )
def serve_local_dashboard(port: int = 8080) -> None:
    """Bind strictly to loopback 127.0.0.1 so the dashboard is never exposed externally."""
    # SECURITY CONCEPT: Binding to 127.0.0.1 guarantees local-only access and avoids
    # accidental exposure of sensitive password hashes over local networks.
    logger.info("Starting local dashboard on http://127.0.0.1:%d", port)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
