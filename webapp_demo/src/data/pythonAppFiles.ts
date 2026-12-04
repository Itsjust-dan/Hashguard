import { PortfolioFile } from './pythonCoreFiles';

export const PYTHON_ENGINE_FILES: PortfolioFile[] = [
  {
    path: 'hashguard/rules.py',
    language: 'python',
    category: 'Core Engine',
    summary: 'Hashcat-compatible rule parser and password mutation engine.',
    content: `"""Hashcat-style rule parser and mutation generator."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Rule:
    raw: str
    ops: tuple[str, ...]


def parse_rule_line(line: str) -> Rule | None:
    """Parse a single rule line into atomic Hashcat-style mutation operations."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    ops: list[str] = []
    for token in stripped.split():
        idx = 0
        while idx < len(token):
            ch = token[idx]
            if ch in ("$", "^") and idx + 1 < len(token):
                ops.append(token[idx : idx + 2])
                idx += 2
            elif ch == "s" and idx + 2 < len(token):
                ops.append(token[idx : idx + 3])
                idx += 3
            else:
                ops.append(ch)
                idx += 1

    return Rule(raw=stripped, ops=tuple(ops)) if ops else None


def load_rules(rule_path: Path) -> list[Rule]:
    """Load and parse mutation rules from an editable external file."""
    rules: list[Rule] = []
    for line in rule_path.read_text(encoding="utf-8").splitlines():
        if parsed := parse_rule_line(line):
            rules.append(parsed)
    logger.info("Loaded %d mutation rules from %s", len(rules), rule_path)
    return rules


def apply_rule(word: str, rule: Rule) -> str:
    """Apply a sequence of Hashcat-style operations to a base dictionary word."""
    # SECURITY CONCEPT: Human passwords rarely come from pure randomness. Users
    # predictably capitalize the first letter, substitute 'a'->'@' or 'e'->'3',
    # and append years/punctuation. Rule engines test these exact habits efficiently.
    out = word
    for op in rule.ops:
        if op == ":":
            continue
        elif op == "l":
            out = out.lower()
        elif op == "u":
            out = out.upper()
        elif op == "c":
            out = out[:1].upper() + out[1:].lower()
        elif op == "C":
            out = out[:1].lower() + out[1:].upper()
        elif op == "t":
            out = out.swapcase()
        elif op == "r":
            out = out[::-1]
        elif op == "d":
            out = out + out
        elif op.startswith("$") and len(op) == 2:
            out = out + op[1]
        elif op.startswith("^") and len(op) == 2:
            out = op[1] + out
        elif op.startswith("s") and len(op) == 3:
            out = out.replace(op[1], op[2])
    return out
`,
  },
  {
    path: 'hashguard/markov.py',
    language: 'python',
    category: 'Core Engine',
    summary: 'Character-level n-gram Markov model for likelihood-ordered candidate generation.',
    content: `"""First-order Markov chain for probability-ordered password auditing."""

from __future__ import annotations

import heapq
import logging
import math
from collections import Counter, defaultdict

logger = logging.getLogger(__name__)

_START = "\\x02"
_END = "\\x03"


class MarkovModel:
    """Character-level bigram Markov model with Laplace smoothing."""

    def __init__(self, smoothing: float = 0.25) -> None:
        self.smoothing = smoothing
        self.transitions: dict[str, Counter[str]] = defaultdict(Counter)
        self.totals: Counter[str] = Counter()
        self.vocab: set[str] = set()

    def train(self, corpus: list[str]) -> None:
        """Train transition counts from an offline password pattern corpus."""
        # SECURITY CONCEPT: Lexicographic brute-force wastes cycles on 'aaaa'
        # before 'pass'. Markov ordering uses empirical P(c_i | c_{i-1}) to test
        # human-like character transitions first, finding weak secrets orders of
        # magnitude faster.
        for word in corpus:
            cleaned = word.strip()
            if not cleaned:
                continue
            seq = [_START, *cleaned, _END]
            for prev_ch, next_ch in zip(seq, seq[1:]):
                if next_ch != _END:
                    self.vocab.add(next_ch)
                self.transitions[prev_ch][next_ch] += 1
                self.totals[prev_ch] += 1
        logger.info("Trained Markov model on %d samples (vocab=%d)", len(corpus), len(self.vocab))

    def log_probability(self, prev_ch: str, next_ch: str) -> float:
        total = self.totals[prev_ch]
        vocab_size = max(len(self.vocab) + 1, 1)
        count = self.transitions[prev_ch][next_ch]
        prob = (count + self.smoothing) / (total + self.smoothing * vocab_size)
        return math.log2(prob)

    def generate_ordered(self, min_len: int = 4, max_len: int = 10, limit: int = 1000) -> list[str]:
        """Yield top-N candidates ordered by descending cumulative log-likelihood."""
        # Priority queue stores (-neg_log_prob, text, last_char)
        pq: list[tuple[float, str, str]] = [(0.0, "", _START)]
        results: list[tuple[float, str]] = []
        seen: set[str] = set()

        while pq and len(results) < limit * 2:
            neg_lp, prefix, last_ch = heapq.heappop(pq)
            if len(prefix) >= min_len:
                end_lp = neg_lp - self.log_probability(last_ch, _END)
                if prefix not in seen:
                    seen.add(prefix)
                    results.append((end_lp, prefix))
            if len(prefix) >= max_len:
                continue

            top_next = self.transitions[last_ch].most_common(10)
            for next_ch, _ in top_next:
                if next_ch == _END:
                    continue
                step_lp = self.log_probability(last_ch, next_ch)
                heapq.heappush(pq, (neg_lp - step_lp, prefix + next_ch, next_ch))

        results.sort(key=lambda item: item[0])
        return [word for _, word in results[:limit]]
`,
  },
  {
    path: 'hashguard/engine.py',
    language: 'python',
    category: 'Core Engine',
    summary: 'Multiprocessing audit runner with live progress logging and JSON checkpoint resume.',
    content: `"""Multiprocessing offline password audit engine with checkpoint persistence."""

from __future__ import annotations

import itertools
import json
import logging
import multiprocessing as mp
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from hashguard.hashing import HashMetadata, identify_hash, verify_candidate

logger = logging.getLogger(__name__)


@dataclass
class AuditFinding:
    raw_hash: str
    algorithm: str
    salted: bool
    nist_compliant: bool
    cracked: bool
    plaintext: str | None
    time_to_crack_sec: float | None


def _worker_check_chunk(args: tuple[list[str], list[HashMetadata]]) -> list[tuple[int, str]]:
    candidates, targets = args
    hits: list[tuple[int, str]] = []
    for cand in candidates:
        for idx, meta in enumerate(targets):
            if verify_candidate(cand, meta):
                hits.append((idx, cand))
    return hits


def iter_bruteforce_keyspace(charset: str, min_len: int, max_len: int) -> Iterable[str]:
    """Lazily yield brute-force candidates without loading full keyspace into RAM."""
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def compute_keyspace_size(charset_len: int, min_len: int, max_len: int) -> int:
    return sum(charset_len ** length for length in range(min_len, max_len + 1))


def save_checkpoint(path: Path, cursor: int, findings: list[AuditFinding]) -> None:
    payload = {"cursor": cursor, "findings": [asdict(f) for f in findings]}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_checkpoint(path: Path) -> tuple[int, list[AuditFinding]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = [AuditFinding(**item) for item in data["findings"]]
    return int(data["cursor"]), findings


def run_parallel_audit(
    hashes: list[str],
    candidates: Iterable[str],
    total_keyspace: int,
    workers: int | None = None,
    chunk_size: int = 500,
    checkpoint_path: Path | None = None,
) -> list[AuditFinding]:
    """Execute multiprocessing offline audit with progress telemetry and checkpointing."""
    metas = [identify_hash(h) for h in hashes]
    cursor = 0
    if checkpoint_path and checkpoint_path.exists():
        cursor, findings = load_checkpoint(checkpoint_path)
        logger.info("Resuming audit from checkpoint cursor=%d", cursor)
    else:
        findings = [
            AuditFinding(
                raw_hash=m.raw,
                algorithm=m.algorithm.value,
                salted=m.salted,
                nist_compliant=m.nist_compliant,
                cracked=False,
                plaintext=None,
                time_to_crack_sec=None,
            )
            for m in metas
        ]

    start = time.perf_counter()
    pool_size = workers or max(1, mp.cpu_count() - 1)
    stream = itertools.islice(candidates, cursor, None)
    tested = cursor

    with mp.Pool(processes=pool_size) as pool:
        while True:
            unresolved = [(i, metas[i]) for i, f in enumerate(findings) if not f.cracked]
            if not unresolved:
                break

            batch = list(itertools.islice(stream, chunk_size * pool_size))
            if not batch:
                break

            sub_chunks = [batch[i : i + chunk_size] for i in range(0, len(batch), chunk_size)]
            target_metas = [m for _, m in unresolved]
            tasks = [(chunk, target_metas) for chunk in sub_chunks]

            for hits in pool.map(_worker_check_chunk, tasks):
                for local_idx, plain in hits:
                    orig_idx = unresolved[local_idx][0]
                    if not findings[orig_idx].cracked:
                        findings[orig_idx].cracked = True
                        findings[orig_idx].plaintext = plain
                        findings[orig_idx].time_to_crack_sec = round(time.perf_counter() - start, 4)

            tested += len(batch)
            elapsed = max(time.perf_counter() - start, 1e-6)
            rate = (tested - cursor) / elapsed
            pct = min(100.0, (tested / max(total_keyspace, 1)) * 100.0)
            logger.info(
                "Progress %.1f%% | %.0f H/s | Elapsed %.2fs | Cracked %d/%d",
                pct,
                rate,
                elapsed,
                sum(1 for f in findings if f.cracked),
                len(findings),
            )
            if checkpoint_path:
                save_checkpoint(checkpoint_path, tested, findings)

    return findings
`,
  },
  {
    path: 'hashguard/estimator.py',
    language: 'python',
    category: 'Core Engine',
    summary: 'Standalone plaintext strength and crack-time estimator using measured local rates.',
    content: `"""Standalone password strength and crack-time estimator (plaintext in, no hash needed)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from hashguard.hashing import benchmark_local_rates


@dataclass(frozen=True)
class StrengthReport:
    length: int
    pool_size: int
    raw_entropy_bits: float
    effective_entropy_bits: float
    crack_times_local: dict[str, str]
    nist_800_63b_ok: bool
    warnings: list[str]


def _format_duration(seconds: float) -> str:
    if seconds < 1e-3:
        return "< 1 ms"
    if seconds < 60:
        return f"{seconds:.1f} sec"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hrs"
    if seconds < 31_557_600:
        return f"{seconds / 86400:.1f} days"
    return f"{seconds / 31_557_600:.1f} yrs"


def estimate_password(password: str, rates: dict[str, float] | None = None) -> StrengthReport:
    """Estimate keyspace, effective entropy, and crack-time across hash algorithms."""
    measured = rates or benchmark_local_rates()
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33
    pool = max(pool, 1)

    raw_bits = len(password) * math.log2(pool) if password else 0.0
    warnings: list[str] = []
    penalty = 0.0

    if len(password) < 8:
        warnings.append("NIST 800-63B §5.1.1.1: Below mandatory 8-character minimum.")

    # SECURITY CONCEPT: Unconditional substring checks flag genuinely strong, long
    # passphrases (e.g. "harbor-admin-lantern-quartz-49") as weak. Checking residual
    # length outside the matched token preserves recall on short concatenated secrets
    # (e.g. "myadmin2025") while avoiding false alarms on long multi-word passphrases.
    if token_match := re.search(r"(password|admin|welcome|qwerty|2024|2025|2026)", password.lower()):
        residual_chars = len(password) - len(token_match.group(0))
        if residual_chars < 10:
            warnings.append("Contains common dictionary or year pattern.")
            penalty += 18.0

    if re.match(r"^[A-Z][a-z]+\\d{1,4}[!@#$%^&*]?$", password):
        warnings.append("Matches predictable CapitalizedWord+Digits+Symbol rule template.")
        penalty += 14.0

    effective_bits = max(0.0, raw_bits - penalty)
    avg_guesses = 0.5 * (2.0 ** effective_bits)
    times = {
        algo: _format_duration(avg_guesses / max(rate, 1.0))
        for algo, rate in measured.items()
    }

    return StrengthReport(
        length=len(password),
        pool_size=pool,
        raw_entropy_bits=round(raw_bits, 1),
        effective_entropy_bits=round(effective_bits, 1),
        crack_times_local=times,
        nist_800_63b_ok=len(password) >= 8 and not warnings,
        warnings=warnings,
    )
`,
  },
];

export const PYTHON_APP_FILES: PortfolioFile[] = [
  {
    path: 'hashguard/reporting.py',
    language: 'python',
    category: 'CLI & Web',
    summary: 'Generates HTML, JSON, and CSV audit reports mapped to NIST SP 800-63B.',
    content: `"""Audit report exporter (HTML, JSON, CSV) with NIST SP 800-63B remediation."""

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
    rows = "\\n".join(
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
`,
  },
  {
    path: 'hashguard/web.py',
    language: 'python',
    category: 'CLI & Web',
    summary: 'Localhost-only (127.0.0.1) FastAPI dashboard that executes bounded offline hash audits.',
    content: `"""Localhost-only FastAPI dashboard for bounded offline hash auditing."""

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
  textarea, select, input[type=text], input[type=number], input[type=file] {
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
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>HashGuard Local Audit Dashboard</title><style>{_BASE_STYLES}</style></head>
<body>
  <h1>HashGuard Local Audit Dashboard</h1>
  <p style="color:#94a3b8;font-size:13px;">Bounded synchronous offline audit (max {_WEB_MAX_CANDIDATES:,} candidates per request). Bound to 127.0.0.1 only.</p>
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
    rows_html = "\\n".join(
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


def serve_local_dashboard(port: int = 8080) -> None:
    """Bind strictly to loopback 127.0.0.1 so the dashboard is never exposed externally."""
    # SECURITY CONCEPT: Binding to 127.0.0.1 guarantees local-only access and avoids
    # accidental exposure of sensitive password hashes over local networks.
    logger.info("Starting local dashboard on http://127.0.0.1:%d", port)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
`,
  },
  {
    path: 'hashguard/cli.py',
    language: 'python',
    category: 'CLI & Web',
    summary: 'Argparse CLI with startup disclaimer, adjustable logging verbosity, and subcommands.',
    content: `"""Command-line interface for HashGuard offline password security audit toolkit."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from hashguard import AUTHORIZED_USE_DISCLAIMER
from hashguard.engine import compute_keyspace_size, iter_bruteforce_keyspace, run_parallel_audit
from hashguard.estimator import estimate_password
from hashguard.markov import MarkovModel
from hashguard.reporting import write_csv_report, write_html_report, write_json_report
from hashguard.rules import apply_rule, load_rules
from hashguard.web import serve_local_dashboard


def configure_logging(verbosity: int) -> None:
    level = logging.WARNING
    if verbosity == 1:
        level = logging.INFO
    elif verbosity >= 2:
        level = logging.DEBUG
    logging.basicConfig(
        level=level,
        format="%(levelname)-5s %(name)s: %(message)s",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hashguard", description="Offline password security audit toolkit.")
    parser.add_argument("-v", "--verbose", action="count", default=1, help="Increase log verbosity.")
    sub = parser.add_subparsers(dest="command", required=True)

    audit_p = sub.add_parser("audit", help="Audit exported password hashes offline.")
    audit_p.add_argument("--hashes", type=Path, required=True)
    audit_p.add_argument("--mode", choices=["dictionary", "rules", "bruteforce", "markov"], default="dictionary")
    audit_p.add_argument("--wordlist", type=Path)
    audit_p.add_argument("--rules", type=Path, default=Path("rules/default.rule"))
    audit_p.add_argument("--charset", default="abcdefghijklmnopqrstuvwxyz0123456789")
    audit_p.add_argument("--max-len", type=int, default=4)
    audit_p.add_argument("--checkpoint", type=Path)
    audit_p.add_argument("--out", type=Path, default=Path("audit_report.html"))

    est_p = sub.add_parser("estimate", help="Estimate plaintext password strength & crack times.")
    est_p.add_argument("password")

    web_p = sub.add_parser("web", help="Launch localhost-only FastAPI dashboard.")
    web_p.add_argument("--port", type=int, default=8080)

    args = parser.parse_args(argv)
    configure_logging(args.verbose)
    logger = logging.getLogger("hashguard.cli")
    logger.info(AUTHORIZED_USE_DISCLAIMER)

    if args.command == "estimate":
        rep = estimate_password(args.password)
        logger.info("Length=%d | Effective Entropy=%.1f bits | NIST=%s", rep.length, rep.effective_entropy_bits, rep.nist_800_63b_ok)
        for algo, dur in rep.crack_times_local.items():
            logger.info("  %-8s -> %s", algo, dur)
        return 0

    if args.command == "web":
        serve_local_dashboard(args.port)
        return 0

    raw_hashes = [line.strip() for line in args.hashes.read_text(encoding="utf-8").splitlines() if line.strip()]
    base_words = (
        [w.strip() for w in args.wordlist.read_text(encoding="utf-8").splitlines() if w.strip()]
        if args.wordlist and args.wordlist.exists()
        else []
    )

    if args.mode == "dictionary":
        candidates = base_words
        keyspace = len(base_words)
    elif args.mode == "rules":
        rules = load_rules(args.rules)
        candidates = [apply_rule(w, r) for w in base_words for r in rules]
        keyspace = len(candidates)
    elif args.mode == "markov":
        model = MarkovModel()
        model.train(base_words)
        candidates = model.generate_ordered(min_len=4, max_len=10, limit=5000)
        keyspace = len(candidates)
    else:
        candidates = iter_bruteforce_keyspace(args.charset, 1, args.max_len)
        keyspace = compute_keyspace_size(len(args.charset), 1, args.max_len)

    findings = run_parallel_audit(raw_hashes, candidates, keyspace, checkpoint_path=args.checkpoint)
    if args.out.suffix == ".json":
        write_json_report(findings, args.out)
    elif args.out.suffix == ".csv":
        write_csv_report(findings, args.out)
    else:
        write_html_report(findings, args.out)
    logger.info("Saved report to %s", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
`,
  },
  {
    path: 'tests/test_hashing.py',
    language: 'python',
    category: 'Tests',
    summary: 'pytest suite validating format identification and verification across algorithms.',
    content: `import hashlib
import bcrypt
from argon2 import PasswordHasher

from hashguard.hashing import HashAlgo, identify_hash, verify_candidate


def test_identify_and_verify_fast_hashes() -> None:
    secret = "audit-test-99"
    md5_hex = hashlib.md5(secret.encode()).hexdigest()
    sha256_hex = hashlib.sha256(secret.encode()).hexdigest()

    md5_meta = identify_hash(md5_hex)
    sha256_meta = identify_hash(sha256_hex)

    assert md5_meta.algorithm == HashAlgo.MD5
    assert md5_meta.nist_compliant is False
    assert verify_candidate(secret, md5_meta) is True
    assert verify_candidate("wrong", md5_meta) is False

    assert sha256_meta.algorithm == HashAlgo.SHA256
    assert verify_candidate(secret, sha256_meta) is True


def test_identify_and_verify_bcrypt_and_argon2() -> None:
    bc = bcrypt.hashpw(b"portfolio-secret", bcrypt.gensalt(rounds=10)).decode()
    bc_meta = identify_hash(bc)
    assert bc_meta.algorithm == HashAlgo.BCRYPT
    assert bc_meta.salted is True
    assert bc_meta.nist_compliant is True
    assert verify_candidate("portfolio-secret", bc_meta) is True

    a2 = PasswordHasher().hash("portfolio-secret")
    a2_meta = identify_hash(a2)
    assert a2_meta.algorithm == HashAlgo.ARGON2
    assert a2_meta.salted is True
    assert verify_candidate("portfolio-secret", a2_meta) is True
`,
  },
  {
    path: 'tests/test_rules.py',
    language: 'python',
    category: 'Tests',
    summary: 'pytest suite validating Hashcat-style rule parsing and mutations.',
    content: `from hashguard.rules import apply_rule, parse_rule_line


def test_rule_mutations() -> None:
    r_leet = parse_rule_line("c sa@ se3 $!")
    assert r_leet is not None
    assert apply_rule("apple", r_leet) == "Appl3!"

    r_rev = parse_rule_line("r $2 $6")
    assert r_rev is not None
    assert apply_rule("pass", r_rev) == "ssap26"

    assert parse_rule_line("# comment line") is None
`,
  },
  {
    path: 'tests/test_reporting.py',
    language: 'python',
    category: 'Tests',
    summary: 'pytest suite validating keyspace math and NIST 800-63B severity classification.',
    content: `from pathlib import Path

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
`,
  },
];
