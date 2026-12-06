# HashGuard — Offline Password Security Audit Toolkit

[![CI](https://github.com/Itsjust-dan/Hashguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Itsjust-dan/Hashguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**[🔗 Try the interactive browser demo](https://hashguard-demo.vercel.app)** — no install needed.

> **AUTHORIZED DEFENSIVE USE ONLY**
> HashGuard is a strictly offline defensive security auditing toolkit. It operates
> **only** on password hashes you own, exported from systems you administer, or are
> explicitly authorized to audit. It makes **zero** network requests and never interacts
> with login endpoints, APIs, or remote services.

---

## Why HashGuard Exists

Modern defensive security teams need to verify whether exported password verifiers
meet **NIST SP 800-63B** standards before adversaries exploit legacy hashes or
predictable user patterns. HashGuard combines:

- **Multi-Algorithm Hash Auditing**: MD5, SHA-1, SHA-256, SHA-512, bcrypt, and Argon2id.
- **Four Offline Audit Modes**: Dictionary, Hashcat-style Rule Mutation, Bounded Brute-Force
  (with full-keyspace time projection), and Frequency-Weighted Markov Modeling.
- **Multiprocessing & Checkpointing**: Scales across CPU cores with resumable JSON state.
- **NIST SP 800-63B Reporting**: Exports executive HTML, JSON, and CSV reports with
  actionable remediation guidance.
- **Localhost-Only Dashboard**: FastAPI UI bound strictly to `127.0.0.1`.

---

## Project Architecture

```text
hashguard/
├── .github/
│   └── workflows/
│       └── ci.yml      # GitHub Actions CI (install + pytest)
├── pyproject.toml
├── requirements.txt
├── README.md
├── rules/
│   └── default.rule
├── hashguard/
│   ├── __init__.py
│   ├── hashing.py      # Format detection & constant-time verification
│   ├── rules.py        # Hashcat-style mutation parser & applicator
│   ├── markov.py       # N-gram Markov model for likelihood ordering
│   ├── engine.py       # Multiprocessing audit engine & checkpointing
│   ├── estimator.py    # Plaintext strength & crack-time estimator
│   ├── reporting.py    # HTML / JSON / CSV + NIST 800-63B mapping
│   ├── web.py          # Localhost-only (127.0.0.1) FastAPI dashboard
│   └── cli.py          # Verbosity-controlled CLI entrypoint
└── tests/
    ├── test_hashing.py
    ├── test_rules.py
    └── test_reporting.py
```

---

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

---

## Running Tests

```bash
pytest -v
```

All tests run automatically on every push via GitHub Actions (see badge above).

---

## Quick Usage & Sample Output

```bash
$ hashguard audit --hashes exported_hashes.txt --mode rules \
    --wordlist corpus/seed.txt --rules rules/default.rule --out report.html

[DISCLAIMER] Offline Defensive Audit Only. Never target systems you do not control.
INFO  hashguard.engine: Loaded 6 hashes across 4 worker processes
INFO  hashguard.engine: Progress 100.0% | 142,810 H/s | Elapsed 0.42s | Cracked 4/6
INFO  hashguard.reporting: Wrote HTML audit report -> report.html

$ hashguard estimate "Winter2024!"
Length: 11 | Raw Keyspace: 1.88e21 | Effective Entropy: 34.2 bits
Patterns: CapitalizedWord + Digits + Symbol mutation template
MD5 (local CPU): < 1 ms | Argon2id (64MiB, t=3): 4.8 days
```

**Launch the local audit dashboard:**

```bash
hashguard web --port 8080
```

Then open `http://127.0.0.1:8080` to run audits from a browser UI, strictly on localhost.

---

## Known Limitations

- **In-Browser Demo vs. Python CLI (Argon2 Verification)**: The companion browser-based TypeScript UI (for instant interactive try-it-in-browser demos) parses and audits Argon2 parameters (`$argon2id$`, `m=`, `t=`, `p=`) but stubs out full Argon2 hash verification because web browsers do not ship a native Argon2 implementation. The installable Python 3 package and CLI (`hashguard/hashing.py`) perform full, real Argon2id verification via `argon2-cffi`.

---

## Author

Built by [Dan Adejinmi](https://github.com/Itsjust-dan) — Computer Science Graduate.
[Portfolio](https://danthedev.vercel.app) · [GitHub](https://github.com/Itsjust-dan)

---

## License

MIT License — Educational & Defensive Security Engineering Portfolio Project.