const PYTHON_CORE_FILES = [
  {
    path: "README.md",
    language: "markdown",
    category: "Config & Docs",
    summary: "Portfolio README with authorized-use disclaimer, architecture, sample CLI output, and NIST 800-63B mapping.",
    content: `# HashGuard \u2014 Offline Password Security Audit Toolkit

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
- **Localhost-Only Dashboard**: FastAPI UI bound strictly to \`127.0.0.1\`.

---

## Project Architecture

\`\`\`text
hashguard/
\u251C\u2500\u2500 .github/
\u2502   \u2514\u2500\u2500 workflows/
\u2502       \u2514\u2500\u2500 ci.yml      # GitHub Actions CI (install + pytest)
\u251C\u2500\u2500 pyproject.toml
\u251C\u2500\u2500 requirements.txt
\u251C\u2500\u2500 README.md
\u251C\u2500\u2500 rules/
\u2502   \u2514\u2500\u2500 default.rule
\u251C\u2500\u2500 hashguard/
\u2502   \u251C\u2500\u2500 __init__.py
\u2502   \u251C\u2500\u2500 hashing.py      # Format detection & constant-time verification
\u2502   \u251C\u2500\u2500 rules.py        # Hashcat-style mutation parser & applicator
\u2502   \u251C\u2500\u2500 markov.py       # N-gram Markov model for likelihood ordering
\u2502   \u251C\u2500\u2500 engine.py       # Multiprocessing audit engine & checkpointing
\u2502   \u251C\u2500\u2500 estimator.py    # Plaintext strength & crack-time estimator
\u2502   \u251C\u2500\u2500 reporting.py    # HTML / JSON / CSV + NIST 800-63B mapping
\u2502   \u251C\u2500\u2500 web.py          # Localhost-only (127.0.0.1) FastAPI dashboard
\u2502   \u2514\u2500\u2500 cli.py          # Verbosity-controlled CLI entrypoint
\u2514\u2500\u2500 tests/
    \u251C\u2500\u2500 test_hashing.py
    \u251C\u2500\u2500 test_rules.py
    \u2514\u2500\u2500 test_reporting.py
\`\`\`

---

## Installation

\`\`\`bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
\`\`\`

---

## Quick Usage & Sample Output

\`\`\`bash
$ hashguard audit --hashes exported_hashes.txt --mode rules \\
    --wordlist corpus/seed.txt --rules rules/default.rule --out report.html

[DISCLAIMER] Offline Defensive Audit Only. Never target systems you do not control.
INFO  hashguard.engine: Loaded 6 hashes across 4 worker processes
INFO  hashguard.engine: Progress 100.0% | 142,810 H/s | Elapsed 0.42s | Cracked 4/6
INFO  hashguard.reporting: Wrote HTML audit report -> report.html

$ hashguard estimate "Winter2024!"
Length: 11 | Raw Keyspace: 1.88e21 | Effective Entropy: 34.2 bits
Patterns: CapitalizedWord + Digits + Symbol mutation template
MD5 (local CPU): < 1 ms | Argon2id (64MiB, t=3): 4.8 days
\`\`\`

---

## Known Limitations

- **In-Browser Demo vs. Python CLI (Argon2 Verification)**: The companion browser-based TypeScript UI (for instant interactive try-it-in-browser demos) parses and audits Argon2 parameters (\`$argon2id$\`, \`m=\`, \`t=\`, \`p=\`) but stubs out full Argon2 hash verification because web browsers do not ship a native Argon2 implementation. The installable Python 3 package and CLI (\`hashguard/hashing.py\`) perform full, real Argon2id verification via \`argon2-cffi\`.

---

## License

MIT License \u2014 Educational & Defensive Security Engineering Portfolio Project.
`
  },
  {
    path: "pyproject.toml",
    language: "toml",
    category: "Config & Docs",
    summary: "PEP 621 package metadata, dependencies, CLI script entrypoint, and pytest config.",
    content: `[build-system]
requires = ["setuptools>=69.0", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "hashguard"
version = "1.0.0"
description = "Strictly offline defensive password hash auditing and NIST 800-63B reporting toolkit."
readme = "README.md"
requires-python = ">=3.11"
license = { text = "MIT" }
dependencies = [
  "argon2-cffi>=23.1.0",
  "bcrypt>=4.1.2",
  "fastapi>=0.111.0",
  "uvicorn>=0.30.0",
  "python-multipart>=0.0.9",
]

[project.optional-dependencies]
dev = ["pytest>=8.2.0"]

[project.scripts]
hashguard = "hashguard.cli:main"

[tool.setuptools.packages.find]
include = ["hashguard*"]

[tool.pytest.ini_options]
testpaths = ["tests"]
`
  },
  {
    path: ".github/workflows/ci.yml",
    language: "yaml",
    category: "Config & Docs",
    summary: "GitHub Actions CI workflow that installs hashguard and runs pytest on push and PR.",
    content: `name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]

    steps:
      - name: Check out repository
        uses: actions/checkout@v4

      - name: Set up Python \${{ matrix.python-version }}
        uses: actions/setup-python@v5
        with:
          python-version: \${{ matrix.python-version }}

      - name: Install package and test dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -e ".[dev]"

      - name: Run pytest suite
        run: pytest -v
`
  },
  {
    path: "requirements.txt",
    language: "text",
    category: "Config & Docs",
    summary: "Pinned offline Python dependencies.",
    content: `argon2-cffi>=23.1.0
bcrypt>=4.1.2
fastapi>=0.111.0
uvicorn>=0.30.0
python-multipart>=0.0.9
pytest>=8.2.0
`
  },
  {
    path: "rules/default.rule",
    language: "rules",
    category: "Config & Docs",
    summary: "Editable Hashcat-compatible mutation rule file.",
    content: `# HashGuard Default Rule File (Hashcat-compatible subset)
# ':' = identity | 'c' = capitalize | 'u' = upper | 'l' = lower
# 't' = toggle case | 'r' = reverse | 'd' = duplicate
# '$X' = append X | '^X' = prepend X | 'sXY' = substitute X->Y

:
c
u
l
t
r
d
$1
$!
$1 $2 $3
c $1
c $!
c $1 $2 $3
c $2 $0 $2 $4 $!
c $2 $0 $2 $5 $!
c $2 $0 $2 $6 $!
sa@
se3
si1
so0
ss$
c sa@ se3 $!
`
  },
  {
    path: "hashguard/__init__.py",
    language: "python",
    category: "Core Engine",
    summary: "Package initialization and authorized-use constant.",
    content: `"""HashGuard \u2014 Strictly offline defensive password security audit toolkit."""

__version__ = "1.0.0"

AUTHORIZED_USE_DISCLAIMER = (
    "AUTHORIZED USE ONLY: HashGuard runs strictly offline on hashes you own or "
    "are authorized to audit. Zero network requests are ever performed."
)
`
  },
  {
    path: "hashguard/hashing.py",
    language: "python",
    category: "Core Engine",
    summary: "Hash format detection, verification across MD5/SHA/bcrypt/Argon2, and local CPU benchmarking.",
    content: `"""Hash identification, verification, and local benchmarking utilities."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import time
from dataclasses import dataclass
from enum import Enum

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

logger = logging.getLogger(__name__)


class HashAlgo(str, Enum):
    MD5 = "MD5"
    SHA1 = "SHA-1"
    SHA256 = "SHA-256"
    SHA512 = "SHA-512"
    BCRYPT = "bcrypt"
    ARGON2 = "Argon2"
    UNKNOWN = "Unknown"


@dataclass(frozen=True)
class HashMetadata:
    raw: str
    algorithm: HashAlgo
    salted: bool
    nist_compliant: bool
    cost_summary: str


_HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
_BCRYPT_RE = re.compile(r"^\\$(2[aby])\\$(\\d{2})\\$([./A-Za-z0-9]{53})$")
_ARGON2_RE = re.compile(
    r"^\\$(argon2id|argon2i|argon2d)\\$(?:v=\\d+\\$)?m=(\\d+),t=(\\d+),p=(\\d+)\\$"
)
_ARGON2_VERIFIER = PasswordHasher()


def identify_hash(raw_hash: str) -> HashMetadata:
    """Identify hash algorithm, salt presence, and NIST SP 800-63B compliance."""
    cleaned = raw_hash.strip()

    if match := _BCRYPT_RE.match(cleaned):
        cost = int(match.group(2))
        # SECURITY CONCEPT: bcrypt embeds a unique 128-bit salt and a 2^cost work factor,
        # defeating precomputed rainbow tables and scaling defense with CPU/GPU speeds.
        return HashMetadata(
            raw=cleaned,
            algorithm=HashAlgo.BCRYPT,
            salted=True,
            nist_compliant=cost >= 10,
            cost_summary=f"cost={cost} (2^{cost} rounds)",
        )

    if match := _ARGON2_RE.match(cleaned):
        variant, mem_kib, iters, lanes = match.groups()
        # SECURITY CONCEPT: Argon2id combines memory-hardness (preventing cheap GPU/ASIC
        # parallel cracking) with data-independent side-channel resistance.
        compliant = variant == "argon2id" and int(mem_kib) >= 19456 and int(iters) >= 2
        return HashMetadata(
            raw=cleaned,
            algorithm=HashAlgo.ARGON2,
            salted=True,
            nist_compliant=compliant,
            cost_summary=f"{variant} m={int(mem_kib)//1024}MiB t={iters} p={lanes}",
        )

    if _HEX_RE.match(cleaned):
        # SECURITY CONCEPT: Raw unsalted digests (MD5, SHA-1, SHA-256) compute at billions
        # of hashes/sec on GPUs and share identical outputs for identical passwords.
        length_map = {
            32: (HashAlgo.MD5, "Unsalted 128-bit fast digest"),
            40: (HashAlgo.SHA1, "Unsalted 160-bit fast digest"),
            64: (HashAlgo.SHA256, "Unsalted 256-bit fast digest"),
            128: (HashAlgo.SHA512, "Unsalted 512-bit fast digest"),
        }
        if len(cleaned) in length_map:
            algo, summary = length_map[len(cleaned)]
            return HashMetadata(
                raw=cleaned.lower(),
                algorithm=algo,
                salted=False,
                nist_compliant=False,
                cost_summary=summary,
            )

    return HashMetadata(
        raw=cleaned,
        algorithm=HashAlgo.UNKNOWN,
        salted=False,
        nist_compliant=False,
        cost_summary="Unrecognized format",
    )


def verify_candidate(candidate: str, meta: HashMetadata) -> bool:
    """Verify a candidate plaintext against a parsed hash in constant time where possible."""
    encoded = candidate.encode("utf-8")

    if meta.algorithm == HashAlgo.MD5:
        digest = hashlib.md5(encoded).hexdigest()  # noqa: S324 - legacy audit only
        return hmac.compare_digest(digest, meta.raw)
    if meta.algorithm == HashAlgo.SHA1:
        digest = hashlib.sha1(encoded).hexdigest()  # noqa: S324 - legacy audit only
        return hmac.compare_digest(digest, meta.raw)
    if meta.algorithm == HashAlgo.SHA256:
        digest = hashlib.sha256(encoded).hexdigest()
        return hmac.compare_digest(digest, meta.raw)
    if meta.algorithm == HashAlgo.SHA512:
        digest = hashlib.sha512(encoded).hexdigest()
        return hmac.compare_digest(digest, meta.raw)
    if meta.algorithm == HashAlgo.BCRYPT:
        return bcrypt.checkpw(encoded, meta.raw.encode("utf-8"))
    if meta.algorithm == HashAlgo.ARGON2:
        try:
            return _ARGON2_VERIFIER.verify(meta.raw, candidate)
        except VerifyMismatchError:
            return False

    return False


def benchmark_local_rates() -> dict[str, float]:
    """Measure local single-core hash rates (hashes/sec) for crack-time estimation."""
    sample = b"hashguard-benchmark-probe"
    rates: dict[str, float] = {}

    for name, fn in [
        ("MD5", lambda: hashlib.md5(sample).hexdigest()),
        ("SHA-1", lambda: hashlib.sha1(sample).hexdigest()),
        ("SHA-256", lambda: hashlib.sha256(sample).hexdigest()),
        ("SHA-512", lambda: hashlib.sha512(sample).hexdigest()),
    ]:
        start = time.perf_counter()
        iters = 50_000
        for _ in range(iters):
            fn()
        elapsed = max(time.perf_counter() - start, 1e-6)
        rates[name] = round(iters / elapsed, 1)

    bc_hash = bcrypt.hashpw(sample, bcrypt.gensalt(rounds=10))
    bc_start = time.perf_counter()
    bcrypt.checkpw(b"miss-probe", bc_hash)
    rates["bcrypt"] = round(1.0 / max(time.perf_counter() - bc_start, 1e-4), 1)

    a2_hash = _ARGON2_VERIFIER.hash("probe")
    a2_start = time.perf_counter()
    try:
        _ARGON2_VERIFIER.verify(a2_hash, "miss-probe")
    except VerifyMismatchError:
        pass
    rates["Argon2"] = round(1.0 / max(time.perf_counter() - a2_start, 1e-4), 1)

    logger.debug("Measured local single-core rates: %s", rates)
    return rates
`
  }
];
export {
  PYTHON_CORE_FILES
};
