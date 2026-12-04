"""Hash identification, verification, and local benchmarking utilities."""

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
_BCRYPT_RE = re.compile(r"^\$(2[aby])\$(\d{2})\$([./A-Za-z0-9]{53})$")
_ARGON2_RE = re.compile(
    r"^\$(argon2id|argon2i|argon2d)\$(?:v=\d+\$)?m=(\d+),t=(\d+),p=(\d+)\$"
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
