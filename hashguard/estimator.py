
"""Password strength and crack-time estimator.

Provides heuristic password-strength estimates and preliminary
NIST SP 800-63B Revision 4 screening.

Important:
- Entropy is a character-pool estimate, not measured guessability.
- Pattern penalties are heuristic and are not calibrated probabilities.
- NIST screening is not a complete compliance assessment.
"""

from __future__ import annotations

import math
import re
import unicodedata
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


# This is intentionally a small demonstration blocklist.
# Production deployments should use a substantially larger,
# maintained list of common and compromised passwords.
COMMON_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "admin",
    "admin123",
    "welcome",
    "welcome123",
    "qwerty",
    "qwerty123",
    "letmein",
    "iloveyou",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "abc123",
    "changeme",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "sunshine",
    "princess",
    "login",
    "passw0rd",
}


def _format_duration(seconds: float) -> str:
    """Format a duration without overflowing on very large values."""

    if not math.isfinite(seconds):
        return "Extremely large estimate"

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

    years = seconds / 31_557_600

    if years < 1_000_000:
        return f"{years:.1f} yrs"

    return f"~10^{math.log10(years):.1f} yrs"


def _format_crack_time(entropy_bits: float, rate: float) -> str:
    """Estimate average search time using logarithms to avoid overflow."""

    if rate <= 0 or not math.isfinite(rate):
        return "Unknown"

    # Average search requires approximately half the keyspace.
    log2_seconds = entropy_bits - 1.0 - math.log2(rate)

    # Convert to seconds only when the result is within float range.
    if log2_seconds > 1023:
        log10_years = (
            log2_seconds - math.log2(31_557_600)
        ) * math.log10(2)

        return f"~10^{log10_years:.1f} yrs"

    seconds = 2.0 ** log2_seconds

    return _format_duration(seconds)


def _character_pool(password: str) -> int:
    """Estimate the character pool based on observed character classes."""

    pool = 0

    if re.search(r"[a-z]", password):
        pool += 26

    if re.search(r"[A-Z]", password):
        pool += 26

    if re.search(r"[0-9]", password):
        pool += 10

    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33

    # Keep the estimator defined for Unicode-only inputs.
    if any(ord(char) > 127 for char in password):
        pool += 100

    return max(pool, 1)


def _pattern_warnings(password: str) -> tuple[list[str], float]:
    """Identify predictable patterns and apply heuristic penalties."""

    warnings: list[str] = []
    penalty = 0.0

    normalized = unicodedata.normalize("NFC", password).casefold()

    # Common words inside short password constructions.
    common_tokens = (
        "password",
        "admin",
        "welcome",
        "qwerty",
        "letmein",
        "login",
        "changeme",
    )

    for token in common_tokens:
        if token in normalized:
            residual = len(normalized) - len(token)

            if residual < 10:
                warnings.append(
                    "Contains a common password word."
                )
                penalty += 18.0
                break

    # Predictable word followed by numbers.
    if re.fullmatch(r"[a-z]{3,}\d{1,8}", normalized):
        warnings.append(
            "Uses a predictable word-plus-numbers pattern."
        )
        penalty += 12.0

    # Repeated characters, such as aaa or 111.
    if re.search(r"(.)\1{2,}", normalized):
        warnings.append(
            "Contains repeated consecutive characters."
        )
        penalty += 8.0

    # Common ascending or descending sequences.
    sequences = (
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    )

    found_sequence = False

    for sequence in sequences:
        reverse_sequence = sequence[::-1]

        for index in range(len(sequence) - 3):
            part = sequence[index:index + 4]
            reverse_part = reverse_sequence[index:index + 4]

            if part in normalized or reverse_part in normalized:
                found_sequence = True
                break

        if found_sequence:
            break

    if found_sequence:
        warnings.append(
            "Contains a predictable sequential or keyboard pattern."
        )
        penalty += 10.0

    # Common year patterns.
    if re.search(r"(19\d{2}|20\d{2})", normalized):
        warnings.append(
            "Contains a common year pattern."
        )
        penalty += 8.0

    # Predictable capitalization and symbol template.
    if re.fullmatch(
        r"[A-Z][a-z]+\d{1,4}[!@#$%^&*]?",
        password,
    ):
        warnings.append(
            "Matches a predictable capitalization, "
            "numbers and symbol template."
        )
        penalty += 14.0

    # Avoid excessively stacking overlapping heuristic penalties.
    return warnings, min(penalty, 45.0)


def estimate_password(
    password: str,
    rates: dict[str, float] | None = None,
    *,
    mfa_enabled: bool = False,
    blocklist: set[str] | None = None,
) -> StrengthReport:
    """Estimate password strength and local crack times.

    Args:
        password:
            Password being assessed.

        rates:
            Optional algorithm benchmark rates in guesses per second.

        mfa_enabled:
            True when the password is used only as part of MFA.
            This changes the preliminary NIST length screening threshold.

        blocklist:
            Optional additional whole-password blocklist.

    Returns:
        StrengthReport with the existing project-compatible fields.
    """

    if not isinstance(password, str):
        raise TypeError("password must be a string")

    measured = (
        rates if rates is not None
        else benchmark_local_rates()
    )

    normalized = unicodedata.normalize("NFC", password)
    length = len(normalized)

    pool = _character_pool(normalized)

    # Theoretical character-pool entropy.
    raw_bits = (
        length * math.log2(pool)
        if length else 0.0
    )

    warnings: list[str] = []

    # Whole-password blocklist comparison.
    # This is separate from substring-based heuristic detection.
    active_blocklist = COMMON_PASSWORDS | {
        unicodedata.normalize("NFC", item).casefold()
        for item in (blocklist or set())
    }

    is_blocklisted = normalized.casefold() in active_blocklist

    if is_blocklisted:
        warnings.append(
            "Password matches a known common-password blocklist entry."
        )

    pattern_messages, penalty = _pattern_warnings(normalized)

    warnings.extend(pattern_messages)

    if is_blocklisted:
        penalty += 25.0

    # Effective entropy is a heuristic score, not a true measurement
    # of how many guesses an attacker would need.
    effective_bits = max(0.0, raw_bits - min(penalty, 60.0))

    # NIST SP 800-63B Revision 4 preliminary length screening.
    minimum_length = 8 if mfa_enabled else 15

    length_ok = length >= minimum_length

    if not length_ok:
        warnings.append(
            f"Below the {minimum_length}-character minimum "
            "used by this NIST SP 800-63B Revision 4 screening."
        )

    if is_blocklisted:
        warnings.append(
            "Fails the local common-password blocklist check."
        )

    # This field is retained for compatibility with existing CLI code.
    # It represents preliminary local screening only, NOT full NIST
    # compliance or certification.
    nist_screening_ok = length_ok and not is_blocklisted

    # Use logarithmic calculations to handle very large estimates.
    times = {
        algorithm: _format_crack_time(
            effective_bits,
            max(float(rate), 0.0),
        )
        for algorithm, rate in measured.items()
    }

    return StrengthReport(
        length=length,
        pool_size=pool,
        raw_entropy_bits=round(raw_bits, 1),
        effective_entropy_bits=round(effective_bits, 1),
        crack_times_local=times,
        nist_800_63b_ok=nist_screening_ok,
        warnings=warnings,
    )
