"""Hashcat-style rule parser and mutation generator."""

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
