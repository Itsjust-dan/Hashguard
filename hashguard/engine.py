"""Multiprocessing offline password audit engine with checkpoint persistence."""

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
