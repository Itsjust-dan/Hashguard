"""First-order Markov chain for probability-ordered password auditing."""

from __future__ import annotations

import heapq
import logging
import math
from collections import Counter, defaultdict

logger = logging.getLogger(__name__)

_START = "\x02"
_END = "\x03"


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
