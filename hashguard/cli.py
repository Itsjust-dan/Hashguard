"""Command-line interface for HashGuard offline password security audit toolkit."""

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
