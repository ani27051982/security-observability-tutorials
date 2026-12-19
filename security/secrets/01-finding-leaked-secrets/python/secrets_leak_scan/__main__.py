"""``python -m secrets_leak_scan <repo> [--config .gitleaks.toml]``: scan history and HEAD, print the triage.

Author: Animesh Kumar Dubey

Exit code 1 when any secret was ever committed (they all need rotating), 0 when the repo is clean.
"""

from __future__ import annotations

import argparse
import sys

from .gitleaks import scan
from .triage import report_lines, triage


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="secrets_leak_scan")
    ap.add_argument("repo")
    ap.add_argument("--config")
    args = ap.parse_args(argv)
    history = scan(args.repo, "git", args.config).findings
    head = scan(args.repo, "dir", args.config).findings
    exposures = triage(history, head)
    for line in report_lines(exposures):
        print(line)
    print(f"{len(exposures)} secret(s) committed, {sum(e.live for e in exposures)} still in HEAD")
    return 1 if exposures else 0


if __name__ == "__main__":
    sys.exit(main())
