"""Reproduce the README's false-positive evaluation.

Scans the latest version of every package in src/pkgsentry/data/popular_npm.txt
(static analysis only: nothing is installed or executed) and prints the verdict
counts plus details for anything not 'ok'.

Results depend on the versions published on the day you run it.

    python scripts/eval_false_positives.py            # all packages in the list
    python scripts/eval_false_positives.py --limit 50
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from importlib import resources

from pkgsentry.models import Severity
from pkgsentry.scanner import scan_registry


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args()

    text = resources.files("pkgsentry.data").joinpath("popular_npm.txt").read_text()
    names = list(dict.fromkeys(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")))
    names = names[: args.limit]

    with ThreadPoolExecutor(args.jobs) as pool:
        reports = list(pool.map(lambda n: scan_registry(n, with_downloads=False), names))

    counts = Counter("error" if r.error else r.verdict for r in reports)
    print(f"Scanned {len(reports)} packages: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    for r in reports:
        if r.error:
            print(f"  ERROR  {r.name}: {r.error}")
        elif r.verdict != "ok":
            print(f"\n{r.verdict.upper()}  {r.spec}  risk {r.score}")
            for f in r.findings:
                if f.severity >= Severity.MEDIUM:
                    where = f"{f.file}:{f.line}" if f.file else ""
                    print(f"  {f.severity!s:8} {f.rule:32} {where}")


if __name__ == "__main__":
    main()
