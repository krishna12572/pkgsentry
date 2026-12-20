"""Command-line interface.

Exit codes: 0 clean, 1 a package reached --fail-on, 2 usage or scan errors.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__, report
from .lockfile import scan_lockfile
from .models import Report, Severity, Verdict
from .scanner import scan_directory, scan_registry, scan_tarball

FAIL_ORDER = {Verdict.OK: 0, Verdict.REVIEW: 1, Verdict.BLOCK: 2}


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("-f", "--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    p.add_argument("--fail-on", choices=("block", "review", "never"), default="block",
                   help="exit 1 when any package gets this verdict or worse (default: block)")
    p.add_argument("--min-severity", default="low",
                   help="hide findings below this level in text/SARIF output (default: low)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="pkgsentry",
        description="Detect malicious npm packages before you install them. "
                    "Nothing from a scanned package is written to disk or executed.")
    ap.add_argument("--version", action="version", version=f"pkgsentry {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan packages from the npm registry, a tarball or a folder")
    s.add_argument("packages", nargs="*", metavar="NAME[@VERSION]",
                   help="e.g. lodash, express@4.21.2, @scope/pkg@latest")
    s.add_argument("--tarball", action="append", default=[], metavar="FILE",
                   help="scan a local .tgz (as made by `npm pack`)")
    s.add_argument("--dir", action="append", default=[], metavar="PATH",
                   help="scan an unpacked package folder, e.g. node_modules/foo")
    s.add_argument("--against", metavar="OLD_TARBALL",
                   help="with one --tarball: compare with this older release of the same package")
    s.add_argument("--no-downloads", action="store_true",
                   help="skip the npm download-count lookup")
    s.add_argument("--no-diff", action="store_true",
                   help="don't download the previous release to compare with")
    _common(s)

    lk = sub.add_parser("lockfile", help="scan every package in a package-lock.json")
    lk.add_argument("lockfile", help="path to package-lock.json")
    lk.add_argument("--base", metavar="OLD_LOCKFILE",
                    help="only scan packages that are new or changed compared with this lockfile "
                         "(use in pull requests)")
    lk.add_argument("--prod-only", action="store_true", help="skip devDependencies")
    lk.add_argument("-j", "--jobs", type=int, default=8, help="parallel downloads (default 8)")
    lk.add_argument("--no-diff", action="store_true",
                    help="don't download each package's previous release to compare with")
    _common(lk)
    return ap


def _exit_code(reports: list[Report], fail_on: str) -> int:
    if fail_on != "never":
        threshold = FAIL_ORDER[fail_on]
        if any(not r.error and FAIL_ORDER[r.verdict] >= threshold for r in reports):
            return 1
    return 2 if any(r.error for r in reports) else 0


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        min_sev = Severity.parse(args.min_severity)
    except ValueError as e:
        ap.error(str(e))

    anchor = None
    if args.command == "scan":
        if not (args.packages or args.tarball or args.dir):
            ap.error("give at least one package name, --tarball or --dir")
        if args.against and len(args.tarball) != 1:
            ap.error("--against needs exactly one --tarball")
        reports = [scan_registry(p, with_downloads=not args.no_downloads, with_diff=not args.no_diff)
                   for p in args.packages]
        reports += [scan_tarball(t, against=args.against) for t in args.tarball]
        reports += [scan_directory(d) for d in args.dir]
    else:
        try:
            reports = scan_lockfile(args.lockfile, base=args.base, include_dev=not args.prod_only,
                                    jobs=args.jobs, with_diff=not args.no_diff)
        except (OSError, ValueError) as e:
            print(f"pkgsentry: cannot read lockfile: {e}", file=sys.stderr)
            return 2
        anchor = args.lockfile
        if not reports:
            print("pkgsentry: no new or changed packages to scan", file=sys.stderr)

    if args.format == "json":
        out = report.render_json(reports)
    elif args.format == "sarif":
        out = report.render_sarif(reports, anchor_file=anchor, min_severity=min_sev)
    else:
        to_tty = args.output in (None, "-") and report.use_color(sys.stdout)
        out = report.render_text(reports, min_severity=min_sev, color=to_tty)
    report.write(out, args.output)
    return _exit_code(reports, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
