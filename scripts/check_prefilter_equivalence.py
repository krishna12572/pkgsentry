"""Check that the rules' keyword pre-check never changes a result.

Each rule lists keywords that every possible match contains, so files without
them skip the regex. This script proves the shortcut is safe on real code: it
scans the latest version of every package in popular_npm.txt twice (normally,
then with all keyword pre-checks disabled) and compares every finding.
Nothing is installed or executed.

    python scripts/check_prefilter_equivalence.py
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from importlib import resources

from pkgsentry import registry
from pkgsentry.analyzers import rules, source
from pkgsentry.extract import ExtractError, PackageFiles, read_tarball
from pkgsentry.models import Report
from pkgsentry.scanner import analyze_files


def popular_names() -> list[str]:
    text = resources.files("pkgsentry.data").joinpath("popular_npm.txt").read_text()
    return list(dict.fromkeys(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")))


def fetch(name: str) -> tuple[str, PackageFiles | None]:
    try:
        packument = registry.fetch_packument(name)
        meta = packument["versions"][packument["dist-tags"]["latest"]]
        return name, read_tarball(registry.download_tarball(meta))
    except (registry.RegistryError, ExtractError, KeyError):
        return name, None


def signature(report: Report) -> list[tuple]:
    return sorted((f.rule, f.file or "", f.line or 0, int(f.severity)) for f in report.findings)


def main() -> None:
    with ThreadPoolExecutor(8) as pool:
        packages = [(n, p) for n, p in pool.map(fetch, popular_names()) if p is not None]

    with_check = {n: signature(analyze_files(p)) for n, p in packages}
    source.RULES = tuple(replace(r, keywords=()) for r in rules.RULES)
    without_check = {n: signature(analyze_files(p)) for n, p in packages}

    different = [n for n in with_check if with_check[n] != without_check[n]]
    total = sum(map(len, with_check.values()))
    print(f"{len(packages)} packages, {total} findings compared, "
          f"differences: {', '.join(different) if different else 'none'}")
    raise SystemExit(1 if different else 0)


if __name__ == "__main__":
    main()
