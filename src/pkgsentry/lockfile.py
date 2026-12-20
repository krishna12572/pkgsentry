"""Read package-lock.json and scan what it installs.

Also checks the lockfile itself: a pull request can quietly point a dependency
at an attacker's server ("lockfile injection") while package.json looks
unchanged, so every `resolved` URL and integrity hash is checked too.
"""

from __future__ import annotations

import json
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .models import Category, Finding, Report, Severity
from .scanner import scan_registry

TRUSTED_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: str
    resolved: str | None = None
    integrity: str | None = None
    dev: bool = False

    @property
    def spec(self) -> str:
        return f"{self.name}@{self.version}"


def _name_from_path(path: str) -> str | None:
    marker = "node_modules/"
    i = path.rfind(marker)
    return path[i + len(marker):] if i >= 0 else None


def parse(path: str) -> list[LockedPackage]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    found: dict[tuple[str, str], LockedPackage] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or _name_from_path(key)
            version = meta.get("version")
            if name and version:
                found.setdefault((name, version), LockedPackage(
                    name, version, meta.get("resolved"), meta.get("integrity"), bool(meta.get("dev"))))
    else:  # lockfileVersion 1: nested "dependencies"
        def walk(deps: dict | None) -> None:
            for name, meta in (deps or {}).items():
                if not isinstance(meta, dict):
                    continue
                version = meta.get("version")
                if version and not str(version).startswith(("file:", "link:")):
                    found.setdefault((name, version), LockedPackage(
                        name, version, meta.get("resolved"), meta.get("integrity"), bool(meta.get("dev"))))
                walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return sorted(found.values(), key=lambda p: (p.name, p.version))


def lockfile_findings(pkg: LockedPackage) -> list[Finding]:
    out: list[Finding] = []
    if pkg.resolved:
        url = urllib.parse.urlparse(pkg.resolved)
        if url.scheme != "https":
            out.append(Finding("lockfile-insecure-url", Category.METADATA, Severity.HIGH,
                               "lockfile downloads this package over an unencrypted or non-HTTPS URL",
                               file="package-lock.json", evidence=pkg.resolved[:200]))
        elif url.hostname not in TRUSTED_HOSTS:
            out.append(Finding("lockfile-unexpected-host", Category.METADATA, Severity.HIGH,
                               f"lockfile downloads this package from {url.hostname}, not the npm registry "
                               "(possible lockfile injection)",
                               file="package-lock.json", evidence=pkg.resolved[:200]))
    if not pkg.integrity:
        out.append(Finding("lockfile-no-integrity", Category.METADATA, Severity.MEDIUM,
                           "lockfile has no integrity hash, so a swapped tarball would not be noticed",
                           file="package-lock.json"))
    return out


def scan_lockfile(path: str, *, base: str | None = None, include_dev: bool = True,
                  jobs: int = 8, with_downloads: bool = False, with_diff: bool = True) -> list[Report]:
    pkgs = parse(path)
    if base:
        before = {(p.name, p.version) for p in parse(base)}
        pkgs = [p for p in pkgs if (p.name, p.version) not in before]
    if not include_dev:
        pkgs = [p for p in pkgs if not p.dev]

    def one(p: LockedPackage) -> Report:
        return scan_registry(p.spec, with_downloads=with_downloads, with_diff=with_diff,
                             expected_integrity=p.integrity, extra_findings=lockfile_findings(p))

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        return list(pool.map(one, pkgs))
