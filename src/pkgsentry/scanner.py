"""Run every analyzer over a package and build the report."""

from __future__ import annotations

import json

from . import registry, scoring
from .analyzers import binaries, manifest, metadata, source, typosquat
from .analyzers.reachability import install_reachable
from .context import ScanContext
from .extract import ExtractError, PackageFiles, read_directory, read_tarball
from .models import Category, Finding, Report, Severity

ANALYZERS = (manifest.analyze, source.analyze, binaries.analyze, typosquat.analyze, metadata.analyze)


def _scripts_differ(tar_manifest: dict, version_meta: dict) -> bool:
    tar = tar_manifest.get("scripts") if isinstance(tar_manifest.get("scripts"), dict) else {}
    reg = version_meta.get("scripts") if isinstance(version_meta.get("scripts"), dict) else {}
    for hook in ("preinstall", "install", "postinstall"):
        t, r = tar.get(hook), reg.get(hook)
        if t == r:
            continue
        # npm itself adds "install": "node-gyp rebuild" for packages with binding.gyp
        if hook == "install" and t is None and r == "node-gyp rebuild":
            continue
        return True
    return False


def _sort_key(f: Finding):
    return (-f.severity, f.category, f.file or "", f.line or 0, f.rule)


def analyze_files(pkg: PackageFiles, *, name: str | None = None, version: str | None = None,
                  version_meta: dict | None = None, packument: dict | None = None,
                  weekly_downloads: int | None = None, source_kind: str = "tarball") -> Report:
    raw = pkg.files.get("package.json")
    try:
        man = json.loads(raw) if raw else {}
        if not isinstance(man, dict):
            man = {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        man = {}
    tar_manifest = man
    findings = list(pkg.findings)
    if raw is None:
        findings.append(Finding("no-manifest", Category.ARCHIVE, Severity.MEDIUM,
                                "package has no package.json at its root"))
    name = name or str(man.get("name") or "unknown")
    version = version or str(man.get("version") or "0.0.0")
    if version_meta is not None:
        # The registry's copy of package.json decides what npm runs; prefer it.
        man = {**man, **{k: version_meta[k] for k in ("scripts", "dependencies",
                                                       "optionalDependencies") if k in version_meta}}
    ctx = ScanContext(name=name, version=version, manifest=man, files=pkg.files,
                      version_meta=version_meta, packument=packument,
                      weekly_downloads=weekly_downloads)
    ctx.install_files = install_reachable(man, pkg.files)
    if raw is not None and version_meta is not None and _scripts_differ(tar_manifest, version_meta):
        findings.append(Finding(
            "manifest-mismatch", Category.METADATA, Severity.HIGH,
            "install scripts in the tarball differ from the registry's metadata "
            "(manifest confusion: tools reading one see different code from what npm runs)",
            file="package.json"))
    for analyzer in ANALYZERS:
        findings += analyzer(ctx)
    findings += scoring.correlate(findings)
    findings.sort(key=_sort_key)
    value = scoring.score(findings)
    return Report(name=name, version=version, findings=findings, score=value,
                  verdict=scoring.verdict(findings, value), source=source_kind)


def scan_registry(spec: str, *, with_downloads: bool = True,
                  expected_integrity: str | None = None,
                  extra_findings: list[Finding] | None = None) -> Report:
    """Scan a package from the registry. `expected_integrity` is the hash a lockfile
    recorded; a mismatch means the lockfile points at a different tarball."""
    name, wanted = registry.split_spec(spec)
    try:
        packument = registry.fetch_packument(name)
        version = registry.resolve_version(packument, wanted)
        meta = packument["versions"][version]
        data = registry.download_tarball(meta)
        pkg = read_tarball(data)
    except (registry.RegistryError, ExtractError) as e:
        return Report(name=name, version=wanted or "?", source="registry", error=str(e))
    pkg.findings += extra_findings or []
    reg_integrity = (meta.get("dist") or {}).get("integrity") or ""
    if expected_integrity and reg_integrity and not (
            set(expected_integrity.split()) & set(reg_integrity.split())):
        pkg.findings.append(Finding(
            "lockfile-integrity-mismatch", Category.METADATA, Severity.CRITICAL,
            "integrity hash in the lockfile does not match the npm registry: "
            "the lockfile points at a different tarball", file="package-lock.json",
            evidence=expected_integrity[:120]))
    downloads = registry.weekly_downloads(name) if with_downloads else None
    return analyze_files(pkg, name=name, version=version, version_meta=meta, packument=packument,
                         weekly_downloads=downloads, source_kind="registry")


def scan_tarball(path: str) -> Report:
    try:
        with open(path, "rb") as fh:
            pkg = read_tarball(fh.read())
    except (OSError, ExtractError) as e:
        return Report(name=path, version="?", source="tarball", error=str(e))
    return analyze_files(pkg, source_kind="tarball")


def scan_directory(path: str) -> Report:
    try:
        pkg = read_directory(path)
    except OSError as e:
        return Report(name=path, version="?", source="directory", error=str(e))
    return analyze_files(pkg, source_kind="directory")
