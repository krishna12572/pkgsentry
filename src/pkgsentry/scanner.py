"""Run every analyzer over a package and build the report."""

from __future__ import annotations

import json

from . import diff, registry, scoring
from .analyzers import binaries, manifest, metadata, source, typosquat
from .analyzers.reachability import install_reachable
from .context import ScanContext
from .extract import ExtractError, PackageFiles, read_directory, read_tarball
from .models import Category, Finding, Report, Severity

CODE_ANALYZERS = (manifest.analyze, source.analyze, binaries.analyze)
PACKAGE_ANALYZERS = (typosquat.analyze, metadata.analyze)


def _scripts_differ(tar_manifest: dict, version_meta: dict) -> bool:
    tar_scripts = tar_manifest.get("scripts")
    reg_scripts = version_meta.get("scripts")
    tar: dict = tar_scripts if isinstance(tar_scripts, dict) else {}
    reg: dict = reg_scripts if isinstance(reg_scripts, dict) else {}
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


def _manifests(pkg: PackageFiles, version_meta: dict | None) -> tuple[dict, dict, bytes | None]:
    """(effective manifest, tarball manifest, raw package.json bytes)."""
    raw = pkg.files.get("package.json")
    try:
        tar = json.loads(raw) if raw else {}
        if not isinstance(tar, dict):
            tar = {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        tar = {}
    man = tar
    if version_meta is not None:
        # The registry's copy of package.json decides what npm runs; prefer it.
        man = {**tar, **{k: version_meta[k] for k in ("scripts", "dependencies",
                                                       "optionalDependencies") if k in version_meta}}
    return man, tar, raw


def _code_findings(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for analyzer in CODE_ANALYZERS:
        findings += analyzer(ctx)
    return findings


def analyze_files(pkg: PackageFiles, *, name: str | None = None, version: str | None = None,
                  version_meta: dict | None = None, packument: dict | None = None,
                  weekly_downloads: int | None = None, source_kind: str = "tarball",
                  previous: PackageFiles | None = None, previous_version: str | None = None,
                  previous_meta: dict | None = None, provenance_repo: str | None = None) -> Report:
    """Analyse one package. With `previous` (the release before it), findings are
    compared across releases and new behaviour is flagged."""
    man, tar_manifest, raw = _manifests(pkg, version_meta)
    findings = list(pkg.findings)
    if raw is None:
        findings.append(Finding("no-manifest", Category.ARCHIVE, Severity.MEDIUM,
                                "package has no package.json at its root"))
    name = name or str(man.get("name") or "unknown")
    version = version or str(man.get("version") or "0.0.0")
    ctx = ScanContext(name=name, version=version, manifest=man, files=pkg.files,
                      version_meta=version_meta, packument=packument,
                      weekly_downloads=weekly_downloads, provenance_repo=provenance_repo)
    ctx.install_files = install_reachable(man, pkg.files)
    if raw is not None and version_meta is not None and _scripts_differ(tar_manifest, version_meta):
        findings.append(Finding(
            "manifest-mismatch", Category.METADATA, Severity.HIGH,
            "install scripts in the tarball differ from the registry's metadata "
            "(manifest confusion: tools reading one see different code from what npm runs)",
            file="package.json"))

    code = _code_findings(ctx)
    if previous is not None:
        # Unchanged files give identical findings, so only the previous release's
        # changed or removed files need scanning; the rest are taken from this scan.
        prev_changed = {p: d for p, d in previous.files.items() if pkg.files.get(p) != d}
        prev_changed.setdefault("package.json", previous.files.get("package.json", b"{}"))
        prev_man, _, _ = _manifests(previous, previous_meta)
        prev_ctx = ScanContext(name=name, version=previous_version or "previous", manifest=prev_man,
                               files=prev_changed, version_meta=previous_meta)
        prev_ctx.install_files = install_reachable(prev_man, previous.files)
        unchanged = [f for f in code
                     if f.file and f.file in previous.files and f.file not in prev_changed]
        mature = packument is None or len(packument.get("versions") or {}) >= 5
        code = diff.mark_new(code, _code_findings(prev_ctx) + unchanged, mature=mature)
        added, changed, removed = diff.changed_files(pkg.files, previous.files)
        findings.append(Finding(
            "release-diff", Category.METADATA, Severity.INFO,
            f"compared with {previous_version or 'the previous release'}: {added} files added, "
            f"{changed} changed, {removed} removed"))
    findings += code
    for analyzer in PACKAGE_ANALYZERS:
        findings += analyzer(ctx)
    findings += scoring.correlate(findings)
    findings.sort(key=_sort_key)
    value = scoring.score(findings)
    return Report(name=name, version=version, findings=findings, score=value,
                  verdict=scoring.verdict(findings, value), source=source_kind)


def scan_registry(spec: str, *, with_downloads: bool = True, with_diff: bool = True,
                  expected_integrity: str | None = None,
                  extra_findings: list[Finding] | None = None) -> Report:
    """Scan a package from the registry. `expected_integrity` is the hash a lockfile
    recorded; a mismatch means the lockfile points at a different tarball. With
    `with_diff`, the previous release is downloaded too and compared."""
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

    previous = prev_meta = None
    prev_version = metadata.previous_version(packument, version) if with_diff else None
    if prev_version:
        prev_meta = packument["versions"][prev_version]
        try:
            previous = read_tarball(registry.download_tarball(prev_meta))
        except (registry.RegistryError, ExtractError) as e:
            pkg.findings.append(Finding("release-diff-failed", Category.METADATA, Severity.INFO,
                                        f"could not compare with {prev_version}: {e}"))
            previous = prev_meta = None
            prev_version = None
    provenance_repo = registry.provenance_repository(name, version, meta)
    return analyze_files(pkg, name=name, version=version, version_meta=meta, packument=packument,
                         weekly_downloads=downloads, source_kind="registry",
                         previous=previous, previous_version=prev_version, previous_meta=prev_meta,
                         provenance_repo=provenance_repo)


def scan_tarball(path: str, against: str | None = None) -> Report:
    """Scan a local tarball; `against` is an older tarball of the same package to diff with."""
    try:
        with open(path, "rb") as fh:
            pkg = read_tarball(fh.read())
        previous = None
        if against:
            with open(against, "rb") as fh:
                previous = read_tarball(fh.read())
    except (OSError, ExtractError) as e:
        return Report(name=path, version="?", source="tarball", error=str(e))
    prev_version = None
    if previous is not None:
        prev_man, _, _ = _manifests(previous, None)
        prev_version = str(prev_man.get("version") or "") or None
    return analyze_files(pkg, source_kind="tarball", previous=previous, previous_version=prev_version)


def scan_directory(path: str) -> Report:
    try:
        pkg = read_directory(path)
    except OSError as e:
        return Report(name=path, version="?", source="directory", error=str(e))
    return analyze_files(pkg, source_kind="directory")
