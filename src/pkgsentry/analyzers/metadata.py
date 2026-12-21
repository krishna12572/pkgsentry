"""Registry history: brand-new packages, hijacked releases, missing provenance.

Several account takeovers (ua-parser-js, coa and rc in 2021) shared a pattern:
a long-trusted package suddenly shipped a release that added an install hook.
A release published by an account that never published the package before is
another warning sign.
Comparing a release with the one before it catches that, even when the
malicious code itself is new and matches no known signature.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ..context import ScanContext
from ..models import Category, Finding, Severity
from ..registry import normalize_repo
from .reachability import hook_commands
from .rules import BENIGN_HOOKS


def _ts(value) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))  # 3.11+ parses the "Z" suffix itself
    except ValueError:
        return None


def _publisher(meta: dict | None) -> str | None:
    user = (meta or {}).get("_npmUser")
    if isinstance(user, dict):
        return user.get("name")
    return None


def _has_provenance(meta: dict | None) -> bool:
    return bool(((meta or {}).get("dist") or {}).get("attestations"))


def _trusted_publisher(meta: dict | None) -> bool:
    user = (meta or {}).get("_npmUser")
    return isinstance(user, dict) and bool(user.get("trustedPublisher"))


def provenance_findings(ctx: ScanContext, prev_meta: dict | None) -> list[Finding]:
    """A package built and signed by CI that is suddenly published by hand is the
    shape of a stolen-token release. A build from a different repository than the
    one the package names is the shape of a fork or impostor build."""
    out: list[Finding] = []
    cur = ctx.version_meta
    if prev_meta is not None:
        lost = []
        if _has_provenance(prev_meta) and not _has_provenance(cur):
            lost.append("npm provenance")
        if _trusted_publisher(prev_meta) and not _trusted_publisher(cur):
            lost.append("trusted publishing")
        if lost:
            out.append(Finding(
                "provenance-dropped", Category.PROVENANCE, Severity.HIGH,
                f"the previous release was published from CI with {' and '.join(lost)}; this one "
                "was not, which is what a release published with a stolen token looks like",
                evidence=f"publisher: {_publisher(cur) or 'unknown'}"))
    if ctx.provenance_repo:
        claimed = normalize_repo(ctx.manifest.get("repository") or (ctx.packument or {}).get("repository"))
        if claimed and claimed != ctx.provenance_repo:
            out.append(Finding(
                "provenance-repo-mismatch", Category.PROVENANCE, Severity.HIGH,
                f"built from {ctx.provenance_repo}, but the package says its source is {claimed}",
                evidence=f"{ctx.provenance_repo} != {claimed}"))
        else:
            out.append(Finding(
                "provenance-ok", Category.PROVENANCE, Severity.INFO,
                f"built by CI from {ctx.provenance_repo} (npm provenance attestation)"))
    return out


def _risky_hooks(meta: dict | None) -> set[str]:
    return {h for h, cmd in hook_commands(meta or {}).items() if not BENIGN_HOOKS.match(cmd)}


def _semver_key(v: str):
    """Sort key for npm versions: 1.2.3 < 1.10.0; prereleases before their release."""
    core, _, pre = v.partition("-")
    nums = []
    for part in core.split("+")[0].split("."):
        nums.append(int(part) if part.isdigit() else -1)
    while len(nums) < 3:
        nums.append(0)
    return (tuple(nums[:3]), 0 if pre else 1, pre)


def previous_version(packument: dict, version: str) -> str | None:
    """The release just below `version` by version number, ignoring prereleases
    (unless `version` is one), so a hotfix to an old line compares with its own line."""
    versions = packument.get("versions") or {}
    mine = _semver_key(version)
    allow_pre = "-" in version
    lower = [v for v in versions if v != version and _semver_key(v) < mine
             and (allow_pre or "-" not in v)]
    return max(lower, key=_semver_key, default=None)


def analyze(ctx: ScanContext, now: datetime | None = None) -> list[Finding]:
    p = ctx.packument
    if not p:
        return []
    now = now or datetime.now(UTC)
    out: list[Finding] = []
    times = p.get("time") or {}
    versions = p.get("versions") or {}

    created = _ts(times.get("created"))
    if created:
        age = (now - created).days
        if age < 7:
            out.append(Finding("new-package", Category.METADATA, Severity.LOW,
                               f"package was first published {age} day(s) ago"))
        elif age < 30:
            out.append(Finding("young-package", Category.METADATA, Severity.INFO,
                               f"package was first published {age} days ago"))
    published = _ts(times.get(ctx.version))
    if published and (now - published).total_seconds() < 72 * 3600:
        out.append(Finding("fresh-release", Category.METADATA, Severity.INFO,
                           "this version was published in the last 72 hours"))

    if not (ctx.manifest.get("repository") or p.get("repository")):
        out.append(Finding("no-repository", Category.METADATA, Severity.LOW,
                           "no source repository is linked, so the code can't be compared with its source"))

    prev = previous_version(p, ctx.version)
    out += provenance_findings(ctx, versions.get(prev) if prev else None)
    if prev and len(versions) >= 4:
        added = _risky_hooks(ctx.version_meta or ctx.manifest) - _risky_hooks(versions.get(prev))
        if added:
            out.append(Finding("install-hook-added", Category.METADATA, Severity.HIGH,
                               f"this release adds an install hook ({', '.join(sorted(added))}) that "
                               f"{prev} did not have; hijacked releases often look like this",
                               evidence=f"previous release: {prev}"))
        now_pub, prev_pub = _publisher(ctx.version_meta), _publisher(versions.get(prev))
        first_time = sum(_publisher(m) == now_pub for m in versions.values()) == 1
        if now_pub and prev_pub and now_pub != prev_pub and first_time:
            out.append(Finding("new-publisher", Category.METADATA, Severity.MEDIUM,
                               f"published by '{now_pub}', an account that never published this "
                               f"package before (previous release by '{prev_pub}')"))

    major = str(ctx.version).split(".", 1)[0]
    if major.isdigit() and int(major) >= 90 and len(versions) <= 5:
        out.append(Finding("dependency-confusion", Category.METADATA, Severity.HIGH,
                           f"brand-new package with version {ctx.version}: the classic shape of a "
                           "dependency-confusion attack on a company's internal package name"))
    return out
