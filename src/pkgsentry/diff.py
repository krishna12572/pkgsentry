"""Release diffing: what does this version do that the previous one didn't?

Hijacked releases rarely look strange on their own. A wallet hook or an
obfuscated block can sit in an honest library for years; what gives a hijack away
is that it *appeared* in a patch release of a package that never had it. So each
finding is matched against the previous release's findings, by the exact text
that matched (not by line number or file name, which change between builds).
"""

from __future__ import annotations

from dataclasses import replace

from .models import Category, Finding, Severity

# Behaviour that honest libraries rarely *add* in a normal release.
RISKY_WHEN_NEW = {
    Category.CREDENTIALS, Category.EXFIL, Category.OBFUSCATION, Category.HIJACK,
    Category.PERSISTENCE, Category.PROPAGATION, Category.MINER,
}
# Only code findings are compared; registry and name checks have their own history logic.
CODE_CATEGORIES = RISKY_WHEN_NEW | {Category.EXEC, Category.NETWORK, Category.RECON,
                                    Category.BINARY, Category.INSTALL}


def finding_key(f: Finding) -> tuple[str, str]:
    return (f.rule, f.snippet or f.evidence or f.file or "")


def mark_new(current: list[Finding], previous: list[Finding], mature: bool) -> list[Finding]:
    """Flag findings absent from the previous release. In a mature package, new risky
    behaviour is raised one level: that sudden change is itself the warning sign."""
    before = {finding_key(f) for f in previous}
    out = []
    for f in current:
        if f.category in CODE_CATEGORIES and f.severity > Severity.INFO and finding_key(f) not in before:
            sev = f.severity.bump() if (mature and f.category in RISKY_WHEN_NEW) else f.severity
            f = replace(f, new_in_release=True, severity=sev)
        out.append(f)
    return out


def changed_files(current: dict[str, bytes], previous: dict[str, bytes]) -> tuple[int, int, int]:
    """(added, changed, removed) file counts between two releases."""
    added = sum(1 for p in current if p not in previous)
    changed = sum(1 for p in current if p in previous and current[p] != previous[p])
    removed = sum(1 for p in previous if p not in current)
    return added, changed, removed
